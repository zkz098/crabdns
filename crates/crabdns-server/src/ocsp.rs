use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP;
use x509_parser::prelude::*;

const OCSP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const OCSP_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Thread-safe server certificate resolver supporting live OCSP stapling updates
/// without rebuilding `rustls::ServerConfig` or invalidating session tickets.
#[derive(Debug)]
pub struct OcspCertResolver {
    state: ArcSwap<ResolverState>,
}

#[derive(Debug, Clone)]
struct ResolverState {
    fingerprint: String,
    key: Arc<CertifiedKey>,
}

impl OcspCertResolver {
    pub fn new(fingerprint: String, key: Arc<CertifiedKey>) -> Self {
        Self {
            state: ArcSwap::from_pointee(ResolverState { fingerprint, key }),
        }
    }

    pub fn update_key(&self, fingerprint: String, key: Arc<CertifiedKey>) {
        self.state
            .store(Arc::new(ResolverState { fingerprint, key }));
    }

    /// Updates the stapled OCSP response only if the active certificate's SHA-256
    /// fingerprint still matches `expected_fingerprint`.
    pub fn update_ocsp(&self, expected_fingerprint: &str, ocsp_der: Vec<u8>) -> bool {
        let current = self.state.load();
        if current.fingerprint != expected_fingerprint {
            return false;
        }
        let mut next_key = (*current.key).clone();
        next_key.ocsp = Some(ocsp_der);
        self.state.store(Arc::new(ResolverState {
            fingerprint: current.fingerprint.clone(),
            key: Arc::new(next_key),
        }));
        true
    }

    pub fn current_fingerprint(&self) -> String {
        self.state.load().fingerprint.clone()
    }
}

impl ResolvesServerCert for OcspCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.state.load().key))
    }
}

/// Extracted OCSP responder URL and pre-built DER-encoded `OCSPRequest`.
#[derive(Debug, Clone)]
pub struct OcspQueryTarget {
    pub responder_url: String,
    pub request_der: Vec<u8>,
}

/// Parses the leaf and issuer certificates from a PEM/DER chain and builds
/// an RFC 6960 DER `OCSPRequest` if an HTTP/HTTPS OCSP responder URL is present.
pub fn build_ocsp_query(certs: &[CertificateDer<'_>]) -> Option<OcspQueryTarget> {
    if certs.len() < 2 {
        return None;
    }

    let (_, leaf) = parse_x509_certificate(certs[0].as_ref()).ok()?;
    let (_, issuer) = parse_x509_certificate(certs[1].as_ref()).ok()?;

    let responder_url = extract_ocsp_url(&leaf)?;
    let issuer_name_hash = digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        issuer.tbs_certificate.subject.as_raw(),
    );
    let issuer_key_hash = digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        issuer
            .tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    );
    let serial_bytes = leaf.tbs_certificate.raw_serial();

    let request_der = encode_ocsp_request(
        issuer_name_hash.as_ref(),
        issuer_key_hash.as_ref(),
        serial_bytes,
    );

    Some(OcspQueryTarget {
        responder_url,
        request_der,
    })
}

fn extract_ocsp_url(leaf: &X509Certificate<'_>) -> Option<String> {
    for ext in leaf.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() {
            for desc in &aia.accessdescs {
                if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                    && let GeneralName::URI(uri) = desc.access_location
                {
                    let trimmed = uri.trim();
                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

fn encode_ocsp_request(issuer_name_hash: &[u8], issuer_key_hash: &[u8], serial: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier for SHA-1 (OID 1.3.14.3.2.26 + NULL)
    const SHA1_ALG_ID: &[u8] = &[
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
    ];

    let mut cert_id_body = Vec::with_capacity(
        SHA1_ALG_ID.len()
            + 2
            + issuer_name_hash.len()
            + 2
            + issuer_key_hash.len()
            + 2
            + serial.len(),
    );
    cert_id_body.extend_from_slice(SHA1_ALG_ID);
    cert_id_body.extend_from_slice(&der_tlv(0x04, issuer_name_hash));
    cert_id_body.extend_from_slice(&der_tlv(0x04, issuer_key_hash));
    cert_id_body.extend_from_slice(&der_tlv(0x02, serial));

    let cert_id = der_tlv(0x30, &cert_id_body);
    let request = der_tlv(0x30, &cert_id);
    let request_list = der_tlv(0x30, &request);
    let tbs_request = der_tlv(0x30, &request_list);
    der_tlv(0x30, &tbs_request)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else {
        let len_bytes = len.to_be_bytes();
        let first_nonzero = len_bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(len_bytes.len() - 1);
        let count = len_bytes.len() - first_nonzero;
        out.push(0x80 | (count as u8));
        out.extend_from_slice(&len_bytes[first_nonzero..]);
    }
    out.extend_from_slice(value);
    out
}

/// Validates that `bytes` is a DER `OCSPResponse` SEQUENCE with `responseStatus == successful (0)`.
pub fn is_valid_successful_ocsp_response(bytes: &[u8]) -> bool {
    let Some((&0x30, rest)) = bytes.split_first() else {
        return false;
    };
    let Some((_, body)) = parse_der_length(rest) else {
        return false;
    };
    // First element in OCSPResponse is `responseStatus ENUMERATED { successful(0), ... }`
    body.len() >= 3 && body[0] == 0x0a && body[1] == 0x01 && body[2] == 0x00
}

fn parse_der_length(input: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first < 0x80 {
        let len = usize::from(first);
        return (rest.len() >= len).then(|| (len, &rest[..len]));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
        return None;
    }
    let mut len = 0usize;
    for &b in &rest[..count] {
        len = (len << 8) | usize::from(b);
    }
    let payload = &rest[count..];
    (payload.len() >= len).then(|| (len, &payload[..len]))
}

#[derive(Debug)]
pub enum OcspFetchError {
    Http(reqwest::Error),
    UnexpectedStatus(reqwest::StatusCode),
    ResponseTooLarge,
    InvalidResponse,
}

impl fmt::Display for OcspFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(err) => write!(
                f,
                "HTTP request failed: {}",
                crabdns_core::format_error_chain(err)
            ),
            Self::UnexpectedStatus(status) => write!(f, "unexpected OCSP HTTP status {status}"),
            Self::ResponseTooLarge => write!(f, "OCSP response exceeded maximum size"),
            Self::InvalidResponse => write!(f, "invalid or unsuccessful OCSP DER response"),
        }
    }
}

/// Fetches a DER `OCSPResponse` from the responder URL.
pub async fn fetch_ocsp_response(
    client: &reqwest::Client,
    target: &OcspQueryTarget,
) -> Result<Vec<u8>, OcspFetchError> {
    let resp = client
        .post(&target.responder_url)
        .timeout(OCSP_REQUEST_TIMEOUT)
        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
        .header(reqwest::header::ACCEPT, "application/ocsp-response")
        .body(target.request_der.clone())
        .send()
        .await
        .map_err(OcspFetchError::Http)?;

    if !resp.status().is_success() {
        return Err(OcspFetchError::UnexpectedStatus(resp.status()));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > OCSP_MAX_RESPONSE_BYTES as u64)
    {
        return Err(OcspFetchError::ResponseTooLarge);
    }

    let bytes = resp.bytes().await.map_err(OcspFetchError::Http)?;
    if bytes.len() > OCSP_MAX_RESPONSE_BYTES {
        return Err(OcspFetchError::ResponseTooLarge);
    }
    if !is_valid_successful_ocsp_response(&bytes) {
        return Err(OcspFetchError::InvalidResponse);
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_tlv_encodes_short_and_long_lengths() {
        assert_eq!(der_tlv(0x04, &[1, 2, 3]), vec![0x04, 0x03, 1, 2, 3]);
        let long = vec![0xab; 200];
        let encoded = der_tlv(0x04, &long);
        assert_eq!(encoded[0], 0x04);
        assert_eq!(encoded[1], 0x81);
        assert_eq!(encoded[2], 200);
        assert_eq!(encoded.len(), 203);
    }

    #[test]
    fn ocsp_request_has_valid_der_sequence_envelope() {
        let name_hash = [0x11_u8; 20];
        let key_hash = [0x22_u8; 20];
        let serial = [0x01_u8, 0x02, 0x03];
        let req = encode_ocsp_request(&name_hash, &key_hash, &serial);
        assert_eq!(req[0], 0x30);
        let (len, body) = parse_der_length(&req[1..]).expect("outer sequence length");
        assert_eq!(len, body.len());
    }

    #[test]
    fn validates_successful_ocsp_response_only() {
        // SEQUENCE { ENUMERATED 0 (successful), ... }
        let ok = vec![0x30, 0x05, 0x0a, 0x01, 0x00, 0x05, 0x00];
        assert!(is_valid_successful_ocsp_response(&ok));

        // SEQUENCE { ENUMERATED 3 (tryLater) }
        let try_later = vec![0x30, 0x03, 0x0a, 0x01, 0x03];
        assert!(!is_valid_successful_ocsp_response(&try_later));

        // Not a SEQUENCE
        assert!(!is_valid_successful_ocsp_response(&[
            0x04, 0x03, 0x0a, 0x01, 0x00
        ]));
        assert!(!is_valid_successful_ocsp_response(&[]));
    }
}
