use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum UpstreamStrategy {
    #[default]
    Failover,
    Parallel,
    LeastLatency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum BlockMode {
    #[default]
    ZeroIp,
    NxDomain,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    Dns01Local,
    Dns01Cloudflare,
    Dns01Dnspod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum StorageProfile {
    #[default]
    Auto,
    Embedded,
    Balanced,
    Performance,
}
