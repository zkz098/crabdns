const EXACT_ZH_MAP: Record<string, string> = {
  // mDNS port conflict
  "listen_dns is using mDNS port 5353": "listen_dns 正在使用 mDNS 端口 5353",
  "Detected another process bound to the same UDP port via SO_REUSEPORT.":
    "检测到其他进程通过 SO_REUSEPORT 绑定了相同的 UDP 端口。",
  "Change listen_dns to a dedicated port (e.g. 5354) or stop the conflicting service.":
    "请将 listen_dns 更改为专用端口（如 5354）或停止冲突的服务。",
  "Port 5353 is reserved for mDNS and shares SO_REUSEPORT with mDNS listeners.":
    "端口 5353 为 mDNS 保留，并与 mDNS 监听器共享 SO_REUSEPORT。",
  "Switch listen_dns to 5354 (or 53 in takeover mode).":
    "建议将 listen_dns 切换为 5354（或在接管模式下使用 53）。",

  // Loopback probe
  "Local loopback DNS latency is abnormally high; check CPU load or worker stalls.":
    "本地回环 DNS 延迟异常偏高，请检查 CPU 负载或工作线程阻塞情况。",
  "Partial UDP loss suggests SO_REUSEPORT worker stall or port conflict.":
    "部分 UDP 探测丢包，可能存在 SO_REUSEPORT 工作线程阻塞或端口冲突。",
  "Ensure CrabDNS DNS listener is running and reachable on loopback.":
    "请确保 CrabDNS DNS 监听器正在运行且可通过回环地址访问。",

  // UDP inflight drops
  "0 inflight UDP drops": "0 次并发 UDP 丢包",
  "Dropped when concurrent inflight UDP queries hit the limit.":
    "并发处理中的 UDP 查询达到上限时发生丢弃。",
  "Check upstream latency or reduce burst query load.":
    "请检查上游响应延迟或降低突发查询负载。",

  // Upstream health
  "No upstreams configured": "未配置上游 DNS 服务器",
  "Add at least one upstream DNS server in Settings.":
    "请在设置中至少添加一个上游 DNS 服务器。",
  "Upstream response speed is abnormally slow; check network or switch to lower-latency servers.":
    "上游响应速度异常缓慢，请检查网络或切换至低延迟服务器。",
  "Check degraded upstream servers or replace unreliable endpoints.":
    "请检查异常的上游服务器或更换不稳定的节点。",
  "All upstreams are failing or in circuit-breaker backoff.":
    "所有上游均处于失败状态或已触发熔断退避。",

  // Bootstrap DNS
  "Not required (IP-based upstreams)": "无需配置（均为 IP 地址上游）",
  "Bootstrap DNS not configured": "未配置引导 DNS（Bootstrap DNS）",
  "Use an IPv4/IPv6 address for bootstrap_dns.":
    "请为 bootstrap_dns 配置有效的 IPv4/IPv6 地址。",
  "Verify network reachability to bootstrap_dns.":
    "请检查到 bootstrap_dns 的网络连通性。",

  // Forwarding loop
  "No forwarding loop detected": "未检测到转发环路",
  "Remove self-referencing upstream entries to prevent DNS loops.":
    "请移除指向自身监听地址的上游配置，避免 DNS 转发死循环。",

  // WebUI auth
  "WebUI password not configured": "未配置 WebUI 登录密码",
  "WebUI authentication is disabled or no login password is set.":
    "WebUI 登录鉴权未开启或尚未设置登录密码。",
  "Enable WebUI authentication and set a strong password in Settings.":
    "请在设置中开启 WebUI 鉴权并设置高强度密码。",
  "WebUI authentication enabled": "已启用 WebUI 登录鉴权",

  // TLS cert health
  "TLS listeners not enabled": "未启用 TLS 加密监听",
  "TLS reload failed": "TLS 证书重载失败",
  "Check TLS certificate/key paths and reload TLS in Settings.":
    "请在设置中检查 TLS 证书/私钥路径并重新加载。",
  "TLS certificate path not configured": "未配置 TLS 证书路径",
  "Encrypted listeners are enabled without tls_cert_path.":
    "已启用加密监听器，但尚未配置 tls_cert_path。",
  "Configure TLS certificate & key or issue an ACME certificate in Settings.":
    "请在设置中配置 TLS 证书与私钥，或使用 ACME 自动签发证书。",
  "TLS private key unreadable": "TLS 私钥文件不可读",
  "Verify tls_key_path exists and is readable by CrabDNS.":
    "请确认 tls_key_path 文件存在且 CrabDNS 拥有读取权限。",
  "TLS certificate unreadable": "TLS 证书文件不可读",
  "Verify tls_cert_path exists and has read permissions.":
    "请确认 tls_cert_path 文件存在且拥有读取权限。",
  "Invalid PEM certificate": "无效的 PEM 证书文件",
  "Provide a valid PEM-encoded X.509 certificate.":
    "请提供有效的 PEM 编码 X.509 证书。",
  "Invalid X.509 certificate": "无效的 X.509 证书",
  "Replace the certificate with a valid X.509 file.":
    "请替换为有效的 X.509 证书文件。",
  "Certificate expiry timestamp invalid": "证书过期时间戳无效",
  "Renew or replace the TLS certificate immediately in Settings.":
    "请立即在设置中续期或更换 TLS 证书。",
  "Renew the TLS certificate soon to avoid DoT/DoH/HTTPS interruption.":
    "请尽快续期 TLS 证书，以免影响 DoT/DoH/HTTPS 服务。",

  // Open resolver risk
  "Unrestricted wildcard DNS listener": "未受限制的通配符 DNS 监听",
  "If exposed beyond LAN, configure allow_cidrs or rate_limit_qps in Settings to prevent DNS amplification.":
    "若暴露在公网或非受信网络，请在设置中配置 allow_cidrs 或 rate_limit_qps 以防 DNS 放大攻击。",
  "Access scope protected": "访问范围已受保护",

  // System DNS takeover
  "Host /etc/resolv.conf unavailable": "宿主机 /etc/resolv.conf 不可用",
  "No nameservers in /etc/resolv.conf": "/etc/resolv.conf 中未配置 nameserver",
  "Host resolver configuration has no active nameserver entries.":
    "宿主机解析配置文件中没有生效的 nameserver 条目。",
  "Configure /etc/resolv.conf or router DHCP DNS to point to CrabDNS.":
    "请将 /etc/resolv.conf 或路由器 DHCP DNS 指向 CrabDNS。",
  "Point host DNS to 127.0.0.1 if local system traffic should use CrabDNS.":
    "如希望宿主机本地流量走 CrabDNS，请将系统 DNS 指向 127.0.0.1。",

  // Local data sources
  "Hosts & DHCP leases disabled": "Hosts 与 DHCP 租约解析已禁用",
  "Verify file paths and read permissions in Settings.":
    "请在设置中检查文件路径与读取权限。",

  // DNSSEC & clock
  "System clock appears unsynchronized": "系统时钟疑似未同步",
  "Sync system clock via NTP; invalid clocks break DNSSEC and TLS validation.":
    "请通过 NTP 同步系统时间；时间偏差会导致 DNSSEC 与 TLS 校验失败。",
  "DNSSEC enabled with blank trust anchor": "DNSSEC 已启用但存在空白信任锚",
  "Remove empty entries from dnssec_trust_anchors in Settings.":
    "请在设置中移除 dnssec_trust_anchors 中的空白项。",
  "DNSSEC enabled · clock valid": "DNSSEC 已启用 · 系统时钟正常",
  "DNSSEC disabled · clock valid": "DNSSEC 未启用 · 系统时钟正常",

  // Data dir storage
  "Data directory does not exist": "数据目录不存在",
  "Ensure data_dir exists and is writable by CrabDNS.":
    "请确保 data_dir 目录存在且 CrabDNS 拥有写入权限。",
  "Data directory not writable": "数据目录不可写",
  "Check filesystem mount options and directory permissions.":
    "请检查文件系统挂载选项与目录权限。",
  "Free disk space or lower log_retention_hours / log_max_disk_mb in Settings.":
    "请清理磁盘空间，或在设置中调低 log_retention_hours / log_max_disk_mb。",
  "Data directory writable": "数据目录可写",

  // Cache config
  "DNS cache disabled (size = 0)": "DNS 缓存已禁用（size = 0）",
  "Every query will be forwarded to upstream resolvers.":
    "所有查询都将直接转发至上游解析器。",
  "Set cache_size > 0 in Settings for lower latency.":
    "建议在设置中将 cache_size 设为大于 0 以降低延迟。",
  "Cache min TTL exceeds max TTL": "缓存最小 TTL 大于最大 TTL",
  "Adjust cache min/max TTL in Settings so min <= max.":
    "请在设置中调整缓存最小/最大 TTL，确保 min <= max。",

  // Domain trace
  "No blocking or rewrite rule matched": "未命中拦截或重写规则",
  "Served from local DNS cache": "命中本地 DNS 缓存直接返回",
  "Default upstream pool": "使用默认上游池",
};

const OUTCOME_ZH_MAP: Record<string, string> = {
  Forwarded: "已转发",
  Blocked: "已拦截",
  Cached: "缓存命中",
  Rewritten: "已重写",
  Error: "错误",
};

const PATTERN_ZH_RULES: Array<[RegExp, (...args: string[]) => string]> = [
  // mDNS port conflict
  [
    /^Port (\d+) shared with foreign UID\(s\): (.+)$/,
    (_, port, uids) => `端口 ${port} 正被其他 UID 进程共享：${uids}`,
  ],
  [
    /^No SO_REUSEPORT conflict on port (\d+)$/,
    (_, port) => `端口 ${port} 无 SO_REUSEPORT 冲突`,
  ],
  // Loopback probe
  [
    /^Target (.+) responded slowly \(threshold (\d+) ms\)\.$/,
    (_, target, threshold) => `目标 ${target} 响应较慢（阈值 ${threshold} ms）。`,
  ],
  [/^Target (.+)$/, (_, target) => `探测目标 ${target}`],
  // UDP drops
  [/^(\d+) UDP queries dropped$/, (_, count) => `已丢弃 ${count} 次 UDP 查询`],
  // Upstream health
  [
    /^(\d+)\/(\d+) healthy \(slow: avg (\d+) ms\)$/,
    (_, ok, total, ms) => `${ok}/${total} 正常（较慢：平均 ${ms} ms）`,
  ],
  [
    /^(\d+)\/(\d+) healthy \(avg (\d+) ms\)$/,
    (_, ok, total, ms) => `${ok}/${total} 正常（平均 ${ms} ms）`,
  ],
  [/^(\d+)\/(\d+) healthy$/, (_, ok, total) => `${ok}/${total} 正常`],
  [/^0\/(\d+) upstreams healthy$/, (_, total) => `0/${total} 上游可用`],
  [
    /^Average upstream latency (\d+) ms exceeds (\d+) ms\.$/,
    (_, avg, threshold) => `上游平均延迟 ${avg} ms 超过阈值 ${threshold} ms。`,
  ],
  [/^High latency: (.+)$/, (_, list) => `高延迟节点：${list}`],
  [/^Degraded: (.+)$/, (_, list) => `异常降级节点：${list}`],
  [/^Failing: (.+)$/, (_, list) => `失败节点：${list}`],
  // Bootstrap DNS
  [
    /^Required to resolve upstream host (.+)$/,
    (_, host) => `用于解析上游域名 ${host}`,
  ],
  [
    /^Unrecognized bootstrap address: (.+)$/,
    (_, addr) => `无法识别的引导 DNS 地址：${addr}`,
  ],
  [
    /^(.+) reachable \((\d+) ms\)$/,
    (_, target, ms) => `${target} 可达（${ms} ms）`,
  ],
  [/^(.+) unreachable$/, (_, target) => `${target} 不可达`],
  [/^Resolved (.+)$/, (_, host) => `已成功解析 ${host}`],
  [
    /^Failed to resolve (.+) via bootstrap DNS$/,
    (_, host) => `通过引导 DNS 解析 ${host} 失败`,
  ],
  // Forwarding loop
  [/^Forwarding loop: (.+)$/, (_, list) => `发现转发环路：${list}`],
  [
    /^Upstream points back to listen_dns \((.+)\)\.$/,
    (_, addr) => `上游地址回指自身监听地址 listen_dns（${addr}）。`,
  ],
  // TLS cert health
  [/^Cannot read key file: (.+)$/, (_, path) => `无法读取私钥文件：${path}`],
  [
    /^Cannot read certificate file: (.+)$/,
    (_, path) => `无法读取证书文件：${path}`,
  ],
  [/^Failed to parse PEM in (.+)$/, (_, path) => `解析 PEM 内容失败：${path}`],
  [
    /^Failed to parse DER certificate in (.+)$/,
    (_, path) => `解析 DER 证书失败：${path}`,
  ],
  [
    /^Certificate expired \((\d+)d ago\)$/,
    (_, days) => `证书已过期（${days} 天前）`,
  ],
  [/^Certificate expires in (\d+)d$/, (_, days) => `证书将在 ${days} 天后过期`],
  [
    /^Certificate (.+) expired on (\d{4}-\d{2}-\d{2})\.$/,
    (_, path, date) => `证书 ${path} 已于 ${date} 过期。`,
  ],
  [
    /^Certificate (.+) expires on (\d{4}-\d{2}-\d{2})\.$/,
    (_, path, date) => `证书 ${path} 将于 ${date} 过期。`,
  ],
  [/^Valid \((\d+)d remaining\)$/, (_, days) => `有效（剩余 ${days} 天）`],
  [/^Expires (\d{4}-\d{2}-\d{2})$/, (_, date) => `过期时间：${date}`],
  // Open resolver risk
  [
    /^Listening on (.+) with empty allow_cidrs and rate_limit_qps = 0\.$/,
    (_, addr) => `当前监听 ${addr}，且 allow_cidrs 为空、rate_limit_qps = 0。`,
  ],
  [
    /^Bound to specific interface (.+)$/,
    (_, addr) => `已绑定至指定地址 ${addr}`,
  ],
  [
    /^(\d+) allowed CIDR\(s\) configured$/,
    (_, count) => `已配置 ${count} 条允许网段（allow_cidrs）`,
  ],
  [/^Rate limit active \((\d+) QPS\)$/, (_, qps) => `已启用限速（${qps} QPS）`],
  // System DNS takeover
  [/^Host DNS points to (.+)$/, (_, list) => `宿主机 DNS 指向 ${list}`],
  [
    /^CrabDNS listens on (.+), but \/etc\/resolv\.conf does not reference local loopback or listen IP\.$/,
    (_, addr) =>
      `CrabDNS 监听在 ${addr}，但 /etc/resolv.conf 未指向本地回环或监听 IP。`,
  ],
  [/^Host DNS active \((.+)\)$/, (_, list) => `宿主机 DNS 已接管（${list}）`],
  [
    /^Custom port :(\d+) · host (.+)$/,
    (_, port, list) => `自定义端口 :${port} · 宿主机 ${list}`,
  ],
  // Local data sources
  [/^(\d+) source\(s\) readable$/, (_, count) => `${count} 个本地数据源可读`],
  [
    /^(\d+) source\(s\) unreadable$/,
    (_, count) => `${count} 个本地数据源不可读`,
  ],
  [/^Cannot open: (.+)$/, (_, list) => `无法打开：${list}`],
  // DNSSEC & clock
  [
    /^Current UNIX timestamp \((\d+)\) is before 2024\.$/,
    (_, ts) => `当前 UNIX 时间戳（${ts}）早于 2024 年。`,
  ],
  [
    /^(\d+) empty trust anchor entry found\.$/,
    (_, count) => `发现 ${count} 条空白信任锚配置。`,
  ],
  // Data dir storage
  [/^Path: (.+) · log cap (\d+) MB$/, (_, path, cap) => `路径：${path} · 日志上限 ${cap} MB`],
  [/^Path: (.+)$/, (_, path) => `路径：${path}`],
  [/^Write check failed in (.+)$/, (_, path) => `目录写入测试失败：${path}`],
  [
    /^(\d+) MB free \(low disk space\)$/,
    (_, mb) => `剩余 ${mb} MB（磁盘空间不足）`,
  ],
  [
    /^Data dir (.+) has (\d+) MB free; configured log_max_disk_mb is (\d+) MB\.$/,
    (_, path, freeMb, capMb) =>
      `数据目录 ${path} 剩余 ${freeMb} MB；当前配置的 log_max_disk_mb 为 ${capMb} MB。`,
  ],
  [/^(\d+) MB free · writable$/, (_, mb) => `剩余 ${mb} MB · 可写`],
  // Cache config
  [
    /^cache_min_ttl_secs \((\d+)\) > cache_max_ttl_secs \((\d+)\)\.$/,
    (_, minTtl, maxTtl) => `cache_min_ttl_secs（${minTtl}）大于 cache_max_ttl_secs（${maxTtl}）。`,
  ],
  [/^(\d+)\/(\d+) entries cached$/, (_, entries, cap) => `已缓存 ${entries}/${cap} 条记录`],
  [
    /^TTL (\d+)s–(\d+)s · optimistic=(true|false) · persist=(true|false)$/,
    (_, minTtl, maxTtl, opt, persist) =>
      `TTL ${minTtl}s–${maxTtl}s · 乐观缓存=${opt === "true" ? "开启" : "关闭"} · 持久化=${persist === "true" ? "开启" : "关闭"}`,
  ],
  // Diagnostics worker error
  [/^Diagnostics worker error: (.+)$/, (_, err) => `体检工作线程异常：${err}`],
  // Domain trace
  [/^Matched rule: (.+)$/, (_, rule) => `命中规则：${rule}`],
  [/^Matched Split DNS: (.+)$/, (_, split) => `命中分流规则（Split DNS）：${split}`],
  [
    /^([A-Za-z]+) \(([A-Z0-9_]+)\) in ([0-9.]+) ms(?: via (.+))?$/,
    (_, outcome, rcode, ms, upstream) => {
      const zhOutcome = OUTCOME_ZH_MAP[outcome] ?? outcome;
      return upstream
        ? `${zhOutcome}（${rcode}），耗时 ${ms} ms，上游 ${upstream}`
        : `${zhOutcome}（${rcode}），耗时 ${ms} ms`;
    },
  ],
];

export function translateDiagnosticText(text: string, currentLocale: string): string {
  if (currentLocale !== "zh-CN" || !text) {
    return text;
  }
  const exact = EXACT_ZH_MAP[text];
  if (exact !== undefined) {
    return exact;
  }
  for (const [pattern, formatter] of PATTERN_ZH_RULES) {
    const match = text.match(pattern);
    if (match) {
      return formatter(...match);
    }
  }
  return text;
}

export function translateTraceOutcome(outcome: string, currentLocale: string): string {
  if (currentLocale !== "zh-CN") {
    return outcome;
  }
  return OUTCOME_ZH_MAP[outcome] ?? outcome;
}
