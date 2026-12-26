use anyhow::{anyhow, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

use crate::firewall_db::{get_db_path, open_encrypted_connection};
use crate::utils::{format_duration, is_valid_hostname, is_valid_interface_name, is_valid_ip, is_valid_ip_or_cidr, is_valid_port};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceTraffic {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemTelemetry {
    pub hostname: String,
    pub wan_ip: String,
    pub os: String,
    pub kernel: String,
    pub cpu_usage: f64,
    pub memory_usage: f64,
    pub memory_total_mb: u64,
    pub memory_used_mb: u64,
    pub disk_usage: f64,
    pub disk_free_gb: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub uptime_seconds: u64,
    pub uptime_human: String,
    pub network_rx_bytes: u64,
    pub network_tx_bytes: u64,
    pub active_connections: usize,
    pub interfaces: Vec<InterfaceTraffic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelRoute {
    pub id: Option<i64>,
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub metric: u32,
    pub protocol: String,
    pub scope: String,
    pub family: String,
    pub source: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateStaticRouteRequest {
    pub destination: String,
    pub gateway: String,
    pub interface_name: Option<String>,
    pub metric: Option<i64>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConntrackEntry {
    pub family: String,
    pub protocol: String,
    pub state: String,
    pub timeout: u64,
    pub src_ip: String,
    pub src_port: Option<u16>,
    pub dst_ip: String,
    pub dst_port: Option<u16>,
    pub packets: u64,
    pub bytes: u64,
    pub geoip: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConntrackResponse {
    pub available: bool,
    pub total_count: usize,
    pub returned_count: usize,
    pub entries: Vec<ConntrackEntry>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayStatus {
    pub gateway: String,
    pub interface: String,
    pub is_default: bool,
    pub status: String,
    pub rtt_ms: Option<f64>,
    pub loss_pct: f64,
    pub metric: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PingRequest {
    pub target: String,
    pub count: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TracerouteRequest {
    pub target: String,
    pub max_hops: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsLookupRequest {
    pub target: String,
    pub record_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortProbeRequest {
    pub target: String,
    pub port: u16,
    pub timeout_ms: Option<u64>,
}

static PREV_CPU: OnceLock<Mutex<(u64, u64)>> = OnceLock::new();
static GW_CACHE: OnceLock<AsyncMutex<(Instant, Vec<GatewayStatus>)>> = OnceLock::new();

fn read_cpu_totals() -> Option<(u64, u64)> {
    let content = fs::read_to_string("/proc/stat").ok()?;
    let line = content.lines().next()?;
    if !line.starts_with("cpu ") {
        return None;
    }
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    let total: u64 = vals.iter().sum();
    Some((total, idle))
}

fn measure_cpu_usage() -> f64 {
    let lock = PREV_CPU.get_or_init(|| Mutex::new((0, 0)));
    let current = match read_cpu_totals() {
        Some(c) => c,
        None => return 0.0,
    };

    let mut guard = match lock.lock() {
        Ok(g) => g,
        Err(_) => return 0.0,
    };

    if guard.0 == 0 {
        std::thread::sleep(Duration::from_millis(80));
        if let Some(second) = read_cpu_totals() {
            let dt = second.0.saturating_sub(current.0);
            let di = second.1.saturating_sub(current.1);
            *guard = second;
            if dt > 0 {
                return (((dt - di) as f64 / dt as f64) * 100.0 * 10.0).round() / 10.0;
            }
        }
        *guard = current;
        return 0.0;
    }

    let dt = current.0.saturating_sub(guard.0);
    let di = current.1.saturating_sub(guard.1);
    if dt > 0 {
        *guard = current;
        return (((dt - di) as f64 / dt as f64) * 100.0 * 10.0).round() / 10.0;
    }
    0.0
}

fn read_memory() -> (u64, u64, f64) {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0.0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    if total_kb == 0 {
        return (0, 0, 0.0);
    }
    let used_kb = total_kb.saturating_sub(avail_kb);
    let pct = ((used_kb as f64 / total_kb as f64) * 1000.0).round() / 10.0;
    (total_kb / 1024, used_kb / 1024, pct)
}

fn read_disk() -> (f64, f64) {
    let target = if std::path::Path::new("/app/data").exists() {
        "/app/data"
    } else {
        "/"
    };
    let Ok(out) = Command::new("df").args(["-Pk", target]).output() else {
        return (0.0, 0.0);
    };
    if !out.status.success() {
        return (0.0, 0.0);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if let Some(line) = text.lines().nth(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 {
            let avail_kb: f64 = cols[3].parse().unwrap_or(0.0);
            let pct_s = cols[4].trim_end_matches('%');
            let pct: f64 = pct_s.parse().unwrap_or(0.0);
            let free_gb = ((avail_kb / 1048576.0) * 10.0).round() / 10.0;
            return (pct, free_gb);
        }
    }
    (0.0, 0.0)
}

fn read_net_dev() -> (u64, u64, Vec<InterfaceTraffic>) {
    let Ok(content) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0, Vec::new());
    };
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut ifaces = Vec::new();
    for line in content.lines().skip(2) {
        let Some((name_part, stats_part)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim().to_string();
        if name == "lo" {
            continue;
        }
        let cols: Vec<u64> = stats_part
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() < 11 {
            continue;
        }
        let rx_bytes = cols[0];
        let rx_packets = cols[1];
        let rx_errors = cols[2];
        let tx_bytes = cols[8];
        let tx_packets = cols[9];
        let tx_errors = cols[10];
        total_rx = total_rx.saturating_add(rx_bytes);
        total_tx = total_tx.saturating_add(tx_bytes);
        ifaces.push(InterfaceTraffic {
            name,
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            rx_errors,
            tx_errors,
        });
    }
    (total_rx, total_tx, ifaces)
}

fn detect_primary_wan_ip() -> String {
    if let Ok(out) = Command::new("ip").args(["-j", "route", "get", "1.1.1.1"]).output() {
        if out.status.success() {
            if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(ip) = arr.first().and_then(|o| o.get("prefsrc")).and_then(|v| v.as_str()) {
                    return ip.to_string();
                }
            }
        }
    }
    if let Ok(out) = Command::new("ip").args(["-j", "route", "show", "default"]).output() {
        if out.status.success() {
            if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(ip) = arr.first().and_then(|o| o.get("prefsrc")).and_then(|v| v.as_str()) {
                    return ip.to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

pub fn read_conntrack_count() -> usize {
    if let Ok(s) = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count") {
        if let Ok(n) = s.trim().parse::<usize>() {
            return n;
        }
    }
    if let Ok(out) = Command::new("conntrack").arg("-C").output() {
        if out.status.success() {
            if let Ok(n) = String::from_utf8_lossy(&out.stdout).trim().parse::<usize>() {
                return n;
            }
        }
    }
    0
}

pub fn collect_system_telemetry() -> SystemTelemetry {
    let sys = crate::utils::get_system_info();
    let real_host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or(sys.hostname);
    let cpu_usage = measure_cpu_usage();
    let (memory_total_mb, memory_used_mb, memory_usage) = read_memory();
    let (disk_usage, disk_free_gb) = read_disk();
    let (network_rx_bytes, network_tx_bytes, interfaces) = read_net_dev();

    let (load_1m, load_5m, load_15m) = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| {
            let parts: Vec<f64> = s.split_whitespace().take(3).filter_map(|p| p.parse().ok()).collect();
            (
                parts.first().copied().unwrap_or(0.0),
                parts.get(1).copied().unwrap_or(0.0),
                parts.get(2).copied().unwrap_or(0.0),
            )
        })
        .unwrap_or((0.0, 0.0, 0.0));

    let uptime_seconds = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|p| p.parse::<f64>().ok()))
        .map(|v| v as u64)
        .unwrap_or(0);

    SystemTelemetry {
        hostname: real_host,
        wan_ip: detect_primary_wan_ip(),
        os: sys.os,
        kernel: sys.kernel,
        cpu_usage,
        memory_usage,
        memory_total_mb,
        memory_used_mb,
        disk_usage,
        disk_free_gb,
        load_1m,
        load_5m,
        load_15m,
        uptime_seconds,
        uptime_human: format_duration(uptime_seconds),
        network_rx_bytes,
        network_tx_bytes,
        active_connections: read_conntrack_count(),
        interfaces,
    }
}

pub fn get_live_routes() -> Vec<KernelRoute> {
    let mut routes = Vec::new();
    for (family, args) in [("ipv4", &["-j", "route"][..]), ("ipv6", &["-j", "-6", "route"][..])] {
        let Ok(out) = Command::new("ip").args(args).output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&out.stdout) else {
            continue;
        };
        for item in items {
            let dst = item.get("dst").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let gw = item.get("gateway").and_then(|v| v.as_str()).unwrap_or("direct").to_string();
            let dev = item.get("dev").and_then(|v| v.as_str()).unwrap_or("-").to_string();
            let metric = item.get("metric").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let protocol = item.get("protocol").and_then(|v| v.as_str()).unwrap_or("kernel").to_string();
            let scope = item.get("scope").and_then(|v| v.as_str()).unwrap_or("global").to_string();
            routes.push(KernelRoute {
                id: None,
                destination: dst,
                gateway: gw,
                interface: dev,
                metric,
                protocol,
                scope,
                family: family.to_string(),
                source: "kernel".to_string(),
                comment: None,
            });
        }
    }

    if let Ok(conn) = open_encrypted_connection(&get_db_path(), "Telemetry") {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, destination, gateway, COALESCE(interface_name, '-'), metric, comment FROM static_routes WHERE enabled = 1 ORDER BY id ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(KernelRoute {
                    id: Some(r.get(0)?),
                    destination: r.get(1)?,
                    gateway: r.get(2)?,
                    interface: r.get(3)?,
                    metric: r.get::<_, i64>(4)? as u32,
                    protocol: "static".to_string(),
                    scope: "global".to_string(),
                    family: "ipv4".to_string(),
                    source: "configured".to_string(),
                    comment: r.get(5).ok(),
                })
            }) {
                for r in rows.flatten() {
                    routes.push(r);
                }
            }
        }
    }

    routes
}

pub fn add_static_route(req: CreateStaticRouteRequest) -> Result<KernelRoute> {
    let dst = req.destination.trim();
    let gw = req.gateway.trim();
    if !is_valid_ip_or_cidr(dst) {
        return Err(anyhow!("Invalid destination IP/CIDR"));
    }
    if !is_valid_ip(gw) {
        return Err(anyhow!("Invalid gateway IP address"));
    }
    let iface = req
        .interface_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(dev) = iface {
        if !is_valid_interface_name(dev) {
            return Err(anyhow!("Invalid interface name"));
        }
    }
    let metric = req.metric.unwrap_or(100).clamp(1, 65535);
    let comment = req.comment.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let conn = open_encrypted_connection(&get_db_path(), "Telemetry")?;
    conn.execute(
        "INSERT INTO static_routes (destination, gateway, interface_name, metric, enabled, comment) VALUES (?1, ?2, ?3, ?4, 1, ?5)",
        params![dst, gw, iface, metric, comment],
    )?;
    let id = conn.last_insert_rowid();

    Ok(KernelRoute {
        id: Some(id),
        destination: dst.to_string(),
        gateway: gw.to_string(),
        interface: iface.unwrap_or("-").to_string(),
        metric: metric as u32,
        protocol: "static".to_string(),
        scope: "global".to_string(),
        family: if dst.contains(':') { "ipv6" } else { "ipv4" }.to_string(),
        source: "configured".to_string(),
        comment: comment.map(str::to_string),
    })
}

pub fn delete_static_route(id: i64) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "Telemetry")?;
    let affected = conn.execute("DELETE FROM static_routes WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

fn parse_conntrack_line(line: &str) -> Option<ConntrackEntry> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }

    let mut family = "ipv4".to_string();
    let mut proto = String::new();
    let mut timeout = 0u64;
    let mut state = String::from("-");
    let mut src_ip = None;
    let mut dst_ip = None;
    let mut src_port = None;
    let mut dst_port = None;
    let mut packets = 0u64;
    let mut bytes = 0u64;

    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == "ipv6" {
            family = "ipv6".to_string();
        } else if *tok == "ipv4" {
            family = "ipv4".to_string();
        } else if proto.is_empty() && matches!(tok.to_ascii_lowercase().as_str(), "tcp" | "udp" | "icmp" | "icmpv6") {
            proto = tok.to_ascii_uppercase();
            if let Some(next) = tokens.get(idx + 2) {
                if let Ok(t) = next.parse::<u64>() {
                    timeout = t;
                }
            }
        } else if let Some(v) = tok.strip_prefix("src=") {
            if src_ip.is_none() {
                src_ip = Some(v.to_string());
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if dst_ip.is_none() {
                dst_ip = Some(v.to_string());
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if src_port.is_none() {
                src_port = v.parse::<u16>().ok();
            }
        } else if let Some(v) = tok.strip_prefix("dport=") {
            if dst_port.is_none() {
                dst_port = v.parse::<u16>().ok();
            }
        } else if let Some(v) = tok.strip_prefix("packets=") {
            packets = packets.saturating_add(v.parse::<u64>().unwrap_or(0));
        } else if let Some(v) = tok.strip_prefix("bytes=") {
            bytes = bytes.saturating_add(v.parse::<u64>().unwrap_or(0));
        } else if matches!(
            *tok,
            "ESTABLISHED" | "SYN_SENT" | "SYN_RECV" | "FIN_WAIT" | "CLOSE_WAIT" | "TIME_WAIT" | "CLOSE" | "LISTEN"
        ) {
            state = tok.to_string();
        }
    }

    if state == "-" && tokens.iter().any(|t| *t == "[ASSURED]") {
        state = "ASSURED".to_string();
    }

    Some(ConntrackEntry {
        family,
        protocol: if proto.is_empty() { "OTHER".to_string() } else { proto },
        state,
        timeout,
        src_ip: src_ip?,
        src_port,
        dst_ip: dst_ip?,
        dst_port,
        packets,
        bytes,
        geoip: None,
    })
}

fn read_raw_conntrack_lines() -> Result<(Vec<String>, Option<String>)> {
    if let Ok(out) = Command::new("conntrack").args(["-L", "-o", "extended"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return Ok((text.lines().map(str::to_string).collect(), None));
        }
    }
    if let Ok(content) = fs::read_to_string("/proc/net/nf_conntrack") {
        return Ok((content.lines().map(str::to_string).collect(), None));
    }
    Ok((
        Vec::new(),
        Some("Conntrack table unavailable to non-root user (check CAP_NET_ADMIN on conntrack binary).".to_string()),
    ))
}

pub fn get_conntrack_states(search: Option<&str>, proto: Option<&str>, limit: usize) -> ConntrackResponse {
    let total_sys = read_conntrack_count();
    let (lines, note) = match read_raw_conntrack_lines() {
        Ok(v) => v,
        Err(e) => return ConntrackResponse {
            available: false,
            total_count: total_sys,
            returned_count: 0,
            entries: Vec::new(),
            note: Some(e.to_string()),
        },
    };

    if note.is_some() && lines.is_empty() {
        return ConntrackResponse {
            available: false,
            total_count: total_sys,
            returned_count: 0,
            entries: Vec::new(),
            note,
        };
    }

    let search_q = search.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let proto_q = proto.map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty() && s != "ALL");
    let max_items = limit.clamp(1, 500);

    let geo_map = crate::enrichment::get_cached_geoip_map();
    let mut entries = Vec::new();
    let mut parsed_total = 0usize;
    for line in lines {
        let Some(mut entry) = parse_conntrack_line(&line) else {
            continue;
        };
        parsed_total += 1;
        if let Some(ref p) = proto_q {
            if &entry.protocol != p {
                continue;
            }
        }
        if let Some(ref q) = search_q {
            let hit = entry.src_ip.to_ascii_lowercase().contains(q)
                || entry.dst_ip.to_ascii_lowercase().contains(q)
                || entry.state.to_ascii_lowercase().contains(q)
                || entry.src_port.map_or(false, |p| p.to_string() == *q)
                || entry.dst_port.map_or(false, |p| p.to_string() == *q);
            if !hit {
                continue;
            }
        }
        if entries.len() < max_items {
            entry.geoip = geo_map.get(&entry.dst_ip).or_else(|| geo_map.get(&entry.src_ip)).cloned();
            entries.push(entry);
        }
    }

    ConntrackResponse {
        available: true,
        total_count: parsed_total.max(total_sys),
        returned_count: entries.len(),
        entries,
        note: None,
    }
}

pub fn count_sessions_by_ip() -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    if let Ok((lines, None)) = read_raw_conntrack_lines() {
        for line in lines.into_iter().take(2000) {
            if let Some(e) = parse_conntrack_line(&line) {
                *counts.entry(e.src_ip).or_insert(0) += 1;
                *counts.entry(e.dst_ip).or_insert(0) += 1;
            }
        }
    }
    counts
}

pub async fn check_gateways() -> Vec<GatewayStatus> {
    let cache = GW_CACHE.get_or_init(|| AsyncMutex::new((Instant::now() - Duration::from_secs(60), Vec::new())));
    {
        let guard = cache.lock().await;
        if guard.0.elapsed() < Duration::from_secs(15) && !guard.1.is_empty() {
            return guard.1.clone();
        }
    }

    let mut targets: Vec<(String, String, bool, u32)> = Vec::new();
    let mut seen = HashSet::new();
    for r in get_live_routes() {
        if r.gateway != "direct" && is_valid_ip(&r.gateway) && seen.insert(r.gateway.clone()) {
            targets.push((r.gateway, r.interface, r.destination == "default", r.metric));
        }
    }
    if let Ok(cfg_gws) = crate::ngfw::list_gateways_config() {
        for g in cfg_gws {
            if g.disabled {
                continue;
            }
            let probe_ip = g
                .monitor_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && is_valid_ip(s))
                .unwrap_or(&g.gateway_ip)
                .to_string();
            if is_valid_ip(&probe_ip) && seen.insert(probe_ip.clone()) {
                targets.push((probe_ip, g.interface_name, g.is_default, g.priority as u32));
            }
        }
    }

    let mut results = Vec::new();
    for (gw, dev, is_default, metric) in targets {
        let gw_clone = gw.clone();
        let probe = tokio::task::spawn_blocking(move || {
            Command::new("ping")
                .args(["-c", "2", "-W", "1", "-q", &gw_clone])
                .output()
        });
        let (status, rtt_ms, loss_pct) = match tokio::time::timeout(Duration::from_secs(3), probe).await {
            Ok(Ok(Ok(out))) => {
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let mut loss = if out.status.success() { 0.0 } else { 100.0 };
                let mut rtt = None;
                for line in text.lines() {
                    if line.contains("packet loss") {
                        for tok in line.split(',') {
                            if tok.contains("packet loss") {
                                if let Some(pct_s) = tok.split('%').next() {
                                    if let Some(num) = pct_s.split_whitespace().last() {
                                        loss = num.parse::<f64>().unwrap_or(loss);
                                    }
                                }
                            }
                        }
                    }
                    if line.contains("rtt ") || line.contains("round-trip") {
                        if let Some(rhs) = line.split('=').nth(1) {
                            let nums: Vec<f64> = rhs
                                .trim()
                                .split('/')
                                .filter_map(|p| p.trim_end_matches(" ms").trim().parse::<f64>().ok())
                                .collect();
                            if nums.len() >= 2 {
                                rtt = Some((nums[1] * 100.0).round() / 100.0);
                            }
                        }
                    }
                }
                let st = if loss >= 100.0 {
                    "Offline"
                } else if loss > 0.0 || rtt.unwrap_or(0.0) > 100.0 {
                    "Degraded"
                } else {
                    "Online"
                };
                (st.to_string(), rtt, loss)
            }
            _ => ("Offline".to_string(), None, 100.0),
        };

        results.push(GatewayStatus {
            gateway: gw,
            interface: dev,
            is_default,
            status,
            rtt_ms,
            loss_pct,
            metric,
        });
    }

    let mut guard = cache.lock().await;
    *guard = (Instant::now(), results.clone());
    results
}

fn validate_diag_target(target: &str) -> Result<String> {
    let t = target.trim();
    if t.is_empty() || (!is_valid_ip(t) && !is_valid_hostname(t)) {
        return Err(anyhow!("Invalid diagnostic target (must be valid IP or RFC-1123 hostname)"));
    }
    Ok(t.to_string())
}

pub async fn run_ping(req: PingRequest) -> Result<Value> {
    let target = validate_diag_target(&req.target)?;
    let count = req.count.unwrap_or(4).clamp(1, 5);
    let count_s = count.to_string();
    let t0 = Instant::now();

    let t_clone = target.clone();
    let fut = tokio::task::spawn_blocking(move || {
        Command::new("ping")
            .args(["-c", &count_s, "-W", "2", &t_clone])
            .output()
    });

    let out = tokio::time::timeout(Duration::from_secs(12), fut)
        .await
        .map_err(|_| anyhow!("Ping timed out"))??
        .map_err(|e| anyhow!("Failed to run ping: {}", e))?;

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(json!({
        "tool": "ping",
        "target": target,
        "success": out.status.success(),
        "exit_code": out.status.code().unwrap_or(-1),
        "duration_ms": t0.elapsed().as_millis(),
        "output": text
    }))
}

pub async fn run_traceroute(req: TracerouteRequest) -> Result<Value> {
    let target = validate_diag_target(&req.target)?;
    let hops = req.max_hops.unwrap_or(15).clamp(1, 20);
    let hops_s = hops.to_string();
    let t0 = Instant::now();

    let t_clone = target.clone();
    let fut = tokio::task::spawn_blocking(move || {
        Command::new("traceroute")
            .args(["-n", "-m", &hops_s, "-w", "2", &t_clone])
            .output()
    });

    let out = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| anyhow!("Traceroute timed out"))??
        .map_err(|e| anyhow!("Failed to run traceroute: {}", e))?;

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(json!({
        "tool": "traceroute",
        "target": target,
        "success": out.status.success(),
        "exit_code": out.status.code().unwrap_or(-1),
        "duration_ms": t0.elapsed().as_millis(),
        "output": text
    }))
}

pub async fn run_dns_lookup(req: DnsLookupRequest) -> Result<Value> {
    let target = validate_diag_target(&req.target)?;
    let rtype = req
        .record_type
        .as_deref()
        .unwrap_or("A")
        .trim()
        .to_ascii_uppercase();
    if !matches!(rtype.as_str(), "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME" | "PTR" | "SOA") {
        return Err(anyhow!("Unsupported DNS record type"));
    }
    let t0 = Instant::now();
    let t_clone = target.clone();
    let rt_clone = rtype.clone();
    let fut = tokio::task::spawn_blocking(move || {
        Command::new("dig")
            .args(["+time=3", "+tries=1", "+noall", "+answer", "+stats", &t_clone, &rt_clone])
            .output()
    });

    let out = tokio::time::timeout(Duration::from_secs(8), fut)
        .await
        .map_err(|_| anyhow!("DNS lookup timed out"))??
        .map_err(|e| anyhow!("Failed to run dig: {}", e))?;

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(json!({
        "tool": "dig",
        "target": target,
        "record_type": rtype,
        "success": out.status.success(),
        "exit_code": out.status.code().unwrap_or(-1),
        "duration_ms": t0.elapsed().as_millis(),
        "output": text
    }))
}

pub async fn run_port_probe(req: PortProbeRequest) -> Result<Value> {
    let target = validate_diag_target(&req.target)?;
    if !is_valid_port(req.port) {
        return Err(anyhow!("Invalid port (must be 1..65535)"));
    }
    let timeout_ms = req.timeout_ms.unwrap_or(2000).clamp(200, 5000);
    let t0 = Instant::now();

    let resolved: SocketAddr = if let Ok(ip) = IpAddr::from_str(&target) {
        SocketAddr::new(ip, req.port)
    } else {
        let mut addrs = tokio::net::lookup_host((target.as_str(), req.port))
            .await
            .map_err(|e| anyhow!("DNS resolution failed: {}", e))?;
        addrs
            .next()
            .ok_or_else(|| anyhow!("No IP resolved for target"))?
    };

    let res = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect(resolved),
    )
    .await;

    let (status, detail) = match res {
        Ok(Ok(_)) => ("open", format!("TCP handshake succeeded to {}", resolved)),
        Ok(Err(e)) => ("closed", format!("Connection refused/failed to {}: {}", resolved, e)),
        Err(_) => ("filtered", format!("Connection timed out after {}ms to {}", timeout_ms, resolved)),
    };

    Ok(json!({
        "tool": "portprobe",
        "target": target,
        "resolved": resolved.to_string(),
        "port": req.port,
        "status": status,
        "success": status == "open",
        "duration_ms": t0.elapsed().as_millis(),
        "output": format!("PORT {}/tcp -> {} ({})", req.port, status.to_uppercase(), detail)
    }))
}

// ----------------------------------------------------------------------------
// OPNsense-style Firewall Live View
// ----------------------------------------------------------------------------

fn read_tail_lines(path: &str, max_bytes: u64) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len > max_bytes {
        let _ = f.seek(SeekFrom::Start(len - max_bytes));
    }
    let mut buf = String::new();
    let _ = f.read_to_string(&mut buf);
    let mut lines: Vec<String> = buf.lines().map(str::to_string).collect();
    if len > max_bytes && !lines.is_empty() {
        lines.remove(0); // drop potentially partial first line
    }
    lines
}

fn load_hostnames_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(conn) = open_encrypted_connection(&get_db_path(), "LiveView") {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip_address, COALESCE(NULLIF(snmp_sysname, ''), NULLIF(hostname, ''), '') FROM discovered_hosts WHERE (snmp_sysname IS NOT NULL AND snmp_sysname != '') OR (hostname IS NOT NULL AND hostname != '')",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (ip, name) in rows.flatten() {
                    if !name.is_empty() {
                        map.insert(ip, name);
                    }
                }
            }
        }
    }
    map
}

fn parse_kernel_netfilter_line(
    line: &str,
    geo_map: &HashMap<String, Value>,
    host_map: Option<&HashMap<String, String>>,
) -> Option<Value> {
    if !line.contains("SRC=") || !line.contains("DST=") {
        return None;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let ts = tokens[0].to_string();

    let mut in_if = "";
    let mut out_if = "";
    let mut src = "";
    let mut dst = "";
    let mut proto = "";
    let mut spt = "";
    let mut dpt = "";
    let mut len_val = "";
    let mut ttl_val = "";
    let mut mac_val = "";

    for tok in &tokens {
        if let Some(v) = tok.strip_prefix("IN=") { in_if = v; }
        else if let Some(v) = tok.strip_prefix("OUT=") { out_if = v; }
        else if let Some(v) = tok.strip_prefix("SRC=") { src = v; }
        else if let Some(v) = tok.strip_prefix("DST=") { dst = v; }
        else if let Some(v) = tok.strip_prefix("PROTO=") { proto = v; }
        else if let Some(v) = tok.strip_prefix("SPT=") { spt = v; }
        else if let Some(v) = tok.strip_prefix("DPT=") { dpt = v; }
        else if let Some(v) = tok.strip_prefix("LEN=") { len_val = v; }
        else if let Some(v) = tok.strip_prefix("TTL=") { ttl_val = v; }
        else if let Some(v) = tok.strip_prefix("MAC=") { mac_val = v; }
    }

    if src.is_empty() || dst.is_empty() {
        return None;
    }

    let proto_norm = match proto {
        "2" => "IGMP",
        "1" => "ICMP",
        "6" => "TCP",
        "17" => "UDP",
        "47" => "GRE",
        "58" => "ICMPv6",
        other if !other.is_empty() => other,
        _ => "IP",
    };

    let (interface, direction) = if !in_if.is_empty() && !out_if.is_empty() {
        (in_if.to_string(), "Forward".to_string())
    } else if !in_if.is_empty() {
        (in_if.to_string(), "Inbound".to_string())
    } else if !out_if.is_empty() {
        (out_if.to_string(), "Outbound".to_string())
    } else {
        ("-".to_string(), "Inbound".to_string())
    };

    let upper = line.to_ascii_uppercase();
    let action = if upper.contains("BLOCK") || upper.contains("DROP") || upper.contains("DENY") || upper.contains("REJECT") {
        "block"
    } else if upper.contains("NAT") || upper.contains("MASQ") {
        "nat"
    } else if upper.contains("ALLOW") || upper.contains("ACCEPT") || upper.contains("PASS") {
        "pass"
    } else {
        "block"
    };

    let rule_label = if let (Some(lb), Some(rb)) = (line.find('['), line.find(']')) {
        if rb > lb + 1 {
            line[lb + 1..rb].trim().to_string()
        } else {
            "Kernel netfilter".to_string()
        }
    } else {
        "Kernel netfilter".to_string()
    };

    let src_host = host_map.and_then(|m| m.get(src)).cloned();
    let dst_host = host_map.and_then(|m| m.get(dst)).cloned();
    let geo = geo_map.get(dst).or_else(|| geo_map.get(src)).cloned();

    Some(json!({
        "timestamp": ts,
        "source": "kernel_log",
        "interface": interface,
        "direction": direction,
        "protocol": proto_norm,
        "src_ip": src,
        "src_port": spt.parse::<u16>().ok(),
        "src_hostname": src_host,
        "dst_ip": dst,
        "dst_port": dpt.parse::<u16>().ok(),
        "dst_hostname": dst_host,
        "action": action,
        "rule_label": rule_label,
        "len": len_val,
        "ttl": ttl_val,
        "mac": mac_val,
        "geoip": geo,
        "raw": line
    }))
}

pub async fn get_firewall_live_view(
    log_manager: &crate::logging::LogManager,
    limit: usize,
    lookup_hostnames: bool,
) -> Value {
    let max_items = limit.clamp(10, 500);
    let ids_events = crate::ngfw::get_ids_and_threat_events(log_manager).await;

    let (kernel_events, conntrack_events, active_sources) = tokio::task::spawn_blocking(move || {
        let geo_map = crate::enrichment::get_cached_geoip_map();
        let host_map = if lookup_hostnames { Some(load_hostnames_map()) } else { None };
        let h_ref = host_map.as_ref();

        let mut sources = Vec::new();
        let mut k_events = Vec::new();
        for path in ["/host/var/log/ufw.log", "/var/log/ufw.log", "/host/var/log/kern.log", "/var/log/kern.log"] {
            if std::path::Path::new(path).exists() {
                sources.push(path.to_string());
                let lines = read_tail_lines(path, 262_144);
                for line in lines.into_iter().rev() {
                    if let Some(ev) = parse_kernel_netfilter_line(&line, &geo_map, h_ref) {
                        k_events.push(ev);
                        if k_events.len() >= max_items {
                            break;
                        }
                    }
                }
                if !k_events.is_empty() {
                    break;
                }
            }
        }

        let ct = get_conntrack_states(None, None, (max_items / 2).max(25));
        let mut ct_events = Vec::new();
        if ct.available {
            sources.push("conntrack".to_string());
            let now_ts = chrono::Utc::now().to_rfc3339();
            for entry in ct.entries {
                let src_h = h_ref.and_then(|m| m.get(&entry.src_ip)).cloned();
                let dst_h = h_ref.and_then(|m| m.get(&entry.dst_ip)).cloned();
                ct_events.push(json!({
                    "timestamp": now_ts,
                    "source": "conntrack",
                    "interface": "state",
                    "direction": "Forward",
                    "protocol": entry.protocol,
                    "src_ip": entry.src_ip,
                    "src_port": entry.src_port,
                    "src_hostname": src_h,
                    "dst_ip": entry.dst_ip,
                    "dst_port": entry.dst_port,
                    "dst_hostname": dst_h,
                    "action": "pass",
                    "rule_label": format!("Conntrack state ({})", entry.state),
                    "packets": entry.packets,
                    "bytes": entry.bytes,
                    "timeout": entry.timeout,
                    "geoip": entry.geoip
                }));
            }
        }

        (k_events, ct_events, sources)
    })
    .await
    .unwrap_or_default();

    let mut events = Vec::with_capacity(max_items);
    // Interleave newest kernel blocks/passes with recent conntrack flows and security events
    let k_cap = (max_items * 7) / 10;
    for ev in kernel_events.into_iter().take(k_cap) {
        events.push(ev);
    }
    for ev in conntrack_events.into_iter().take(max_items.saturating_sub(events.len())) {
        events.push(ev);
    }
    for sev in ids_events.into_iter().take(max_items.saturating_sub(events.len())) {
        events.push(json!({
            "timestamp": sev["timestamp"],
            "source": sev["source"],
            "interface": "ngfw",
            "direction": "Inbound",
            "protocol": sev.get("proto").and_then(|v| v.as_str()).unwrap_or("ANY"),
            "src_ip": sev["src_ip"],
            "src_port": Value::Null,
            "dst_ip": sev["dst_ip"],
            "dst_port": Value::Null,
            "action": if sev["action_taken"] == "blocked" || sev["action_taken"] == "drop" { "block" } else { "pass" },
            "rule_label": sev["threat_name"]
        }));
    }

    events.truncate(max_items);
    json!({
        "total": events.len(),
        "sources": active_sources,
        "events": events
    })
}

// ----------------------------------------------------------------------------
// Real-Time Rolling Telemetry Sampler & Analytics Aggregations
// ----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TelemetrySample {
    time: String,
    incoming_kbs: f64,
    outgoing_kbs: f64,
    cpu: f64,
    memory: f64,
    sessions: usize,
    blocks: usize,
}

struct TelemetryRing {
    samples: Vec<TelemetrySample>,
    last_rx: u64,
    last_tx: u64,
    last_at: Instant,
}

static TELEMETRY_RING: OnceLock<Mutex<TelemetryRing>> = OnceLock::new();

fn ring_lock() -> &'static Mutex<TelemetryRing> {
    TELEMETRY_RING.get_or_init(|| {
        let (rx, tx, _) = read_net_dev();
        Mutex::new(TelemetryRing {
            samples: Vec::with_capacity(120),
            last_rx: rx,
            last_tx: tx,
            last_at: Instant::now(),
        })
    })
}

fn count_recent_kernel_blocks() -> usize {
    for path in ["/host/var/log/ufw.log", "/var/log/ufw.log", "/host/var/log/kern.log", "/var/log/kern.log"] {
        if std::path::Path::new(path).exists() {
            let lines = read_tail_lines(path, 65_536);
            return lines
                .iter()
                .filter(|l| l.contains("BLOCK") || l.contains("DROP"))
                .count();
        }
    }
    0
}

pub fn record_telemetry_tick() {
    let tel = collect_system_telemetry();
    let blocks = count_recent_kernel_blocks();
    let time = chrono::Local::now().format("%H:%M:%S").to_string();

    if let Ok(mut ring) = ring_lock().lock() {
        let dt = ring.last_at.elapsed().as_secs_f64().max(1.0);
        let d_rx = tel.network_rx_bytes.saturating_sub(ring.last_rx);
        let d_tx = tel.network_tx_bytes.saturating_sub(ring.last_tx);
        let rx_kbs = ((d_rx as f64 / 1024.0) / dt * 100.0).round() / 100.0;
        let tx_kbs = ((d_tx as f64 / 1024.0) / dt * 100.0).round() / 100.0;
        ring.last_rx = tel.network_rx_bytes;
        ring.last_tx = tel.network_tx_bytes;
        ring.last_at = Instant::now();

        ring.samples.push(TelemetrySample {
            time,
            incoming_kbs: rx_kbs,
            outgoing_kbs: tx_kbs,
            cpu: tel.cpu_usage,
            memory: tel.memory_usage,
            sessions: tel.active_connections,
            blocks,
        });
        if ring.samples.len() > 120 {
            let excess = ring.samples.len() - 120;
            ring.samples.drain(0..excess);
        }
    }
}

pub async fn start_telemetry_sampler() {
    record_telemetry_tick();
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    loop {
        ticker.tick().await;
        let _ = tokio::task::spawn_blocking(record_telemetry_tick).await;
    }
}

pub fn get_traffic_throughput_series() -> Vec<Value> {
    let samples = ring_lock()
        .lock()
        .map(|r| r.samples.clone())
        .unwrap_or_default();
    let list = if samples.is_empty() {
        record_telemetry_tick();
        ring_lock()
            .lock()
            .map(|r| r.samples.clone())
            .unwrap_or_default()
    } else {
        samples
    };

    list.into_iter()
        .rev()
        .take(36)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| {
            json!({
                "time": s.time,
                "incoming": s.incoming_kbs,
                "outgoing": s.outgoing_kbs,
                "connections": s.sessions,
                "cpu": s.cpu,
                "memory": s.memory
            })
        })
        .collect()
}

pub fn get_live_application_stats() -> Vec<Value> {
    let ct = get_conntrack_states(None, None, 500);
    let mut buckets: HashMap<&'static str, (usize, u64)> = HashMap::new();
    for e in ct.entries {
        let port = e.dst_port.or(e.src_port).unwrap_or(0);
        let label = match (e.protocol.as_str(), port) {
            ("ICMP", _) | ("ICMPV6", _) => "ICMP / Diagnostics",
            (_, 443) | (_, 8443) => "HTTPS / TLS",
            (_, 80) | (_, 8080) => "HTTP Web",
            (_, 22) => "SSH",
            (_, 53) => "DNS",
            (_, 3000) => "Open-NGFW UI",
            (_, 161) | (_, 162) => "SNMP",
            (_, 514) | (_, 1514) => "Syslog / SIEM",
            (_, 3306) | (_, 5432) => "SQL Database",
            ("UDP", _) => "Other UDP",
            _ => "Other TCP",
        };
        let entry = buckets.entry(label).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(e.bytes.max(64));
    }

    if buckets.is_empty() {
        return vec![json!({ "protocol": "No Active Flows", "connections": 0, "bytes": 0 })];
    }

    let mut out: Vec<Value> = buckets
        .into_iter()
        .map(|(protocol, (connections, bytes))| json!({ "protocol": protocol, "connections": connections, "bytes": bytes }))
        .collect();
    out.sort_by(|a, b| {
        b["connections"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["connections"].as_u64().unwrap_or(0))
    });
    out
}

pub fn get_live_security_stats() -> Vec<Value> {
    let kernel_blocks = count_recent_kernel_blocks();
    let feed_ips: i64 = crate::ngfw::list_threat_feeds()
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.enabled)
        .map(|f| f.entry_count)
        .sum();
    let drop_rules = crate::firewall_db::open_default_db()
        .and_then(|db| db.get_rules())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.enabled && (r.action == "DROP" || r.action == "DENY"))
        .count();
    let dos_count = crate::ngfw::list_dos_policies()
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.enabled)
        .count();

    vec![
        json!({ "name": "Kernel Blocks (Tail)", "value": kernel_blocks }),
        json!({ "name": "Drop/Deny Rules", "value": drop_rules }),
        json!({ "name": "DoS Policies", "value": dos_count }),
        json!({ "name": "Threat Feed IPs", "value": feed_ips }),
    ]
}

pub fn get_live_top_hosts() -> Vec<Value> {
    let ct = get_conntrack_states(None, None, 500);
    let hosts_map = load_hostnames_map();
    let mut agg: HashMap<String, (usize, u64)> = HashMap::new();
    for e in ct.entries {
        let ent = agg.entry(e.src_ip).or_insert((0, 0));
        ent.0 += 1;
        ent.1 = ent.1.saturating_add(e.bytes.max(128));
    }
    let mut list: Vec<(String, usize, u64)> = agg
        .into_iter()
        .map(|(ip, (cnt, bytes))| (ip, cnt, bytes))
        .collect();
    list.sort_by(|a, b| b.1.cmp(&a.1));
    list.truncate(12);
    if list.is_empty() {
        return vec![json!({ "user": "127.0.0.1", "sessions": 0, "bandwidth": 0 })];
    }
    list.into_iter()
        .map(|(ip, sessions, bandwidth)| {
            let label = hosts_map
                .get(&ip)
                .map(|h| format!("{} ({})", ip, h))
                .unwrap_or(ip);
            json!({ "user": label, "sessions": sessions, "bandwidth": bandwidth })
        })
        .collect()
}

pub fn get_live_anomaly_series() -> Vec<Value> {
    let samples = ring_lock()
        .lock()
        .map(|r| r.samples.clone())
        .unwrap_or_default();
    let list = if samples.is_empty() {
        record_telemetry_tick();
        ring_lock()
            .lock()
            .map(|r| r.samples.clone())
            .unwrap_or_default()
    } else {
        samples
    };
    list.into_iter()
        .rev()
        .take(36)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| {
            let score = ((s.blocks as f64 * 0.5) + (s.cpu * 0.4) + (s.sessions as f64 * 0.05)).round();
            json!({
                "time": s.time,
                "value": score,
                "blocks": s.blocks,
                "sessions": s.sessions
            })
        })
        .collect()
}
