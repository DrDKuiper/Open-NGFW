use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path as StdPath;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use uuid::Uuid;

use crate::discovery;
use crate::firewall_db::{get_db_path, open_encrypted_connection};
use crate::telemetry;
use crate::utils::{is_valid_hostname, is_valid_ip, is_valid_port};

const MODULES_PATH: &str = "data/discovery_modules.json";
const DEFAULT_SCAN_PORTS: &[u16] = &[
    22, 23, 53, 80, 161, 179, 389, 443, 445, 514, 3306, 3389, 5432, 8080, 8443, 9100,
];

static MODULES_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
static NETDISCO_SYNC_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
static IEEE_OUI_DB: OnceLock<HashMap<String, String>> = OnceLock::new();

fn modules_lock() -> &'static AsyncMutex<()> {
    MODULES_LOCK.get_or_init(|| AsyncMutex::new(()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryModule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub auto_sync_on_enable: bool,
    pub status: String,
    pub last_synced: Option<String>,
    pub last_summary: Option<String>,
    pub last_error: Option<String>,
    pub config: Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateModuleRequest {
    pub enabled: Option<bool>,
    pub config: Option<Value>,
    pub trigger_sync: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortScanRequest {
    pub target: String,
    pub ports: Option<Vec<u16>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpQueryRequest {
    pub target: String,
    pub community: Option<String>,
}

// ----------------------------------------------------------------------------
// 1. Full IEEE OUI MAC Database & Lookup
// ----------------------------------------------------------------------------

fn load_ieee_oui_map() -> &'static HashMap<String, String> {
    IEEE_OUI_DB.get_or_init(|| {
        let mut map = HashMap::with_capacity(40000);
        for candidate in [
            "/usr/share/arp-scan/ieee-oui.txt",
            "/usr/local/share/arp-scan/ieee-oui.txt",
            "/usr/share/hwdata/oui.txt",
        ] {
            if let Ok(content) = fs::read_to_string(candidate) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    // arp-scan format: AABBCC<tab>Vendor Name
                    if let Some((code, vendor)) = trimmed.split_once('\t') {
                        let key: String = code
                            .chars()
                            .filter(|c| c.is_ascii_hexdigit())
                            .take(6)
                            .collect::<String>()
                            .to_ascii_uppercase();
                        let v = vendor.trim();
                        if key.len() == 6 && !v.is_empty() {
                            map.insert(key, v.to_string());
                        }
                    } else if let Some((left, vendor)) = trimmed.split_once("(base 16)") {
                        let key: String = left
                            .chars()
                            .filter(|c| c.is_ascii_hexdigit())
                            .take(6)
                            .collect::<String>()
                            .to_ascii_uppercase();
                        let v = vendor.trim();
                        if key.len() == 6 && !v.is_empty() {
                            map.insert(key, v.to_string());
                        }
                    }
                }
                if !map.is_empty() {
                    tracing::info!("Loaded {} IEEE OUI entries from {}", map.len(), candidate);
                    break;
                }
            }
        }
        map
    })
}

fn infer_device_type_from_vendor(vendor: &str) -> &'static str {
    let v = vendor.to_ascii_lowercase();
    if v.contains("cisco") || v.contains("mikrotik") || v.contains("arista") || v.contains("juniper") || v.contains("ruijie") || v.contains("extreme") || v.contains("brocade") {
        "Router / Switch"
    } else if v.contains("fortinet") || v.contains("palo alto") || v.contains("checkpoint") || v.contains("sonicwall") || v.contains("watchguard") || v.contains("sophos") {
        "Firewall / Security"
    } else if v.contains("ubiquiti") || v.contains("aruba") || v.contains("ruckus") || v.contains("meraki") || v.contains("cambium") {
        "Switch / Wireless AP"
    } else if v.contains("vmware") || v.contains("qemu") || v.contains("xen") || v.contains("hyper-v") || v.contains("virtualbox") || v.contains("proxmox") || v.contains("red hat") {
        "VM / Hypervisor"
    } else if v.contains("docker") {
        "Container"
    } else if v.contains("dell") || v.contains("supermicro") || v.contains("hewlett") || v.contains("hpe") || v.contains("intel") || v.contains("broadcom") || v.contains("mellanox") {
        "Server / NIC"
    } else if v.contains("synology") || v.contains("qnap") || v.contains("netapp") {
        "NAS / Storage"
    } else if v.contains("hikvision") || v.contains("dahua") || v.contains("axis") || v.contains("hanwha") {
        "IP Camera / NVR"
    } else if v.contains("apple") || v.contains("lenovo") || v.contains("asus") || v.contains("acer") {
        "Workstation / Endpoint"
    } else if v.contains("raspberry") || v.contains("espressif") || v.contains("tuya") {
        "Embedded / IoT"
    } else if v.contains("locally administered") {
        "Virtual / Private MAC"
    } else {
        "Host"
    }
}

pub fn lookup_ieee_oui(mac: &str) -> (String, String) {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() < 6 {
        return ("Unknown Vendor".to_string(), "Host".to_string());
    }

    let oui_key = &hex[0..6];
    let map = load_ieee_oui_map();
    if let Some(vendor) = map.get(oui_key) {
        let dtype = infer_device_type_from_vendor(vendor);
        return (vendor.clone(), dtype.to_string());
    }

    let (fallback_vendor, fallback_type) = crate::discovery::lookup_oui_vendor(mac);
    (fallback_vendor.to_string(), fallback_type.to_string())
}

pub fn lookup_mac_detail(mac: &str) -> Result<Value> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() < 6 || hex.len() > 12 {
        return Err(anyhow!("Invalid MAC address or OUI prefix (provide 6..12 hex chars)"));
    }
    let oui_prefix = format!("{}:{}:{}", &hex[0..2], &hex[2..4], &hex[4..6]);
    let locally_admin = u8::from_str_radix(&hex[0..2], 16)
        .map(|b| (b & 0x02) != 0)
        .unwrap_or(false);
    let (vendor, device_type) = lookup_ieee_oui(&hex);
    let db_size = load_ieee_oui_map().len();

    Ok(json!({
        "mac": mac.trim().to_ascii_uppercase(),
        "oui_prefix": oui_prefix,
        "vendor": vendor,
        "device_type": device_type,
        "locally_administered": locally_admin,
        "database_entries": db_size
    }))
}

pub fn enrich_all_hosts_oui() -> Result<Value> {
    let db_size = load_ieee_oui_map().len();
    let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
    let mut stmt = conn.prepare("SELECT id, mac_address, is_gateway FROM discovered_hosts WHERE mac_address IS NOT NULL AND mac_address != '-'")?;
    let rows: Vec<(i64, String, bool)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))?
        .filter_map(Result::ok)
        .collect();

    let mut updated = 0usize;
    for (id, mac, is_gw) in &rows {
        let (vendor, role) = lookup_ieee_oui(mac);
        let dtype = if *is_gw { "Gateway / Router" } else { role.as_str() };
        if conn.execute(
            "UPDATE discovered_hosts SET vendor = ?1, device_type = ?2, enriched_at = CURRENT_TIMESTAMP WHERE id = ?3",
            params![vendor, dtype, id],
        ).is_ok() {
            updated += 1;
        }
    }

    Ok(json!({
        "database_entries": db_size,
        "hosts_evaluated": rows.len(),
        "hosts_updated": updated
    }))
}

// ----------------------------------------------------------------------------
// 2. Reverse DNS (PTR) Enrichment
// ----------------------------------------------------------------------------

pub async fn enrich_hosts_dns() -> Result<Value> {
    let ips: Vec<String> = tokio::task::spawn_blocking(|| -> Result<Vec<String>> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT ip_address FROM discovered_hosts WHERE state != 'OFFLINE' ORDER BY last_seen DESC LIMIT 120",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(Result::ok).collect())
    })
    .await??;

    let sem = Arc::new(Semaphore::new(16));
    let mut tasks = Vec::with_capacity(ips.len());
    for ip in ips.clone() {
        let permit = sem.clone().acquire_owned().await?;
        tasks.push(tokio::spawn(async move {
            let _p = permit;
            if !is_valid_ip(&ip) {
                return (ip, None);
            }
            let ip_arg = ip.clone();
            let fut = tokio::task::spawn_blocking(move || {
                Command::new("dig")
                    .args(["+short", "+time=1", "+tries=1", "-x", &ip_arg])
                    .output()
            });
            match tokio::time::timeout(Duration::from_secs(2), fut).await {
                Ok(Ok(Ok(out))) if out.status.success() => {
                    let line = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_end_matches('.')
                        .to_string();
                    if !line.is_empty() && is_valid_hostname(&line) {
                        (ip, Some(line))
                    } else {
                        (ip, None)
                    }
                }
                _ => (ip, None),
            }
        }));
    }

    let mut resolved = Vec::new();
    for t in tasks {
        if let Ok((ip, Some(host))) = t.await {
            resolved.push((ip, host));
        }
    }

    let count = resolved.len();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        for (ip, host) in resolved {
            let _ = conn.execute(
                "UPDATE discovered_hosts SET hostname = ?1, enriched_at = CURRENT_TIMESTAMP WHERE ip_address = ?2",
                params![host, ip],
            );
        }
        Ok(())
    })
    .await??;

    Ok(json!({
        "hosts_probed": ips.len(),
        "hostnames_resolved": count
    }))
}

// ----------------------------------------------------------------------------
// 3. TCP Port Scan + Banner Grab (RFC1918 Restricted)
// ----------------------------------------------------------------------------

fn is_private_target_ip(ip_str: &str) -> Result<IpAddr> {
    let ip = IpAddr::from_str(ip_str.trim()).map_err(|_| anyhow!("Invalid IP address"))?;
    let allowed = match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    };
    if !allowed {
        return Err(anyhow!("Active port/SNMP scanning is restricted to private RFC1918 / link-local IPs"));
    }
    Ok(ip)
}

fn port_service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        143 => "imap",
        161 => "snmp",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        514 => "syslog",
        636 => "ldaps",
        1514 => "wazuh",
        3000 => "http-ngfw",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        9090 => "prometheus",
        9100 => "node-exporter/jetdirect",
        _ => "tcp",
    }
}

fn infer_role_from_ports(open_ports: &[Value], current_type: &str) -> String {
    let nums: HashSet<u16> = open_ports
        .iter()
        .filter_map(|p| p.get("port").and_then(|v| v.as_u64()).map(|n| n as u16))
        .collect();
    if nums.contains(&179) {
        return "BGP Router".to_string();
    }
    if nums.contains(&3389) || nums.contains(&445) {
        return "Windows Server / Host".to_string();
    }
    if nums.contains(&3306) || nums.contains(&5432) {
        return "Database Server".to_string();
    }
    if nums.contains(&161) && (nums.contains(&80) || nums.contains(&443) || nums.contains(&22)) {
        return "Managed Network Device".to_string();
    }
    if nums.contains(&22) && (nums.contains(&80) || nums.contains(&443) || nums.contains(&8080)) {
        return "Linux / Web Server".to_string();
    }
    if nums.contains(&22) {
        return "Linux / SSH Host".to_string();
    }
    current_type.to_string()
}

pub async fn scan_host_ports(req: PortScanRequest) -> Result<Value> {
    let ip = is_private_target_ip(&req.target)?;
    let mut ports: Vec<u16> = req
        .ports
        .unwrap_or_else(|| DEFAULT_SCAN_PORTS.to_vec())
        .into_iter()
        .filter(|p| is_valid_port(*p))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports.truncate(32);
    if ports.is_empty() {
        return Err(anyhow!("Provide at least 1 valid TCP port (1..65535)"));
    }

    let t0 = Instant::now();
    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::with_capacity(ports.len());

    for port in ports.clone() {
        let permit = sem.clone().acquire_owned().await?;
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let addr = SocketAddr::new(ip, port);
            let conn_res = tokio::time::timeout(
                Duration::from_millis(350),
                tokio::net::TcpStream::connect(addr),
            )
            .await;

            let Ok(Ok(mut stream)) = conn_res else {
                return None;
            };

            let mut banner = String::new();
            if port == 22 || port == 21 || port == 25 {
                let mut buf = [0u8; 160];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
                    if n > 0 {
                        banner = String::from_utf8_lossy(&buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .trim()
                            .chars()
                            .take(80)
                            .collect();
                    }
                }
            } else if port == 80 || port == 8080 || port == 3000 {
                let _ = stream
                    .write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                    .await;
                let mut buf = [0u8; 320];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
                    if n > 0 {
                        let txt = String::from_utf8_lossy(&buf[..n]);
                        for line in txt.lines() {
                            if line.to_ascii_lowercase().starts_with("server:") {
                                banner = line.trim().chars().take(80).collect();
                                break;
                            }
                        }
                        if banner.is_empty() {
                            if let Some(first) = txt.lines().next() {
                                banner = first.trim().chars().take(60).collect();
                            }
                        }
                    }
                }
            }

            Some(json!({
                "port": port,
                "service": port_service_name(port),
                "banner": banner
            }))
        }));
    }

    let mut open_ports = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            open_ports.push(item);
        }
    }
    open_ports.sort_by_key(|v| v.get("port").and_then(|p| p.as_u64()).unwrap_or(0));

    let ip_str = ip.to_string();
    let open_json = serde_json::to_string(&open_ports)?;
    let ports_clone = open_ports.clone();
    let _ = tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        let current_type: String = conn
            .query_row(
                "SELECT COALESCE(device_type, 'Host') FROM discovered_hosts WHERE ip_address = ?1 LIMIT 1",
                params![ip_str],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "Host".to_string());
        let new_role = infer_role_from_ports(&ports_clone, &current_type);
        let _ = conn.execute(
            "UPDATE discovered_hosts SET open_ports_json = ?1, device_type = ?2, enriched_at = CURRENT_TIMESTAMP WHERE ip_address = ?3",
            params![open_json, new_role, ip_str],
        );
        Ok(())
    })
    .await;

    Ok(json!({
        "target": ip.to_string(),
        "ports_probed": ports.len(),
        "open_count": open_ports.len(),
        "duration_ms": t0.elapsed().as_millis(),
        "open_ports": open_ports
    }))
}

pub async fn enrich_hosts_ports(custom_ports: Option<Vec<u16>>) -> Result<Value> {
    let hosts: Vec<String> = tokio::task::spawn_blocking(|| -> Result<Vec<String>> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT ip_address FROM discovered_hosts WHERE state != 'OFFLINE' ORDER BY is_gateway DESC, last_seen DESC LIMIT 35",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(Result::ok).collect())
    })
    .await??;

    let mut scanned = 0usize;
    let mut total_open = 0usize;
    let sem = Arc::new(Semaphore::new(6));
    let mut tasks = Vec::new();
    for ip in hosts {
        if is_private_target_ip(&ip).is_err() {
            continue;
        }
        let permit = sem.clone().acquire_owned().await?;
        let ports_c = custom_ports.clone();
        tasks.push(tokio::spawn(async move {
            let _p = permit;
            scan_host_ports(PortScanRequest { target: ip, ports: ports_c }).await
        }));
    }

    for t in tasks {
        if let Ok(Ok(res)) = t.await {
            scanned += 1;
            total_open += res.get("open_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        }
    }

    Ok(json!({
        "hosts_scanned": scanned,
        "total_open_ports_found": total_open
    }))
}

// ----------------------------------------------------------------------------
// 4. SNMPv2c Device Discovery
// ----------------------------------------------------------------------------

fn validate_snmp_community(c: &str) -> Result<String> {
    let t = c.trim();
    if t.is_empty() || t.len() > 64 || !t.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '@')) {
        return Err(anyhow!("Invalid SNMP community string"));
    }
    Ok(t.to_string())
}

fn clean_snmp_val(raw: &str) -> String {
    raw.trim().trim_matches('"').trim().to_string()
}

pub async fn query_snmp_host(req: SnmpQueryRequest, walk_lldp: bool) -> Result<Value> {
    let ip = is_private_target_ip(&req.target)?;
    let comm = validate_snmp_community(req.community.as_deref().unwrap_or("public"))?;
    let ip_s = ip.to_string();
    let t0 = Instant::now();

    let ip_clone = ip_s.clone();
    let comm_clone = comm.clone();
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            Command::new("snmpget")
                .args([
                    "-v2c",
                    "-c",
                    &comm_clone,
                    "-t",
                    "1",
                    "-r",
                    "0",
                    "-Oqv",
                    &ip_clone,
                    "1.3.6.1.2.1.1.5.0",
                    "1.3.6.1.2.1.1.1.0",
                    "1.3.6.1.2.1.1.6.0",
                    "1.3.6.1.2.1.1.3.0",
                    "1.3.6.1.2.1.2.1.0",
                ])
                .output()
        }),
    )
    .await;

    let Ok(Ok(Ok(res))) = out else {
        return Ok(json!({
            "target": ip_s,
            "reachable": false,
            "duration_ms": t0.elapsed().as_millis(),
            "message": "SNMP request timed out"
        }));
    };

    if !res.status.success() {
        let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
        return Ok(json!({
            "target": ip_s,
            "reachable": false,
            "duration_ms": t0.elapsed().as_millis(),
            "message": if err.is_empty() { "No SNMP response (timeout/auth)".to_string() } else { err }
        }));
    }

    let lines: Vec<String> = String::from_utf8_lossy(&res.stdout)
        .lines()
        .map(clean_snmp_val)
        .collect();
    let sys_name = lines.first().cloned().unwrap_or_default();
    let sys_descr = lines.get(1).cloned().unwrap_or_default();
    let sys_location = lines.get(2).cloned().unwrap_or_default();
    let sys_uptime = lines.get(3).cloned().unwrap_or_default();
    let if_count = lines.get(4).cloned().unwrap_or_default();

    let mut lldp_remotes: Vec<String> = Vec::new();
    let mut dot1q_vlans: Vec<String> = Vec::new();
    if walk_lldp {
        let ip_w1 = ip_s.clone();
        let c1 = comm.clone();
        if let Ok(Ok(Ok(w1))) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || {
                Command::new("snmpwalk")
                    .args(["-v2c", "-c", &c1, "-t", "1", "-r", "0", "-Oqv", &ip_w1, "1.0.8802.1.1.2.1.4.1.1.9"])
                    .output()
            }),
        ).await {
            if w1.status.success() {
                lldp_remotes = String::from_utf8_lossy(&w1.stdout)
                    .lines()
                    .map(clean_snmp_val)
                    .filter(|s| !s.is_empty() && !s.contains("No Such"))
                    .take(30)
                    .collect();
            }
        }
        let ip_w2 = ip_s.clone();
        let c2 = comm.clone();
        if let Ok(Ok(Ok(w2))) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || {
                Command::new("snmpwalk")
                    .args(["-v2c", "-c", &c2, "-t", "1", "-r", "0", "-Oqv", &ip_w2, "1.3.6.1.2.1.17.7.1.4.3.1.1"])
                    .output()
            }),
        ).await {
            if w2.status.success() {
                dot1q_vlans = String::from_utf8_lossy(&w2.stdout)
                    .lines()
                    .map(clean_snmp_val)
                    .filter(|s| !s.is_empty() && !s.contains("No Such"))
                    .take(30)
                    .collect();
            }
        }
    }

    let sn_db = sys_name.clone();
    let sd_db = sys_descr.clone();
    let sl_db = sys_location.clone();
    let ip_db = ip_s.clone();
    let _ = tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        let _ = conn.execute(
            "UPDATE discovered_hosts SET snmp_sysname = ?1, snmp_sysdescr = ?2, snmp_location = ?3, enriched_at = CURRENT_TIMESTAMP WHERE ip_address = ?4",
            params![sn_db, sd_db, sl_db, ip_db],
        );
        Ok(())
    }).await;

    Ok(json!({
        "target": ip_s,
        "reachable": true,
        "duration_ms": t0.elapsed().as_millis(),
        "sys_name": sys_name,
        "sys_descr": sys_descr,
        "sys_location": sys_location,
        "sys_uptime": sys_uptime,
        "interface_count": if_count,
        "lldp_remotes": lldp_remotes,
        "dot1q_vlans": dot1q_vlans
    }))
}

pub async fn enrich_hosts_snmp(community: &str) -> Result<Value> {
    let comm = validate_snmp_community(community)?;
    let hosts: Vec<String> = tokio::task::spawn_blocking(|| -> Result<Vec<String>> {
        let conn = open_encrypted_connection(&get_db_path(), "Enrichment")?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT ip_address FROM discovered_hosts WHERE state != 'OFFLINE' ORDER BY is_gateway DESC, last_seen DESC LIMIT 25",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(Result::ok).collect())
    })
    .await??;

    let sem = Arc::new(Semaphore::new(8));
    let mut tasks = Vec::new();
    for ip in hosts {
        if is_private_target_ip(&ip).is_err() {
            continue;
        }
        let permit = sem.clone().acquire_owned().await?;
        let c = comm.clone();
        tasks.push(tokio::spawn(async move {
            let _p = permit;
            query_snmp_host(SnmpQueryRequest { target: ip, community: Some(c) }, false).await
        }));
    }

    let mut probed = 0usize;
    let mut responsive = 0usize;
    for t in tasks {
        if let Ok(Ok(res)) = t.await {
            probed += 1;
            if res.get("reachable").and_then(|b| b.as_bool()).unwrap_or(false) {
                responsive += 1;
            }
        }
    }

    Ok(json!({
        "hosts_probed": probed,
        "snmp_responsive": responsive
    }))
}

// ----------------------------------------------------------------------------
// 5. GeoIP & ASN Intelligence (SQLCipher Cached)
// ----------------------------------------------------------------------------

fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_unspecified() || v4.is_broadcast()),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unicast_link_local() || v6.is_multicast() || v6.is_unspecified()),
    }
}

pub fn get_cached_geoip_map() -> HashMap<String, Value> {
    let mut map = HashMap::new();
    let Ok(conn) = open_encrypted_connection(&get_db_path(), "GeoIP") else {
        return map;
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT ip_address, COALESCE(country, ''), COALESCE(country_code, ''), COALESCE(city, ''), COALESCE(isp, ''), COALESCE(asn, ''), is_private FROM geoip_cache",
    ) else {
        return map;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            json!({
                "country": r.get::<_, String>(1)?,
                "country_code": r.get::<_, String>(2)?,
                "city": r.get::<_, String>(3)?,
                "isp": r.get::<_, String>(4)?,
                "asn": r.get::<_, String>(5)?,
                "is_private": r.get::<_, i64>(6)? != 0
            }),
        ))
    }) {
        for (ip, v) in rows.flatten() {
            map.insert(ip, v);
        }
    }
    map
}

pub async fn lookup_geoip(ip_str: &str) -> Result<Value> {
    let trimmed = ip_str.trim();
    let ip = IpAddr::from_str(trimmed).map_err(|_| anyhow!("Invalid IP address"))?;
    if !is_public_ip(&ip) {
        return Ok(json!({
            "ip_address": trimmed,
            "country": "Private / Local Network",
            "country_code": "LAN",
            "region": "-",
            "city": "-",
            "isp": "RFC1918 / Local",
            "org": "Internal Segment",
            "asn": "-",
            "is_private": true,
            "cached": false
        }));
    }

    let key = trimmed.to_string();
    if let Ok(Some(cached)) = tokio::task::spawn_blocking(move || -> Result<Option<Value>> {
        let conn = open_encrypted_connection(&get_db_path(), "GeoIP")?;
        let row = conn
            .query_row(
                "SELECT ip_address, country, country_code, region, city, isp, org, asn, latitude, longitude, updated_at FROM geoip_cache WHERE ip_address = ?1",
                params![key],
                |r| {
                    Ok(json!({
                        "ip_address": r.get::<_, String>(0)?,
                        "country": r.get::<_, Option<String>>(1)?,
                        "country_code": r.get::<_, Option<String>>(2)?,
                        "region": r.get::<_, Option<String>>(3)?,
                        "city": r.get::<_, Option<String>>(4)?,
                        "isp": r.get::<_, Option<String>>(5)?,
                        "org": r.get::<_, Option<String>>(6)?,
                        "asn": r.get::<_, Option<String>>(7)?,
                        "latitude": r.get::<_, Option<f64>>(8)?,
                        "longitude": r.get::<_, Option<f64>>(9)?,
                        "updated_at": r.get::<_, Option<String>>(10)?,
                        "is_private": false,
                        "cached": true
                    }))
                },
            )
            .optional()?;
        Ok(row)
    }).await? {
        return Ok(cached);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("Open-NGFW/0.1")
        .build()?;

    let url = format!("https://ipwho.is/{}", trimmed);
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("GeoIP service returned HTTP {}", resp.status()));
    }
    let body: Value = resp.json().await?;
    if body.get("success").and_then(|b| b.as_bool()) == Some(false) {
        let msg = body.get("message").and_then(|m| m.as_str()).unwrap_or("Lookup failed");
        return Err(anyhow!("GeoIP error: {}", msg));
    }

    let country = body.get("country").and_then(|v| v.as_str()).unwrap_or("Unknown").to_string();
    let country_code = body.get("country_code").and_then(|v| v.as_str()).unwrap_or("??").to_string();
    let region = body.get("region").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let city = body.get("city").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let conn_obj = body.get("connection");
    let isp = conn_obj.and_then(|c| c.get("isp")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let org = conn_obj.and_then(|c| c.get("org")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let asn = conn_obj
        .and_then(|c| c.get("asn"))
        .map(|v| match v {
            Value::Number(n) => format!("AS{}", n),
            Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let lat = body.get("latitude").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let lon = body.get("longitude").and_then(|v| v.as_f64()).unwrap_or(0.0);

    let out = json!({
        "ip_address": trimmed,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "isp": isp,
        "org": org,
        "asn": asn,
        "latitude": lat,
        "longitude": lon,
        "is_private": false,
        "cached": false
    });

    let ip_db = trimmed.to_string();
    let out_c = out.clone();
    let _ = tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = open_encrypted_connection(&get_db_path(), "GeoIP")?;
        conn.execute(
            "INSERT OR REPLACE INTO geoip_cache (ip_address, country, country_code, region, city, isp, org, asn, latitude, longitude, is_private, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, CURRENT_TIMESTAMP)",
            params![
                ip_db,
                out_c["country"].as_str(),
                out_c["country_code"].as_str(),
                out_c["region"].as_str(),
                out_c["city"].as_str(),
                out_c["isp"].as_str(),
                out_c["org"].as_str(),
                out_c["asn"].as_str(),
                out_c["latitude"].as_f64(),
                out_c["longitude"].as_f64()
            ],
        )?;
        Ok(())
    }).await;

    Ok(out)
}

pub async fn enrich_conntrack_geoip() -> Result<Value> {
    let states = tokio::task::spawn_blocking(|| telemetry::get_conntrack_states(None, None, 300)).await?;
    let existing = tokio::task::spawn_blocking(get_cached_geoip_map).await?;

    let mut pending = Vec::new();
    let mut seen = HashSet::new();
    for entry in states.entries {
        for candidate in [entry.src_ip, entry.dst_ip] {
            if let Ok(ip) = IpAddr::from_str(&candidate) {
                if is_public_ip(&ip) && !existing.contains_key(&candidate) && seen.insert(candidate.clone()) {
                    pending.push(candidate);
                }
            }
        }
    }
    pending.truncate(20);

    let mut resolved = 0usize;
    for ip in &pending {
        if lookup_geoip(ip).await.is_ok() {
            resolved += 1;
        }
    }

    let summary = tokio::task::spawn_blocking(get_geoip_summary).await??;
    Ok(json!({
        "newly_resolved": resolved,
        "summary": summary
    }))
}

pub fn get_geoip_summary() -> Result<Value> {
    let conn = open_encrypted_connection(&get_db_path(), "GeoIP")?;
    let mut stmt = conn.prepare(
        "SELECT COALESCE(country, 'Unknown'), COALESCE(country_code, '??'), COUNT(*) as cnt FROM geoip_cache WHERE is_private = 0 GROUP BY country, country_code ORDER BY cnt DESC LIMIT 20",
    )?;
    let countries: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "country": r.get::<_, String>(0)?,
                "country_code": r.get::<_, String>(1)?,
                "count": r.get::<_, i64>(2)?
            }))
        })?
        .filter_map(Result::ok)
        .collect();

    let mut r_stmt = conn.prepare(
        "SELECT ip_address, COALESCE(country, ''), COALESCE(country_code, ''), COALESCE(city, ''), COALESCE(isp, ''), COALESCE(asn, ''), updated_at FROM geoip_cache ORDER BY updated_at DESC LIMIT 30",
    )?;
    let recent: Vec<Value> = r_stmt
        .query_map([], |r| {
            Ok(json!({
                "ip_address": r.get::<_, String>(0)?,
                "country": r.get::<_, String>(1)?,
                "country_code": r.get::<_, String>(2)?,
                "city": r.get::<_, String>(3)?,
                "isp": r.get::<_, String>(4)?,
                "asn": r.get::<_, String>(5)?,
                "updated_at": r.get::<_, Option<String>>(6)?
            }))
        })?
        .filter_map(Result::ok)
        .collect();

    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM geoip_cache", [], |r| r.get(0))
        .unwrap_or(0);

    Ok(json!({
        "total_cached": total,
        "countries": countries,
        "recent": recent
    }))
}

// ----------------------------------------------------------------------------
// 6. Discovery Modules Manager (Enable -> Auto-Sync)
// ----------------------------------------------------------------------------

fn default_modules() -> Vec<DiscoveryModule> {
    vec![
        DiscoveryModule {
            id: "lldp".to_string(),
            name: "LLDP / CDP Neighbor Discovery".to_string(),
            description: "Discovers upstream switches, routers, management IPs and VLAN trunks via IEEE 802.1AB LLDP/CDP frames.".to_string(),
            enabled: true,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({ "cdp": true }),
        },
        DiscoveryModule {
            id: "subnet_discovery".to_string(),
            name: "Subnet & VLAN Auto-Discovery".to_string(),
            description: "Scans local RFC1918 subnets (ARP/NDP + TCP probe) and groups endpoints by 802.1Q VLAN.".to_string(),
            enabled: false,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({ "interval_minutes": 15 }),
        },
        DiscoveryModule {
            id: "mac_lookup".to_string(),
            name: "IEEE MAC OUI Vendor Lookup".to_string(),
            description: "Resolves hardware manufacturers and device roles against the full IEEE OUI registry (35k+ OUIs) and tracks MAC changes.".to_string(),
            enabled: true,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({}),
        },
        DiscoveryModule {
            id: "dns_enrichment".to_string(),
            name: "Reverse DNS (PTR) Enrichment".to_string(),
            description: "Resolves PTR hostnames for discovered hosts via internal/configured DNS resolvers.".to_string(),
            enabled: true,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({}),
        },
        DiscoveryModule {
            id: "port_scan".to_string(),
            name: "Active TCP Port & Service Fingerprint".to_string(),
            description: "Probes private hosts for open service ports (SSH, HTTP/S, BGP, SNMP, SMB, RDP, SQL) and grabs service banners.".to_string(),
            enabled: false,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({ "ports": DEFAULT_SCAN_PORTS }),
        },
        DiscoveryModule {
            id: "snmp".to_string(),
            name: "SNMPv2c Infrastructure Discovery".to_string(),
            description: "Queries switches, routers and firewalls via SNMPv2c (sysName, sysDescr, sysLocation, dot1q VLANs, LLDP MIB).".to_string(),
            enabled: false,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({ "community": "public" }),
        },
        DiscoveryModule {
            id: "geoip".to_string(),
            name: "GeoIP & ASN Intelligence".to_string(),
            description: "Enriches external IPs from live conntrack states with country, city, ISP and ASN metadata cached in SQLCipher.".to_string(),
            enabled: false,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({ "provider": "ipwho.is" }),
        },
        DiscoveryModule {
            id: "netdisco".to_string(),
            name: "Netdisco Server API (/16)".to_string(),
            description: "Integrates live Netdisco v2 REST API: VLAN inventory, switches, /16 IP inventory, VLAN MAC-to-port FDB & LLDP neighbors.".to_string(),
            enabled: false,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({}),
        },
        DiscoveryModule {
            id: "auto_topology".to_string(),
            name: "Auto-Topology & Gateway Graph".to_string(),
            description: "Continuously correlates gateways, VLAN interfaces, LLDP switches and discovered hosts into a live L2/L3 topology.".to_string(),
            enabled: true,
            auto_sync_on_enable: true,
            status: "ready".to_string(),
            last_synced: None,
            last_summary: None,
            last_error: None,
            config: json!({}),
        },
    ]
}

fn load_modules_raw() -> Vec<DiscoveryModule> {
    let p = StdPath::new(MODULES_PATH);
    let mut modules = if p.exists() {
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DiscoveryModule>>(&s).ok())
            .unwrap_or_else(default_modules)
    } else {
        default_modules()
    };

    // Ensure any newly introduced default modules exist
    for def in default_modules() {
        if !modules.iter().any(|m| m.id == def.id) {
            modules.push(def);
        }
    }
    modules
}

fn save_modules_raw(modules: &[DiscoveryModule]) -> Result<()> {
    if let Some(parent) = StdPath::new(MODULES_PATH).parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = format!("{}.tmp.{}", MODULES_PATH, Uuid::new_v4());
    fs::write(&tmp, serde_json::to_string_pretty(modules)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, MODULES_PATH)?;
    Ok(())
}

fn mask_module(mut m: DiscoveryModule) -> DiscoveryModule {
    if m.id == "snmp" {
        if let Some(obj) = m.config.as_object_mut() {
            if let Some(c) = obj.get("community").and_then(|v| v.as_str()) {
                if !c.is_empty() && c != "public" {
                    obj.insert("community".to_string(), json!("********"));
                }
            }
        }
    }
    m
}

pub async fn list_modules() -> Vec<DiscoveryModule> {
    let _g = modules_lock().lock().await;
    let mods = load_modules_raw();
    if !StdPath::new(MODULES_PATH).exists() {
        let _ = save_modules_raw(&mods);
    }
    mods.into_iter().map(mask_module).collect()
}

pub async fn sync_module(id: &str) -> Result<Value> {
    let mod_cfg = {
        let _g = modules_lock().lock().await;
        let mods = load_modules_raw();
        mods.into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| anyhow!("Discovery module '{}' not found", id))?
    };

    let sync_res: Result<(String, Value)> = match id {
        "lldp" => {
            let lldp = tokio::task::spawn_blocking(discovery::get_lldp_neighbors).await?;
            let summary = if lldp.daemon_running {
                format!("LLDP daemon active · {} neighbor(s)", lldp.neighbor_count)
            } else {
                lldp.message.clone().unwrap_or_else(|| "lldpd inactive".to_string())
            };
            Ok((summary, json!(lldp)))
        }
        "subnet_discovery" => {
            let res = discovery::run_subnet_discovery(discovery::DiscoveryScanRequest::default()).await?;
            let primary_cidr = res["scanned_cidr"].as_str().unwrap_or("-").to_string();
            let extra_cidrs = tokio::task::spawn_blocking(discovery::list_configured_vlan_cidrs)
                .await
                .unwrap_or_default();
            let mut scanned_list = vec![primary_cidr.clone()];
            for ec in extra_cidrs {
                if ec != primary_cidr {
                    if discovery::run_subnet_discovery(discovery::DiscoveryScanRequest {
                        cidr: Some(ec.clone()),
                        interface_name: None,
                    })
                    .await
                    .is_ok()
                    {
                        scanned_list.push(ec);
                    }
                }
            }
            let fresh = tokio::task::spawn_blocking(discovery::collect_hosts_by_vlan).await.ok().and_then(Result::ok);
            let total = fresh.as_ref().map(|r| r.total_hosts).unwrap_or_else(|| res["response"]["total_hosts"].as_u64().unwrap_or(0) as usize);
            let online = fresh.as_ref().map(|r| r.online_hosts).unwrap_or_else(|| res["response"]["online_hosts"].as_u64().unwrap_or(0) as usize);
            Ok((
                format!("Scanned {} ({} VLAN/subnet(s)) · {}/{} hosts online", scanned_list.join(", "), scanned_list.len(), online, total),
                json!({ "scanned_cidrs": scanned_list, "primary": res }),
            ))
        }
        "mac_lookup" => {
            let res = tokio::task::spawn_blocking(enrich_all_hosts_oui).await??;
            let entries = res["database_entries"].as_u64().unwrap_or(0);
            let upd = res["hosts_updated"].as_u64().unwrap_or(0);
            Ok((format!("{} IEEE OUIs loaded · {} host(s) enriched", entries, upd), res))
        }
        "dns_enrichment" => {
            let res = enrich_hosts_dns().await?;
            let resolved = res["hostnames_resolved"].as_u64().unwrap_or(0);
            let probed = res["hosts_probed"].as_u64().unwrap_or(0);
            Ok((format!("Resolved {}/{} PTR hostnames", resolved, probed), res))
        }
        "port_scan" => {
            let ports: Option<Vec<u16>> = mod_cfg
                .config
                .get("ports")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            let res = enrich_hosts_ports(ports).await?;
            let hs = res["hosts_scanned"].as_u64().unwrap_or(0);
            let op = res["total_open_ports_found"].as_u64().unwrap_or(0);
            Ok((format!("Scanned {} private host(s) · {} open port(s)", hs, op), res))
        }
        "snmp" => {
            let mut sw_polled = 0usize;
            let mut sw_macs = 0usize;
            if let Ok(switches) = tokio::task::spawn_blocking(list_snmp_switches).await.unwrap_or(Ok(Vec::new())) {
                for sw in switches {
                    // Devices imported from the Netdisco inventory are already synced over Netdisco REST API
                    if sw.enabled && !sw.is_netdisco {
                        if let Ok(r) = poll_snmp_switch(sw.id).await {
                            sw_polled += 1;
                            sw_macs += r.get("mac_entries").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                        }
                    }
                }
            }
            let comm = mod_cfg
                .config
                .get("community")
                .and_then(|v| v.as_str())
                .unwrap_or("public");
            let res = enrich_hosts_snmp(comm).await?;
            let pr = res["hosts_probed"].as_u64().unwrap_or(0);
            let ok_cnt = res["snmp_responsive"].as_u64().unwrap_or(0);
            Ok((
                format!(
                    "Switches: {} polled ({} MACs) · Hosts: {}/{} SNMP",
                    sw_polled, sw_macs, ok_cnt, pr
                ),
                json!({ "switches_polled": sw_polled, "switch_macs": sw_macs, "host_probe": res }),
            ))
        }
        "geoip" => {
            let res = enrich_conntrack_geoip().await?;
            let newly = res["newly_resolved"].as_u64().unwrap_or(0);
            let cached = res["summary"]["total_cached"].as_u64().unwrap_or(0);
            Ok((format!("+{} new public IP(s) · {} cached in GeoIP DB", newly, cached), res))
        }
        "netdisco" => {
            let cfg = crate::ngfw::get_netdisco_config_raw();
            let res = sync_netdisco_full(&cfg.default_subnet, cfg.sync_vlan_nodes, cfg.sync_lldp_ports).await?;
            let dev = res["devices_synced"].as_u64().unwrap_or(0);
            let hosts = res["hosts_synced"].as_u64().unwrap_or(0);
            let vlans = res["vlans_synced"].as_u64().unwrap_or(0);
            let macs = res["mac_entries_synced"].as_u64().unwrap_or(0);
            let links = res["topology_links_synced"].as_u64().unwrap_or(0);
            Ok((
                format!(
                    "{} · {} switches · {} hosts · {} VLANs · {} MACs · {} LLDP",
                    cfg.default_subnet, dev, hosts, vlans, macs, links
                ),
                res,
            ))
        }
        "auto_topology" => {
            let topo = tokio::task::spawn_blocking(discovery::build_real_topology).await?;
            let nodes = topo["rich_nodes"].as_array().map(|a| a.len()).unwrap_or(0);
            let links = topo["rich_links"].as_array().map(|a| a.len()).unwrap_or(0);
            Ok((format!("Topology built: {} node(s), {} link(s)", nodes, links), topo))
        }
        _ => Err(anyhow!("Unknown module '{}'", id)),
    };

    let now = chrono::Utc::now().to_rfc3339();
    let updated_mod = {
        let _g = modules_lock().lock().await;
        let mut mods = load_modules_raw();
        let m = mods
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| anyhow!("Module '{}' not found", id))?;

        match &sync_res {
            Ok((summary, _)) => {
                m.status = "synced".to_string();
                m.last_synced = Some(now);
                m.last_summary = Some(summary.clone());
                m.last_error = None;
            }
            Err(e) => {
                m.status = "error".to_string();
                m.last_error = Some(e.to_string());
            }
        }
        let cloned = mask_module(m.clone());
        let _ = save_modules_raw(&mods);
        cloned
    };

    match sync_res {
        Ok((summary, detail)) => Ok(json!({
            "module": updated_mod,
            "summary": summary,
            "result": detail
        })),
        Err(e) => Err(e),
    }
}

pub async fn update_or_toggle_module(id: &str, req: UpdateModuleRequest) -> Result<Value> {
    let should_sync: bool;
    let updated_mod = {
        let _g = modules_lock().lock().await;
        let mut mods = load_modules_raw();
        let m = mods
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| anyhow!("Discovery module '{}' not found", id))?;

        let prev_enabled = m.enabled;
        if let Some(en) = req.enabled {
            m.enabled = en;
        }
        if let Some(new_cfg) = req.config {
            if id == "snmp" {
                if let Some(comm) = new_cfg.get("community").and_then(|v| v.as_str()) {
                    if comm == "********" {
                        // preserve existing community
                    } else {
                        validate_snmp_community(comm)?;
                        m.config["community"] = json!(comm.trim());
                    }
                }
            } else if id == "port_scan" {
                if let Some(arr) = new_cfg.get("ports").and_then(|v| v.as_array()) {
                    let valid_ports: Vec<u16> = arr
                        .iter()
                        .filter_map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok()))
                        .filter(|p| is_valid_port(*p))
                        .take(32)
                        .collect();
                    if valid_ports.is_empty() {
                        return Err(anyhow!("At least 1 valid TCP port (1..65535) required"));
                    }
                    m.config["ports"] = json!(valid_ports);
                }
            } else if let (Some(dst), Some(src)) = (m.config.as_object_mut(), new_cfg.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }

        should_sync = req.trigger_sync.unwrap_or(false)
            || (m.enabled && m.auto_sync_on_enable && (!prev_enabled || req.enabled == Some(true)));
        if !m.enabled {
            m.status = "disabled".to_string();
        }
        let cloned = mask_module(m.clone());
        save_modules_raw(&mods)?;
        cloned
    };

    if should_sync && updated_mod.enabled {
        return sync_module(id).await;
    }

    Ok(json!({
        "module": updated_mod,
        "synced": false
    }))
}

pub async fn run_startup_sync() {
    let mods = list_modules().await;
    // Sync ALL enabled modules cleanly on startup so no enabled module stays "Not synced yet"
    for id in [
        "lldp",
        "mac_lookup",
        "subnet_discovery",
        "dns_enrichment",
        "geoip",
        "port_scan",
        "snmp",
        "netdisco",
        "auto_topology",
    ] {
        if mods.iter().any(|m| m.id == id && m.enabled) {
            if let Err(e) = sync_module(id).await {
                tracing::debug!("Startup sync skipped/failed for {}: {}", id, e);
            }
        }
    }
}

pub async fn start_background_sync_scheduler() {
    tokio::time::sleep(Duration::from_secs(2)).await;
    run_startup_sync().await;

    let mut tick_count: u64 = 0;
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    loop {
        ticker.tick().await;
        tick_count = tick_count.wrapping_add(1);
        let mods = list_modules().await;

        // Every 1 min: LLDP, GeoIP & Auto-Topology
        for id in ["lldp", "geoip", "auto_topology"] {
            if mods.iter().any(|m| m.id == id && m.enabled) {
                let _ = sync_module(id).await;
            }
        }
        // Every 5 min: Subnet Discovery, IEEE MAC Lookup & PTR DNS
        if tick_count % 5 == 0 {
            for id in ["subnet_discovery", "mac_lookup", "dns_enrichment"] {
                if mods.iter().any(|m| m.id == id && m.enabled) {
                    let _ = sync_module(id).await;
                }
            }
        }
        // Every 10 min: Port Scan & SNMP Switch/Host Discovery
        if tick_count % 10 == 0 {
            for id in ["port_scan", "snmp"] {
                if mods.iter().any(|m| m.id == id && m.enabled) {
                    let _ = sync_module(id).await;
                }
            }
        }
        // Every 15 min: Netdisco Server API (/16 full inventory + FDB + LLDP)
        if tick_count % 15 == 0 {
            if mods.iter().any(|m| m.id == "netdisco" && m.enabled) {
                let _ = sync_module("netdisco").await;
            }
        }
        // Every 60 min: Auto-refresh enabled Threat Feeds
        if tick_count % 60 == 0 {
            crate::ngfw::sync_all_enabled_threat_feeds().await;
        }
    }
}

// ----------------------------------------------------------------------------
// 7. Netdisco-Class L2/L3 Discovery Engine (Discover, Neighbors, Macsuck, Arpnip)
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnmpSwitchDto {
    pub id: i64,
    pub name: String,
    pub ip_address: String,
    pub community: String,
    #[serde(default)]
    pub is_netdisco: bool,
    pub version: String,
    pub enabled: bool,
    pub last_polled: Option<String>,
    pub last_status: Option<String>,
    pub vlan_count: i64,
    pub mac_count: i64,
    pub sys_descr: Option<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub location: Option<String>,
    pub lldp_count: i64,
    pub arp_count: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateSnmpSwitchRequest {
    pub name: String,
    pub ip_address: String,
    pub community: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetdiscoDiscoverRequest {
    pub seed_ip: String,
    pub communities: Option<String>,
    #[serde(default)]
    pub recursive: bool,
    pub max_depth: Option<usize>,
}

pub fn list_snmp_switches() -> Result<Vec<SnmpSwitchDto>> {
    let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
    let mut stmt = conn.prepare(
        "SELECT id, name, ip_address, community, version, enabled, last_polled, last_status,
                vlan_count, mac_count, sys_descr, vendor, model, location,
                COALESCE(lldp_count, 0), COALESCE(arp_count, 0)
         FROM snmp_switches ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        let raw_comm: String = r.get(3)?;
        let is_netdisco = raw_comm.eq_ignore_ascii_case("netdisco-api");
        let masked = if raw_comm == "public" || raw_comm.is_empty() {
            raw_comm
        } else {
            "********".to_string()
        };
        Ok(SnmpSwitchDto {
            id: r.get(0)?,
            name: r.get(1)?,
            ip_address: r.get(2)?,
            community: masked,
            is_netdisco,
            version: r.get(4)?,
            enabled: r.get::<_, i64>(5)? != 0,
            last_polled: r.get(6).ok(),
            last_status: r.get(7).ok(),
            vlan_count: r.get(8)?,
            mac_count: r.get(9)?,
            sys_descr: r.get(10).ok(),
            vendor: r.get(11).ok(),
            model: r.get(12).ok(),
            location: r.get(13).ok(),
            lldp_count: r.get(14).unwrap_or(0),
            arp_count: r.get(15).unwrap_or(0),
        })
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

pub fn create_snmp_switch(req: CreateSnmpSwitchRequest) -> Result<SnmpSwitchDto> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Switch name must be 1..64 characters"));
    }
    let ip = is_private_target_ip(&req.ip_address)?.to_string();
    let comm = validate_snmp_community(req.community.as_deref().unwrap_or("public"))?;
    let enabled = req.enabled.unwrap_or(true);

    let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
    conn.execute(
        "INSERT INTO snmp_switches (name, ip_address, community, version, enabled) VALUES (?1, ?2, ?3, '2c', ?4)",
        params![name, ip, comm, enabled as i64],
    )?;
    let id = conn.last_insert_rowid();
    let masked = if comm == "public" { comm } else { "********".to_string() };
    Ok(SnmpSwitchDto {
        id,
        name: name.to_string(),
        ip_address: ip,
        community: masked,
        is_netdisco: false,
        version: "2c".to_string(),
        enabled,
        last_polled: None,
        last_status: Some("Pending first poll".to_string()),
        vlan_count: 0,
        mac_count: 0,
        sys_descr: None,
        vendor: None,
        model: None,
        location: None,
        lldp_count: 0,
        arp_count: 0,
    })
}

pub fn delete_snmp_switch(id: i64) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
    let _ = conn.execute("DELETE FROM switch_mac_table WHERE switch_id = ?1", params![id]);
    let affected = conn.execute("DELETE FROM snmp_switches WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

fn run_snmpwalk_oid(ip: &str, comm: &str, oid: &str) -> Vec<(String, String)> {
    let Ok(out) = Command::new("snmpwalk")
        .args(["-v2c", "-c", comm, "-t", "1", "-r", "1", "-On", ip, oid])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((lhs, rhs)) = line.split_once('=') {
            let val = rhs
                .split_once(':')
                .map(|(_, v)| v.trim().trim_matches('"').to_string())
                .unwrap_or_else(|| rhs.trim().trim_matches('"').to_string());
            if !val.contains("No Such Object") && !val.contains("No Such Instance") && !val.contains("No more variables") {
                pairs.push((lhs.trim().to_string(), val));
            }
        }
    }
    pairs
}

fn normalize_device_classification(sys_descr: &str, sys_oid: &str) -> (&'static str, String, &'static str) {
    let low = sys_descr.to_ascii_lowercase();
    if low.contains("jetdirect") || low.contains("hp ethernet multi-environment") {
        return ("HPE", "JetDirect Print Server".to_string(), "Printer");
    }
    if low.contains("3com") || low.contains("baseline") || sys_oid.contains(".43.") {
        let model = sys_descr.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
        return ("3Com", model, "Managed Switch");
    }
    if low.contains("instant on") || low.contains("jl68") || low.contains("aruba") {
        let model = sys_descr.split(',').next().unwrap_or("Aruba Instant On").trim().to_string();
        return ("HPE / Aruba", model, "Managed Switch");
    }
    if low.contains("1920") || low.contains("v1910") || low.contains("procurve") || low.contains("h3c") || low.contains("comware") {
        let model = sys_descr.lines().next().unwrap_or("HPE Switch").trim().chars().take(48).collect();
        return ("HPE", model, "Managed Switch");
    }
    if low.contains("zyxel") || low.contains("gs2220") || sys_oid.contains(".890.") {
        let model = if low.contains("gs2220") { "GS2220".to_string() } else { "ZyXEL Switch".to_string() };
        return ("ZyXEL", model, "Managed Switch");
    }
    if low.contains("mikrotik") || low.contains("routeros") {
        let role = if low.contains("rbcap") || low.contains("groove") || low.contains("cap") {
            "Access Point"
        } else {
            "Router / Gateway"
        };
        let model = sys_descr.replace("RouterOS", "").trim().chars().take(48).collect();
        return ("MikroTik", model, role);
    }
    if low.contains("tp-link") || low.contains("eap") {
        return ("TP-Link", sys_descr.chars().take(48).collect(), "Access Point");
    }
    if low.contains("ubiquiti") || low.contains("litebeam") || low.contains("airos") || low.contains("unifi") {
        return ("Ubiquiti", sys_descr.chars().take(48).collect(), "Access Point");
    }
    if low.contains("qnap") {
        return ("QNAP", sys_descr.chars().take(48).collect(), "Storage");
    }
    if low.contains("apc") || low.contains("ups") {
        return ("APC", sys_descr.chars().take(48).collect(), "UPS / Nobreak");
    }
    if low.contains("linux") {
        return ("Linux (Net-SNMP)", "Linux Host".to_string(), "Server");
    }
    ("Unknown", sys_descr.chars().take(48).collect(), "Network Device")
}

fn parse_snmp_hex_mac(raw: &str) -> Option<String> {
    let cleaned: Vec<String> = raw
        .trim()
        .split(|c: char| c == ' ' || c == ':' || c == '-')
        .filter(|s| s.len() == 2 && s.chars().all(|h| h.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_uppercase())
        .collect();
    if cleaned.len() == 6 {
        return Some(cleaned.join(":"));
    }
    let hex_only: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex_only.len() == 12 {
        return Some(
            (0..6)
                .map(|i| hex_only[i * 2..i * 2 + 2].to_ascii_uppercase())
                .collect::<Vec<_>>()
                .join(":"),
        );
    }
    None
}

fn parse_snmp_hex_ipv4(raw: &str) -> Option<String> {
    let parts: Vec<u8> = raw
        .trim()
        .split(|c: char| c == ' ' || c == ':' || c == '.')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    if parts.len() == 4 {
        let ip = Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]);
        if !ip.is_unspecified() && !ip.is_loopback() {
            return Some(ip.to_string());
        }
    }
    if let Ok(ip) = Ipv4Addr::from_str(raw.trim()) {
        if !ip.is_unspecified() && !ip.is_loopback() {
            return Some(ip.to_string());
        }
    }
    None
}

fn probe_best_snmp_community(ip: &str, candidates: &[String]) -> Option<(String, String, String, String, String)> {
    for c in candidates {
        if let Ok(comm) = validate_snmp_community(c) {
            let sys_name = Command::new("snmpget")
                .args(["-v2c", "-c", &comm, "-t", "1", "-r", "0", "-Oqv", ip, ".1.3.6.1.2.1.1.5.0"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| clean_snmp_val(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or_default();
            let sys_descr = Command::new("snmpget")
                .args(["-v2c", "-c", &comm, "-t", "1", "-r", "0", "-Oqv", ip, ".1.3.6.1.2.1.1.1.0"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| clean_snmp_val(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or_default();
            if !sys_name.is_empty() || !sys_descr.is_empty() {
                let sys_oid = Command::new("snmpget")
                    .args(["-v2c", "-c", &comm, "-t", "1", "-r", "0", "-Oqn", ip, ".1.3.6.1.2.1.1.2.0"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| clean_snmp_val(&String::from_utf8_lossy(&o.stdout)))
                    .unwrap_or_default();
                let sys_loc = Command::new("snmpget")
                    .args(["-v2c", "-c", &comm, "-t", "1", "-r", "0", "-Oqv", ip, ".1.3.6.1.2.1.1.6.0"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| clean_snmp_val(&String::from_utf8_lossy(&o.stdout)))
                    .unwrap_or_default();
                return Some((comm, sys_name, sys_descr, sys_oid, sys_loc));
            }
        }
    }
    None
}

async fn poll_switch_record(id: i64, name: String, ip: String, comm_list: Vec<String>) -> Result<Value> {
    let ip_c = ip.clone();
    let name_c = name.clone();
    let res = tokio::task::spawn_blocking(move || {
        let Some((comm, sys_name, sys_descr, sys_oid, sys_loc)) = probe_best_snmp_community(&ip_c, &comm_list) else {
            return (
                None::<(String, String, String, String, String, String)>,
                HashMap::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
        };
        let (vendor, model, _role) = normalize_device_classification(&sys_descr, &sys_oid);
        let eff_name = if !sys_name.is_empty() { sys_name.clone() } else { name_c.clone() };

        // IF-MIB names (prefer ifName; normalize >64 chars for HP JetDirect / HP "30 Gigabit - Level")
        let if_names_raw = run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.31.1.1.1.1");
        let if_descr_raw = if if_names_raw.is_empty() {
            run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.2.2.1.2")
        } else {
            Vec::new()
        };
        let mut ifname_map: HashMap<String, String> = HashMap::new();
        for (oid, val) in if_names_raw.into_iter().chain(if_descr_raw.into_iter()) {
            if let Some(idx) = oid.rsplit('.').next() {
                let norm = val.chars().take(64).collect::<String>();
                ifname_map.entry(idx.to_string()).or_insert(norm);
            }
        }

        let bp_entries = run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.17.1.4.1.2");
        let mut bport_map: HashMap<String, String> = HashMap::new();
        for (oid, ifidx) in bp_entries {
            if let Some(bp) = oid.rsplit('.').next() {
                let port_label = ifname_map
                    .get(ifidx.trim())
                    .cloned()
                    .unwrap_or_else(|| format!("Port-{}", bp));
                bport_map.insert(bp.to_string(), port_label);
            }
        }

        // 4-tier VLAN Discovery: Q-BRIDGE -> 3Com Proprietary MIB -> PVID fallback
        let mut vlan_map: HashMap<i32, String> = HashMap::new();
        for (oid, vname) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.17.7.1.4.3.1.1") {
            if let Some(vid) = oid.rsplit('.').next().and_then(|s| s.parse::<i32>().ok()) {
                if (1..=4094).contains(&vid) {
                    vlan_map.insert(vid, vname);
                }
            }
        }
        // 3Com Baseline proprietary VLAN name table fallback
        for (oid, vname) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.4.1.43.45.1.2.23.1.2.1.1.1.2") {
            if let Some(vid) = oid.rsplit('.').next().and_then(|s| s.parse::<i32>().ok()) {
                if (1..=4094).contains(&vid) {
                    vlan_map.entry(vid).or_insert(vname);
                }
            }
        }
        // Port PVID map (essential for 3Com 2952 / MikroTik bridge MIB fallback)
        let mut pvid_by_bp: HashMap<String, i32> = HashMap::new();
        for (oid, val) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.17.7.1.4.5.1.1") {
            if let (Some(bp), Ok(pvid)) = (oid.rsplit('.').next(), val.trim().parse::<i32>()) {
                if (1..=4094).contains(&pvid) {
                    pvid_by_bp.insert(bp.to_string(), pvid);
                    vlan_map.entry(pvid).or_insert_with(|| format!("VLAN {}", pvid));
                }
            }
        }

        // Neighbors (LLDP + CDP) -> network_topology_links & uplink detection
        let mut lldp_remotes: Vec<(String, String, String, String, String)> = Vec::new();
        let lldp_sysnames = run_snmpwalk_oid(&ip_c, &comm, ".1.0.8802.1.1.2.1.4.1.1.9");
        let lldp_ports = run_snmpwalk_oid(&ip_c, &comm, ".1.0.8802.1.1.2.1.4.1.1.7");
        let mut lldp_port_map: HashMap<String, String> = HashMap::new();
        for (oid, val) in lldp_ports {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 3 {
                let key = parts[parts.len() - 3..].join(".");
                lldp_port_map.insert(key, val);
            }
        }
        let mut lldp_mgmt_by_idx: HashMap<String, String> = HashMap::new();
        for (oid, _) in run_snmpwalk_oid(&ip_c, &comm, ".1.0.8802.1.1.2.1.4.2.1.4") {
            let parts: Vec<&str> = oid.split('.').collect();
            // ...lldpRemManAddrIfId.<timeMark>.<localPort>.<remIdx>.1.4.<a.b.c.d>
            if parts.len() >= 9 {
                let tail = &parts[parts.len() - 4..];
                if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                    tail[0].parse::<u8>(),
                    tail[1].parse::<u8>(),
                    tail[2].parse::<u8>(),
                    tail[3].parse::<u8>(),
                ) {
                    let rem_key = format!("{}.{}.{}", parts[parts.len() - 9], parts[parts.len() - 8], parts[parts.len() - 7]);
                    lldp_mgmt_by_idx.insert(rem_key, format!("{}.{}.{}.{}", a, b, c, d));
                }
            }
        }
        let mut uplink_ports: HashSet<String> = HashSet::new();
        for (oid, rem_sys) in lldp_sysnames {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 3 {
                let key = parts[parts.len() - 3..].join(".");
                let local_bp = parts[parts.len() - 2];
                let local_port = bport_map
                    .get(local_bp)
                    .or_else(|| ifname_map.get(local_bp))
                    .cloned()
                    .unwrap_or_else(|| format!("Port-{}", local_bp));
                uplink_ports.insert(local_port.clone());
                let rem_port = lldp_port_map.get(&key).cloned().unwrap_or_else(|| "-".to_string());
                let rem_ip = lldp_mgmt_by_idx.get(&key).cloned().unwrap_or_default();
                lldp_remotes.push((local_port, rem_sys, rem_ip, rem_port, "LLDP".to_string()));
            }
        }
        // CDP fallback
        let cdp_devs = run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.4.1.9.9.23.1.2.1.1.6");
        let mut cdp_ports: HashMap<String, String> = HashMap::new();
        for (oid, val) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.4.1.9.9.23.1.2.1.1.7") {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 2 {
                cdp_ports.insert(parts[parts.len() - 2..].join("."), val);
            }
        }
        let mut cdp_ips: HashMap<String, String> = HashMap::new();
        for (oid, val) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.4.1.9.9.23.1.2.1.1.4") {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 2 {
                if let Some(ip4) = parse_snmp_hex_ipv4(&val) {
                    cdp_ips.insert(parts[parts.len() - 2..].join("."), ip4);
                }
            }
        }
        for (oid, rem_dev) in cdp_devs {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 2 {
                let key = parts[parts.len() - 2..].join(".");
                let local_if = parts[parts.len() - 2];
                let local_port = ifname_map.get(local_if).cloned().unwrap_or_else(|| format!("Port-{}", local_if));
                uplink_ports.insert(local_port.clone());
                let rem_port = cdp_ports.get(&key).cloned().unwrap_or_else(|| "-".to_string());
                let rem_ip = cdp_ips.get(&key).cloned().unwrap_or_default();
                lldp_remotes.push((local_port, rem_dev, rem_ip, rem_port, "CDP".to_string()));
            }
        }

        // Macsuck: Q-BRIDGE -> fallback BRIDGE-MIB + PVID
        let mut mac_rows: Vec<(String, i32, String, String, bool)> = Vec::new();
        let qbridge_fdb = run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.17.7.1.2.2.1.2");
        let mut port_mac_counts: HashMap<String, usize> = HashMap::new();
        let mut raw_macs: Vec<(String, i32, String, String)> = Vec::new();
        if !qbridge_fdb.is_empty() {
            for (oid, bp) in qbridge_fdb {
                let parts: Vec<&str> = oid.split('.').collect();
                if parts.len() >= 7 {
                    let tail = &parts[parts.len() - 7..];
                    if let (Ok(vid), Ok(m0), Ok(m1), Ok(m2), Ok(m3), Ok(m4), Ok(m5)) = (
                        tail[0].parse::<i32>(),
                        tail[1].parse::<u8>(),
                        tail[2].parse::<u8>(),
                        tail[3].parse::<u8>(),
                        tail[4].parse::<u8>(),
                        tail[5].parse::<u8>(),
                        tail[6].parse::<u8>(),
                    ) {
                        let mac = format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", m0, m1, m2, m3, m4, m5);
                        let vname = vlan_map.get(&vid).cloned().unwrap_or_else(|| format!("VLAN {}", vid));
                        let pname = bport_map.get(bp.trim()).cloned().unwrap_or_else(|| format!("Port-{}", bp.trim()));
                        *port_mac_counts.entry(pname.clone()).or_insert(0) += 1;
                        raw_macs.push((mac, vid, vname, pname));
                    }
                }
            }
        } else {
            for (oid, bp) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.17.4.3.1.2") {
                let parts: Vec<&str> = oid.split('.').collect();
                if parts.len() >= 6 {
                    let tail = &parts[parts.len() - 6..];
                    if let (Ok(m0), Ok(m1), Ok(m2), Ok(m3), Ok(m4), Ok(m5)) = (
                        tail[0].parse::<u8>(),
                        tail[1].parse::<u8>(),
                        tail[2].parse::<u8>(),
                        tail[3].parse::<u8>(),
                        tail[4].parse::<u8>(),
                        tail[5].parse::<u8>(),
                    ) {
                        let mac = format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", m0, m1, m2, m3, m4, m5);
                        let vid = *pvid_by_bp.get(bp.trim()).unwrap_or(&1);
                        let vname = vlan_map.get(&vid).cloned().unwrap_or_else(|| format!("VLAN {}", vid));
                        let pname = bport_map.get(bp.trim()).cloned().unwrap_or_else(|| format!("Port-{}", bp.trim()));
                        *port_mac_counts.entry(pname.clone()).or_insert(0) += 1;
                        raw_macs.push((mac, vid, vname, pname));
                    }
                }
            }
        }
        for (mac, vid, vname, pname) in raw_macs {
            let is_up = uplink_ports.contains(&pname) || port_mac_counts.get(&pname).copied().unwrap_or(0) > 12;
            mac_rows.push((mac, vid, vname, pname, is_up));
        }

        // Arpnip: IP-MIB::ipNetToMediaPhysAddress
        let mut arp_rows: Vec<(String, String, i32, String)> = Vec::new();
        for (oid, val) in run_snmpwalk_oid(&ip_c, &comm, ".1.3.6.1.2.1.4.22.1.2") {
            let parts: Vec<&str> = oid.split('.').collect();
            if parts.len() >= 5 {
                let tail = &parts[parts.len() - 4..];
                if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                    tail[0].parse::<u8>(),
                    tail[1].parse::<u8>(),
                    tail[2].parse::<u8>(),
                    tail[3].parse::<u8>(),
                ) {
                    let ip4 = Ipv4Addr::new(a, b, c, d);
                    if ip4.is_private() {
                        if let Some(mac) = parse_snmp_hex_mac(&val) {
                            let ifidx = parts[parts.len() - 5];
                            let ifname = ifname_map.get(ifidx).cloned().unwrap_or_default();
                            arp_rows.push((ip4.to_string(), mac, 0, ifname));
                        }
                    }
                }
            }
        }

        (
            Some((comm, eff_name, vendor.to_string(), model, sys_descr, sys_loc)),
            vlan_map,
            mac_rows,
            lldp_remotes,
            arp_rows,
        )
    })
    .await?;

    let (Some((_used_comm, eff_name, vendor, model, sys_descr, sys_loc)), vlan_map, mac_rows, lldp_remotes, arp_rows) = res else {
        let _ = tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
            let _ = conn.execute(
                "UPDATE snmp_switches SET last_polled = CURRENT_TIMESTAMP, last_status = 'No SNMP response (timeout/community)', defer_count = COALESCE(defer_count, 0) + 1 WHERE id = ?1",
                params![id],
            );
            Ok(())
        })
        .await;
        return Ok(json!({
            "switch_id": id,
            "name": name,
            "ip_address": ip,
            "status": "No SNMP response",
            "vlans_found": 0,
            "mac_entries": 0,
            "lldp_links": 0,
            "arp_entries": 0,
            "neighbor_ips": []
        }));
    };

    let v_cnt = vlan_map.len() as i64;
    let m_cnt = mac_rows.len() as i64;
    let l_cnt = lldp_remotes.len() as i64;
    let a_cnt = arp_rows.len() as i64;
    let neighbor_ips: Vec<String> = lldp_remotes
        .iter()
        .filter_map(|(_, _, rip, _, _)| {
            if !rip.is_empty() && is_private_target_ip(rip).is_ok() {
                Some(rip.clone())
            } else {
                None
            }
        })
        .collect();
    let status_msg = format!("OK ({} VLANs, {} MACs, {} LLDP/CDP, {} ARPs)", v_cnt, m_cnt, l_cnt, a_cnt);

    let ip_db = ip.clone();
    let name_db = eff_name.clone();
    let st_db = status_msg.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
        for (mac, vid, vname, pname, is_up) in mac_rows {
            let _ = conn.execute(
                "INSERT INTO switch_mac_table (switch_id, switch_name, switch_ip, mac_address, vlan_id, vlan_name, switch_port, is_uplink, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, CURRENT_TIMESTAMP)
                 ON CONFLICT(switch_id, mac_address, vlan_id) DO UPDATE SET
                    vlan_name = excluded.vlan_name,
                    switch_port = excluded.switch_port,
                    is_uplink = excluded.is_uplink,
                    updated_at = CURRENT_TIMESTAMP",
                params![id, name_db, ip_db, mac, vid, vname, pname, is_up as i64],
            );
        }
        // Register non-generic VLANs into vlan_configs without clobbering curated entries
        for (vid, vname) in vlan_map {
            let trimmed = vname.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("default") && !trimmed.starts_with("VLAN ") {
                let _ = conn.execute(
                    "INSERT INTO vlan_configs (vlan_id, name, description) VALUES (?1, ?2, 'Auto-discovered via SNMP Q-BRIDGE/3Com')
                     ON CONFLICT(vlan_id) DO NOTHING",
                    params![vid, trimmed],
                );
            }
        }
        for (lport, rem_name, rem_ip, rport, proto) in lldp_remotes {
            let _ = conn.execute(
                "INSERT INTO network_topology_links (local_device_ip, local_device_name, local_port, remote_device_name, remote_device_ip, remote_port, protocol, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CURRENT_TIMESTAMP)
                 ON CONFLICT(local_device_ip, local_port, remote_device_name, remote_port) DO UPDATE SET
                    local_device_name = excluded.local_device_name,
                    remote_device_ip = excluded.remote_device_ip,
                    protocol = excluded.protocol,
                    last_seen = CURRENT_TIMESTAMP",
                params![ip_db, name_db, lport, rem_name, rem_ip, rport, proto],
            );
        }
        for (aip, amac, avid, aif) in arp_rows {
            let _ = conn.execute(
                "INSERT INTO arpnip_cache (ip_address, mac_address, source_device, vlan_id, if_name, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, CURRENT_TIMESTAMP)
                 ON CONFLICT(ip_address) DO UPDATE SET
                    mac_address = excluded.mac_address,
                    source_device = excluded.source_device,
                    if_name = excluded.if_name,
                    last_seen = CURRENT_TIMESTAMP",
                params![aip, amac, name_db, avid, aif],
            );
        }
        let _ = conn.execute(
            "UPDATE snmp_switches SET
                name = CASE WHEN ?1 != '' THEN ?1 ELSE name END,
                last_polled = CURRENT_TIMESTAMP, last_status = ?2,
                vlan_count = ?3, mac_count = ?4, lldp_count = ?5, arp_count = ?6,
                vendor = ?7, model = ?8, sys_descr = ?9, location = ?10, defer_count = 0
             WHERE id = ?11",
            params![name_db, st_db, v_cnt, m_cnt, l_cnt, a_cnt, vendor, model, sys_descr, sys_loc, id],
        );
        Ok(())
    })
    .await??;

    Ok(json!({
        "switch_id": id,
        "name": eff_name,
        "ip_address": ip,
        "status": status_msg,
        "vlans_found": v_cnt,
        "mac_entries": m_cnt,
        "lldp_links": l_cnt,
        "arp_entries": a_cnt,
        "neighbor_ips": neighbor_ips
    }))
}

pub async fn poll_snmp_switch(id: i64) -> Result<Value> {
    let (name, ip, comm) = tokio::task::spawn_blocking(move || -> Result<(String, String, String)> {
        let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
        conn.query_row(
            "SELECT name, ip_address, community FROM snmp_switches WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| anyhow!("SNMP switch not found"))
    })
    .await??;

    let _ = is_private_target_ip(&ip)?;
    let comm_list = vec![comm, "public".to_string(), "nms".to_string()];
    poll_switch_record(id, name, ip, comm_list).await
}

pub async fn netdisco_discover_seed(req: NetdiscoDiscoverRequest) -> Result<Value> {
    let seed = is_private_target_ip(&req.seed_ip)?.to_string();
    let max_depth = req.max_depth.unwrap_or(2).clamp(1, 3);
    let comm_candidates: Vec<String> = req
        .communities
        .as_deref()
        .unwrap_or("public,nms")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if comm_candidates.is_empty() {
        return Err(anyhow!("At least one valid SNMP community must be specified"));
    }
    for c in &comm_candidates {
        validate_snmp_community(c)?;
    }

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut results: Vec<Value> = Vec::new();
    queue.push_back((seed.clone(), 0));

    while let Some((ip, depth)) = queue.pop_front() {
        if !visited.insert(ip.clone()) || results.len() >= 25 {
            continue;
        }
        // Ensure device exists in snmp_switches
        let ip_db = ip.clone();
        let default_comm = comm_candidates[0].clone();
        let (sw_id, sw_name) = tokio::task::spawn_blocking(move || -> Result<(i64, String)> {
            let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
            if let Some(found) = conn
                .query_row(
                    "SELECT id, name FROM snmp_switches WHERE ip_address = ?1",
                    params![ip_db],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
            {
                return Ok(found);
            }
            let sw_label = format!("SW-{}", ip_db);
            conn.execute(
                "INSERT INTO snmp_switches (name, ip_address, community, version, enabled) VALUES (?1, ?2, ?3, '2c', 1)",
                params![sw_label, ip_db, default_comm],
            )?;
            Ok((conn.last_insert_rowid(), sw_label))
        })
        .await??;

        let poll_res = poll_switch_record(sw_id, sw_name, ip.clone(), comm_candidates.clone()).await?;
        if req.recursive && depth < max_depth {
            if let Some(n_ips) = poll_res.get("neighbor_ips").and_then(|v| v.as_array()) {
                for nip in n_ips {
                    if let Some(s) = nip.as_str() {
                        if !visited.contains(s) {
                            queue.push_back((s.to_string(), depth + 1));
                        }
                    }
                }
            }
        }
        results.push(poll_res);
    }

    Ok(json!({
        "seed_ip": seed,
        "recursive": req.recursive,
        "max_depth": max_depth,
        "devices_polled": results.len(),
        "results": results
    }))
}

pub fn list_topology_links() -> Result<Vec<Value>> {
    let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
    let mut stmt = conn.prepare(
        "SELECT id, local_device_ip, COALESCE(local_device_name, local_device_ip), local_port,
                remote_device_name, COALESCE(remote_device_ip, ''), remote_port, protocol, COALESCE(last_seen, '')
         FROM network_topology_links ORDER BY last_seen DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "local_device_ip": r.get::<_, String>(1)?,
            "local_device_name": r.get::<_, String>(2)?,
            "local_port": r.get::<_, String>(3)?,
            "remote_device_name": r.get::<_, String>(4)?,
            "remote_device_ip": r.get::<_, String>(5)?,
            "remote_port": r.get::<_, String>(6)?,
            "protocol": r.get::<_, String>(7)?,
            "last_seen": r.get::<_, String>(8)?
        }))
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

pub fn list_arpnip_cache() -> Result<Vec<Value>> {
    let conn = open_encrypted_connection(&get_db_path(), "SNMP")?;
    let mut stmt = conn.prepare(
        "SELECT ip_address, mac_address, source_device, vlan_id, COALESCE(if_name, ''), COALESCE(last_seen, '')
         FROM arpnip_cache ORDER BY last_seen DESC LIMIT 500",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({
            "ip_address": r.get::<_, String>(0)?,
            "mac_address": r.get::<_, String>(1)?,
            "source_device": r.get::<_, String>(2)?,
            "vlan_id": r.get::<_, i32>(3)?,
            "if_name": r.get::<_, String>(4)?,
            "last_seen": r.get::<_, String>(5)?
        }))
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

// ----------------------------------------------------------------------------
// 8. Live Netdisco REST API v1/v2 Integration (/16 IP Inventory, FDB & LLDP)
// ----------------------------------------------------------------------------

async fn netdisco_login_token(
    client: &reqwest::Client,
    cfg: &crate::ngfw::NetdiscoConfigDto,
) -> Result<String> {
    let base = cfg.url.trim_end_matches('/');
    let login_url = format!("{}/login", base);
    let mut req = client.post(&login_url).header("Accept", "application/json");
    if !cfg.username.trim().is_empty() || !cfg.password.is_empty() {
        req = req.basic_auth(cfg.username.trim(), Some(&cfg.password));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("Netdisco login unreachable at {}: {}", login_url, e))?;
    if !resp.status().is_success() {
        return Err(anyhow!("Netdisco login failed with HTTP {}", resp.status()));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| anyhow!("Netdisco login JSON parse error: {}", e))?;
    let key = body
        .get("api_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Netdisco /login did not return api_key"))?;
    Ok(key.to_string())
}

pub async fn sync_netdisco_subnet(subnet_cidr: &str) -> Result<Value> {
    let cfg = crate::ngfw::get_netdisco_config_raw();
    sync_netdisco_full(subnet_cidr, cfg.sync_vlan_nodes, false).await
}

pub async fn sync_netdisco_full(
    subnet_cidr: &str,
    sync_vlan_nodes: bool,
    sync_lldp_ports: bool,
) -> Result<Value> {
    // Serialize concurrent Netdisco syncs (startup, scheduler, subnet discovery and manual API trigger)
    let _netdisco_guard = NETDISCO_SYNC_LOCK
        .get_or_init(|| AsyncMutex::new(()))
        .lock()
        .await;
    let cfg = crate::ngfw::get_netdisco_config_raw();
    if !cfg.enabled {
        return Err(anyhow!("Netdisco integration is disabled in settings"));
    }
    let target_subnet = if subnet_cidr.trim().is_empty() {
        cfg.default_subnet.clone()
    } else {
        subnet_cidr.trim().to_string()
    };
    discovery::is_valid_private_vlan_cidr(&target_subnet)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()?;
    let api_key = netdisco_login_token(&client, &cfg).await?;
    let base = cfg.url.trim_end_matches('/').to_string();

    // 1. VLAN Inventory
    let vlan_rows: Vec<Value> = client
        .get(format!("{}/api/v1/report/vlan/vlaninventory", base))
        .header("Accept", "application/json")
        .header("Authorization", &api_key)
        .send()
        .await?
        .json()
        .await
        .unwrap_or_default();

    let mut vlan_map: HashMap<i32, String> = HashMap::new();
    let mut ranked_vlans: Vec<(i32, i64)> = Vec::new();
    for v in &vlan_rows {
        let vid = v.get("vlan").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        if !(1..=4094).contains(&vid) {
            continue;
        }
        let desc = v
            .get("description")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("VLAN {}", vid));
        let pcount = v.get("pcount").and_then(|x| x.as_i64()).unwrap_or(0);
        vlan_map.insert(vid, desc);
        ranked_vlans.push((vid, pcount));
    }

    // 2. Device / Switch Inventory for subnet (e.g. 10.0.0.0/16)
    let device_rows: Vec<Value> = client
        .get(format!("{}/api/v1/search/device", base))
        .query(&[("ip", target_subnet.as_str())])
        .header("Accept", "application/json")
        .header("Authorization", &api_key)
        .send()
        .await?
        .json()
        .await
        .unwrap_or_default();

    // 3. Active IP Inventory for full /16 subnet
    let today = chrono::Utc::now().date_naive();
    let start_day = today - chrono::Duration::days(30);
    let daterange = format!("{} to {}", start_day.format("%Y-%m-%d"), today.format("%Y-%m-%d"));
    let ip_rows: Vec<Value> = client
        .get(format!("{}/api/v1/report/ip/ipinventory", base))
        .query(&[
            ("subnet", target_subnet.as_str()),
            ("limit", "4096"),
            ("never", "false"),
            ("daterange", daterange.as_str()),
        ])
        .header("Accept", "application/json")
        .header("Authorization", &api_key)
        .send()
        .await?
        .json()
        .await
        .unwrap_or_default();

    // Extract prioritized core switch IPs for LLDP/CDP polling before moving device_rows into blocking TX
    let mut core_ips: Vec<String> = Vec::new();
    if sync_lldp_ports {
        for pred_key in ["last_arpnip_stamp", "last_macsuck_stamp"] {
            for d in &device_rows {
                if core_ips.len() >= 12 {
                    break;
                }
                if d.get(pred_key).map_or(false, |v| !v.is_null()) {
                    if let Some(ip) = d.get("ip").and_then(|v| v.as_str()).map(str::trim) {
                        if is_valid_ip(ip) && !core_ips.iter().any(|x| x == ip) {
                            core_ips.push(ip.to_string());
                        }
                    }
                }
            }
        }
        if core_ips.is_empty() {
            for d in &device_rows {
                if core_ips.len() >= 8 {
                    break;
                }
                if let Some(ip) = d.get("ip").and_then(|v| v.as_str()).map(str::trim) {
                    if is_valid_ip(ip) && !core_ips.iter().any(|x| x == ip) {
                        core_ips.push(ip.to_string());
                    }
                }
            }
        }
    }

    // Persist switches & /16 hosts in a single SQLite transaction
    let target_subnet_c = target_subnet.clone();
    let vlan_map_c = vlan_map.clone();
    let (devices_synced, hosts_synced, switch_ip_to_info, configured_vids): (
        usize,
        usize,
        HashMap<String, (i64, String)>,
        Vec<i32>,
    ) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut conn = open_encrypted_connection(&get_db_path(), "Netdisco")?;

        let mut configured_vids = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT vlan_id FROM vlan_configs") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i32>(0)) {
                configured_vids.extend(rows.flatten());
            }
        }

        let mut ip_to_switch: HashMap<String, (i64, String)> = HashMap::new();
        let mut name_to_id: HashMap<String, i64> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id, name, ip_address FROM snmp_switches") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            }) {
                for (id, name, ip) in rows.flatten() {
                    name_to_id.insert(name.to_ascii_lowercase(), id);
                    ip_to_switch.insert(ip, (id, name));
                }
            }
        }

        let mut existing_hosts: HashMap<String, String> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT ip_address, interface_name FROM discovered_hosts") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (ip, iface) in rows.flatten() {
                    existing_hosts.entry(ip).or_insert(iface);
                }
            }
        }

        let mut switch_ips: HashSet<String> = HashSet::new();
        let mut dev_count = 0usize;
        let mut host_count = 0usize;

        let tx = conn.transaction()?;
        {
            let mut upd_sw = tx.prepare_cached(
                "UPDATE snmp_switches
                 SET name=?1, vendor=?2, model=?3, location=?4, sys_descr=?5,
                     last_polled=CURRENT_TIMESTAMP, last_status='netdisco-synced'
                 WHERE id=?6",
            )?;
            let mut ins_sw = tx.prepare_cached(
                "INSERT INTO snmp_switches
                    (name, ip_address, community, version, enabled, last_polled, last_status, sys_descr, vendor, model, location)
                 VALUES (?1, ?2, 'netdisco-api', '2c', 1, CURRENT_TIMESTAMP, 'netdisco-synced', ?3, ?4, ?5, ?6)",
            )?;

            for d in &device_rows {
                let ip = d.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                if !is_valid_ip(ip) {
                    continue;
                }
                switch_ips.insert(ip.to_string());
                let raw_name = d
                    .get("name")
                    .and_then(|v| v.as_str())
                    .or_else(|| d.get("dns").and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(ip);
                let base_name: String = raw_name.chars().take(96).collect();
                let vendor = d.get("vendor").and_then(|v| v.as_str()).unwrap_or("").trim();
                let model = d.get("model").and_then(|v| v.as_str()).unwrap_or("").trim();
                let location = d.get("location").and_then(|v| v.as_str()).unwrap_or("").trim();
                let os_ver = d.get("os_ver").and_then(|v| v.as_str()).unwrap_or("").trim();
                let sys_descr = format!("{} {} {}", vendor, model, os_ver).trim().to_string();

                if let Some((existing_id, existing_name)) = ip_to_switch.get(ip).cloned() {
                    let final_name = match name_to_id.get(&base_name.to_ascii_lowercase()) {
                        Some(&other_id) if other_id != existing_id => format!("{} ({})", base_name, ip),
                        _ => base_name.clone(),
                    };
                    if existing_name.to_ascii_lowercase() != final_name.to_ascii_lowercase() {
                        name_to_id.remove(&existing_name.to_ascii_lowercase());
                    }
                    name_to_id.insert(final_name.to_ascii_lowercase(), existing_id);
                    upd_sw.execute(params![final_name, vendor, model, location, sys_descr, existing_id])?;
                    ip_to_switch.insert(ip.to_string(), (existing_id, final_name));
                } else {
                    let final_name = if name_to_id.contains_key(&base_name.to_ascii_lowercase()) {
                        format!("{} ({})", base_name, ip)
                    } else {
                        base_name.clone()
                    };
                    ins_sw.execute(params![final_name, ip, sys_descr, vendor, model, location])?;
                    let new_id = tx.last_insert_rowid();
                    name_to_id.insert(final_name.to_ascii_lowercase(), new_id);
                    ip_to_switch.insert(ip.to_string(), (new_id, final_name));
                }
                dev_count += 1;
            }

            let mut ins_host = tx.prepare_cached(
                "INSERT INTO discovered_hosts
                    (ip_address, mac_address, vlan_id, vlan_name, interface_name, subnet, vendor, hostname, device_type, state, is_gateway, first_seen, last_seen)
                 VALUES (?1, ?2, 0, '', 'netdisco', ?3, ?4, ?5, ?6, 'NETDISCO', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                 ON CONFLICT(ip_address, interface_name) DO UPDATE SET
                    mac_address = CASE WHEN excluded.mac_address != '-' THEN excluded.mac_address ELSE discovered_hosts.mac_address END,
                    subnet = excluded.subnet,
                    vendor = CASE WHEN excluded.vendor != 'Unknown Vendor' THEN excluded.vendor ELSE discovered_hosts.vendor END,
                    hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE discovered_hosts.hostname END,
                    device_type = CASE WHEN discovered_hosts.device_type = 'Host' THEN excluded.device_type ELSE discovered_hosts.device_type END,
                    state = 'NETDISCO',
                    last_seen = CURRENT_TIMESTAMP",
            )?;
            let mut upd_existing_host = tx.prepare_cached(
                "UPDATE discovered_hosts SET
                    mac_address = CASE WHEN (mac_address IS NULL OR mac_address = '' OR mac_address = '-') AND ?1 != '-' THEN ?1 ELSE mac_address END,
                    vendor = CASE WHEN (vendor IS NULL OR vendor = '' OR vendor = 'Unknown Vendor') AND ?2 != 'Unknown Vendor' THEN ?2 ELSE vendor END,
                    hostname = CASE WHEN ?3 != '' THEN ?3 ELSE hostname END,
                    device_type = CASE WHEN (device_type IS NULL OR device_type = 'Host') AND ?4 != 'Host' THEN ?4 ELSE device_type END,
                    state = CASE WHEN interface_name = 'netdisco' THEN 'NETDISCO' ELSE state END,
                    last_seen = CURRENT_TIMESTAMP
                 WHERE ip_address = ?5 AND interface_name = ?6",
            )?;
            let mut ins_arp = tx.prepare_cached(
                "INSERT INTO arpnip_cache (ip_address, mac_address, source_device, vlan_id, if_name, last_seen)
                 VALUES (?1, ?2, 'netdisco-api', 0, 'netdisco', CURRENT_TIMESTAMP)
                 ON CONFLICT(ip_address) DO UPDATE SET
                    mac_address = excluded.mac_address,
                    source_device = excluded.source_device,
                    last_seen = CURRENT_TIMESTAMP",
            )?;

            for h in &ip_rows {
                let ip = h.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                if !is_valid_ip(ip) {
                    continue;
                }
                let raw_mac = h.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim();
                let mac = if raw_mac.is_empty() {
                    "-".to_string()
                } else {
                    raw_mac.to_ascii_uppercase()
                };
                let dns = h.get("dns").and_then(|v| v.as_str()).unwrap_or("").trim();
                let nbname = h.get("nbname").and_then(|v| v.as_str()).unwrap_or("").trim();
                let hostname = if !dns.is_empty() {
                    dns
                } else if !nbname.is_empty() {
                    nbname
                } else {
                    ""
                };
                let (oui_vendor, oui_role) = lookup_ieee_oui(&mac);
                let netdisco_vendor = h.get("vendor").and_then(|v| v.as_str()).unwrap_or("").trim();
                let vendor = if !netdisco_vendor.is_empty() {
                    netdisco_vendor.to_string()
                } else {
                    oui_vendor
                };
                let role = if switch_ips.contains(ip) {
                    "Switch / Network Device".to_string()
                } else {
                    oui_role
                };

                if let Some(existing_iface) = existing_hosts.get(ip) {
                    upd_existing_host.execute(params![mac, vendor, hostname, role, ip, existing_iface])?;
                } else {
                    ins_host.execute(params![ip, mac, target_subnet_c, vendor, hostname, role])?;
                    existing_hosts.insert(ip.to_string(), "netdisco".to_string());
                }
                if mac != "-" {
                    let _ = ins_arp.execute(params![ip, mac]);
                }
                host_count += 1;
            }
        }
        let _ = vlan_map_c.len();
        tx.commit()?;
        Ok((dev_count, host_count, ip_to_switch, configured_vids))
    })
    .await??;

    // 4. VLAN MAC-to-Switch-Port FDB (configured VLANs + top 5 active VLANs)
    let mut mac_entries_synced = 0usize;
    if sync_vlan_nodes {
        let mut target_vids: Vec<i32> = configured_vids;
        ranked_vlans.sort_by(|a, b| b.1.cmp(&a.1));
        for (vid, _) in ranked_vlans.into_iter().take(5) {
            if !target_vids.contains(&vid) {
                target_vids.push(vid);
            }
        }
        if target_vids.is_empty() {
            target_vids.push(1);
        }

        let mut all_nodes: Vec<(i32, String, String, String)> = Vec::new();
        for vid in target_vids {
            if let Ok(resp) = client
                .get(format!("{}/api/v1/object/vlan/{}/nodes", base, vid))
                .query(&[("active_only", "true")])
                .header("Accept", "application/json")
                .header("Authorization", &api_key)
                .send()
                .await
            {
                if let Ok(nodes) = resp.json::<Vec<Value>>().await {
                    for n in nodes {
                        let mac = n.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim();
                        let sw = n.get("switch").and_then(|v| v.as_str()).unwrap_or("").trim();
                        let port = n.get("port").and_then(|v| v.as_str()).unwrap_or("-").trim();
                        if !mac.is_empty() && !sw.is_empty() {
                            all_nodes.push((vid, mac.to_ascii_uppercase(), sw.to_string(), port.to_string()));
                        }
                    }
                }
            }
        }

        let sw_map_c = switch_ip_to_info.clone();
        let vlan_desc_c = vlan_map.clone();
        mac_entries_synced = tokio::task::spawn_blocking(move || -> Result<usize> {
            let mut conn = open_encrypted_connection(&get_db_path(), "Netdisco")?;
            let tx = conn.transaction()?;
            let mut cnt = 0usize;
            {
                let mut ins_mac = tx.prepare_cached(
                    "INSERT INTO switch_mac_table (switch_id, switch_name, switch_ip, mac_address, vlan_id, vlan_name, switch_port, is_uplink, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, CURRENT_TIMESTAMP)
                     ON CONFLICT(switch_id, mac_address, vlan_id) DO UPDATE SET
                        switch_port = excluded.switch_port,
                        vlan_name = excluded.vlan_name,
                        updated_at = CURRENT_TIMESTAMP",
                )?;
                let mut upd_host_port = tx.prepare_cached(
                    "UPDATE discovered_hosts
                     SET switch_name = ?1, switch_port = ?2, vlan_id = CASE WHEN vlan_id = 0 THEN ?3 ELSE vlan_id END
                     WHERE UPPER(mac_address) = ?4",
                )?;
                for (vid, mac, sw_ip, port) in &all_nodes {
                    let (sw_id, sw_name) = sw_map_c
                        .get(sw_ip)
                        .cloned()
                        .unwrap_or_else(|| (0, sw_ip.clone()));
                    let vname = vlan_desc_c
                        .get(vid)
                        .cloned()
                        .unwrap_or_else(|| format!("VLAN {}", vid));
                    ins_mac.execute(params![sw_id, sw_name, sw_ip, mac, vid, vname, port])?;
                    let _ = upd_host_port.execute(params![sw_name, port, vid, mac]);
                    cnt += 1;
                }
                let _ = tx.execute(
                    "UPDATE snmp_switches SET mac_count = (SELECT COUNT(*) FROM switch_mac_table WHERE switch_mac_table.switch_id = snmp_switches.id)",
                    [],
                );
            }
            tx.commit()?;
            Ok(cnt)
        })
        .await??;
    }

    // 5. Core Switch LLDP / CDP Neighbors via /api/v1/object/device/{ip}/ports
    let mut topology_links_synced = 0usize;
    if sync_lldp_ports && !core_ips.is_empty() {
        let sem = Arc::new(Semaphore::new(4));
        let mut port_handles = Vec::new();
        for sw_ip in core_ips {
            let permit = sem.clone().acquire_owned().await?;
            let c = client.clone();
            let b = base.clone();
            let k = api_key.clone();
            let sw_name = switch_ip_to_info
                .get(&sw_ip)
                .map(|(_, n)| n.clone())
                .unwrap_or_else(|| sw_ip.clone());
            port_handles.push(tokio::spawn(async move {
                let _p = permit;
                let mut links = Vec::new();
                let mut uplink_ports = Vec::new();
                if let Ok(resp) = c
                    .get(format!("{}/api/v1/object/device/{}/ports", b, sw_ip))
                    .header("Accept", "application/json")
                    .header("Authorization", &k)
                    .send()
                    .await
                {
                    if let Ok(ports) = resp.json::<Vec<Value>>().await {
                        for p in ports {
                            let lport = p.get("port").and_then(|v| v.as_str()).unwrap_or("").trim();
                            if lport.is_empty() {
                                continue;
                            }
                            let is_up = p.get("is_uplink").and_then(|v| v.as_bool()).unwrap_or(false);
                            let r_ip = p.get("remote_ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                            let r_id = p.get("remote_id").and_then(|v| v.as_str()).unwrap_or("").trim();
                            let r_port = p.get("remote_port").and_then(|v| v.as_str()).unwrap_or("").trim();
                            let r_type = p.get("remote_type").and_then(|v| v.as_str()).unwrap_or("").trim();
                            if is_up || !r_ip.is_empty() || !r_id.is_empty() {
                                uplink_ports.push((sw_ip.clone(), lport.to_string()));
                            }
                            if !r_ip.is_empty() || !r_id.is_empty() {
                                let r_name = if !r_id.is_empty() { r_id } else { r_ip };
                                let proto = if !r_type.is_empty() { "LLDP/CDP" } else { "LLDP" };
                                links.push((
                                    sw_ip.clone(),
                                    sw_name.clone(),
                                    lport.to_string(),
                                    r_name.to_string(),
                                    r_ip.to_string(),
                                    if r_port.is_empty() { "-".to_string() } else { r_port.to_string() },
                                    proto.to_string(),
                                ));
                            }
                        }
                    }
                }
                (links, uplink_ports)
            }));
        }

        let mut all_links = Vec::new();
        let mut all_uplinks = Vec::new();
        for h in port_handles {
            if let Ok((links, uplinks)) = h.await {
                all_links.extend(links);
                all_uplinks.extend(uplinks);
            }
        }

        topology_links_synced = tokio::task::spawn_blocking(move || -> Result<usize> {
            let mut conn = open_encrypted_connection(&get_db_path(), "Netdisco")?;
            let tx = conn.transaction()?;
            let cnt = all_links.len();
            {
                let mut ins_link = tx.prepare_cached(
                    "INSERT INTO network_topology_links
                        (local_device_ip, local_device_name, local_port, remote_device_name, remote_device_ip, remote_port, protocol, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CURRENT_TIMESTAMP)
                     ON CONFLICT(local_device_ip, local_port, remote_device_name, remote_port) DO UPDATE SET
                        local_device_name = excluded.local_device_name,
                        remote_device_ip = excluded.remote_device_ip,
                        last_seen = CURRENT_TIMESTAMP",
                )?;
                for (lip, lname, lport, rname, rip, rport, proto) in &all_links {
                    ins_link.execute(params![lip, lname, lport, rname, rip, rport, proto])?;
                }
                let mut mark_up = tx.prepare_cached(
                    "UPDATE switch_mac_table SET is_uplink = 1 WHERE switch_ip = ?1 AND switch_port = ?2",
                )?;
                for (sip, sport) in &all_uplinks {
                    let _ = mark_up.execute(params![sip, sport]);
                }
                let _ = tx.execute(
                    "UPDATE snmp_switches SET lldp_count = (SELECT COUNT(*) FROM network_topology_links WHERE network_topology_links.local_device_ip = snmp_switches.ip_address)",
                    [],
                );
            }
            tx.commit()?;
            Ok(cnt)
        })
        .await??;
    }

    let summary = format!(
        "{} · {} switches · {} hosts · {} VLANs · {} MACs · {} LLDP",
        target_subnet,
        devices_synced,
        hosts_synced,
        vlan_map.len(),
        mac_entries_synced,
        topology_links_synced
    );
    crate::ngfw::update_netdisco_sync_status(&summary);

    Ok(json!({
        "status": "synced",
        "url": cfg.url,
        "subnet": target_subnet,
        "vlans_synced": vlan_map.len(),
        "devices_synced": devices_synced,
        "hosts_synced": hosts_synced,
        "mac_entries_synced": mac_entries_synced,
        "topology_links_synced": topology_links_synced,
        "summary": summary
    }))
}
