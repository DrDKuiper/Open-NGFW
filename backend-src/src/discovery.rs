use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::firewall_db::{get_db_path, open_encrypted_connection};
use crate::telemetry;
use crate::utils::{is_valid_interface_name, is_valid_ip, is_valid_ip_or_cidr, is_valid_netmask};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanInfo {
    pub id: Option<i64>,
    pub vlan_id: i32,
    pub name: String,
    pub parent_interface: String,
    pub ip_address: Option<String>,
    pub netmask: Option<String>,
    pub subnet_cidr: Option<String>,
    pub description: Option<String>,
    pub operstate: String,
    pub mac_address: Option<String>,
    pub mtu: Option<u32>,
    pub ip_addresses: Vec<String>,
    pub host_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateVlanRequest {
    pub vlan_id: i32,
    pub name: String,
    pub parent_interface: String,
    pub ip_address: Option<String>,
    pub netmask: Option<String>,
    pub subnet_cidr: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub ip_address: String,
    pub mac_address: String,
    pub vlan_id: i32,
    pub vlan_name: String,
    pub interface_name: String,
    pub subnet: String,
    pub vendor: String,
    pub hostname: String,
    pub device_type: String,
    pub state: String,
    pub is_gateway: bool,
    pub active_sessions: usize,
    pub open_ports: Vec<Value>,
    pub snmp_sysname: Option<String>,
    pub snmp_sysdescr: Option<String>,
    pub snmp_location: Option<String>,
    pub switch_name: Option<String>,
    pub switch_port: Option<String>,
    pub vlan_source: String,
    pub previous_mac: Option<String>,
    pub mac_changed: bool,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanHostGroup {
    pub vlan_id: i32,
    pub vlan_name: String,
    pub interface_name: String,
    pub parent_interface: Option<String>,
    pub operstate: String,
    pub subnets: Vec<String>,
    pub total_hosts: usize,
    pub online_hosts: usize,
    pub hosts: Vec<DiscoveredHost>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsByVlanResponse {
    pub total_hosts: usize,
    pub online_hosts: usize,
    pub total_vlans: usize,
    pub unique_vendors: usize,
    pub local_subnets: Vec<String>,
    pub vlan_groups: Vec<VlanHostGroup>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DiscoveryScanRequest {
    pub cidr: Option<String>,
    pub interface_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LldpNeighbor {
    pub local_interface: String,
    pub via: String,
    pub age: String,
    pub chassis_id: String,
    pub sys_name: String,
    pub sys_descr: String,
    pub mgmt_ips: Vec<String>,
    pub port_id: String,
    pub port_descr: String,
    pub vlans: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LldpResponse {
    pub daemon_running: bool,
    pub socket_path: String,
    pub neighbor_count: usize,
    pub local_chassis: Option<Value>,
    pub neighbors: Vec<LldpNeighbor>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
struct IfaceMeta {
    name: String,
    operstate: String,
    mac: Option<String>,
    mtu: Option<u32>,
    vlan_id: i32,
    vlan_name: String,
    parent_interface: Option<String>,
    subnets: Vec<String>,
    ip_addresses: Vec<String>,
}

/// Normalize MAC and lookup enterprise OUI vendor + device role hint.
pub fn lookup_oui_vendor(mac: &str) -> (&'static str, &'static str) {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() < 6 {
        return ("Unknown Vendor", "Host");
    }
    let prefix = format!("{}:{}:{}", &hex[0..2], &hex[2..4], &hex[4..6]);
    match prefix.as_str() {
        // Hypervisors / Virtualization
        "00:50:56" | "00:0C:29" | "00:05:69" | "00:1C:14" => ("VMware", "VM / Hypervisor"),
        "52:54:00" => ("QEMU / KVM", "VM / Hypervisor"),
        "00:16:3E" => ("Xen / Proxmox", "VM / Hypervisor"),
        "00:15:5D" => ("Microsoft Hyper-V", "VM / Hypervisor"),
        "08:00:27" | "0A:00:27" => ("Oracle VirtualBox", "VM / Hypervisor"),
        "02:42:AC" => ("Docker Container", "Container"),
        // Firewalls & Networking
        "00:09:0F" | "08:5B:0E" | "70:4C:A5" | "90:6C:AC" | "E8:1C:BA" => ("Fortinet", "Firewall / Switch"),
        "00:00:0C" | "00:01:42" | "00:1B:0D" | "00:1B:D4" | "00:1E:13" | "00:24:C4" | "3C:08:F6" | "F4:CF:E2" => ("Cisco Systems", "Router / Switch"),
        "00:0C:42" | "4C:5E:0C" | "64:D1:54" | "D4:CA:6D" | "E4:8D:8C" | "B8:69:F4" | "CC:2D:E0" | "74:4D:28" | "48:8F:5A" | "18:FD:74" | "DC:2C:6E" => ("MikroTik", "Router / Switch"),
        "00:15:6D" | "00:27:22" | "24:A4:3C" | "44:D9:E7" | "68:72:51" | "74:83:C2" | "78:8A:20" | "80:2A:A8" | "B4:FB:E4" | "DC:9F:DB" | "F0:9F:C2" | "FC:EC:DA" => ("Ubiquiti UniFi", "Switch / AP"),
        "00:05:85" | "00:10:DB" | "00:19:E2" | "28:C0:DA" => ("Juniper Networks", "Router / Firewall"),
        "00:1C:73" | "28:99:3A" | "44:4C:A8" => ("Arista Networks", "Switch"),
        "00:0B:86" | "00:1A:1E" | "24:DE:C6" | "94:B4:0F" | "14:58:D0" | "3C:D9:2B" => ("HPE / Aruba", "Switch / AP"),
        "00:E0:FC" | "48:46:FB" | "D4:6A:A8" => ("Huawei", "Network / Endpoint"),
        "50:C7:BF" | "C0:25:E9" | "14:CC:20" | "B0:BE:76" => ("TP-Link", "Switch / AP"),
        // Servers & NICs
        "00:14:22" | "14:FE:B5" | "18:03:73" | "B0:83:FE" | "F8:BC:12" | "D4:AE:52" => ("Dell Inc.", "Server / Workstation"),
        "00:1B:21" | "00:15:17" | "3C:FD:FE" | "68:05:CA" | "A0:36:9F" | "B4:96:91" | "E4:1D:2D" => ("Intel Corp.", "Server / NIC"),
        "00:25:90" | "0C:C4:7A" | "AC:1F:6B" => ("Supermicro", "Server"),
        "00:10:18" | "B4:99:BA" => ("Broadcom", "Server / NIC"),
        "00:E0:4C" | "52:54:4C" | "00:E0:4D" => ("Realtek", "Workstation / NIC"),
        "00:11:32" => ("Synology", "NAS Storage"),
        // Endpoints, IoT & Cameras
        "00:03:93" | "3C:07:54" | "A4:83:E7" | "F0:18:98" => ("Apple", "Workstation / Mobile"),
        "00:21:86" | "54:EE:75" => ("Lenovo", "Workstation"),
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "28:CD:C1" => ("Raspberry Pi", "Embedded / IoT"),
        "44:19:B6" | "BC:AD:28" | "C0:56:E3" => ("Hikvision", "IP Camera"),
        "00:40:8C" | "AC:CC:8E" => ("Axis Communications", "IP Camera"),
        "24:0A:C4" | "30:AE:A4" => ("Espressif", "IoT Sensor"),
        _ => {
            if let Ok(first_byte) = u8::from_str_radix(&hex[0..2], 16) {
                if (first_byte & 0x02) != 0 {
                    return ("Locally Administered / Virtual", "Virtual / Private MAC");
                }
            }
            ("Unknown Vendor", "Host")
        }
    }
}

fn run_json_cmd(bin: &str, args: &[&str]) -> Option<Value> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice::<Value>(&out.stdout).ok()
}

fn ipv4_network_cidr(ip: Ipv4Addr, prefix: u8) -> String {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    format!("{}/{}", net, prefix)
}

fn collect_interface_metadata() -> BTreeMap<String, IfaceMeta> {
    let mut map: BTreeMap<String, IfaceMeta> = BTreeMap::new();

    if let Some(Value::Array(links)) = run_json_cmd("ip", &["-j", "-d", "link"]) {
        for item in links {
            let Some(name) = item.get("ifname").and_then(|v| v.as_str()) else {
                continue;
            };
            if name == "lo" {
                continue;
            }
            let operstate = item
                .get("operstate")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_string();
            let mac = item
                .get("address")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_uppercase());
            let mtu = item
                .get("mtu")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
            let parent_interface = item
                .get("link")
                .and_then(|v| v.as_str())
                .map(str::to_string);

            let mut vlan_id = 0;
            if let Some(li) = item.get("linkinfo") {
                if li.get("info_kind").and_then(|v| v.as_str()) == Some("vlan") {
                    if let Some(vid) = li
                        .get("info_data")
                        .and_then(|d| d.get("id"))
                        .and_then(|v| v.as_i64())
                    {
                        vlan_id = vid as i32;
                    }
                }
            }
            if vlan_id == 0 {
                if let Some((_base, suffix)) = name.rsplit_once('.') {
                    if let Ok(vid) = suffix.parse::<i32>() {
                        if (1..=4094).contains(&vid) {
                            vlan_id = vid;
                        }
                    }
                }
            }

            let vlan_name = if vlan_id == 0 {
                format!("Native / Untagged ({})", name)
            } else {
                format!("VLAN {} ({})", vlan_id, name)
            };

            map.insert(
                name.to_string(),
                IfaceMeta {
                    name: name.to_string(),
                    operstate,
                    mac,
                    mtu,
                    vlan_id,
                    vlan_name,
                    parent_interface,
                    subnets: Vec::new(),
                    ip_addresses: Vec::new(),
                },
            );
        }
    }

    if let Some(Value::Array(addrs)) = run_json_cmd("ip", &["-j", "addr"]) {
        for item in addrs {
            let Some(name) = item.get("ifname").and_then(|v| v.as_str()) else {
                continue;
            };
            if name == "lo" {
                continue;
            }
            let entry = map.entry(name.to_string()).or_insert_with(|| IfaceMeta {
                name: name.to_string(),
                operstate: "UNKNOWN".to_string(),
                mac: None,
                mtu: None,
                vlan_id: 0,
                vlan_name: format!("Native / Untagged ({})", name),
                parent_interface: None,
                subnets: Vec::new(),
                ip_addresses: Vec::new(),
            });

            if let Some(Value::Array(addr_info)) = item.get("addr_info") {
                for a in addr_info {
                    let family = a.get("family").and_then(|v| v.as_str()).unwrap_or("");
                    let local = a.get("local").and_then(|v| v.as_str()).unwrap_or("");
                    let prefix = a.get("prefixlen").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                    if local.is_empty() {
                        continue;
                    }
                    entry.ip_addresses.push(format!("{}/{}", local, prefix));
                    if family == "inet" {
                        if let Ok(ip) = Ipv4Addr::from_str(local) {
                            let net = ipv4_network_cidr(ip, prefix);
                            if !entry.subnets.contains(&net) {
                                entry.subnets.push(net);
                            }
                        }
                    }
                }
            }
        }
    }

    // Enrich VLAN names from DB vlan_configs if present
    if let Ok(conn) = open_encrypted_connection(&get_db_path(), "Discovery") {
        if let Ok(mut stmt) = conn.prepare("SELECT vlan_id, name FROM vlan_configs") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i32>(0)?, r.get::<_, String>(1)?))) {
                let mut db_names = HashMap::new();
                for (vid, vname) in rows.flatten() {
                    db_names.insert(vid, vname);
                }
                for meta in map.values_mut() {
                    if meta.vlan_id > 0 {
                        if let Some(custom_name) = db_names.get(&meta.vlan_id) {
                            meta.vlan_name = format!("VLAN {} - {}", meta.vlan_id, custom_name);
                        }
                    }
                }
            }
        }
    }

    map
}

fn default_gateway_ips() -> HashSet<String> {
    let mut gws = HashSet::new();
    for args in [&["-j", "route"][..], &["-j", "-6", "route"][..]] {
        if let Some(Value::Array(routes)) = run_json_cmd("ip", args) {
            for r in routes {
                if let Some(gw) = r.get("gateway").and_then(|v| v.as_str()) {
                    gws.insert(gw.to_string());
                }
            }
        }
    }
    gws
}

fn cidr_prefix_len(cidr: &str) -> u8 {
    cidr.split_once('/')
        .and_then(|(_, p)| p.parse::<u8>().ok())
        .unwrap_or(0)
}

fn ip_matches_cidr(ip_s: &str, cidr_s: &str) -> bool {
    let Ok(IpAddr::V4(ip)) = IpAddr::from_str(ip_s.trim()) else {
        return false;
    };
    let Some((net_s, pfx_s)) = cidr_s.trim().split_once('/') else {
        return false;
    };
    let (Ok(net_ip), Ok(pfx)) = (Ipv4Addr::from_str(net_s), pfx_s.parse::<u8>()) else {
        return false;
    };
    let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx.min(32) as u32) };
    (u32::from(ip) & mask) == (u32::from(net_ip) & mask)
}

pub fn infer_cidr_from_ip_and_mask(
    ip_str: &str,
    netmask_opt: Option<&str>,
    local_subnets: &[String],
) -> Option<String> {
    let ip = Ipv4Addr::from_str(ip_str.trim()).ok()?;
    if let Some(mask_s) = netmask_opt.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(mask_ip) = Ipv4Addr::from_str(mask_s) {
            let pfx = u32::from(mask_ip).count_ones() as u8;
            if (8..=32).contains(&pfx) {
                return Some(ipv4_network_cidr(ip, pfx));
            }
        }
        if let Ok(pfx) = mask_s.trim_start_matches('/').parse::<u8>() {
            if (8..=32).contains(&pfx) {
                return Some(ipv4_network_cidr(ip, pfx));
            }
        }
    }
    if let Some(matched) = local_subnets
        .iter()
        .filter(|c| ip_matches_cidr(ip_str, c))
        .max_by_key(|c| cidr_prefix_len(c))
    {
        return Some(matched.clone());
    }
    Some(ipv4_network_cidr(ip, 24))
}

pub fn list_configured_vlan_cidrs() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(conn) = open_encrypted_connection(&get_db_path(), "Discovery") else {
        return out;
    };
    let Ok(mut stmt) = conn.prepare("SELECT COALESCE(subnet_cidr, ''), COALESCE(ip_address, ''), netmask FROM vlan_configs") else {
        return out;
    };
    let ifaces = collect_interface_metadata();
    let local_subs = suggest_scannable_subnets(&ifaces);
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
    }) {
        for (cidr, ip, mask) in rows.flatten() {
            let resolved = if !cidr.trim().is_empty() {
                Some(cidr.trim().to_string())
            } else if !ip.trim().is_empty() {
                infer_cidr_from_ip_and_mask(&ip, mask.as_deref(), &local_subs)
            } else {
                None
            };
            if let Some(c) = resolved {
                if is_valid_private_vlan_cidr(&c).is_ok() && !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub fn get_vlan_subnet_by_id(id: i64) -> Option<String> {
    let conn = open_encrypted_connection(&get_db_path(), "Discovery").ok()?;
    let (cidr, ip, mask): (Option<String>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT subnet_cidr, ip_address, netmask FROM vlan_configs WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0).ok(), r.get(1).ok(), r.get(2).ok())),
        )
        .ok()?;
    if let Some(c) = cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(c.to_string());
    }
    let ifaces = collect_interface_metadata();
    let local_subs = suggest_scannable_subnets(&ifaces);
    ip.as_deref()
        .and_then(|ips| infer_cidr_from_ip_and_mask(ips, mask.as_deref(), &local_subs))
}

pub fn list_vlans() -> Result<Vec<VlanInfo>> {
    let ifaces = collect_interface_metadata();
    let local_subs = suggest_scannable_subnets(&ifaces);
    let conn = open_encrypted_connection(&get_db_path(), "Discovery")?;

    let mut host_counts: HashMap<i32, usize> = HashMap::new();
    let mut host_ips: Vec<(String, i32)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare("SELECT ip_address, vlan_id FROM discovered_hosts") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i32>(1)?))) {
            for (ip, vid) in rows.flatten() {
                *host_counts.entry(vid).or_insert(0) += 1;
                host_ips.push((ip, vid));
            }
        }
    }

    let mut merged: BTreeMap<i32, VlanInfo> = BTreeMap::new();

    for meta in ifaces.values() {
        if meta.vlan_id > 0 {
            merged.insert(
                meta.vlan_id,
                VlanInfo {
                    id: None,
                    vlan_id: meta.vlan_id,
                    name: meta.name.clone(),
                    parent_interface: meta.parent_interface.clone().unwrap_or_else(|| "-".to_string()),
                    ip_address: meta.ip_addresses.first().cloned(),
                    netmask: None,
                    subnet_cidr: meta.subnets.first().cloned(),
                    description: Some("Detected Linux 802.1Q interface".to_string()),
                    operstate: meta.operstate.clone(),
                    mac_address: meta.mac.clone(),
                    mtu: meta.mtu,
                    ip_addresses: meta.ip_addresses.clone(),
                    host_count: *host_counts.get(&meta.vlan_id).unwrap_or(&0),
                    source: "kernel".to_string(),
                },
            );
        }
    }

    let mut stmt = conn.prepare(
        "SELECT id, vlan_id, name, COALESCE(parent_interface, ''), ip_address, netmask, subnet_cidr, description FROM vlan_configs ORDER BY vlan_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i32>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, Option<String>>(7)?,
        ))
    })?;

    for row in rows.flatten() {
        let (id, vlan_id, name, parent_interface, ip_address, netmask, mut subnet_cidr, description) = row;
        if subnet_cidr.as_deref().map(str::trim).unwrap_or("").is_empty() {
            if let Some(ref ip_s) = ip_address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(inferred) = infer_cidr_from_ip_and_mask(ip_s, netmask.as_deref(), &local_subs) {
                    let _ = conn.execute(
                        "UPDATE vlan_configs SET subnet_cidr = ?1 WHERE id = ?2",
                        params![inferred, id],
                    );
                    subnet_cidr = Some(inferred);
                }
            }
        }
        let direct_cnt = *host_counts.get(&vlan_id).unwrap_or(&0);
        let cidr_cnt = subnet_cidr
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|cidr| host_ips.iter().filter(|(ip, _)| ip_matches_cidr(ip, cidr)).count())
            .unwrap_or(0);
        let effective_cnt = direct_cnt.max(cidr_cnt);

        if let Some(existing) = merged.get_mut(&vlan_id) {
            existing.id = Some(id);
            existing.name = name;
            if !parent_interface.is_empty() {
                existing.parent_interface = parent_interface;
            }
            if existing.ip_address.is_none() {
                existing.ip_address = ip_address;
            }
            existing.netmask = netmask;
            if subnet_cidr.is_some() {
                existing.subnet_cidr = subnet_cidr;
            }
            existing.description = description;
            existing.host_count = effective_cnt;
            existing.source = "kernel+configured".to_string();
        } else {
            merged.insert(
                vlan_id,
                VlanInfo {
                    id: Some(id),
                    vlan_id,
                    name,
                    parent_interface: if parent_interface.is_empty() {
                        "-".to_string()
                    } else {
                        parent_interface
                    },
                    ip_address,
                    netmask,
                    subnet_cidr,
                    description,
                    operstate: "CONFIGURED".to_string(),
                    mac_address: None,
                    mtu: None,
                    ip_addresses: Vec::new(),
                    host_count: effective_cnt,
                    source: "configured".to_string(),
                },
            );
        }
    }

    Ok(merged.into_values().collect())
}

pub fn create_vlan(req: CreateVlanRequest) -> Result<VlanInfo> {
    if !(1..=4094).contains(&req.vlan_id) {
        return Err(anyhow!("vlan_id must be between 1 and 4094"));
    }
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("VLAN name must be 1..64 characters"));
    }
    let parent = req.parent_interface.trim();
    if !is_valid_interface_name(parent) {
        return Err(anyhow!("Invalid parent_interface name"));
    }
    if let Some(ref ip) = req.ip_address {
        let t = ip.trim();
        if !t.is_empty() && !is_valid_ip(t) {
            return Err(anyhow!("Invalid VLAN IP address"));
        }
    }
    if let Some(ref mask) = req.netmask {
        let t = mask.trim();
        if !t.is_empty() && !is_valid_netmask(t) {
            return Err(anyhow!("Invalid VLAN netmask"));
        }
    }

    if let Some(ref cidr) = req.subnet_cidr {
        let t = cidr.trim();
        if !t.is_empty() && !is_valid_ip_or_cidr(t) {
            return Err(anyhow!("Invalid VLAN subnet_cidr"));
        }
    }

    let ifaces = collect_interface_metadata();
    let local_subs = suggest_scannable_subnets(&ifaces);
    let derived_cidr = req
        .subnet_cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            req.ip_address
                .as_deref()
                .and_then(|ip_s| infer_cidr_from_ip_and_mask(ip_s, req.netmask.as_deref(), &local_subs))
        });

    let conn = open_encrypted_connection(&get_db_path(), "Discovery")?;
    conn.execute(
        "INSERT INTO vlan_configs (vlan_id, name, parent_interface, ip_address, netmask, subnet_cidr, description) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            req.vlan_id,
            name,
            parent,
            req.ip_address.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            req.netmask.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            derived_cidr,
            req.description.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ],
    )?;
    let inserted_id = conn.last_insert_rowid();

    Ok(VlanInfo {
        id: Some(inserted_id),
        vlan_id: req.vlan_id,
        name: name.to_string(),
        parent_interface: parent.to_string(),
        ip_address: req.ip_address,
        netmask: req.netmask,
        subnet_cidr: derived_cidr,
        description: req.description,
        operstate: "CONFIGURED".to_string(),
        mac_address: None,
        mtu: None,
        ip_addresses: Vec::new(),
        host_count: 0,
        source: "configured".to_string(),
    })
}

pub fn update_vlan(id: i64, req: CreateVlanRequest) -> Result<VlanInfo> {
    if !(1..=4094).contains(&req.vlan_id) {
        return Err(anyhow!("vlan_id must be between 1 and 4094"));
    }
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("VLAN name must be 1..64 characters"));
    }
    let parent = req.parent_interface.trim();
    if !is_valid_interface_name(parent) {
        return Err(anyhow!("Invalid parent_interface name"));
    }
    if let Some(ref ip) = req.ip_address {
        let t = ip.trim();
        if !t.is_empty() && !is_valid_ip(t) {
            return Err(anyhow!("Invalid VLAN IP address"));
        }
    }
    if let Some(ref cidr) = req.subnet_cidr {
        let t = cidr.trim();
        if !t.is_empty() && !is_valid_ip_or_cidr(t) {
            return Err(anyhow!("Invalid VLAN subnet_cidr"));
        }
    }
    let ifaces = collect_interface_metadata();
    let local_subs = suggest_scannable_subnets(&ifaces);
    let derived_cidr = req
        .subnet_cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            req.ip_address
                .as_deref()
                .and_then(|ip_s| infer_cidr_from_ip_and_mask(ip_s, req.netmask.as_deref(), &local_subs))
        });
    let conn = open_encrypted_connection(&get_db_path(), "Discovery")?;
    let affected = conn.execute(
        "UPDATE vlan_configs SET vlan_id=?1, name=?2, parent_interface=?3, ip_address=?4, netmask=?5, subnet_cidr=?6, description=?7 WHERE id=?8",
        params![
            req.vlan_id,
            name,
            parent,
            req.ip_address.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            req.netmask.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            derived_cidr,
            req.description.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            id
        ],
    )?;
    if affected == 0 {
        return Err(anyhow!("VLAN #{} not found", id));
    }
    Ok(VlanInfo {
        id: Some(id),
        vlan_id: req.vlan_id,
        name: name.to_string(),
        parent_interface: parent.to_string(),
        ip_address: req.ip_address,
        netmask: req.netmask,
        subnet_cidr: derived_cidr,
        description: req.description,
        operstate: "CONFIGURED".to_string(),
        mac_address: None,
        mtu: None,
        ip_addresses: Vec::new(),
        host_count: 0,
        source: "configured".to_string(),
    })
}

pub fn delete_vlan(id: i64) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "Discovery")?;
    let affected = conn.execute("DELETE FROM vlan_configs WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

#[derive(Debug, Clone)]
struct LiveNeighbor {
    ip: String,
    mac: String,
    dev: String,
    state: String,
}

fn read_live_neighbors() -> Vec<LiveNeighbor> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    if let Some(Value::Array(items)) = run_json_cmd("ip", &["-j", "neigh"]) {
        for item in items {
            let ip = item.get("dst").and_then(|v| v.as_str()).unwrap_or("").trim();
            let dev = item.get("dev").and_then(|v| v.as_str()).unwrap_or("").trim();
            let mac = item.get("lladdr").and_then(|v| v.as_str()).unwrap_or("").trim();
            let states: Vec<&str> = item
                .get("state")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|s| s.as_str()).collect())
                .unwrap_or_default();
            let state_str = if states.is_empty() {
                "UNKNOWN".to_string()
            } else {
                states.join(",")
            };

            if ip.is_empty() || dev.is_empty() || dev == "lo" {
                continue;
            }
            if mac.is_empty() && (state_str.contains("FAILED") || state_str.contains("INCOMPLETE")) {
                continue;
            }
            if ip.starts_with("ff02:") || ip.starts_with("fe80:") && mac.is_empty() {
                continue;
            }

            let key = format!("{}|{}", ip, dev);
            if seen.insert(key) {
                results.push(LiveNeighbor {
                    ip: ip.to_string(),
                    mac: if mac.is_empty() {
                        "-".to_string()
                    } else {
                        mac.to_ascii_uppercase()
                    },
                    dev: dev.to_string(),
                    state: state_str,
                });
            }
        }
    } else if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 {
                let ip = cols[0];
                let flags = cols[2];
                let mac = cols[3];
                let dev = cols[5];
                if mac == "00:00:00:00:00:00" || dev == "lo" {
                    continue;
                }
                let state = if flags == "0x2" { "REACHABLE" } else { "STALE" };
                let key = format!("{}|{}", ip, dev);
                if seen.insert(key) {
                    results.push(LiveNeighbor {
                        ip: ip.to_string(),
                        mac: mac.to_ascii_uppercase(),
                        dev: dev.to_string(),
                        state: state.to_string(),
                    });
                }
            }
        }
    }

    results
}

fn find_matching_subnet(ip_str: &str, subnets: &[String]) -> String {
    let Ok(IpAddr::V4(ip)) = IpAddr::from_str(ip_str) else {
        return subnets.first().cloned().unwrap_or_else(|| "link-local / IPv6".to_string());
    };
    let ip_u32 = u32::from(ip);
    for cidr in subnets {
        if let Some((net_s, pfx_s)) = cidr.split_once('/') {
            if let (Ok(net_ip), Ok(pfx)) = (Ipv4Addr::from_str(net_s), pfx_s.parse::<u8>()) {
                let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx as u32) };
                if (ip_u32 & mask) == (u32::from(net_ip) & mask) {
                    return cidr.clone();
                }
            }
        }
    }
    subnets.first().cloned().unwrap_or_else(|| format!("{}/32", ip_str))
}

pub fn collect_hosts_by_vlan() -> Result<HostsByVlanResponse> {
    let ifaces = collect_interface_metadata();
    let gateways = default_gateway_ips();
    let live = read_live_neighbors();
    let sessions_by_ip = telemetry::count_sessions_by_ip();

    let conn = open_encrypted_connection(&get_db_path(), "Discovery")?;

    let mut live_keys = HashSet::new();
    for n in &live {
        let meta = ifaces.get(&n.dev);
        let vlan_id = meta.map(|m| m.vlan_id).unwrap_or(0);
        let vlan_name = meta
            .map(|m| m.vlan_name.clone())
            .unwrap_or_else(|| format!("Native / Untagged ({})", n.dev));
        let subnet = meta
            .map(|m| find_matching_subnet(&n.ip, &m.subnets))
            .unwrap_or_else(|| "-".to_string());
        let (vendor, role_hint) = crate::enrichment::lookup_ieee_oui(&n.mac);
        let is_gw = gateways.contains(&n.ip);
        let device_type = if is_gw { "Gateway / Router" } else { role_hint.as_str() };

        live_keys.insert((n.ip.clone(), n.dev.clone()));
        let existing_mac: Option<String> = conn
            .query_row(
                "SELECT mac_address FROM discovered_hosts WHERE ip_address = ?1 AND interface_name = ?2",
                params![n.ip, n.dev],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let mac_changed_prev = match existing_mac {
            Some(ref old) if !old.is_empty() && old != "-" && n.mac != "-" && !old.eq_ignore_ascii_case(&n.mac) => Some(old.clone()),
            _ => None,
        };

        let _ = conn.execute(
            "INSERT INTO discovered_hosts
                (ip_address, mac_address, vlan_id, vlan_name, interface_name, subnet, vendor, hostname, device_type, state, is_gateway, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?8, ?9, ?10, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
             ON CONFLICT(ip_address, interface_name) DO UPDATE SET
                previous_mac = CASE WHEN ?11 IS NOT NULL THEN ?11 ELSE discovered_hosts.previous_mac END,
                mac_changed_at = CASE WHEN ?11 IS NOT NULL THEN CURRENT_TIMESTAMP ELSE discovered_hosts.mac_changed_at END,
                mac_address = CASE WHEN excluded.mac_address != '-' THEN excluded.mac_address ELSE discovered_hosts.mac_address END,
                vlan_id = excluded.vlan_id,
                vlan_name = excluded.vlan_name,
                subnet = excluded.subnet,
                vendor = CASE WHEN excluded.vendor != 'Unknown Vendor' THEN excluded.vendor ELSE discovered_hosts.vendor END,
                device_type = CASE WHEN discovered_hosts.open_ports_json IS NOT NULL AND discovered_hosts.open_ports_json != '[]' AND excluded.is_gateway = 0 THEN discovered_hosts.device_type ELSE excluded.device_type END,
                state = excluded.state,
                is_gateway = excluded.is_gateway,
                last_seen = CURRENT_TIMESTAMP",
            params![
                n.ip,
                n.mac,
                vlan_id,
                vlan_name,
                n.dev,
                subnet,
                vendor,
                device_type,
                n.state,
                is_gw as i64,
                mac_changed_prev
            ],
        );
    }

    // Also ingest L3 neighbors discovered via Netdisco Arpnip (upstream switch/router ARP tables)
    if let Ok(mut arp_stmt) = conn.prepare(
        "SELECT ip_address, UPPER(mac_address), COALESCE(source_device, 'snmp-arp'), COALESCE(vlan_id, 0) FROM arpnip_cache",
    ) {
        if let Ok(arp_rows) = arp_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i32>(3)?,
            ))
        }) {
            for (ip, mac, src_dev, vid) in arp_rows.flatten() {
                if live_keys.iter().any(|(k_ip, _)| k_ip == &ip) {
                    continue;
                }
                let already_known: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM discovered_hosts WHERE ip_address = ?1",
                        params![ip],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if already_known == 0 {
                    let (vendor, role_hint) = crate::enrichment::lookup_ieee_oui(&mac);
                    let if_label = format!("snmp:{}", src_dev);
                    let vname = if vid > 0 { format!("VLAN {}", vid) } else { "Arpnip L3".to_string() };
                    let _ = conn.execute(
                        "INSERT INTO discovered_hosts
                            (ip_address, mac_address, vlan_id, vlan_name, interface_name, subnet, vendor, hostname, device_type, state, is_gateway, first_seen, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?5, '-', ?6, '', ?7, 'SNMP_ARP', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                         ON CONFLICT(ip_address, interface_name) DO NOTHING",
                        params![ip, mac, vid, vname, if_label, vendor, role_hint],
                    );
                }
            }
        }
    }

    let mut stmt = conn.prepare(
        "SELECT ip_address, COALESCE(mac_address, '-'), vlan_id, COALESCE(vlan_name, ''), interface_name,
                COALESCE(subnet, '-'), COALESCE(vendor, 'Unknown Vendor'), COALESCE(hostname, ''),
                COALESCE(device_type, 'Host'), COALESCE(state, 'UNKNOWN'), is_gateway,
                COALESCE(open_ports_json, '[]'), snmp_sysname, snmp_sysdescr, snmp_location,
                previous_mac, mac_changed_at, switch_name, switch_port,
                COALESCE(first_seen, ''), COALESCE(last_seen, '')
         FROM discovered_hosts
         ORDER BY vlan_id ASC, is_gateway DESC, ip_address ASC",
    )?;
    let db_rows = stmt.query_map([], |r| {
        let ports_raw: String = r.get(11)?;
        let open_ports: Vec<Value> = serde_json::from_str(&ports_raw).unwrap_or_default();
        let prev_mac: Option<String> = r.get(15).ok();
        let mac_changed_at: Option<String> = r.get(16).ok();
        Ok(DiscoveredHost {
            ip_address: r.get(0)?,
            mac_address: r.get(1)?,
            vlan_id: r.get(2)?,
            vlan_name: r.get(3)?,
            interface_name: r.get(4)?,
            subnet: r.get(5)?,
            vendor: r.get(6)?,
            hostname: r.get(7)?,
            device_type: r.get(8)?,
            state: r.get(9)?,
            is_gateway: r.get::<_, i64>(10)? != 0,
            active_sessions: 0,
            open_ports,
            snmp_sysname: r.get(12).ok(),
            snmp_sysdescr: r.get(13).ok(),
            snmp_location: r.get(14).ok(),
            switch_name: r.get(17).ok(),
            switch_port: r.get(18).ok(),
            vlan_source: "native".to_string(),
            mac_changed: prev_mac.as_deref().map_or(false, |s| !s.is_empty()) && mac_changed_at.is_some(),
            previous_mac: prev_mac,
            first_seen: r.get(19)?,
            last_seen: r.get(20)?,
        })
    })?;

    // Load SNMP switch FDB MAC->VLAN mappings prioritizing edge access ports (is_uplink=0) over trunks (is_uplink=1)
    let mut switch_fdb: HashMap<String, (i32, String, String, String, bool)> = HashMap::new();
    if let Ok(mut s_stmt) = conn.prepare(
        "SELECT UPPER(mac_address), vlan_id, COALESCE(vlan_name, ''), switch_name, COALESCE(switch_port, '-'), COALESCE(is_uplink, 0)
         FROM switch_mac_table
         ORDER BY COALESCE(is_uplink, 0) ASC, updated_at DESC",
    ) {
        if let Ok(rows) = s_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? != 0,
            ))
        }) {
            for (mac, vid, vname, sname, sport, is_up) in rows.flatten() {
                switch_fdb.entry(mac).or_insert((vid, vname, sname, sport, is_up));
            }
        }
    }

    let local_subs = suggest_scannable_subnets(&ifaces);
    let mut manual_vlans: Vec<(i32, String, String, String)> = Vec::new();
    if let Ok(mut v_stmt) = conn.prepare(
        "SELECT id, vlan_id, name, COALESCE(parent_interface, 'enX0'), COALESCE(subnet_cidr, ''), COALESCE(ip_address, ''), netmask
         FROM vlan_configs ORDER BY vlan_id ASC",
    ) {
        if let Ok(rows) = v_stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        }) {
            for (cfg_id, vid, vname, parent, mut cidr, ip_s, mask_opt) in rows.flatten() {
                if cidr.trim().is_empty() && !ip_s.trim().is_empty() {
                    if let Some(inferred) = infer_cidr_from_ip_and_mask(&ip_s, mask_opt.as_deref(), &local_subs) {
                        let _ = conn.execute(
                            "UPDATE vlan_configs SET subnet_cidr = ?1 WHERE id = ?2",
                            params![inferred, cfg_id],
                        );
                        cidr = inferred;
                    }
                }
                manual_vlans.push((vid, vname, parent, cidr));
            }
        }
    }
    manual_vlans.sort_by(|a, b| cidr_prefix_len(&b.3).cmp(&cidr_prefix_len(&a.3)).then_with(|| a.0.cmp(&b.0)));

    let mut groups: BTreeMap<(i32, String), VlanHostGroup> = BTreeMap::new();
    for meta in ifaces.values() {
        groups
            .entry((meta.vlan_id, meta.name.clone()))
            .or_insert_with(|| VlanHostGroup {
                vlan_id: meta.vlan_id,
                vlan_name: meta.vlan_name.clone(),
                interface_name: meta.name.clone(),
                parent_interface: meta.parent_interface.clone(),
                operstate: meta.operstate.clone(),
                subnets: meta.subnets.clone(),
                total_hosts: 0,
                online_hosts: 0,
                hosts: Vec::new(),
            });
    }
    for (vid, vname, parent, cidr) in &manual_vlans {
        let iface_label = if parent.is_empty() || parent == "-" {
            format!("vlan{}", vid)
        } else {
            parent.clone()
        };
        groups
            .entry((*vid, iface_label.clone()))
            .or_insert_with(|| VlanHostGroup {
                vlan_id: *vid,
                vlan_name: format!("VLAN {} - {}", vid, vname),
                interface_name: iface_label,
                parent_interface: if parent.is_empty() { None } else { Some(parent.clone()) },
                operstate: "CONFIGURED".to_string(),
                subnets: if cidr.is_empty() { Vec::new() } else { vec![cidr.clone()] },
                total_hosts: 0,
                online_hosts: 0,
                hosts: Vec::new(),
            });
    }

    let mut total_hosts = 0usize;
    let mut online_hosts = 0usize;
    let mut vendors = HashSet::new();

    for mut host in db_rows.flatten() {
        let is_live = live_keys.contains(&(host.ip_address.clone(), host.interface_name.clone()));
        let is_external_active = host.state == "SNMP_ARP" || host.state == "NETDISCO";
        if !is_live && !is_external_active {
            host.state = "OFFLINE".to_string();
        }
        host.active_sessions = *sessions_by_ip.get(&host.ip_address).unwrap_or(&0);

        let matched_manual = manual_vlans
            .iter()
            .find(|(_, _, _, c)| !c.is_empty() && ip_matches_cidr(&host.ip_address, c));

        // 3-tier VLAN correlation: SNMP/Netdisco FDB (edge port preferred) -> Kernel 802.1Q -> Manual VLAN CIDR (longest prefix) -> Native
        if let Some((svid, svname, sname, sport, is_up)) = switch_fdb.get(&host.mac_address.to_ascii_uppercase()) {
            host.vlan_id = *svid;
            host.vlan_name = format!("VLAN {} - {}", svid, svname);
            host.switch_name = Some(sname.clone());
            host.switch_port = Some(if *is_up { format!("{} (Trunk)", sport) } else { sport.clone() });
            if host.subnet == "-" || host.subnet.is_empty() {
                if let Some((_, _, _, mcidr)) = matched_manual {
                    host.subnet = mcidr.clone();
                }
            }
            host.vlan_source = "snmp_switch".to_string();
        } else if host.vlan_id > 0
            && !host.interface_name.starts_with("snmp:")
            && host.interface_name != "netdisco"
        {
            host.vlan_source = "kernel_8021q".to_string();
        } else if let Some((mvid, mvname, _mparent, mcidr)) = matched_manual {
            host.vlan_id = *mvid;
            host.vlan_name = format!("VLAN {} - {}", mvid, mvname);
            host.subnet = mcidr.clone();
            host.vlan_source = "manual_subnet".to_string();
        } else if host.vlan_id > 0 {
            host.vlan_source = if host.interface_name == "netdisco" {
                "netdisco".to_string()
            } else {
                "snmp_switch".to_string()
            };
        } else {
            host.vlan_source = "native".to_string();
        }

        if host.state != "OFFLINE" {
            online_hosts += 1;
        }
        total_hosts += 1;
        if host.vendor != "Unknown Vendor" {
            vendors.insert(host.vendor.clone());
        }

        let key = (host.vlan_id, host.interface_name.clone());
        let group = groups.entry(key).or_insert_with(|| VlanHostGroup {
            vlan_id: host.vlan_id,
            vlan_name: if host.vlan_name.is_empty() {
                format!("VLAN {} ({})", host.vlan_id, host.interface_name)
            } else {
                host.vlan_name.clone()
            },
            interface_name: host.interface_name.clone(),
            parent_interface: None,
            operstate: "UNKNOWN".to_string(),
            subnets: Vec::new(),
            total_hosts: 0,
            online_hosts: 0,
            hosts: Vec::new(),
        });
        group.total_hosts += 1;
        if host.state != "OFFLINE" {
            group.online_hosts += 1;
        }
        group.hosts.push(host);
    }

    let local_subnets = suggest_scannable_subnets(&ifaces);

    let vlan_groups: Vec<VlanHostGroup> = groups
        .into_values()
        .filter(|g| g.total_hosts > 0 || manual_vlans.iter().any(|(vid, _, _, _)| *vid == g.vlan_id) || g.vlan_id > 0)
        .collect();
    let total_vlans = vlan_groups.len();

    Ok(HostsByVlanResponse {
        total_hosts,
        online_hosts,
        total_vlans,
        unique_vendors: vendors.len(),
        local_subnets,
        vlan_groups,
    })
}

fn is_virtual_bridge(name: &str) -> bool {
    name.starts_with("docker") || name.starts_with("br-") || name.starts_with("veth") || name.starts_with("virbr")
}

fn suggest_scannable_subnets(ifaces: &BTreeMap<String, IfaceMeta>) -> Vec<String> {
    let mut primary = Vec::new();
    let mut virtuals = Vec::new();
    for meta in ifaces.values() {
        let target = if is_virtual_bridge(&meta.name) {
            &mut virtuals
        } else {
            &mut primary
        };
        for s in &meta.subnets {
            if is_private_scannable_cidr(s).is_ok() && !target.contains(s) {
                target.push(s.clone());
            }
        }
        for addr in &meta.ip_addresses {
            if let Some((ip_s, pfx_s)) = addr.split_once('/') {
                if let (Ok(ip), Ok(pfx)) = (Ipv4Addr::from_str(ip_s), pfx_s.parse::<u8>()) {
                    if pfx < 22 && (ip.is_private() || ip.is_link_local()) {
                        let slice_24 = ipv4_network_cidr(ip, 24);
                        if !target.contains(&slice_24) {
                            target.push(slice_24);
                        }
                    }
                }
            }
        }
    }
    for v in virtuals {
        if !primary.contains(&v) {
            primary.push(v);
        }
    }
    primary
}

pub fn is_valid_private_vlan_cidr(cidr: &str) -> Result<(u32, u8)> {
    let (ip_s, pfx_s) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| anyhow!("CIDR must be in a.b.c.d/prefix format"))?;
    let ip = Ipv4Addr::from_str(ip_s).map_err(|_| anyhow!("Invalid IPv4 address in CIDR"))?;
    let prefix: u8 = pfx_s.parse().map_err(|_| anyhow!("Invalid CIDR prefix"))?;
    if !(16..=30).contains(&prefix) {
        return Err(anyhow!("VLAN/Discovery CIDR prefix must be between /16 and /30 for safety"));
    }
    if !(ip.is_private() || ip.is_link_local()) {
        return Err(anyhow!("Discovery scan is restricted to RFC1918 / link-local subnets"));
    }
    let mask = u32::MAX << (32 - prefix as u32);
    Ok((u32::from(ip) & mask, prefix))
}

fn is_private_scannable_cidr(cidr: &str) -> Result<(u32, u8)> {
    let (net, prefix) = is_valid_private_vlan_cidr(cidr)?;
    if !(22..=30).contains(&prefix) {
        return Err(anyhow!("Active TCP sweep prefix must be between /22 and /30 for safety"));
    }
    Ok((net, prefix))
}

pub async fn run_subnet_discovery(req: DiscoveryScanRequest) -> Result<Value> {
    let ifaces = collect_interface_metadata();
    let target_cidr = if let Some(c) = req.cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        c.to_string()
    } else if let Some(ifname) = req.interface_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let mut single = BTreeMap::new();
        if let Some(m) = ifaces.get(ifname) {
            single.insert(ifname.to_string(), m.clone());
        }
        suggest_scannable_subnets(&single)
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("No scannable IPv4 subnet found for interface {}", ifname))?
    } else {
        suggest_scannable_subnets(&ifaces)
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("No scannable RFC1918 subnet detected on local interfaces"))?
    };

    let (net_u32, prefix) = is_valid_private_vlan_cidr(&target_cidr)?;

    // For large enterprise networks (/16../21), query Netdisco IP inventory instead of flooding 65k sockets,
    // and only actively ARP-probe the local /24 slice if present (or the first /24 of the supernet).
    let mut netdisco_sync: Option<Value> = None;
    let (probe_net_u32, probe_limit, probed_cidr) = if prefix < 22 {
        match crate::enrichment::sync_netdisco_subnet(&target_cidr).await {
            Ok(val) => netdisco_sync = Some(val),
            Err(e) => {
                tracing::warn!("Netdisco /{} delegation for {} skipped/failed: {}", prefix, target_cidr, e);
                netdisco_sync = Some(json!({ "status": "warning", "error": e.to_string() }));
            }
        }
        let local_slice_u32 = ifaces
            .values()
            .flat_map(|m| m.ip_addresses.iter())
            .filter_map(|a| a.split_once('/').and_then(|(ip_s, _)| Ipv4Addr::from_str(ip_s).ok()))
            .find(|ip| ip_matches_cidr(&ip.to_string(), &target_cidr))
            .map(|ip| u32::from(ip) & 0xFFFF_FF00)
            .unwrap_or(net_u32);
        let slice_cidr = format!("{}/24", Ipv4Addr::from(local_slice_u32));
        (local_slice_u32, 254u32, slice_cidr)
    } else {
        let host_bits = 32 - prefix as u32;
        let total_addrs = 1u32 << host_bits;
        (net_u32, total_addrs.saturating_sub(2).min(254), target_cidr.clone())
    };

    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(probe_limit as usize);

    for offset in 1..=probe_limit {
        let target_ip = Ipv4Addr::from(probe_net_u32 + offset);
        let permit = sem.clone().acquire_owned().await?;
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let addr = SocketAddr::new(IpAddr::V4(target_ip), 80);
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(220),
                tokio::net::TcpStream::connect(addr),
            )
            .await;
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let response = tokio::task::spawn_blocking(collect_hosts_by_vlan).await??;

    Ok(json!({
        "scanned_cidr": target_cidr,
        "probed_slice": probed_cidr,
        "probed_hosts": probe_limit,
        "netdisco_sync": netdisco_sync,
        "response": response
    }))
}

fn value_as_vec(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => Vec::new(),
    }
}

fn first_str_key(map: &serde_json::Map<String, Value>) -> Option<String> {
    map.values()
        .find_map(|v| v.get("value").and_then(|s| s.as_str()).or_else(|| v.as_str()))
        .map(str::to_string)
}

fn detect_lldp_socket() -> String {
    if let Ok(env_sock) = std::env::var("OPEN_NGFW_LLDP_SOCKET") {
        let trimmed = env_sock.trim().to_string();
        if !trimmed.is_empty() && std::path::Path::new(&trimmed).exists() {
            return trimmed;
        }
    }
    for candidate in [
        "/run/lldpd/lldpd.socket",
        "/run/lldpd.socket",
        "/var/run/lldpd/lldpd.socket",
        "/var/run/lldpd.socket",
    ] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "/run/lldpd/lldpd.socket".to_string()
}

pub fn get_lldp_neighbors() -> LldpResponse {
    let socket_path = detect_lldp_socket();

    let output = {
        let mut args = vec!["-f", "json", "show", "neighbors", "details"];
        if socket_path != "/run/lldpd/lldpd.socket" {
            args.insert(0, &socket_path);
            args.insert(0, "-u");
        }
        match Command::new("lldpcli").args(&args).output() {
            Ok(o) => o,
            Err(e) => {
                return LldpResponse {
                    daemon_running: false,
                    socket_path,
                    neighbor_count: 0,
                    local_chassis: None,
                    neighbors: Vec::new(),
                    message: Some(format!("lldpcli unavailable: {}", e)),
                };
            }
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return LldpResponse {
            daemon_running: false,
            socket_path,
            neighbor_count: 0,
            local_chassis: None,
            neighbors: Vec::new(),
            message: Some(if stderr.is_empty() {
                "lldpd daemon is not running or socket is not mounted.".to_string()
            } else {
                format!("lldpd socket inactive: {}", stderr)
            }),
        };
    }

    let local_chassis: Option<Value> = {
        let mut cargs = vec!["-f", "json", "show", "chassis"];
        if socket_path != "/run/lldpd/lldpd.socket" {
            cargs.insert(0, &socket_path);
            cargs.insert(0, "-u");
        }
        Command::new("lldpcli")
            .args(&cargs)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
    };

    let parsed: Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(_) => {
            return LldpResponse {
                daemon_running: true,
                socket_path,
                neighbor_count: 0,
                local_chassis,
                neighbors: Vec::new(),
                message: None,
            };
        }
    };

    let mut neighbors = Vec::new();
    let iface_entries = value_as_vec(parsed.get("lldp").and_then(|l| l.get("interface")));

    for entry in iface_entries {
        let Some(iface_map) = entry.as_object() else { continue };
        for (ifname, detail) in iface_map {
            let via = detail.get("via").and_then(|v| v.as_str()).unwrap_or("LLDP").to_string();
            let age = detail.get("age").and_then(|v| v.as_str()).unwrap_or("-").to_string();

            let mut chassis_id = String::new();
            let mut sys_name = String::new();
            let mut sys_descr = String::new();
            let mut mgmt_ips = Vec::new();
            let mut capabilities = Vec::new();

            if let Some(Value::Object(ch_map)) = detail.get("chassis") {
                for (cname, cval) in ch_map {
                    sys_name = cname.clone();
                    if let Some(cid) = cval.get("id").and_then(|i| i.get("value")).and_then(|s| s.as_str()) {
                        chassis_id = cid.to_string();
                    }
                    if let Some(desc) = cval.get("descr").and_then(|s| s.as_str()) {
                        sys_descr = desc.to_string();
                    }
                    for ip_val in value_as_vec(cval.get("mgmt-ip")) {
                        if let Some(ip_s) = ip_val.as_str() {
                            mgmt_ips.push(ip_s.to_string());
                        }
                    }
                    for cap_val in value_as_vec(cval.get("capability")) {
                        if let Some(cap_type) = cap_val.get("type").and_then(|s| s.as_str()) {
                            let enabled = cap_val.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false);
                            if enabled {
                                capabilities.push(cap_type.to_string());
                            }
                        }
                    }
                }
            }

            let port_obj = detail.get("port");
            let port_id = port_obj
                .and_then(|p| p.get("id"))
                .and_then(|i| i.get("value"))
                .and_then(|s| s.as_str())
                .map(str::to_string)
                .or_else(|| port_obj.and_then(|p| p.as_object()).and_then(first_str_key))
                .unwrap_or_else(|| "-".to_string());
            let port_descr = port_obj
                .and_then(|p| p.get("descr"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();

            let mut vlans = Vec::new();
            for v_val in value_as_vec(detail.get("vlan")) {
                if let Some(vid) = v_val.get("vlan-id").and_then(|v| v.as_str()) {
                    let vlabel = v_val.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    if vlabel.is_empty() {
                        vlans.push(vid.to_string());
                    } else {
                        vlans.push(format!("{} ({})", vid, vlabel));
                    }
                }
            }

            neighbors.push(LldpNeighbor {
                local_interface: ifname.clone(),
                via,
                age,
                chassis_id,
                sys_name,
                sys_descr,
                mgmt_ips,
                port_id,
                port_descr,
                vlans,
                capabilities,
            });
        }
    }

    let message = if neighbors.is_empty() {
        Some("lldpd is running; no LLDP/CDP frames received yet on attached links.".to_string())
    } else {
        None
    };

    LldpResponse {
        daemon_running: true,
        socket_path,
        neighbor_count: neighbors.len(),
        local_chassis,
        neighbors,
        message,
    }
}

pub fn build_real_topology() -> Value {
    let fw_hostname = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "Open-NGFW".to_string());
    let ifaces = collect_interface_metadata();
    let gateways = default_gateway_ips();
    let lldp = get_lldp_neighbors();
    let hosts_res = collect_hosts_by_vlan().ok();

    let mut nodes: Vec<String> = vec![fw_hostname.clone()];
    let mut links: Vec<(String, String)> = Vec::new();
    let mut rich_nodes: Vec<Value> = vec![json!({
        "id": "fw:root",
        "label": fw_hostname,
        "node_type": "firewall",
        "meta": "Primary NGFW Control Plane"
    })];
    let mut rich_links: Vec<Value> = Vec::new();

    for gw in &gateways {
        let gw_id = format!("gw:{}", gw);
        nodes.push(format!("Gateway ({})", gw));
        links.push((fw_hostname.clone(), format!("Gateway ({})", gw)));
        rich_nodes.push(json!({
            "id": gw_id,
            "label": gw,
            "node_type": "gateway",
            "meta": "Upstream Default Gateway"
        }));
        rich_links.push(json!({
            "source": "fw:root",
            "target": gw_id,
            "label": "Default Route"
        }));
    }

    for meta in ifaces.values() {
        let if_id = format!("if:{}", meta.name);
        let label = if meta.vlan_id > 0 {
            format!("{} (VLAN {})", meta.name, meta.vlan_id)
        } else {
            meta.name.clone()
        };
        nodes.push(label.clone());
        links.push((fw_hostname.clone(), label.clone()));
        rich_nodes.push(json!({
            "id": if_id,
            "label": label,
            "node_type": if meta.vlan_id > 0 { "vlan" } else { "interface" },
            "meta": meta.subnets.join(", "),
            "operstate": meta.operstate
        }));
        rich_links.push(json!({
            "source": "fw:root",
            "target": if_id,
            "label": meta.operstate
        }));
    }

    for n in &lldp.neighbors {
        let n_id = format!("lldp:{}:{}", n.sys_name, n.port_id);
        let label = format!("{} [{}]", n.sys_name, n.port_id);
        nodes.push(label.clone());
        links.push((n.local_interface.clone(), label.clone()));
        rich_nodes.push(json!({
            "id": n_id,
            "label": n.sys_name,
            "node_type": "lldp_neighbor",
            "meta": format!("{} | Remote Port {} | {}", n.via, n.port_id, n.mgmt_ips.join(", "))
        }));
        rich_links.push(json!({
            "source": format!("if:{}", n.local_interface),
            "target": n_id,
            "label": n.via
        }));
    }

    if let Some(ref hr) = hosts_res {
        let mut known_node_ids: HashSet<String> = rich_nodes
            .iter()
            .filter_map(|n| n.get("id").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        for vg in &hr.vlan_groups {
            if vg.total_hosts == 0 {
                continue;
            }
            let parent_id = format!("if:{}", vg.interface_name);
            if known_node_ids.insert(parent_id.clone()) {
                let (parent_label, parent_meta) = if vg.interface_name == "netdisco" {
                    ("Netdisco Inventory".to_string(), format!("VLAN {} host group", vg.vlan_id))
                } else if let Some(sw) = vg.interface_name.strip_prefix("snmp:") {
                    (format!("SNMP · {}", sw), format!("VLAN {} host group", vg.vlan_id))
                } else {
                    (vg.interface_name.clone(), format!("VLAN {} host group", vg.vlan_id))
                };
                rich_nodes.push(json!({
                    "id": parent_id,
                    "label": parent_label,
                    "node_type": "vlan",
                    "meta": parent_meta
                }));
                rich_links.push(json!({
                    "source": "fw:root",
                    "target": parent_id.clone(),
                    "label": format!("VLAN {}", vg.vlan_id)
                }));
            }
            let h_id = format!("hosts:{}:{}", vg.vlan_id, vg.interface_name);
            let label = format!("{} hosts ({} online)", vg.total_hosts, vg.online_hosts);
            let sample: Vec<Value> = vg
                .hosts
                .iter()
                .take(15)
                .map(|h| {
                    json!({
                        "ip": h.ip_address,
                        "mac": h.mac_address,
                        "vendor": h.vendor,
                        "hostname": h.hostname,
                        "device_type": h.device_type,
                        "state": h.state,
                        "is_gateway": h.is_gateway,
                        "open_ports": h.open_ports,
                        "snmp_sysname": h.snmp_sysname
                    })
                })
                .collect();
            rich_nodes.push(json!({
                "id": h_id,
                "label": label,
                "node_type": "host_group",
                "meta": vg.vlan_name,
                "hosts_detail": sample
            }));
            rich_links.push(json!({
                "source": parent_id,
                "target": h_id,
                "label": format!("VLAN {}", vg.vlan_id)
            }));
        }
    }

    if let Ok(conn) = open_encrypted_connection(&get_db_path(), "Topology") {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT local_device_ip, COALESCE(local_device_name, local_device_ip), local_port,
                    remote_device_name, COALESCE(remote_device_ip, ''), remote_port, protocol
             FROM network_topology_links",
        ) {
            let mut seen_nodes: HashSet<String> = rich_nodes
                .iter()
                .filter_map(|n| n.get("id").and_then(|v| v.as_str()).map(str::to_string))
                .collect();
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            }) {
                for (lip, lname, lport, rname, rip, rport, proto) in rows.flatten() {
                    let lid = format!("sw:{}", lip);
                    if seen_nodes.insert(lid.clone()) {
                        rich_nodes.push(json!({
                            "id": lid,
                            "label": lname,
                            "node_type": "lldp_neighbor",
                            "meta": format!("Managed Switch · {}", lip)
                        }));
                    }
                    let rid = if !rip.is_empty() {
                        format!("sw:{}", rip)
                    } else {
                        format!("lldp:{}:{}", rname, rport)
                    };
                    if seen_nodes.insert(rid.clone()) {
                        rich_nodes.push(json!({
                            "id": rid,
                            "label": rname,
                            "node_type": "lldp_neighbor",
                            "meta": format!("{} Neighbor · {}", proto, if rip.is_empty() { "-" } else { &rip })
                        }));
                    }
                    rich_links.push(json!({
                        "source": lid,
                        "target": rid,
                        "label": format!("{} ({} <-> {})", proto, lport, rport)
                    }));
                }
            }
        }
    }

    json!({
        "nodes": nodes,
        "links": links,
        "rich_nodes": rich_nodes,
        "rich_links": rich_links,
        "lldp": lldp,
        "host_summary": hosts_res.as_ref().map(|h| json!({
            "total_hosts": h.total_hosts,
            "online_hosts": h.online_hosts,
            "total_vlans": h.total_vlans,
            "unique_vendors": h.unique_vendors
        }))
    })
}
