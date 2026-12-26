use std::fs;
use std::path::Path;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::firewall_db::{open_default_db, FirewallRule as DbFirewallRule};
use crate::models::{
    AddressingMode, Direction, FirewallRule, NatRule, NatType, NetworkInterface, Protocol,
    RuleAction,
};
use crate::network_db::open_default_network_db;
use crate::utils::{is_valid_interface_name, is_valid_ip, is_valid_ip_or_cidr, is_valid_netmask, is_valid_port};

const DEFAULT_SNAPSHOT_PATH: &str = "data/preflight_snapshot.json";
const NAT_RULES_PATH: &str = "data/nat_rules.json";
const NAT_RULES_TMP_PATH: &str = "data/nat_rules.json.tmp";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightBackends {
    pub iptables: bool,
    pub ip6tables: bool,
    pub nftables: bool,
    pub firewalld: bool,
    pub ufw: bool,
    #[serde(default)]
    pub external_services: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightInterface {
    pub name: String,
    pub interface_type: String,
    pub addressing_mode: String,
    pub status: Option<String>,
    pub manual_ip: Option<String>,
    pub manual_netmask: Option<String>,
    pub manual_gateway: Option<String>,
    pub manual_dns: Option<String>,
    pub mac_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightFirewallRule {
    pub name: String,
    pub action: String,
    pub protocol: String,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub direction: String,
    pub enabled: bool,
    #[serde(default)]
    pub origin_backend: Option<String>,
    #[serde(default)]
    pub raw_rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightNatRule {
    pub id: Option<String>,
    pub original_ip: String,
    pub translated_ip: String,
    pub nat_type: String,
    pub original_port: Option<u16>,
    pub translated_port: Option<u16>,
    pub enabled: bool,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightSnapshot {
    pub generated_at: String,
    pub hostname: String,
    pub mode: String,
    pub backup_dir: String,
    pub restore_script: String,
    pub detected_backends: PreflightBackends,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub interfaces: Vec<PreflightInterface>,
    #[serde(default)]
    pub firewall_rules: Vec<PreflightFirewallRule>,
    #[serde(default)]
    pub nat_rules: Vec<PreflightNatRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSummary {
    pub imported_interfaces: usize,
    pub imported_firewall_rules: usize,
    pub imported_nat_rules: usize,
    pub skipped_duplicates: usize,
    pub mode: String,
    pub backup_dir: String,
}

pub fn default_snapshot_path() -> String {
    std::env::var("OPEN_NGFW_PREFLIGHT_SNAPSHOT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SNAPSHOT_PATH.to_string())
}

pub fn load_snapshot(path: &str) -> anyhow::Result<PreflightSnapshot> {
    let raw = fs::read_to_string(path)?;
    let snapshot: PreflightSnapshot = serde_json::from_str(&raw)?;
    Ok(snapshot)
}

pub fn read_nat_rules() -> anyhow::Result<Vec<NatRule>> {
    if Path::new(NAT_RULES_PATH).exists() {
        let data = fs::read_to_string(NAT_RULES_PATH)?;
        if data.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&data)?)
    } else {
        Ok(Vec::new())
    }
}

pub fn write_nat_rules_atomic(rules: &[NatRule]) -> anyhow::Result<()> {
    fs::create_dir_all("data")?;
    let payload = serde_json::to_string_pretty(rules)?;
    fs::write(NAT_RULES_TMP_PATH, payload)?;
    fs::rename(NAT_RULES_TMP_PATH, NAT_RULES_PATH)?;
    Ok(())
}

fn sanitize_opt_ip(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_ip(s))
        .map(str::to_string)
}

fn sanitize_opt_ip_or_cidr(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && (s.eq_ignore_ascii_case("any") || is_valid_ip_or_cidr(s)))
        .map(str::to_string)
}

pub fn import_snapshot_into_db(snapshot: &PreflightSnapshot) -> anyhow::Result<ImportSummary> {
    let mut imported_interfaces = 0usize;
    let mut imported_firewall_rules = 0usize;
    let mut imported_nat_rules = 0usize;
    let mut skipped_duplicates = 0usize;

    let now = Utc::now();
    let net_db = open_default_network_db()?;
    let existing_ifaces = net_db.get_interfaces()?;

    for iface in &snapshot.interfaces {
        let name = iface.name.trim();
        if !is_valid_interface_name(name) {
            continue;
        }
        if existing_ifaces.iter().any(|e| e.name == name) {
            skipped_duplicates += 1;
            continue;
        }
        let addressing_mode = match iface.addressing_mode.as_str() {
            "DHCP" => AddressingMode::DHCP,
            "PPPoE" => AddressingMode::PPPoE,
            _ => AddressingMode::Manual,
        };
        let manual_netmask = iface
            .manual_netmask
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty() && is_valid_netmask(m))
            .map(str::to_string);

        let model_iface = NetworkInterface {
            id: 0,
            name: name.to_string(),
            alias: iface.mac_address.clone(),
            interface_type: iface.interface_type.clone(),
            vrf_id: None,
            role: None,
            bandwidth_up: None,
            bandwidth_down: None,
            addressing_mode,
            status: iface.status.clone(),
            manual_ip: sanitize_opt_ip(&iface.manual_ip),
            manual_netmask,
            manual_gateway: sanitize_opt_ip(&iface.manual_gateway),
            manual_dns: sanitize_opt_ip(&iface.manual_dns),
            dhcp_ip: None,
            dhcp_netmask: None,
            dhcp_gateway: None,
            dhcp_dns: None,
            pppoe_username: None,
            pppoe_password: None,
            pppoe_ip: None,
            pppoe_netmask: None,
            pppoe_gateway: None,
            pppoe_dns: None,
            last_renewed: None,
            created_at: now,
            updated_at: now,
        };
        net_db.add_interface(&model_iface)?;
        imported_interfaces += 1;
    }

    if snapshot.mode != "fresh" {
        let fw_db = open_default_db()?;
        let mut existing_rules = fw_db.get_rules()?;

        for rule in &snapshot.firewall_rules {
            let name = rule.name.trim();
            if name.is_empty() {
                continue;
            }
            if let Some(port) = rule.source_port {
                if !is_valid_port(port) {
                    continue;
                }
            }
            if let Some(port) = rule.destination_port {
                if !is_valid_port(port) {
                    continue;
                }
            }
            let src_ip = sanitize_opt_ip_or_cidr(&rule.source_ip);
            let dst_ip = sanitize_opt_ip_or_cidr(&rule.destination_ip);
            if rule.source_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_some() && src_ip.is_none() {
                continue;
            }
            if rule.destination_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_some() && dst_ip.is_none() {
                continue;
            }

            let action = match rule.action.to_ascii_lowercase().as_str() {
                "allow" | "accept" => "ACCEPT".to_string(),
                "deny" | "reject" => "DENY".to_string(),
                _ => "DROP".to_string(),
            };
            let protocol = Some(match rule.protocol.to_ascii_uppercase().as_str() {
                "TCP" => "TCP".to_string(),
                "UDP" => "UDP".to_string(),
                "ICMP" => "ICMP".to_string(),
                _ => "ANY".to_string(),
            });
            let direction = match rule.direction.to_ascii_lowercase().as_str() {
                "inbound" => "Inbound".to_string(),
                "outbound" => "Outbound".to_string(),
                _ => "Both".to_string(),
            };
            let src_port = rule.source_port.map(|p| p as i64);
            let dst_port = rule.destination_port.map(|p| p as i64);

            let is_dup = existing_rules.iter().any(|er| {
                er.name == name
                    && er.src_ip == src_ip
                    && er.dst_ip == dst_ip
                    && er.src_port == src_port
                    && er.dst_port == dst_port
                    && er.protocol == protocol
                    && er.action == action
                    && er.direction == direction
            });
            if is_dup {
                skipped_duplicates += 1;
                continue;
            }

            let db_rule = DbFirewallRule {
                name: name.to_string(),
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol,
                action,
                direction,
                enabled: rule.enabled,
                ..Default::default()
            };
            let inserted_id = fw_db.add_rule(&db_rule)?;
            let mut stored = db_rule;
            stored.id = inserted_id;
            existing_rules.push(stored);
            imported_firewall_rules += 1;
        }

        let mut existing_nat = read_nat_rules()?;
        for nr in &snapshot.nat_rules {
            let orig = nr.original_ip.trim();
            let trans = nr.translated_ip.trim();
            if orig.is_empty() || (!orig.eq_ignore_ascii_case("any") && !is_valid_ip_or_cidr(orig)) {
                continue;
            }
            if trans.is_empty() || !is_valid_ip_or_cidr(trans) {
                continue;
            }
            if let Some(p) = nr.original_port {
                if !is_valid_port(p) {
                    continue;
                }
            }
            if let Some(p) = nr.translated_port {
                if !is_valid_port(p) {
                    continue;
                }
            }

            let nat_type = match nr.nat_type.to_ascii_uppercase().as_str() {
                "DNAT" => NatType::DNAT,
                _ => NatType::SNAT,
            };

            let is_dup = existing_nat.iter().any(|en| {
                en.original_ip == orig
                    && en.translated_ip == trans
                    && matches!((&en.nat_type, &nat_type), (NatType::SNAT, NatType::SNAT) | (NatType::DNAT, NatType::DNAT))
                    && en.original_port == nr.original_port
                    && en.translated_port == nr.translated_port
            });
            if is_dup {
                skipped_duplicates += 1;
                continue;
            }

            let id = nr
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !existing_nat.iter().any(|e| e.id == *s))
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());

            existing_nat.push(NatRule {
                id,
                original_ip: orig.to_string(),
                translated_ip: trans.to_string(),
                nat_type,
                original_port: nr.original_port,
                translated_port: nr.translated_port,
                enabled: nr.enabled,
                comment: nr.comment.clone(),
                interface: None,
                ip_version: "IPv4".to_string(),
                protocol: "TCP/UDP".to_string(),
                source_ip: None,
                source_invert: false,
                source_port: None,
                destination_invert: false,
                original_port_spec: nr.original_port.map(|p| p.to_string()),
                translated_port_spec: nr.translated_port.map(|p| p.to_string()),
                category: None,
                log_enabled: false,
                firewall_rule_mode: "Associated".to_string(),
                created_at: now,
                updated_at: now,
            });
            imported_nat_rules += 1;
        }
        write_nat_rules_atomic(&existing_nat)?;
    }

    Ok(ImportSummary {
        imported_interfaces,
        imported_firewall_rules,
        imported_nat_rules,
        skipped_duplicates,
        mode: snapshot.mode.clone(),
        backup_dir: snapshot.backup_dir.clone(),
    })
}

pub fn reset_managed_rules() -> anyhow::Result<()> {
    let fw_db = open_default_db()?;
    fw_db.clear_rules()?;
    write_nat_rules_atomic(&[])?;
    Ok(())
}

fn resolve_ip_spec(
    raw: &str,
    addr_aliases: &std::collections::HashMap<String, (String, String)>,
) -> String {
    let t = raw.trim();
    if let Some((_atype, val)) = addr_aliases.get(t) {
        return val.trim().to_string();
    }
    t.to_string()
}

fn resolve_port_spec(
    spec_opt: Option<&str>,
    num_opt: Option<u16>,
    port_aliases: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if let Some(raw) = spec_opt.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && *s != "*") {
        let val = port_aliases.get(raw).map(|s| s.as_str()).unwrap_or(raw);
        return Some(val.to_string());
    }
    num_opt.map(|p| p.to_string())
}

fn format_nft_port_expr(raw: &str) -> String {
    let clean = raw.replace(':', "-");
    if clean.contains(',') {
        let parts: Vec<&str> = clean.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        format!("{{ {} }}", parts.join(", "))
    } else {
        clean
    }
}

fn single_port_num(raw: &str) -> Option<u16> {
    raw.trim().parse::<u16>().ok().filter(|p| *p > 0)
}

pub fn export_ruleset(rules: &[FirewallRule], nat_rules: &[NatRule], backend: &str) -> String {
    export_ruleset_with_sets(rules, nat_rules, &[], backend)
}

pub fn export_ruleset_with_sets(
    rules: &[FirewallRule],
    nat_rules: &[NatRule],
    threat_sets: &[(String, String, Vec<String>)],
    backend: &str,
) -> String {
    let addr_aliases = crate::ngfw::resolve_address_alias_map();
    let port_aliases = crate::ngfw::resolve_port_alias_map();
    if backend.eq_ignore_ascii_case("iptables") {
        let mut out = String::from("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n");
        out.push_str("-A INPUT -i lo -j ACCEPT\n");
        out.push_str("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n");
        for rule in rules.iter().filter(|r| r.enabled) {
            let chain = match rule.direction {
                Direction::Inbound => "INPUT",
                Direction::Outbound => "OUTPUT",
                Direction::Both => "FORWARD",
            };
            let target = match rule.action {
                RuleAction::Allow => "ACCEPT",
                RuleAction::Deny => "REJECT",
                RuleAction::Drop => "DROP",
            };
            let mut parts = vec![format!("-A {}", chain)];
            match rule.protocol {
                Protocol::TCP => parts.push("-p tcp".to_string()),
                Protocol::UDP => parts.push("-p udp".to_string()),
                Protocol::ICMP => parts.push("-p icmp".to_string()),
                Protocol::Any => {}
            }
            if let Some(ref s) = rule.source_ip {
                if !s.eq_ignore_ascii_case("any") {
                    parts.push(format!("-s {}", s));
                }
            }
            if let Some(ref d) = rule.destination_ip {
                if !d.eq_ignore_ascii_case("any") {
                    parts.push(format!("-d {}", d));
                }
            }
            if matches!(rule.protocol, Protocol::TCP | Protocol::UDP) {
                if let Some(sp) = rule.source_port {
                    parts.push(format!("--sport {}", sp));
                }
                if let Some(dp) = rule.destination_port {
                    parts.push(format!("--dport {}", dp));
                }
            }
            parts.push(format!("-j {}", target));
            out.push_str(&parts.join(" "));
            out.push('\n');
        }
        out.push_str("COMMIT\n\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n");
        for nr in nat_rules.iter().filter(|r| r.enabled) {
            let orig_ip = resolve_ip_spec(&nr.original_ip, &addr_aliases);
            let trans_ip = resolve_ip_spec(&nr.translated_ip, &addr_aliases);
            let orig_port = resolve_port_spec(nr.original_port_spec.as_deref(), nr.original_port, &port_aliases);
            let trans_port = resolve_port_spec(nr.translated_port_spec.as_deref(), nr.translated_port, &port_aliases);
            match nr.nat_type {
                NatType::SNAT => {
                    let src = if orig_ip.eq_ignore_ascii_case("any") || orig_ip == "*" {
                        "0.0.0.0/0"
                    } else {
                        &orig_ip
                    };
                    if trans_ip == "0.0.0.0/0" {
                        out.push_str(&format!("-A POSTROUTING -s {} -j MASQUERADE\n", src));
                    } else {
                        out.push_str(&format!("-A POSTROUTING -s {} -j SNAT --to-source {}\n", src, trans_ip));
                    }
                }
                NatType::DNAT => {
                    let mut line = String::from("-A PREROUTING");
                    if !orig_ip.eq_ignore_ascii_case("any") && orig_ip != "*" && orig_ip != "0.0.0.0/0" {
                        line.push_str(&format!(" -d {}", orig_ip));
                    }
                    if let Some(ref op) = orig_port {
                        let first = op.split(',').next().unwrap_or(op).trim().replace('-', ":");
                        line.push_str(&format!(" -p tcp --dport {}", first));
                    }
                    if let Some(tp) = trans_port.as_deref().and_then(single_port_num) {
                        line.push_str(&format!(" -j DNAT --to-destination {}:{}", trans_ip, tp));
                    } else {
                        line.push_str(&format!(" -j DNAT --to-destination {}", trans_ip));
                    }
                    out.push_str(&line);
                    out.push('\n');
                }
                NatType::OneToOne => {
                    out.push_str(&format!("-A PREROUTING -d {} -j DNAT --to-destination {}\n", orig_ip, trans_ip));
                    out.push_str(&format!("-A POSTROUTING -s {} -j SNAT --to-source {}\n", trans_ip, orig_ip));
                }
            }
        }
        out.push_str("COMMIT\n");
        return out;
    }

    // Default: nftables
    let mut out = String::from("table inet open_ngfw {\n");
    for (set_name, _action, ips) in threat_sets {
        if ips.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "    set {} {{\n        type ipv4_addr\n        flags interval\n        auto-merge\n        elements = {{ {} }}\n    }}\n",
            set_name,
            ips.join(", ")
        ));
    }
    // Modo IPS: o tráfego encaminhado e permitido vai para a fila do Suricata, que dá o veredito final.
    let ips_queue = crate::engines::nft_queue_statement(&crate::engines::IpsSettings::load());
    for (chain_name, hook, dir_filter) in [
        ("input", "input", Direction::Inbound),
        ("forward", "forward", Direction::Both),
        ("output", "output", Direction::Outbound),
    ] {
        let default_policy = if chain_name == "output" { "accept" } else { "drop" };
        out.push_str(&format!(
            "    chain {} {{\n        type filter hook {} priority 0; policy {};\n",
            chain_name, hook, default_policy
        ));
        if chain_name == "input" {
            out.push_str("        iifname \"lo\" accept\n");
            out.push_str("        ct state established,related accept\n");
        }
        if chain_name == "forward" {
            // Sem isto o tráfego de VOLTA de uma conexão permitida era derrubado pela política `drop` da chain.
            out.push_str("        ct state invalid drop\n");
            out.push_str(&format!("        ct state established,related {}\n", ips_queue.as_deref().unwrap_or("accept")));
        }
        if matches!(chain_name, "input" | "forward") {
            for dos in crate::ngfw::list_dos_policies().unwrap_or_default().into_iter().filter(|d| d.enabled) {
                let mut d_expr = Vec::new();
                let ifn = dos.interface_name.trim();
                if !ifn.is_empty() && !ifn.eq_ignore_ascii_case("any") {
                    d_expr.push(format!("iifname \"{}\"", ifn));
                }
                match dos.attack_type.as_str() {
                    "udp_flood" => d_expr.push("meta l4proto udp".to_string()),
                    "icmp_flood" => d_expr.push("ip protocol icmp".to_string()),
                    "port_scan" => d_expr.push("ct state new tcp flags & (fin|syn|rst|ack) == syn".to_string()),
                    _ => d_expr.push("tcp flags & (fin|syn|rst|ack) == syn".to_string()),
                }
                let pps = dos.threshold_pps.max(1);
                let burst = dos.burst_packets.max(1);
                let verdict = if dos.action.eq_ignore_ascii_case("reject") { "reject" } else { "drop" };
                d_expr.push(format!("limit rate over {}/second burst {} packets counter {}", pps, burst, verdict));
                let dos_name: String = dos.name.chars().filter(|c| *c != '"' && !c.is_control()).collect();
                out.push_str(&format!("        {} comment \"DoS: {}\"\n", d_expr.join(" "), dos_name));
            }
            for (set_name, action, ips) in threat_sets {
                if !ips.is_empty() {
                    let verdict = if action == "reject" { "reject" } else { "drop" };
                    out.push_str(&format!("        ip saddr @{} counter {}\n", set_name, verdict));
                }
            }
        }
        let mut sorted_rules: Vec<&FirewallRule> = rules.iter().filter(|r| r.enabled).collect();
        sorted_rules.sort_by_key(|r| (r.priority, r.id.parse::<i64>().unwrap_or(0)));
        for rule in sorted_rules {
            let matches_dir = matches!(
                (&rule.direction, &dir_filter),
                (Direction::Inbound, Direction::Inbound)
                    | (Direction::Outbound, Direction::Outbound)
                    | (Direction::Both, Direction::Both)
            );
            if !matches_dir {
                continue;
            }
            let mut expr = Vec::new();
            if matches!(chain_name, "input" | "forward") {
                if let Some(ref ifn) = rule.in_interface.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any")) {
                    expr.push(format!("iifname \"{}\"", ifn));
                }
            }
            if matches!(chain_name, "forward" | "output") {
                if let Some(ref ofn) = rule.out_interface.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any")) {
                    expr.push(format!("oifname \"{}\"", ofn));
                }
            }
            let src_resolved = rule
                .source_ip
                .as_deref()
                .map(|s| resolve_ip_spec(s, &addr_aliases))
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && s != "*");
            if let Some(ref s) = src_resolved {
                let family = if s.contains(':') { "ip6" } else { "ip" };
                let op = if rule.source_invert { "!= " } else { "" };
                expr.push(format!("{} saddr {}{}", family, op, s));
            }
            let dst_resolved = rule
                .destination_ip
                .as_deref()
                .map(|d| resolve_ip_spec(d, &addr_aliases))
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && s != "*");
            if let Some(ref d) = dst_resolved {
                let family = if d.contains(':') { "ip6" } else { "ip" };
                let op = if rule.destination_invert { "!= " } else { "" };
                expr.push(format!("{} daddr {}{}", family, op, d));
            }
            let is_v6 = src_resolved.as_deref().map_or(false, |s| s.contains(':'))
                || dst_resolved.as_deref().map_or(false, |d| d.contains(':'));
            let sp_resolved = resolve_port_spec(rule.src_port_spec.as_deref(), rule.source_port, &port_aliases);
            let dp_resolved = resolve_port_spec(rule.dst_port_spec.as_deref(), rule.destination_port, &port_aliases);
            match rule.protocol {
                Protocol::TCP => {
                    if let Some(ref sp) = sp_resolved {
                        expr.push(format!("tcp sport {}", format_nft_port_expr(sp)));
                    }
                    if let Some(ref dp) = dp_resolved {
                        expr.push(format!("tcp dport {}", format_nft_port_expr(dp)));
                    }
                    if sp_resolved.is_none() && dp_resolved.is_none() {
                        expr.push("meta l4proto tcp".to_string());
                    }
                }
                Protocol::UDP => {
                    if let Some(ref sp) = sp_resolved {
                        expr.push(format!("udp sport {}", format_nft_port_expr(sp)));
                    }
                    if let Some(ref dp) = dp_resolved {
                        expr.push(format!("udp dport {}", format_nft_port_expr(dp)));
                    }
                    if sp_resolved.is_none() && dp_resolved.is_none() {
                        expr.push("meta l4proto udp".to_string());
                    }
                }
                Protocol::ICMP => {
                    if is_v6 {
                        expr.push("ip6 nexthdr icmpv6".to_string());
                    } else {
                        expr.push("ip protocol icmp".to_string());
                    }
                }
                Protocol::Any => {
                    if let Some(ref dp) = dp_resolved {
                        expr.push(format!("th dport {}", format_nft_port_expr(dp)));
                    }
                }
            }
            if let Some(ref rl) = rule.rate_limit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if rl.contains('/') && rl.chars().all(|c| c.is_ascii_alphanumeric() || c == '/') {
                    expr.push(format!("limit rate {}", rl));
                }
            }
            if rule.log_traffic {
                expr.push(format!("log prefix \"OPEN-NGFW RULE #{}: \"", rule.id));
            }
            // Policy-Based Routing mark for OPNsense multi-WAN gateway routing
            if let Some(ref gw_name) = rule.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(gws) = crate::ngfw::list_gateways_config() {
                    if let Some(gw_cfg) = gws.iter().find(|g| g.name == *gw_name && !g.disabled) {
                        expr.push(format!("meta mark set 0x{:x}", gw_cfg.fwmark));
                    }
                }
            }
            expr.push("counter".to_string());
            let verdict = match rule.action {
                RuleAction::Allow if chain_name == "forward" => ips_queue.as_deref().unwrap_or("accept"),
                RuleAction::Allow => "accept",
                RuleAction::Deny => "reject",
                RuleAction::Drop => "drop",
            };
            expr.push(verdict.to_string());
            out.push_str(&format!("        {}\n", expr.join(" ")));
        }
        out.push_str("    }\n");
    }
    // Emit Traffic Shaper (QoS) forward chain rules when enabled
    let shaper_list: Vec<_> = crate::ngfw::list_shaper_policies()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.enabled)
        .collect();
    if !shaper_list.is_empty() {
        out.push_str("    chain qos_shaper {\n        type filter hook forward priority -10; policy accept;\n");
        for sp in shaper_list {
            let mut s_expr = Vec::new();
            let ifn = sp.interface_name.trim();
            if !ifn.is_empty() && !ifn.eq_ignore_ascii_case("any") {
                if sp.direction == "in" {
                    s_expr.push(format!("iifname \"{}\"", ifn));
                } else {
                    s_expr.push(format!("oifname \"{}\"", ifn));
                }
            }
            if let Some(ref cidr) = sp.target_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let fam = if cidr.contains(':') { "ip6" } else { "ip" };
                s_expr.push(format!("{} daddr {}", fam, cidr));
            }
            match sp.protocol.as_str() {
                "tcp" | "udp" => s_expr.push(format!("meta l4proto {}", sp.protocol)),
                _ => {}
            }
            let mbps = sp.bandwidth_mbps.max(1);
            let burst_kb = sp.burst_kb.max(64);
            let kbps = mbps.saturating_mul(125);
            let sp_name: String = sp.name.chars().filter(|c| *c != '"' && !c.is_control()).collect();
            let rate_stmt = format!(
                "limit rate over {} kbytes/second burst {} kbytes counter drop comment \"Shaper: {}\"",
                kbps, burst_kb, sp_name
            );
            if sp.direction == "both" && !ifn.is_empty() && !ifn.eq_ignore_ascii_case("any") {
                let mut in_expr = s_expr.clone();
                if let Some(pos) = in_expr.iter().position(|x| x.starts_with("oifname ")) {
                    in_expr[pos] = format!("iifname \"{}\"", ifn);
                }
                in_expr.push(rate_stmt.clone());
                out.push_str(&format!("        {}\n", in_expr.join(" ")));
            }
            s_expr.push(rate_stmt);
            out.push_str(&format!("        {}\n", s_expr.join(" ")));
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n\ntable ip open_ngfw_nat {\n    chain prerouting {\n        type nat hook prerouting priority -100; policy accept;\n");
    for nr in nat_rules.iter().filter(|r| r.enabled && matches!(r.nat_type, NatType::DNAT | NatType::OneToOne)) {
        let orig_ip = resolve_ip_spec(&nr.original_ip, &addr_aliases);
        let trans_ip = resolve_ip_spec(&nr.translated_ip, &addr_aliases);
        if orig_ip.contains(':') || trans_ip.contains(':') {
            continue; // IPv6 não cabe na tabela ip (IPv4) open_ngfw_nat
        }
        if matches!(nr.nat_type, NatType::OneToOne) {
            out.push_str(&format!("        ip daddr {} dnat to {}\n", orig_ip, trans_ip));
            continue;
        }
        let src_ip = nr.source_ip.as_deref().map(|s| resolve_ip_spec(s, &addr_aliases));
        let orig_port = resolve_port_spec(nr.original_port_spec.as_deref(), nr.original_port, &port_aliases);
        let trans_port = resolve_port_spec(nr.translated_port_spec.as_deref(), nr.translated_port, &port_aliases);

        let mut base_expr = Vec::new();
        if let Some(ref ifn) = nr.interface.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any")) {
            base_expr.push(format!("iifname \"{}\"", ifn));
        }
        if let Some(ref sip) = src_ip.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && *s != "*" && *s != "0.0.0.0/0") {
            let op = if nr.source_invert { "!= " } else { "" };
            base_expr.push(format!("ip saddr {}{}", op, sip));
        }
        if !orig_ip.eq_ignore_ascii_case("any") && orig_ip != "*" && orig_ip != "0.0.0.0/0" {
            let op = if nr.destination_invert { "!= " } else { "" };
            base_expr.push(format!("ip daddr {}{}", op, orig_ip));
        }

        let target_stmt = if let Some(tp) = trans_port.as_deref().and_then(single_port_num) {
            format!("dnat to {}:{}", trans_ip, tp)
        } else {
            format!("dnat to {}", trans_ip)
        };
        let log_stmt = if nr.log_enabled { " log prefix \"OPEN-NGFW DNAT: \"" } else { "" };

        let protos: Vec<&str> = match nr.protocol.trim().to_ascii_uppercase().as_str() {
            "TCP" => vec!["tcp"],
            "UDP" => vec!["udp"],
            "TCP/UDP" if orig_port.is_some() => vec!["tcp", "udp"],
            _ => vec![""],
        };

        for p in protos {
            let mut expr = base_expr.clone();
            if let Some(ref op_raw) = orig_port {
                let pfx = if p.is_empty() { "tcp" } else { p };
                expr.push(format!("{} dport {}", pfx, format_nft_port_expr(op_raw)));
            } else if !p.is_empty() {
                expr.push(format!("meta l4proto {}", p));
            }
            if !log_stmt.is_empty() {
                expr.push(log_stmt.trim().to_string());
            }
            expr.push(target_stmt.clone());
            out.push_str(&format!("        {}\n", expr.join(" ")));
        }
    }
    out.push_str("    }\n    chain postrouting {\n        type nat hook postrouting priority 100; policy accept;\n");
    for nr in nat_rules.iter().filter(|r| r.enabled && matches!(r.nat_type, NatType::SNAT | NatType::OneToOne)) {
        let orig_ip = resolve_ip_spec(&nr.original_ip, &addr_aliases);
        let trans_ip = resolve_ip_spec(&nr.translated_ip, &addr_aliases);
        if matches!(nr.nat_type, NatType::OneToOne) {
            out.push_str(&format!("        ip saddr {} snat to {}\n", trans_ip, orig_ip));
            continue;
        }
        let mut expr = Vec::new();
        if !orig_ip.eq_ignore_ascii_case("any") && orig_ip != "*" && orig_ip != "0.0.0.0/0" {
            let op = if nr.source_invert { "!= " } else { "" };
            expr.push(format!("ip saddr {}{}", op, orig_ip));
        }
        if trans_ip == "0.0.0.0/0" {
            expr.push("masquerade".to_string());
        } else {
            expr.push(format!("snat to {}", trans_ip));
        }
        out.push_str(&format!("        {}\n", expr.join(" ")));
    }
    for rule in rules.iter().filter(|r| r.enabled && r.nat_enabled && matches!(r.action, RuleAction::Allow) && matches!(r.direction, Direction::Both)) {
        let mut expr = Vec::new();
        if let Some(ref sip) = rule
            .source_ip
            .as_deref()
            .map(|s| resolve_ip_spec(s, &addr_aliases))
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && s != "*" && !s.contains(':'))
        {
            let op = if rule.source_invert { "!= " } else { "" };
            expr.push(format!("ip saddr {}{}", op, sip));
        }
        if let Some(ref ofn) = rule.out_interface.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any")) {
            expr.push(format!("oifname \"{}\"", ofn));
        }
        expr.push("masquerade".to_string());
        out.push_str(&format!("        {}\n", expr.join(" ")));
    }
    let nat_mode = crate::ngfw::get_outbound_nat_mode();
    if matches!(nat_mode.as_str(), "automatic" | "hybrid") {
        if let Ok(gws) = crate::ngfw::list_gateways_config() {
            for gw in gws.into_iter().filter(|g| !g.disabled && g.is_default) {
                let gw_name: String = gw.name.chars().filter(|c| *c != '"' && !c.is_control()).collect();
                out.push_str(&format!(
                    "        ip saddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} oifname \"{}\" masquerade comment \"Auto-NAT: {}\"\n",
                    gw.interface_name,
                    gw_name
                ));
            }
        }
    }
    out.push_str("    }\n}\n");
    out
}
