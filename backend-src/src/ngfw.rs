use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path as StdPath;
use std::process::Command;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::discovery;
use crate::firewall_db::{get_db_path, open_encrypted_connection};
use crate::logging::{Filter, LogManager, LogType};
use crate::network_db::open_default_network_db;
use crate::preflight::{read_nat_rules, write_nat_rules_atomic};
use crate::telemetry;
use crate::utils::{is_valid_hostname, is_valid_ip, is_valid_ip_or_cidr, parse_sqlite_datetime};

const INTEGRATIONS_PATH: &str = "data/integrations.json";
static INTEGRATIONS_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn integrations_lock() -> &'static AsyncMutex<()> {
    INTEGRATIONS_LOCK.get_or_init(|| AsyncMutex::new(()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressObjectDto {
    pub id: i32,
    pub name: String,
    pub address_type: String,
    pub value: String,
    pub comment: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAddressObjectRequest {
    pub name: String,
    pub address_type: String,
    pub value: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceObjectDto {
    pub id: i32,
    pub name: String,
    pub protocol: String,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    pub comment: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateServiceObjectRequest {
    pub name: String,
    pub protocol: String,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedDto {
    pub id: i64,
    pub name: String,
    pub feed_type: String,
    pub url: String,
    pub action: String,
    pub enabled: bool,
    pub entry_count: i64,
    pub last_synced: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateThreatFeedRequest {
    pub name: String,
    pub feed_type: Option<String>,
    pub url: String,
    pub action: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyslogConfig {
    pub enabled: bool,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub format: String,
    pub facility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElasticsearchConfig {
    pub enabled: bool,
    pub url: String,
    pub index: String,
    pub api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplunkConfig {
    pub enabled: bool,
    pub url: String,
    pub hec_token: String,
    pub index: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    pub secret_header: String,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrowdsecConfig {
    pub enabled: bool,
    pub lapi_url: String,
    pub api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuricataConfig {
    pub enabled: bool,
    pub eve_json_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WazuhConfig {
    pub enabled: bool,
    pub manager_host: String,
    pub manager_port: u16,
    pub agent_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrometheusConfig {
    pub enabled: bool,
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationsConfig {
    pub syslog: SyslogConfig,
    pub elasticsearch: ElasticsearchConfig,
    pub splunk: SplunkConfig,
    pub webhook: WebhookConfig,
    pub crowdsec: CrowdsecConfig,
    pub suricata: SuricataConfig,
    pub wazuh: WazuhConfig,
    pub prometheus: PrometheusConfig,
}

impl Default for IntegrationsConfig {
    fn default() -> Self {
        Self {
            syslog: SyslogConfig {
                enabled: false,
                protocol: "udp".to_string(),
                host: "".to_string(),
                port: 514,
                format: "rfc5424".to_string(),
                facility: "local0".to_string(),
            },
            elasticsearch: ElasticsearchConfig {
                enabled: false,
                url: "".to_string(),
                index: "open-ngfw-logs".to_string(),
                api_key: "".to_string(),
            },
            splunk: SplunkConfig {
                enabled: false,
                url: "".to_string(),
                hec_token: "".to_string(),
                index: "main".to_string(),
            },
            webhook: WebhookConfig {
                enabled: false,
                url: "".to_string(),
                secret_header: "".to_string(),
                events: vec!["threat".to_string(), "rule_change".to_string(), "discovery".to_string()],
            },
            crowdsec: CrowdsecConfig {
                enabled: false,
                lapi_url: "http://127.0.0.1:8080".to_string(),
                api_key: "".to_string(),
            },
            suricata: SuricataConfig {
                enabled: false,
                eve_json_path: "/var/log/suricata/eve.json".to_string(),
            },
            wazuh: WazuhConfig {
                enabled: false,
                manager_host: "".to_string(),
                manager_port: 1514,
                agent_name: "open-ngfw".to_string(),
            },
            prometheus: PrometheusConfig {
                enabled: true,
                endpoint: "/api/metrics".to_string(),
            },
        }
    }
}

// ----------------------------------------------------------------------------
// Address & Service Objects CRUD (SQLCipher)
// ----------------------------------------------------------------------------

pub fn list_address_objects() -> Result<Vec<AddressObjectDto>> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let mut stmt = conn.prepare(
        "SELECT id, name, type, value, comment, COALESCE(created_at, '') FROM address_objects ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(AddressObjectDto {
            id: r.get(0)?,
            name: r.get(1)?,
            address_type: r.get(2)?,
            value: r.get(3)?,
            comment: r.get(4).ok(),
            created_at: r.get(5)?,
        })
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn validate_address_value(addr_type: &str, value: &str) -> Result<()> {
    let val = value.trim();
    if val.is_empty() {
        return Err(anyhow!("Address value must not be empty"));
    }
    match addr_type {
        "host" | "subnet" | "wildcard" => {
            if !is_valid_ip_or_cidr(val) {
                return Err(anyhow!("Invalid IP or CIDR value for type '{}'", addr_type));
            }
        }
        "fqdn" => {
            if !is_valid_hostname(val) {
                return Err(anyhow!("Invalid FQDN hostname"));
            }
        }
        "range" => {
            let Some((start, end)) = val.split_once('-') else {
                return Err(anyhow!("IP range must be start_ip-end_ip"));
            };
            if !is_valid_ip(start.trim()) || !is_valid_ip(end.trim()) {
                return Err(anyhow!("Invalid IP addresses in range"));
            }
        }
        "mac" => {
            let hex: String = val.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if hex.len() != 12 {
                return Err(anyhow!("Invalid MAC address (expected 12 hex chars)"));
            }
        }
        "urltable" => {
            if !val.starts_with("https://") {
                return Err(anyhow!("urltable must use https://"));
            }
        }
        "port" => {
            if !is_valid_port_alias_spec(val) {
                return Err(anyhow!("Invalid port spec (expected port, range start-end, or comma-separated list like 80,443,8601-8605)"));
            }
        }
        _ => return Err(anyhow!("Unsupported address_type (host, network/subnet, range, fqdn, mac, wildcard, port, urltable)")),
    }
    Ok(())
}

pub fn is_valid_port_alias_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    for token in trimmed.split(',') {
        let part = token.trim();
        if part.is_empty() {
            return false;
        }
        let range_split = part.split_once('-').or_else(|| part.split_once(':'));
        if let Some((a, b)) = range_split {
            let Ok(pa) = a.trim().parse::<u16>() else { return false };
            let Ok(pb) = b.trim().parse::<u16>() else { return false };
            if pa == 0 || pb == 0 || pa > pb {
                return false;
            }
        } else {
            let Ok(p) = part.parse::<u16>() else { return false };
            if p == 0 {
                return false;
            }
        }
    }
    true
}

pub fn resolve_address_alias_map() -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    if let Ok(items) = list_address_objects() {
        for item in items {
            if item.address_type != "port" {
                map.insert(item.name, (item.address_type, item.value));
            }
        }
    }
    map
}

pub fn resolve_port_alias_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(items) = list_address_objects() {
        for item in items {
            if item.address_type == "port" {
                map.insert(item.name, item.value);
            }
        }
    }
    if let Ok(svcs) = list_service_objects() {
        for svc in svcs {
            if let Some(dp) = svc.dst_port {
                let t = dp.trim();
                if !t.is_empty() {
                    map.entry(svc.name).or_insert_with(|| t.to_string());
                }
            }
        }
    }
    map
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceGroupDto {
    pub id: i64,
    pub name: String,
    pub members: Vec<String>,
    pub sequence: i64,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateInterfaceGroupRequest {
    pub name: String,
    pub members: Vec<String>,
    pub sequence: Option<i64>,
    pub description: Option<String>,
}

pub fn list_interface_groups() -> Result<Vec<InterfaceGroupDto>> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let mut stmt = conn.prepare(
        "SELECT id, name, members_json, sequence, description, COALESCE(created_at, '') FROM interface_groups ORDER BY sequence ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        let members_raw: String = r.get(2)?;
        let members: Vec<String> = serde_json::from_str(&members_raw).unwrap_or_default();
        Ok(InterfaceGroupDto {
            id: r.get(0)?,
            name: r.get(1)?,
            members,
            sequence: r.get(3)?,
            description: r.get(4).ok(),
            created_at: r.get(5)?,
        })
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

pub fn create_interface_group(req: CreateInterfaceGroupRequest) -> Result<InterfaceGroupDto> {
    let name = req.name.trim();
    if name.is_empty()
        || name.len() > 32
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(anyhow!("Interface group name must be 1..32 alphanumeric/_/- characters"));
    }
    let mut clean_members = Vec::new();
    for m in &req.members {
        let t = m.trim();
        if !t.is_empty() && crate::utils::is_valid_interface_name(t) && !clean_members.contains(&t.to_string()) {
            clean_members.push(t.to_string());
        }
    }
    let seq = req.sequence.unwrap_or(10).clamp(1, 9999);
    let members_json = serde_json::to_string(&clean_members)?;

    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    conn.execute(
        "INSERT INTO interface_groups (name, members_json, sequence, description) VALUES (?1, ?2, ?3, ?4)",
        params![name, members_json, seq, req.description.as_deref().map(str::trim)],
    )?;
    let id = conn.last_insert_rowid();
    Ok(InterfaceGroupDto {
        id,
        name: name.to_string(),
        members: clean_members,
        sequence: seq,
        description: req.description,
        created_at: chrono::Utc::now().to_rfc3339(),
    })
}

pub fn delete_interface_group(id: i64) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let affected = conn.execute("DELETE FROM interface_groups WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

pub fn create_address_object(req: CreateAddressObjectRequest) -> Result<AddressObjectDto> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Address object name must be 1..64 characters"));
    }
    let lowered_type = req.address_type.trim().to_ascii_lowercase();
    let normalized_type = match lowered_type.as_str() {
        "network" => "subnet",
        other => other,
    }
    .to_string();
    let value = req.value.trim();
    validate_address_value(&normalized_type, value)?;

    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    conn.execute(
        "INSERT INTO address_objects (name, type, value, comment) VALUES (?1, ?2, ?3, ?4)",
        params![name, normalized_type, value, req.comment.as_deref().map(str::trim)],
    )?;
    let id = conn.last_insert_rowid() as i32;
    Ok(AddressObjectDto {
        id,
        name: name.to_string(),
        address_type: normalized_type,
        value: value.to_string(),
        comment: req.comment,
        created_at: chrono::Utc::now().to_rfc3339(),
    })
}

pub fn delete_address_object(id: i32) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    // objetos padrão (any, all, localhost, dns_servers) são referenciados por regras e políticas: não podem ser apagados
    let name: Option<String> = conn.query_row("SELECT name FROM address_objects WHERE id = ?1", params![id], |r| r.get(0)).ok();
    if matches!(name.as_deref(), Some("any" | "all" | "localhost" | "dns_servers")) {
        return Err(anyhow!("Built-in address object cannot be deleted"));
    }
    let affected = conn.execute("DELETE FROM address_objects WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

pub fn list_service_objects() -> Result<Vec<ServiceObjectDto>> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let mut stmt = conn.prepare(
        "SELECT id, name, protocol, src_port, dst_port, comment, COALESCE(created_at, '') FROM service_objects ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ServiceObjectDto {
            id: r.get(0)?,
            name: r.get(1)?,
            protocol: r.get(2)?,
            src_port: r.get(3).ok(),
            dst_port: r.get(4).ok(),
            comment: r.get(5).ok(),
            created_at: r.get(6)?,
        })
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn validate_port_spec(spec: &str) -> bool {
    let t = spec.trim();
    if t.is_empty() {
        return true;
    }
    if let Some((a, b)) = t.split_once('-') {
        let Ok(pa) = a.trim().parse::<u16>() else { return false };
        let Ok(pb) = b.trim().parse::<u16>() else { return false };
        return pa > 0 && pb > 0 && pa <= pb;
    }
    t.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

pub fn create_service_object(req: CreateServiceObjectRequest) -> Result<ServiceObjectDto> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Service object name must be 1..64 characters"));
    }
    let proto = req.protocol.trim().to_ascii_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "icmp6" | "any") {
        return Err(anyhow!("Protocol must be tcp, udp, icmp, icmp6, or any"));
    }
    if let Some(ref sp) = req.src_port {
        if !validate_port_spec(sp) {
            return Err(anyhow!("Invalid src_port (expected port or start-end)"));
        }
    }
    if let Some(ref dp) = req.dst_port {
        if !validate_port_spec(dp) {
            return Err(anyhow!("Invalid dst_port (expected port or start-end)"));
        }
    }

    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    conn.execute(
        "INSERT INTO service_objects (name, protocol, src_port, dst_port, comment) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            name,
            proto,
            req.src_port.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            req.dst_port.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            req.comment.as_deref().map(str::trim),
        ],
    )?;
    let id = conn.last_insert_rowid() as i32;
    Ok(ServiceObjectDto {
        id,
        name: name.to_string(),
        protocol: proto,
        src_port: req.src_port,
        dst_port: req.dst_port,
        comment: req.comment,
        created_at: chrono::Utc::now().to_rfc3339(),
    })
}

pub fn delete_service_object(id: i32) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let name: Option<String> = conn.query_row("SELECT name FROM service_objects WHERE id = ?1", params![id], |r| r.get(0)).ok();
    if matches!(name.as_deref(), Some("HTTP" | "HTTPS" | "SSH" | "DNS" | "PING")) {
        return Err(anyhow!("Built-in service object cannot be deleted"));
    }
    let affected = conn.execute("DELETE FROM service_objects WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

// ----------------------------------------------------------------------------
// Threat Intelligence Feeds & nftables Sets
// ----------------------------------------------------------------------------

pub fn ensure_default_threat_feeds() -> Result<()> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM threat_feeds", [], |r| r.get(0))?;
    if count == 0 {
        let presets = [
            (
                "Spamhaus DROP",
                "cidr_list",
                "https://www.spamhaus.org/drop/drop.txt",
                "drop",
            ),
            (
                "Abuse.ch Feodo C2",
                "ip_list",
                "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                "drop",
            ),
            (
                "FireHOL Level 1",
                "cidr_list",
                "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
                "drop",
            ),
        ];
        for (name, ftype, url, action) in presets {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO threat_feeds (name, feed_type, url, action, enabled) VALUES (?1, ?2, ?3, ?4, 0)",
                params![name, ftype, url, action],
            );
        }
    }
    Ok(())
}

pub fn list_threat_feeds() -> Result<Vec<ThreatFeedDto>> {
    ensure_default_threat_feeds()?;
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let mut stmt = conn.prepare(
        "SELECT id, name, feed_type, url, action, enabled, entry_count, last_synced, last_error FROM threat_feeds ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ThreatFeedDto {
            id: r.get(0)?,
            name: r.get(1)?,
            feed_type: r.get(2)?,
            url: r.get(3)?,
            action: r.get(4)?,
            enabled: r.get::<_, i64>(5)? != 0,
            entry_count: r.get(6)?,
            last_synced: r.get(7).ok(),
            last_error: r.get(8).ok(),
        })
    })?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn validate_feed_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err(anyhow!("Threat feed URL must start with https://"));
    }
    let after_scheme = &trimmed["https://".len()..];
    let host_port = after_scheme.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").trim();
    if host.is_empty() {
        return Err(anyhow!("Invalid host in threat feed URL"));
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Err(anyhow!("Threat feed host cannot be localhost"));
    }
    if let Ok(ip) = IpAddr::from_str(host) {
        let disallowed = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if disallowed {
            return Err(anyhow!("Threat feed host cannot target private or loopback IPs"));
        }
    }
    Ok(trimmed.to_string())
}

pub fn create_threat_feed(req: CreateThreatFeedRequest) -> Result<ThreatFeedDto> {
    ensure_default_threat_feeds()?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(anyhow!("Feed name must be 1..80 characters"));
    }
    let url = validate_feed_url(&req.url)?;
    let ftype = req.feed_type.as_deref().unwrap_or("ip_list").trim().to_string();
    let action = match req.action.as_deref().unwrap_or("drop").trim().to_ascii_lowercase().as_str() {
        "reject" | "deny" => "reject",
        _ => "drop",
    }
    .to_string();
    let enabled = req.enabled.unwrap_or(true);

    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    conn.execute(
        "INSERT INTO threat_feeds (name, feed_type, url, action, enabled) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, ftype, url, action, enabled as i64],
    )?;
    let id = conn.last_insert_rowid();

    Ok(ThreatFeedDto {
        id,
        name: name.to_string(),
        feed_type: ftype,
        url,
        action,
        enabled,
        entry_count: 0,
        last_synced: None,
        last_error: None,
    })
}

pub fn toggle_threat_feed(id: i64) -> Result<ThreatFeedDto> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let current: Option<i64> = conn
        .query_row("SELECT enabled FROM threat_feeds WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?;
    let Some(cur) = current else {
        return Err(anyhow!("Threat feed not found"));
    };
    let next = if cur == 0 { 1 } else { 0 };
    conn.execute(
        "UPDATE threat_feeds SET enabled = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
        params![next, id],
    )?;
    let mut row = conn.query_row(
        "SELECT id, name, feed_type, url, action, enabled, entry_count, last_synced, last_error FROM threat_feeds WHERE id = ?1",
        params![id],
        |r| {
            Ok(ThreatFeedDto {
                id: r.get(0)?,
                name: r.get(1)?,
                feed_type: r.get(2)?,
                url: r.get(3)?,
                action: r.get(4)?,
                enabled: r.get::<_, i64>(5)? != 0,
                entry_count: r.get(6)?,
                last_synced: r.get(7).ok(),
                last_error: r.get(8).ok(),
            })
        },
    )?;
    row.enabled = next != 0;
    Ok(row)
}

pub fn delete_threat_feed(id: i64) -> Result<bool> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    let affected = conn.execute("DELETE FROM threat_feeds WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

pub async fn sync_threat_feed(id: i64) -> Result<ThreatFeedDto> {
    let url = tokio::task::spawn_blocking(move || -> Result<String> {
        let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
        let url: Option<String> = conn
            .query_row("SELECT url FROM threat_feeds WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        url.ok_or_else(|| anyhow!("Threat feed not found"))
    })
    .await??;

    validate_feed_url(&url)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("Open-NGFW/0.1")
        .build()?;

    let fetch_res = client.get(&url).send().await;
    let body = match fetch_res {
        Ok(resp) if resp.status().is_success() => {
            let bytes = resp.bytes().await?;
            if bytes.len() > 8 * 1024 * 1024 {
                return Err(anyhow!("Feed exceeds 8MB safety limit"));
            }
            String::from_utf8_lossy(&bytes).to_string()
        }
        Ok(resp) => {
            let msg = format!("HTTP {}", resp.status());
            let _ = record_feed_error(id, &msg);
            return Err(anyhow!("Feed sync failed: {}", msg));
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = record_feed_error(id, &msg);
            return Err(anyhow!("Feed fetch error: {}", msg));
        }
    };

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for line in body.lines() {
        let clean = line.split('#').next().unwrap_or("").split(';').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let token = clean.split_whitespace().next().unwrap_or("").trim();
        if is_valid_ip_or_cidr(token) && seen.insert(token.to_string()) {
            entries.push(token.to_string());
            if entries.len() >= 25_000 {
                break;
            }
        }
    }

    let entries_json = serde_json::to_string(&entries)?;
    let entry_count = entries.len() as i64;

    tokio::task::spawn_blocking(move || -> Result<ThreatFeedDto> {
        let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
        conn.execute(
            "UPDATE threat_feeds SET entries_json = ?1, entry_count = ?2, enabled = 1, last_synced = CURRENT_TIMESTAMP, last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?3",
            params![entries_json, entry_count, id],
        )?;
        conn.query_row(
            "SELECT id, name, feed_type, url, action, enabled, entry_count, last_synced, last_error FROM threat_feeds WHERE id = ?1",
            params![id],
            |r| {
                Ok(ThreatFeedDto {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    feed_type: r.get(2)?,
                    url: r.get(3)?,
                    action: r.get(4)?,
                    enabled: r.get::<_, i64>(5)? != 0,
                    entry_count: r.get(6)?,
                    last_synced: r.get(7).ok(),
                    last_error: r.get(8).ok(),
                })
            },
        )
        .map_err(Into::into)
    })
    .await?
}

fn record_feed_error(id: i64, err: &str) -> Result<()> {
    let conn = open_encrypted_connection(&get_db_path(), "NGFW")?;
    conn.execute(
        "UPDATE threat_feeds SET last_error = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
        params![err, id],
    )?;
    Ok(())
}

pub fn get_enabled_threat_sets() -> Vec<(String, String, Vec<String>)> {
    let Ok(conn) = open_encrypted_connection(&get_db_path(), "NGFW") else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT name, action, COALESCE(entries_json, '[]') FROM threat_feeds WHERE enabled = 1 AND entry_count > 0",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (name, action, entries_raw) in rows.flatten() {
        let slug: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
            .collect();
        if let Ok(entries) = serde_json::from_str::<Vec<String>>(&entries_raw) {
            let v4: Vec<String> = entries
                .into_iter()
                .filter(|ip| !ip.contains(':') && is_valid_ip_or_cidr(ip))
                .collect();
            if !v4.is_empty() {
                out.push((format!("threat_{}", slug), action, v4));
            }
        }
    }
    out
}

pub async fn validate_nftables_ruleset(ruleset: &str) -> Value {
    let tmp_path = format!("/tmp/open_ngfw_validate_{}.nft", Uuid::new_v4());
    if let Err(e) = fs::write(&tmp_path, ruleset) {
        return json!({
            "valid": false,
            "exit_code": -1,
            "stdout": "",
            "stderr": format!("Failed to write temp ruleset: {}", e),
            "lines": ruleset.lines().count()
        });
    }

    let path_clone = tmp_path.clone();
    let res = tokio::task::spawn_blocking(move || Command::new("nft").args(["-c", "-f", &path_clone]).output()).await;
    let _ = fs::remove_file(&tmp_path);

    match res {
        Ok(Ok(out)) => json!({
            "valid": out.status.success(),
            "exit_code": out.status.code().unwrap_or(-1),
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
            "lines": ruleset.lines().count()
        }),
        Ok(Err(e)) => json!({
            "valid": false,
            "exit_code": -1,
            "stdout": "",
            "stderr": format!("Failed to execute nft -c: {}", e),
            "lines": ruleset.lines().count()
        }),
        Err(e) => json!({
            "valid": false,
            "exit_code": -1,
            "stdout": "",
            "stderr": format!("Task error: {}", e),
            "lines": ruleset.lines().count()
        }),
    }
}

// ----------------------------------------------------------------------------
// Integrations Hub (SIEM / SOAR / IDS / Prometheus)
// ----------------------------------------------------------------------------

fn load_integrations_raw() -> IntegrationsConfig {
    let path = StdPath::new(INTEGRATIONS_PATH);
    if !path.exists() {
        return IntegrationsConfig::default();
    }
    match fs::read_to_string(path) {
        Ok(txt) => serde_json::from_str::<IntegrationsConfig>(&txt).unwrap_or_default(),
        Err(_) => IntegrationsConfig::default(),
    }
}

fn save_integrations_raw(cfg: &IntegrationsConfig) -> Result<()> {
    if let Some(parent) = StdPath::new(INTEGRATIONS_PATH).parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = format!("{}.tmp.{}", INTEGRATIONS_PATH, Uuid::new_v4());
    let content = serde_json::to_string_pretty(cfg)?;
    fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, INTEGRATIONS_PATH)?;
    Ok(())
}

fn mask_secret(s: &str) -> String {
    if s.trim().is_empty() {
        "".to_string()
    } else {
        "********".to_string()
    }
}

pub fn mask_integrations(mut cfg: IntegrationsConfig) -> IntegrationsConfig {
    cfg.elasticsearch.api_key = mask_secret(&cfg.elasticsearch.api_key);
    cfg.splunk.hec_token = mask_secret(&cfg.splunk.hec_token);
    cfg.webhook.secret_header = mask_secret(&cfg.webhook.secret_header);
    cfg.crowdsec.api_key = mask_secret(&cfg.crowdsec.api_key);
    cfg
}

pub async fn get_integrations_masked() -> IntegrationsConfig {
    let _g = integrations_lock().lock().await;
    mask_integrations(load_integrations_raw())
}

pub async fn update_integrations(mut incoming: IntegrationsConfig) -> Result<IntegrationsConfig> {
    let _g = integrations_lock().lock().await;
    let existing = load_integrations_raw();

    if incoming.elasticsearch.api_key == "********" {
        incoming.elasticsearch.api_key = existing.elasticsearch.api_key;
    }
    if incoming.splunk.hec_token == "********" {
        incoming.splunk.hec_token = existing.splunk.hec_token;
    }
    if incoming.webhook.secret_header == "********" {
        incoming.webhook.secret_header = existing.webhook.secret_header;
    }
    if incoming.crowdsec.api_key == "********" {
        incoming.crowdsec.api_key = existing.crowdsec.api_key;
    }

    if incoming.suricata.eve_json_path.trim().len() > 0 {
        let p = incoming.suricata.eve_json_path.trim();
        if !p.starts_with("/var/log/suricata/") || !p.ends_with(".json") || p.contains("..") {
            return Err(anyhow!("Invalid Suricata eve_json_path (must be /var/log/suricata/*.json)"));
        }
    }
    if !incoming.syslog.host.trim().is_empty()
        && !is_valid_ip(incoming.syslog.host.trim())
        && !is_valid_hostname(incoming.syslog.host.trim())
    {
        return Err(anyhow!("Invalid syslog host"));
    }
    if !incoming.wazuh.manager_host.trim().is_empty()
        && !is_valid_ip(incoming.wazuh.manager_host.trim())
        && !is_valid_hostname(incoming.wazuh.manager_host.trim())
    {
        return Err(anyhow!("Invalid Wazuh manager host"));
    }

    save_integrations_raw(&incoming)?;
    Ok(mask_integrations(incoming))
}

pub async fn test_integration(name: &str) -> Result<Value> {
    let cfg = {
        let _g = integrations_lock().lock().await;
        load_integrations_raw()
    };
    let t0 = Instant::now();
    let client = reqwest::Client::builder().timeout(Duration::from_secs(6)).build()?;

    match name.to_ascii_lowercase().as_str() {
        "syslog" => {
            let host = cfg.syslog.host.trim();
            if host.is_empty() || (!is_valid_ip(host) && !is_valid_hostname(host)) {
                return Err(anyhow!("Configure a valid syslog host first"));
            }
            let port = cfg.syslog.port;
            let addr = format!("{}:{}", host, port);
            let msg = format!(
                "<134>1 {} open-ngfw open-ngfw - - - Open-NGFW syslog integration test",
                chrono::Utc::now().to_rfc3339()
            );
            if cfg.syslog.protocol.eq_ignore_ascii_case("tcp") {
                let mut stream = tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::TcpStream::connect(&addr),
                )
                .await
                .map_err(|_| anyhow!("Syslog TCP connection timed out"))??;
                stream.write_all(format!("{}\n", msg).as_bytes()).await?;
            } else {
                let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
                sock.send_to(msg.as_bytes(), &addr).await?;
            }
            Ok(json!({
                "ok": true,
                "integration": "syslog",
                "latency_ms": t0.elapsed().as_millis(),
                "message": format!("Sent RFC5424 test event to {} ({})", addr, cfg.syslog.protocol.to_uppercase())
            }))
        }
        "elasticsearch" => {
            let url = cfg.elasticsearch.url.trim().trim_end_matches('/');
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(anyhow!("Configure valid Elasticsearch URL (http/https)"));
            }
            let mut req = client.get(format!("{}/_cluster/health", url));
            if !cfg.elasticsearch.api_key.is_empty() {
                req = req.header("Authorization", format!("ApiKey {}", cfg.elasticsearch.api_key));
            }
            let resp = req.send().await?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            Ok(json!({
                "ok": status.is_success(),
                "integration": "elasticsearch",
                "status_code": status.as_u16(),
                "latency_ms": t0.elapsed().as_millis(),
                "message": if status.is_success() { "Elasticsearch cluster responded" } else { "Elasticsearch check failed" },
                "detail": text.chars().take(300).collect::<String>()
            }))
        }
        "splunk" => {
            let url = cfg.splunk.url.trim().trim_end_matches('/');
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(anyhow!("Configure valid Splunk HEC URL"));
            }
            let resp = client
                .post(format!("{}/services/collector/event", url))
                .header("Authorization", format!("Splunk {}", cfg.splunk.hec_token))
                .json(&json!({
                    "index": cfg.splunk.index,
                    "sourcetype": "open_ngfw:test",
                    "event": { "message": "Open-NGFW Splunk HEC test" }
                }))
                .send()
                .await?;
            let status = resp.status();
            Ok(json!({
                "ok": status.is_success(),
                "integration": "splunk",
                "status_code": status.as_u16(),
                "latency_ms": t0.elapsed().as_millis(),
                "message": format!("Splunk HEC responded with HTTP {}", status.as_u16())
            }))
        }
        "webhook" => {
            let url = cfg.webhook.url.trim();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(anyhow!("Configure valid Webhook URL"));
            }
            let mut req = client.post(url).json(&json!({
                "source": "open-ngfw",
                "event": "integration_test",
                "timestamp": chrono::Utc::now().to_rfc3339()
            }));
            if !cfg.webhook.secret_header.is_empty() {
                req = req.header("X-Open-NGFW-Secret", &cfg.webhook.secret_header);
            }
            let resp = req.send().await?;
            let status = resp.status();
            Ok(json!({
                "ok": status.is_success(),
                "integration": "webhook",
                "status_code": status.as_u16(),
                "latency_ms": t0.elapsed().as_millis(),
                "message": format!("Webhook responded with HTTP {}", status.as_u16())
            }))
        }
        "crowdsec" => {
            let url = cfg.crowdsec.lapi_url.trim().trim_end_matches('/');
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(anyhow!("Configure valid CrowdSec LAPI URL"));
            }
            let mut req = client.get(format!("{}/v1/decisions", url));
            if !cfg.crowdsec.api_key.is_empty() {
                req = req.header("X-Api-Key", &cfg.crowdsec.api_key);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let count = if status.is_success() {
                resp.json::<Value>().await.ok().and_then(|v| v.as_array().map(|a| a.len())).unwrap_or(0)
            } else {
                0
            };
            Ok(json!({
                "ok": status.is_success(),
                "integration": "crowdsec",
                "status_code": status.as_u16(),
                "latency_ms": t0.elapsed().as_millis(),
                "decisions_count": count,
                "message": if status.is_success() { format!("CrowdSec LAPI online ({} active decisions)", count) } else { format!("CrowdSec LAPI HTTP {}", status.as_u16()) }
            }))
        }
        "suricata" => {
            let p = StdPath::new(cfg.suricata.eve_json_path.trim());
            if !p.exists() {
                return Ok(json!({
                    "ok": false,
                    "integration": "suricata",
                    "message": format!("EVE JSON file not found at {} (mount host log path in docker-compose.yml)", p.display())
                }));
            }
            let alerts = read_suricata_eve_alerts(p, 20);
            Ok(json!({
                "ok": true,
                "integration": "suricata",
                "alert_sample_count": alerts.len(),
                "message": format!("Readable Suricata EVE JSON at {} ({} recent alert(s))", p.display(), alerts.len())
            }))
        }
        "wazuh" => {
            let host = cfg.wazuh.manager_host.trim();
            if host.is_empty() {
                let local_exists = StdPath::new("/var/ossec").exists();
                return Ok(json!({
                    "ok": local_exists,
                    "integration": "wazuh",
                    "message": if local_exists { "Local /var/ossec detected" } else { "Configure Wazuh manager_host to test connectivity" }
                }));
            }
            let addr = format!("{}:{}", host, cfg.wazuh.manager_port);
            let res = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;
            let ok = matches!(res, Ok(Ok(_)));
            Ok(json!({
                "ok": ok,
                "integration": "wazuh",
                "latency_ms": t0.elapsed().as_millis(),
                "message": if ok { format!("Wazuh manager TCP reachable at {}", addr) } else { format!("Unable to connect to Wazuh manager {}", addr) }
            }))
        }
        "prometheus" => Ok(json!({
            "ok": true,
            "integration": "prometheus",
            "message": "Prometheus exposition active at GET /api/metrics (Bearer/X-API-Key protected)"
        })),
        _ => Err(anyhow!("Unknown integration '{}'", name)),
    }
}

pub fn read_suricata_eve_alerts(path: &StdPath, limit: usize) -> Vec<Value> {
    // lê só o final do arquivo (o eve.json pode ter GBs; read_to_string carregava tudo na memória)
    if true {
        return crate::engines::read_eve_alerts_tail(path, limit);
    }
    #[allow(unreachable_code)]
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    for line in content.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if v.get("event_type").and_then(|s| s.as_str()) == Some("alert") {
                let alert = v.get("alert");
                alerts.push(json!({
                    "timestamp": v.get("timestamp").and_then(|s| s.as_str()).unwrap_or(""),
                    "source": "suricata",
                    "threat_type": alert.and_then(|a| a.get("category")).and_then(|s| s.as_str()).unwrap_or("IDS Alert"),
                    "threat_name": alert.and_then(|a| a.get("signature")).and_then(|s| s.as_str()).unwrap_or("Unknown Signature"),
                    "severity": match alert.and_then(|a| a.get("severity")).and_then(|n| n.as_i64()).unwrap_or(3) {
                        1 => "critical",
                        2 => "high",
                        3 => "medium",
                        _ => "low"
                    },
                    "src_ip": v.get("src_ip").and_then(|s| s.as_str()).unwrap_or("-"),
                    "dst_ip": v.get("dest_ip").and_then(|s| s.as_str()).unwrap_or("-"),
                    "proto": v.get("proto").and_then(|s| s.as_str()).unwrap_or("-"),
                    "action_taken": alert.and_then(|a| a.get("action")).and_then(|s| s.as_str()).unwrap_or("alert")
                }));
                if alerts.len() >= limit {
                    break;
                }
            }
        }
    }
    alerts
}

pub async fn get_ids_and_threat_events(log_manager: &LogManager) -> Vec<Value> {
    let mut events = Vec::new();

    let cfg = load_integrations_raw();
    if cfg.suricata.enabled {
        let p = StdPath::new(cfg.suricata.eve_json_path.trim());
        if p.exists() {
            events.extend(read_suricata_eve_alerts(p, 50));
        }
    }

    let filter = Filter {
        start_time: None,
        end_time: None,
        log_types: Some(vec![LogType::Security]),
        source_ip: None,
        destination_ip: None,
        user: None,
        action: None,
        severity: None,
        limit: Some(50),
        offset: None,
    };
    if let Ok(entries) = log_manager.query_logs(&filter).await {
        for entry in entries {
            let sev = entry.severity.as_deref().unwrap_or("info");
            let msg = entry
                .data
                .get("message")
                .and_then(|m| m.as_str())
                .or(entry.event_name.as_deref())
                .unwrap_or("Security Event");
            let src_ip = entry
                .source_ip
                .as_deref()
                .or_else(|| entry.data.get("source_ip").and_then(|s| s.as_str()))
                .unwrap_or("-");
            let action = entry
                .action
                .as_deref()
                .or_else(|| entry.data.get("action").and_then(|s| s.as_str()))
                .unwrap_or("logged");
            events.push(json!({
                "timestamp": entry.timestamp.to_rfc3339(),
                "source": "open-ngfw",
                "threat_type": entry.component.as_deref().unwrap_or("Firewall"),
                "threat_name": msg,
                "severity": sev,
                "src_ip": src_ip,
                "dst_ip": entry.destination_ip.as_deref().unwrap_or("-"),
                "action_taken": action
            }));
        }
    }

    events
}

// ----------------------------------------------------------------------------
// Prometheus /metrics Exposition
// ----------------------------------------------------------------------------

pub async fn render_prometheus_metrics(fw_enabled: bool, total_rules: usize, active_rules: usize) -> String {
    let tel = telemetry::collect_system_telemetry();
    let hosts = discovery::collect_hosts_by_vlan().ok();
    let feeds = list_threat_feeds().unwrap_or_default();
    let nat_count = read_nat_rules().map(|n| n.len()).unwrap_or(0);

    let mut out = String::new();
    out.push_str("# HELP open_ngfw_firewall_enabled Whether firewall packet engine is enabled (1=enabled, 0=disabled)\n");
    out.push_str("# TYPE open_ngfw_firewall_enabled gauge\n");
    out.push_str(&format!("open_ngfw_firewall_enabled {}\n", if fw_enabled { 1 } else { 0 }));

    out.push_str("# HELP open_ngfw_firewall_rules_total Total configured firewall rules\n# TYPE open_ngfw_firewall_rules_total gauge\n");
    out.push_str(&format!("open_ngfw_firewall_rules_total {}\n", total_rules));
    out.push_str(&format!("open_ngfw_firewall_rules_active {}\n", active_rules));
    out.push_str(&format!("open_ngfw_nat_rules_total {}\n", nat_count));

    out.push_str("# HELP open_ngfw_cpu_usage_percent Host CPU utilization percentage\n# TYPE open_ngfw_cpu_usage_percent gauge\n");
    out.push_str(&format!("open_ngfw_cpu_usage_percent {}\n", tel.cpu_usage));
    out.push_str("# HELP open_ngfw_memory_usage_percent Host memory utilization percentage\n# TYPE open_ngfw_memory_usage_percent gauge\n");
    out.push_str(&format!("open_ngfw_memory_usage_percent {}\n", tel.memory_usage));
    out.push_str("# HELP open_ngfw_uptime_seconds Host uptime in seconds\n# TYPE open_ngfw_uptime_seconds counter\n");
    out.push_str(&format!("open_ngfw_uptime_seconds {}\n", tel.uptime_seconds));
    out.push_str("# HELP open_ngfw_conntrack_sessions Active kernel conntrack sessions\n# TYPE open_ngfw_conntrack_sessions gauge\n");
    out.push_str(&format!("open_ngfw_conntrack_sessions {}\n", tel.active_connections));

    if let Some(h) = hosts {
        out.push_str(&format!("open_ngfw_discovered_hosts_total {}\n", h.total_hosts));
        out.push_str(&format!("open_ngfw_discovered_hosts_online {}\n", h.online_hosts));
        out.push_str(&format!("open_ngfw_vlans_total {}\n", h.total_vlans));
    }

    let feed_ips: i64 = feeds.iter().filter(|f| f.enabled).map(|f| f.entry_count).sum();
    out.push_str(&format!("open_ngfw_threat_feed_blocked_ips {}\n", feed_ips));

    out.push_str("# HELP open_ngfw_interface_rx_bytes Total received bytes per interface\n# TYPE open_ngfw_interface_rx_bytes counter\n");
    for iface in &tel.interfaces {
        out.push_str(&format!("open_ngfw_interface_rx_bytes{{interface=\"{}\"}} {}\n", iface.name, iface.rx_bytes));
        out.push_str(&format!("open_ngfw_interface_tx_bytes{{interface=\"{}\"}} {}\n", iface.name, iface.tx_bytes));
    }
    out
}

// ----------------------------------------------------------------------------
// Config Backup & Restore (OPNsense/pfSense style JSON snapshot)
// ----------------------------------------------------------------------------

pub async fn export_full_config_backup() -> Result<Value> {
    let fw_rules = tokio::task::spawn_blocking(|| {
        let db = open_encrypted_connection(&get_db_path(), "Backup")?;
        let fw_db = crate::firewall_db::open_default_db()?;
        drop(db);
        fw_db.get_rules()
    })
    .await??;

    let rules_json: Vec<Value> = fw_rules
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "src_port": r.src_port,
                "dst_port": r.dst_port,
                "protocol": r.protocol,
                "action": r.action,
                "direction": r.direction,
                "enabled": r.enabled,
                "priority": r.priority,
                "in_interface": r.in_interface,
                "out_interface": r.out_interface,
                "src_port_spec": r.src_port_spec,
                "dst_port_spec": r.dst_port_spec,
                "nat_enabled": r.nat_enabled,
                "log_traffic": r.log_traffic,
                "rate_limit": r.rate_limit,
                "schedule": r.schedule,
                "comment": r.comment,
                "gateway": r.gateway,
                "source_invert": r.source_invert,
                "destination_invert": r.destination_invert,
                "created_at": parse_sqlite_datetime(&r.created_at).to_rfc3339()
            })
        })
        .collect();

    let nat_rules = read_nat_rules()?;
    let interfaces = tokio::task::spawn_blocking(|| {
        let db = open_default_network_db()?;
        db.get_interfaces()
    })
    .await??;
    let vlans = tokio::task::spawn_blocking(discovery::list_vlans).await??;
    let addresses = tokio::task::spawn_blocking(list_address_objects).await??;
    let services = tokio::task::spawn_blocking(list_service_objects).await??;
    let threat_feeds = tokio::task::spawn_blocking(list_threat_feeds).await??;
    let routes = telemetry::get_live_routes()
        .into_iter()
        .filter(|r| r.source == "configured")
        .collect::<Vec<_>>();
    let integrations = get_integrations_masked().await;

    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "Open-NGFW".to_string());

    let gateways_cfg = list_gateways_config().unwrap_or_default();
    let gateway_groups = list_gateway_groups().unwrap_or_default();
    let shaper = list_shaper_policies().unwrap_or_default();
    let dns_ov = list_dns_overrides().unwrap_or_default();
    let dhcp_s = list_dhcp_scopes().unwrap_or_default();
    let dhcp_l = list_dhcp_static_leases().unwrap_or_default();

    Ok(json!({
        "format": "open-ngfw-config-v1",
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "hostname": host,
        "firewall_rules": rules_json,
        "nat_rules": nat_rules,
        "outbound_nat_mode": get_outbound_nat_mode(),
        "ids_settings": get_ids_settings(),
        "interfaces": interfaces,
        "vlans": vlans,
        "static_routes": routes,
        "gateways": gateways_cfg,
        "gateway_groups": gateway_groups,
        "address_objects": addresses,
        "service_objects": services,
        "shaper_policies": shaper,
        "dns_overrides": dns_ov,
        "dhcp_scopes": dhcp_s,
        "dhcp_static_leases": dhcp_l,
        "threat_feeds": threat_feeds,
        "integrations": integrations
    }))
}

pub async fn restore_config_backup(bundle: Value) -> Result<Value> {
    let mut restored_addrs = 0usize;
    let mut restored_svcs = 0usize;
    let mut restored_vlans = 0usize;
    let mut restored_routes = 0usize;
    let mut restored_feeds = 0usize;

    if let Some(arr) = bundle.get("address_objects").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(name), Some(atype), Some(val)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("address_type").and_then(|v| v.as_str()),
                item.get("value").and_then(|v| v.as_str()),
            ) {
                if create_address_object(CreateAddressObjectRequest {
                    name: name.to_string(),
                    address_type: atype.to_string(),
                    value: val.to_string(),
                    comment: item.get("comment").and_then(|v| v.as_str()).map(str::to_string),
                })
                .is_ok()
                {
                    restored_addrs += 1;
                }
            }
        }
    }

    if let Some(arr) = bundle.get("service_objects").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(name), Some(proto)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("protocol").and_then(|v| v.as_str()),
            ) {
                if create_service_object(CreateServiceObjectRequest {
                    name: name.to_string(),
                    protocol: proto.to_string(),
                    src_port: item.get("src_port").and_then(|v| v.as_str()).map(str::to_string),
                    dst_port: item.get("dst_port").and_then(|v| v.as_str()).map(str::to_string),
                    comment: item.get("comment").and_then(|v| v.as_str()).map(str::to_string),
                })
                .is_ok()
                {
                    restored_svcs += 1;
                }
            }
        }
    }

    if let Some(arr) = bundle.get("vlans").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(vid), Some(name), Some(parent)) = (
                item.get("vlan_id").and_then(|v| v.as_i64()),
                item.get("name").and_then(|v| v.as_str()),
                item.get("parent_interface").and_then(|v| v.as_str()),
            ) {
                if parent != "-"
                    && discovery::create_vlan(discovery::CreateVlanRequest {
                        vlan_id: vid as i32,
                        name: name.to_string(),
                        parent_interface: parent.to_string(),
                        ip_address: item.get("ip_address").and_then(|v| v.as_str()).map(str::to_string),
                        netmask: item.get("netmask").and_then(|v| v.as_str()).map(str::to_string),
                        subnet_cidr: item.get("subnet_cidr").and_then(|v| v.as_str()).map(str::to_string),
                        description: item.get("description").and_then(|v| v.as_str()).map(str::to_string),
                    })
                    .is_ok()
                {
                    restored_vlans += 1;
                }
            }
        }
    }

    if let Some(arr) = bundle.get("static_routes").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(dst), Some(gw)) = (
                item.get("destination").and_then(|v| v.as_str()),
                item.get("gateway").and_then(|v| v.as_str()),
            ) {
                if telemetry::add_static_route(telemetry::CreateStaticRouteRequest {
                    destination: dst.to_string(),
                    gateway: gw.to_string(),
                    interface_name: item.get("interface").and_then(|v| v.as_str()).filter(|s| *s != "-").map(str::to_string),
                    metric: item.get("metric").and_then(|v| v.as_i64()),
                    comment: item.get("comment").and_then(|v| v.as_str()).map(str::to_string),
                })
                .is_ok()
                {
                    restored_routes += 1;
                }
            }
        }
    }

    if let Some(arr) = bundle.get("threat_feeds").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(name), Some(url)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("url").and_then(|v| v.as_str()),
            ) {
                if create_threat_feed(CreateThreatFeedRequest {
                    name: name.to_string(),
                    feed_type: item.get("feed_type").and_then(|v| v.as_str()).map(str::to_string),
                    url: url.to_string(),
                    action: item.get("action").and_then(|v| v.as_str()).map(str::to_string),
                    enabled: item.get("enabled").and_then(|v| v.as_bool()),
                })
                .is_ok()
                {
                    restored_feeds += 1;
                }
            }
        }
    }

    // Preserve NAT rules array only if present and current NAT list is empty (safe non-destructive default)
    if let Some(arr) = bundle.get("nat_rules").and_then(|v| v.as_array()) {
        if read_nat_rules().map(|n| n.is_empty()).unwrap_or(false) && !arr.is_empty() {
            if let Ok(parsed_nat) = serde_json::from_value::<Vec<crate::models::NatRule>>(Value::Array(arr.clone())) {
                let _ = write_nat_rules_atomic(&parsed_nat);
            }
        }
    }

    Ok(json!({
        "status": "restored",
        "restored_address_objects": restored_addrs,
        "restored_service_objects": restored_svcs,
        "restored_vlans": restored_vlans,
        "restored_static_routes": restored_routes,
        "restored_threat_feeds": restored_feeds
    }))
}

pub async fn sync_all_enabled_threat_feeds() {
    let feeds = match tokio::task::spawn_blocking(list_threat_feeds).await {
        Ok(Ok(list)) => list,
        _ => return,
    };
    for feed in feeds.into_iter().filter(|f| f.enabled) {
        if let Err(e) = sync_threat_feed(feed.id as i64).await {
            tracing::warn!("Background threat feed sync failed for {}: {}", feed.name, e);
        }
    }
}

fn open_ngfw_db() -> Result<rusqlite::Connection> {
    Ok(open_encrypted_connection(&get_db_path(), "NGFW")?)
}

fn parse_string_list(raw: Option<String>) -> Vec<String> {
    raw.and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

fn toggle_status_column(table: &str, id: i64) -> Result<bool> {
    let conn = open_ngfw_db()?;
    let sql = format!("SELECT status FROM {} WHERE id = ?1", table);
    let current: Option<String> = conn
        .query_row(&sql, params![id], |r| r.get(0))
        .optional()?;
    let current = current.ok_or_else(|| anyhow!("Profile #{} not found in {}", id, table))?;
    let next = if current == "enabled" { "disabled" } else { "enabled" };
    let upd = format!("UPDATE {} SET status = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2", table);
    conn.execute(&upd, params![next, id])?;
    Ok(next == "enabled")
}

fn toggle_bool_column(table: &str, id: i64) -> Result<bool> {
    let conn = open_ngfw_db()?;
    let sql = format!("SELECT enabled FROM {} WHERE id = ?1", table);
    let current: Option<bool> = conn
        .query_row(&sql, params![id], |r| r.get(0))
        .optional()?;
    let current = current.ok_or_else(|| anyhow!("Policy #{} not found in {}", id, table))?;
    let next = !current;
    let upd = format!("UPDATE {} SET enabled = ?1 WHERE id = ?2", table);
    conn.execute(&upd, params![next, id])?;
    Ok(next)
}

fn delete_by_id(table: &str, id: i64) -> Result<()> {
    let conn = open_ngfw_db()?;
    let sql = format!("DELETE FROM {} WHERE id = ?1", table);
    let affected = conn.execute(&sql, params![id])?;
    if affected == 0 {
        return Err(anyhow!("Record #{} not found in {}", id, table));
    }
    Ok(())
}

// ---------- Protect Layer: Antivirus Profiles ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntivirusProfileDto {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub scan_mode: String,
    pub quarantine: bool,
    pub action: String,
    pub protocols: String,
    pub max_file_size_mb: i64,
    pub engine: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAntivirusProfileRequest {
    pub name: String,
    pub scan_mode: Option<String>,
    pub quarantine: Option<bool>,
    pub action: Option<String>,
    pub protocols: Option<String>,
    pub max_file_size_mb: Option<i64>,
    pub engine: Option<String>,
}

fn ensure_default_antivirus_profiles() -> Result<()> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM antivirus_profiles", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute(
            "INSERT INTO antivirus_profiles (name, status, scan_mode, quarantine, action, protocols, max_file_size_mb, engine)
             VALUES (?1, 'enabled', ?2, ?3, ?4, ?5, ?6, ?7)",
            params!["AV-Strict-Perimeter", "proxy", true, "quarantine", "HTTP,HTTPS,SMTP,FTP", 50, "ClamAV/Flow"],
        )?;
        conn.execute(
            "INSERT INTO antivirus_profiles (name, status, scan_mode, quarantine, action, protocols, max_file_size_mb, engine)
             VALUES (?1, 'enabled', ?2, ?3, ?4, ?5, ?6, ?7)",
            params!["AV-LAN-FastScan", "quick", false, "block", "HTTP,SMB,FTP", 25, "ClamAV/Stream"],
        )?;
    }
    Ok(())
}

pub fn list_antivirus_profiles() -> Result<Vec<AntivirusProfileDto>> {
    ensure_default_antivirus_profiles()?;
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, status, scan_mode, COALESCE(quarantine, 1), action,
                COALESCE(protocols, 'HTTP,HTTPS,SMTP,FTP'), COALESCE(max_file_size_mb, 25),
                COALESCE(engine, 'ClamAV/Flow'), COALESCE(created_at, '')
         FROM antivirus_profiles ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AntivirusProfileDto {
                id: r.get(0)?,
                name: r.get(1)?,
                status: r.get(2)?,
                scan_mode: r.get(3)?,
                quarantine: r.get(4)?,
                action: r.get(5)?,
                protocols: r.get(6)?,
                max_file_size_mb: r.get(7)?,
                engine: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_antivirus_profile(req: CreateAntivirusProfileRequest) -> Result<AntivirusProfileDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Antivirus profile name must be 1..64 characters"));
    }
    let scan_mode = match req.scan_mode.as_deref().unwrap_or("proxy").to_lowercase().as_str() {
        "quick" | "full" | "proxy" => req.scan_mode.as_deref().unwrap_or("proxy").to_lowercase(),
        _ => return Err(anyhow!("scan_mode must be quick, full, or proxy")),
    };
    let action = match req.action.as_deref().unwrap_or("quarantine").to_lowercase().as_str() {
        "block" | "pass" | "quarantine" => req.action.as_deref().unwrap_or("quarantine").to_lowercase(),
        _ => return Err(anyhow!("action must be block, pass, or quarantine")),
    };
    let protocols = req.protocols.unwrap_or_else(|| "HTTP,HTTPS,SMTP,FTP".to_string());
    let max_file_size_mb = req.max_file_size_mb.unwrap_or(25).clamp(1, 2048);
    let engine = req.engine.unwrap_or_else(|| "ClamAV/Flow".to_string());
    let quarantine = req.quarantine.unwrap_or(true);

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO antivirus_profiles (name, status, scan_mode, quarantine, action, protocols, max_file_size_mb, engine)
         VALUES (?1, 'enabled', ?2, ?3, ?4, ?5, ?6, ?7)",
        params![name, scan_mode, quarantine, action, protocols, max_file_size_mb, engine],
    )?;
    let id = conn.last_insert_rowid();
    Ok(list_antivirus_profiles()?.into_iter().find(|p| p.id == id).unwrap_or(AntivirusProfileDto {
        id,
        name,
        status: "enabled".into(),
        scan_mode,
        quarantine,
        action,
        protocols,
        max_file_size_mb,
        engine,
        created_at: String::new(),
    }))
}

pub fn toggle_antivirus_profile(id: i64) -> Result<bool> {
    toggle_status_column("antivirus_profiles", id)
}

pub fn delete_antivirus_profile(id: i64) -> Result<()> {
    delete_by_id("antivirus_profiles", id)
}

// ---------- Protect Layer: Web Filter Profiles ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFilterProfileDto {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub default_action: String,
    pub safe_search: bool,
    pub youtube_restrict: bool,
    pub blocked_categories: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateWebFilterProfileRequest {
    pub name: String,
    pub default_action: Option<String>,
    pub safe_search: Option<bool>,
    pub youtube_restrict: Option<bool>,
    pub blocked_categories: Option<Vec<String>>,
    pub blocked_domains: Option<Vec<String>>,
    pub allowed_domains: Option<Vec<String>>,
}

fn ensure_default_webfilter_profiles() -> Result<()> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM webfilter_profiles", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute(
            "INSERT INTO webfilter_profiles (name, status, default_action, safe_search, youtube_restrict, blocked_categories, blocked_domains, allowed_domains)
             VALUES (?1, 'enabled', 'allow', 1, 1, ?2, ?3, ?4)",
            params![
                "WF-Corporate-Safe",
                r#"["Malware","Phishing","Adult","Gambling","Proxy-Avoidance"]"#,
                r#"["evil-tracker.example"]"#,
                r#"["gov.br","google.com"]"#
            ],
        )?;
        conn.execute(
            "INSERT INTO webfilter_profiles (name, status, default_action, safe_search, youtube_restrict, blocked_categories, blocked_domains, allowed_domains)
             VALUES (?1, 'enabled', 'monitor', 1, 0, ?2, '[]', '[]')",
            params!["WF-Guest-Monitor", r#"["Malware","Phishing"]"#],
        )?;
    }
    Ok(())
}

pub fn list_webfilter_profiles() -> Result<Vec<WebFilterProfileDto>> {
    ensure_default_webfilter_profiles()?;
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, status, default_action, COALESCE(safe_search, 1), COALESCE(youtube_restrict, 0),
                blocked_categories, blocked_domains, allowed_domains, COALESCE(created_at, '')
         FROM webfilter_profiles ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(WebFilterProfileDto {
                id: r.get(0)?,
                name: r.get(1)?,
                status: r.get(2)?,
                default_action: r.get(3)?,
                safe_search: r.get(4)?,
                youtube_restrict: r.get(5)?,
                blocked_categories: parse_string_list(r.get(6)?),
                blocked_domains: parse_string_list(r.get(7)?),
                allowed_domains: parse_string_list(r.get(8)?),
                created_at: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_webfilter_profile(req: CreateWebFilterProfileRequest) -> Result<WebFilterProfileDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Web Filter profile name must be 1..64 characters"));
    }
    let default_action = match req.default_action.as_deref().unwrap_or("allow").to_lowercase().as_str() {
        "block" | "allow" | "monitor" => req.default_action.as_deref().unwrap_or("allow").to_lowercase(),
        _ => return Err(anyhow!("default_action must be block, allow, or monitor")),
    };
    let safe_search = req.safe_search.unwrap_or(true);
    let youtube_restrict = req.youtube_restrict.unwrap_or(false);
    let cats = serde_json::to_string(&req.blocked_categories.unwrap_or_default())?;
    let bdom = serde_json::to_string(&req.blocked_domains.unwrap_or_default())?;
    let adom = serde_json::to_string(&req.allowed_domains.unwrap_or_default())?;

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO webfilter_profiles (name, status, default_action, safe_search, youtube_restrict, blocked_categories, blocked_domains, allowed_domains)
         VALUES (?1, 'enabled', ?2, ?3, ?4, ?5, ?6, ?7)",
        params![name, default_action, safe_search, youtube_restrict, cats, bdom, adom],
    )?;
    let id = conn.last_insert_rowid();
    Ok(list_webfilter_profiles()?.into_iter().find(|p| p.id == id).ok_or_else(|| anyhow!("Created profile missing"))?)
}

pub fn toggle_webfilter_profile(id: i64) -> Result<bool> {
    toggle_status_column("webfilter_profiles", id)
}

pub fn delete_webfilter_profile(id: i64) -> Result<()> {
    delete_by_id("webfilter_profiles", id)
}

// ---------- Protect Layer: Application Control Profiles (L7) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppControlProfileDto {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub default_action: String,
    pub blocked_apps: Vec<String>,
    pub monitored_apps: Vec<String>,
    pub category_actions: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAppControlProfileRequest {
    pub name: String,
    pub default_action: Option<String>,
    pub blocked_apps: Option<Vec<String>>,
    pub monitored_apps: Option<Vec<String>>,
    pub category_actions: Option<Value>,
}

fn ensure_default_appcontrol_profiles() -> Result<()> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM app_control_profiles", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute(
            "INSERT INTO app_control_profiles (name, status, default_action, blocked_apps, monitored_apps, category_actions)
             VALUES (?1, 'enabled', 'allow', ?2, ?3, ?4)",
            params![
                "AppCtrl-Enterprise-L7",
                r#"["BitTorrent","Tor","AnyDesk","TeamViewer"]"#,
                r#"["SSH","RDP","YouTube","WhatsApp"]"#,
                r#"{"P2P":"block","Proxy":"block","Remote-Access":"monitor","Social-Media":"allow"}"#
            ],
        )?;
        conn.execute(
            "INSERT INTO app_control_profiles (name, status, default_action, blocked_apps, monitored_apps, category_actions)
             VALUES (?1, 'enabled', 'monitor', ?2, ?3, ?4)",
            params![
                "AppCtrl-Audit-Only",
                r#"["Tor"]"#,
                r#"["BitTorrent","TikTok","QUIC"]"#,
                r#"{"P2P":"monitor","Streaming":"monitor"}"#
            ],
        )?;
    }
    Ok(())
}

pub fn list_appcontrol_profiles() -> Result<Vec<AppControlProfileDto>> {
    ensure_default_appcontrol_profiles()?;
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, status, default_action, blocked_apps, monitored_apps, category_actions, COALESCE(created_at, '')
         FROM app_control_profiles ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let cat_raw: Option<String> = r.get(6)?;
            let category_actions = cat_raw
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .unwrap_or_else(|| json!({}));
            Ok(AppControlProfileDto {
                id: r.get(0)?,
                name: r.get(1)?,
                status: r.get(2)?,
                default_action: r.get(3)?,
                blocked_apps: parse_string_list(r.get(4)?),
                monitored_apps: parse_string_list(r.get(5)?),
                category_actions,
                created_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_appcontrol_profile(req: CreateAppControlProfileRequest) -> Result<AppControlProfileDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("App Control profile name must be 1..64 characters"));
    }
    let default_action = match req.default_action.as_deref().unwrap_or("allow").to_lowercase().as_str() {
        "allow" | "block" | "monitor" => req.default_action.as_deref().unwrap_or("allow").to_lowercase(),
        _ => return Err(anyhow!("default_action must be allow, block, or monitor")),
    };
    let b_apps = serde_json::to_string(&req.blocked_apps.unwrap_or_default())?;
    let m_apps = serde_json::to_string(&req.monitored_apps.unwrap_or_default())?;
    let cats = serde_json::to_string(&req.category_actions.unwrap_or_else(|| json!({})))?;

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO app_control_profiles (name, status, default_action, blocked_apps, monitored_apps, category_actions)
         VALUES (?1, 'enabled', ?2, ?3, ?4, ?5)",
        params![name, default_action, b_apps, m_apps, cats],
    )?;
    let id = conn.last_insert_rowid();
    Ok(list_appcontrol_profiles()?.into_iter().find(|p| p.id == id).ok_or_else(|| anyhow!("Created profile missing"))?)
}

pub fn toggle_appcontrol_profile(id: i64) -> Result<bool> {
    toggle_status_column("app_control_profiles", id)
}

pub fn delete_appcontrol_profile(id: i64) -> Result<()> {
    delete_by_id("app_control_profiles", id)
}

// ---------- Protect Layer: DoS & Flood Protection Policies ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DosPolicyDto {
    pub id: i64,
    pub name: String,
    pub interface_name: String,
    pub protocol: String,
    pub attack_type: String,
    pub threshold_pps: i64,
    pub burst_packets: i64,
    pub action: String,
    pub enabled: bool,
    pub comment: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDosPolicyRequest {
    pub name: String,
    pub interface_name: Option<String>,
    pub protocol: Option<String>,
    pub attack_type: Option<String>,
    pub threshold_pps: Option<i64>,
    pub burst_packets: Option<i64>,
    pub action: Option<String>,
    pub comment: Option<String>,
}

fn ensure_default_dos_policies() -> Result<()> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM dos_policies", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute(
            "INSERT INTO dos_policies (name, interface_name, protocol, attack_type, threshold_pps, burst_packets, action, enabled, comment)
             VALUES (?1, 'any', 'tcp', 'syn_flood', 250, 500, 'drop', 1, 'Protecao padrao contra TCP SYN Flood')",
            params!["WAN_SYN_Flood_Protect"],
        )?;
        conn.execute(
            "INSERT INTO dos_policies (name, interface_name, protocol, attack_type, threshold_pps, burst_packets, action, enabled, comment)
             VALUES (?1, 'any', 'icmp', 'icmp_flood', 50, 100, 'drop', 1, 'Limitacao de ICMP Echo/Ping Flood')",
            params!["ICMP_Flood_RateLimit"],
        )?;
    }
    Ok(())
}

pub fn list_dos_policies() -> Result<Vec<DosPolicyDto>> {
    ensure_default_dos_policies()?;
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, interface_name, protocol, attack_type, threshold_pps, burst_packets, action, enabled, comment, COALESCE(created_at, '')
         FROM dos_policies ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(DosPolicyDto {
                id: r.get(0)?,
                name: r.get(1)?,
                interface_name: r.get(2)?,
                protocol: r.get(3)?,
                attack_type: r.get(4)?,
                threshold_pps: r.get(5)?,
                burst_packets: r.get(6)?,
                action: r.get(7)?,
                enabled: r.get(8)?,
                comment: r.get(9)?,
                created_at: r.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_dos_policy(req: CreateDosPolicyRequest) -> Result<DosPolicyDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("DoS policy name must be 1..64 characters"));
    }
    let iface = req.interface_name.as_deref().unwrap_or("any").trim().to_string();
    if iface != "any" && !iface.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(anyhow!("Invalid interface_name"));
    }
    let attack_type = match req.attack_type.as_deref().unwrap_or("syn_flood").to_lowercase().as_str() {
        "syn_flood" | "udp_flood" | "icmp_flood" | "port_scan" => {
            req.attack_type.as_deref().unwrap_or("syn_flood").to_lowercase()
        }
        _ => return Err(anyhow!("attack_type must be syn_flood, udp_flood, icmp_flood, or port_scan")),
    };
    let protocol = req
        .protocol
        .unwrap_or_else(|| match attack_type.as_str() {
            "udp_flood" => "udp".into(),
            "icmp_flood" => "icmp".into(),
            _ => "tcp".into(),
        })
        .to_lowercase();
    let threshold_pps = req.threshold_pps.unwrap_or(100).clamp(1, 1_000_000);
    let burst_packets = req.burst_packets.unwrap_or(threshold_pps * 2).clamp(1, 2_000_000);
    let action = match req.action.as_deref().unwrap_or("drop").to_lowercase().as_str() {
        "drop" | "reject" => req.action.as_deref().unwrap_or("drop").to_lowercase(),
        _ => return Err(anyhow!("action must be drop or reject")),
    };

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO dos_policies (name, interface_name, protocol, attack_type, threshold_pps, burst_packets, action, enabled, comment)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
        params![name, iface, protocol, attack_type, threshold_pps, burst_packets, action, req.comment],
    )?;
    let id = conn.last_insert_rowid();
    Ok(list_dos_policies()?.into_iter().find(|p| p.id == id).ok_or_else(|| anyhow!("Created DoS policy missing"))?)
}

pub fn toggle_dos_policy(id: i64) -> Result<bool> {
    toggle_bool_column("dos_policies", id)
}

pub fn delete_dos_policy(id: i64) -> Result<()> {
    delete_by_id("dos_policies", id)
}

// ---------- Protect Layer: SSL/TLS Inspection Profiles ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslInspectionProfileDto {
    pub id: i64,
    pub name: String,
    pub mode: String,
    pub inspect_ports: String,
    pub bypass_categories: Vec<String>,
    pub block_invalid_certs: bool,
    pub enabled: bool,
    pub comment: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateSslInspectionRequest {
    pub name: String,
    pub mode: Option<String>,
    pub inspect_ports: Option<String>,
    pub bypass_categories: Option<Vec<String>>,
    pub block_invalid_certs: Option<bool>,
    pub comment: Option<String>,
}

fn ensure_default_ssl_profiles() -> Result<()> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM ssl_inspection_profiles", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute(
            "INSERT INTO ssl_inspection_profiles (name, mode, inspect_ports, bypass_categories, block_invalid_certs, enabled, comment)
             VALUES (?1, 'certificate-inspection', '443,8443', ?2, 1, 1, ?3)",
            params![
                "SSL-Cert-Inspection",
                r#"["Finance","Healthcare","Government"]"#,
                "Inspecao de SNI/Certificados TLS sem quebra de criptografia"
            ],
        )?;
        conn.execute(
            "INSERT INTO ssl_inspection_profiles (name, mode, inspect_ports, bypass_categories, block_invalid_certs, enabled, comment)
             VALUES (?1, 'deep-inspection', '443,8443,465,993', ?2, 1, 0, ?3)",
            params![
                "SSL-Deep-DPI-Audit",
                r#"["Finance","Healthcare","Government","Banking"]"#,
                "Inspecao profunda TLS (requer CA corporativa instalada nos endpoints)"
            ],
        )?;
    }
    Ok(())
}

pub fn list_ssl_inspection_profiles() -> Result<Vec<SslInspectionProfileDto>> {
    ensure_default_ssl_profiles()?;
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, mode, inspect_ports, bypass_categories, block_invalid_certs, enabled, comment, COALESCE(created_at, '')
         FROM ssl_inspection_profiles ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(SslInspectionProfileDto {
                id: r.get(0)?,
                name: r.get(1)?,
                mode: r.get(2)?,
                inspect_ports: r.get(3)?,
                bypass_categories: parse_string_list(r.get(4)?),
                block_invalid_certs: r.get(5)?,
                enabled: r.get(6)?,
                comment: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_ssl_inspection_profile(req: CreateSslInspectionRequest) -> Result<SslInspectionProfileDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("SSL Inspection profile name must be 1..64 characters"));
    }
    let mode = match req.mode.as_deref().unwrap_or("certificate-inspection").to_lowercase().as_str() {
        "certificate-inspection" | "deep-inspection" | "no-inspection" => {
            req.mode.as_deref().unwrap_or("certificate-inspection").to_lowercase()
        }
        _ => return Err(anyhow!("mode must be certificate-inspection, deep-inspection, or no-inspection")),
    };
    let inspect_ports = req.inspect_ports.unwrap_or_else(|| "443,8443".into());
    if !inspect_ports.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '-' || c == ' ') {
        return Err(anyhow!("Invalid inspect_ports list"));
    }
    let bypass = serde_json::to_string(&req.bypass_categories.unwrap_or_else(|| {
        vec!["Finance".into(), "Healthcare".into(), "Government".into()]
    }))?;
    let block_invalid = req.block_invalid_certs.unwrap_or(true);

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO ssl_inspection_profiles (name, mode, inspect_ports, bypass_categories, block_invalid_certs, enabled, comment)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
        params![name, mode, inspect_ports, bypass, block_invalid, req.comment],
    )?;
    let id = conn.last_insert_rowid();
    Ok(list_ssl_inspection_profiles()?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| anyhow!("Created SSL profile missing"))?)
}

pub fn toggle_ssl_inspection_profile(id: i64) -> Result<bool> {
    toggle_bool_column("ssl_inspection_profiles", id)
}

pub fn delete_ssl_inspection_profile(id: i64) -> Result<()> {
    delete_by_id("ssl_inspection_profiles", id)
}

// ---------- OPNsense Parity: Gateways, Gateway Groups, Outbound NAT, IDS, Shaper, DNS, DHCP, VPN ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfigDto {
    pub id: i64,
    pub name: String,
    pub interface_name: String,
    pub gateway_ip: String,
    pub monitor_ip: Option<String>,
    pub weight: i64,
    pub priority: i64,
    pub is_default: bool,
    pub disabled: bool,
    pub routing_table: i64,
    pub fwmark: i64,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateGatewayRequest {
    pub name: String,
    pub interface_name: String,
    pub gateway_ip: String,
    pub monitor_ip: Option<String>,
    pub weight: Option<i64>,
    pub priority: Option<i64>,
    pub is_default: Option<bool>,
    pub disabled: Option<bool>,
    pub routing_table: Option<i64>,
    pub fwmark: Option<i64>,
    pub description: Option<String>,
}

pub fn list_gateways_config() -> Result<Vec<GatewayConfigDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, interface_name, gateway_ip, monitor_ip, weight, priority, is_default, disabled, routing_table, fwmark, description
         FROM gateways ORDER BY priority ASC, id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(GatewayConfigDto {
                id: r.get(0)?,
                name: r.get(1)?,
                interface_name: r.get(2)?,
                gateway_ip: r.get(3)?,
                monitor_ip: r.get(4).ok(),
                weight: r.get(5)?,
                priority: r.get(6)?,
                is_default: r.get(7)?,
                disabled: r.get(8)?,
                routing_table: r.get(9)?,
                fwmark: r.get(10)?,
                description: r.get(11).ok(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_gateway(req: CreateGatewayRequest) -> Result<GatewayConfigDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Gateway name must be 1..64 characters"));
    }
    let ifn = req.interface_name.trim().to_string();
    if ifn.is_empty() || !ifn.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(anyhow!("Invalid gateway interface_name"));
    }
    let gw_ip = req.gateway_ip.trim().to_string();
    if !is_valid_ip(&gw_ip) {
        return Err(anyhow!("Invalid gateway_ip"));
    }
    if let Some(ref m) = req.monitor_ip {
        if !m.trim().is_empty() && !is_valid_ip(m.trim()) {
            return Err(anyhow!("Invalid monitor_ip"));
        }
    }
    let weight = req.weight.unwrap_or(1).clamp(1, 255);
    let priority = req.priority.unwrap_or(255).clamp(1, 1000);
    let is_def = req.is_default.unwrap_or(false);
    let disabled = req.disabled.unwrap_or(false);
    let rtable = req.routing_table.unwrap_or(100).clamp(1, 252);
    let fwmark = req.fwmark.unwrap_or(1).clamp(1, 65535);

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO gateways (name, interface_name, gateway_ip, monitor_ip, weight, priority, is_default, disabled, routing_table, fwmark, description)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![name, ifn, gw_ip, req.monitor_ip, weight, priority, is_def, disabled, rtable, fwmark, req.description],
    )?;
    let id = conn.last_insert_rowid();
    Ok(GatewayConfigDto {
        id,
        name,
        interface_name: ifn,
        gateway_ip: gw_ip,
        monitor_ip: req.monitor_ip,
        weight,
        priority,
        is_default: is_def,
        disabled,
        routing_table: rtable,
        fwmark,
        description: req.description,
    })
}

pub fn delete_gateway(id: i64) -> Result<()> {
    delete_by_id("gateways", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayGroupDto {
    pub id: i64,
    pub name: String,
    pub tier1_gateways: Vec<String>,
    pub tier2_gateways: Vec<String>,
    pub trigger_condition: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateGatewayGroupRequest {
    pub name: String,
    pub tier1_gateways: Vec<String>,
    pub tier2_gateways: Option<Vec<String>>,
    pub trigger_condition: Option<String>,
    pub description: Option<String>,
}

pub fn list_gateway_groups() -> Result<Vec<GatewayGroupDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, tier1_gateways, tier2_gateways, trigger_condition, description FROM gateway_groups ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(GatewayGroupDto {
                id: r.get(0)?,
                name: r.get(1)?,
                tier1_gateways: parse_string_list(r.get(2).ok()),
                tier2_gateways: parse_string_list(r.get(3).ok()),
                trigger_condition: r.get(4)?,
                description: r.get(5).ok(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_gateway_group(req: CreateGatewayGroupRequest) -> Result<GatewayGroupDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Gateway group name must be 1..64 characters"));
    }
    let trigger = match req.trigger_condition.as_deref().unwrap_or("down").to_lowercase().as_str() {
        "down" | "packet_loss" | "high_latency" => req.trigger_condition.as_deref().unwrap_or("down").to_lowercase(),
        _ => return Err(anyhow!("trigger_condition must be down, packet_loss, or high_latency")),
    };
    let t1 = serde_json::to_string(&req.tier1_gateways)?;
    let t2_vec = req.tier2_gateways.unwrap_or_default();
    let t2 = serde_json::to_string(&t2_vec)?;

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO gateway_groups (name, tier1_gateways, tier2_gateways, trigger_condition, description) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, t1, t2, trigger, req.description],
    )?;
    let id = conn.last_insert_rowid();
    Ok(GatewayGroupDto {
        id,
        name,
        tier1_gateways: req.tier1_gateways,
        tier2_gateways: t2_vec,
        trigger_condition: trigger,
        description: req.description,
    })
}

pub fn delete_gateway_group(id: i64) -> Result<()> {
    delete_by_id("gateway_groups", id)
}

fn get_setting(key: &str) -> Option<String> {
    let conn = open_ngfw_db().ok()?;
    conn.query_row("SELECT value FROM ngfw_settings WHERE key = ?1", params![key], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}

fn set_setting(key: &str, value: &str) -> Result<()> {
    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO ngfw_settings (key, value, updated_at) VALUES (?1, ?2, CURRENT_TIMESTAMP)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
        params![key, value],
    )?;
    Ok(())
}

pub fn get_outbound_nat_mode() -> String {
    get_setting("outbound_nat_mode").unwrap_or_else(|| "hybrid".to_string())
}

pub fn set_outbound_nat_mode(mode: &str) -> Result<String> {
    let norm = mode.trim().to_ascii_lowercase();
    if !matches!(norm.as_str(), "automatic" | "hybrid" | "manual" | "disabled") {
        return Err(anyhow!("Outbound NAT mode must be automatic, hybrid, manual, or disabled"));
    }
    set_setting("outbound_nat_mode", &norm)?;
    Ok(norm)
}

/// Valor bruto salvo (sem validar), para o módulo engines migrar o formato antigo.
pub fn get_ids_settings_raw() -> Option<Value> {
    get_setting("ids_settings").and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

pub fn set_ids_settings_raw(v: &Value) -> Result<()> {
    set_setting("ids_settings", &serde_json::to_string(v)?)
}

pub fn get_setting_pub(key: &str) -> Option<String> {
    get_setting(key)
}

pub fn set_setting_pub(key: &str, value: &str) -> Result<()> {
    set_setting(key, value)
}

/// Configuração do IPS já validada (migra o formato antigo `ips_inline`).
pub fn get_ids_settings() -> Value {
    crate::engines::IpsSettings::load().to_value()
}

/// Antes aceitava qualquer JSON (inclusive `eve_log_path` apontando para qualquer arquivo do host).
pub fn set_ids_settings(cfg: Value) -> Result<Value> {
    let s = crate::engines::IpsSettings::from_value(&cfg)?;
    let v = s.to_value();
    set_ids_settings_raw(&v)?;
    Ok(v)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShaperPolicyDto {
    pub id: i64,
    pub name: String,
    pub interface_name: String,
    pub direction: String,
    pub bandwidth_mbps: i64,
    pub burst_kb: i64,
    pub priority: i64,
    pub target_cidr: Option<String>,
    pub protocol: String,
    pub dscp: Option<String>,
    pub enabled: bool,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateShaperPolicyRequest {
    pub name: String,
    pub interface_name: Option<String>,
    pub direction: Option<String>,
    pub bandwidth_mbps: i64,
    pub burst_kb: Option<i64>,
    pub priority: Option<i64>,
    pub target_cidr: Option<String>,
    pub protocol: Option<String>,
    pub dscp: Option<String>,
    pub comment: Option<String>,
}

pub fn list_shaper_policies() -> Result<Vec<ShaperPolicyDto>> {
    let conn = open_ngfw_db()?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM shaper_policies", [], |r| r.get(0)).unwrap_or(0);
    if count == 0 {
        let _ = conn.execute(
            "INSERT INTO shaper_policies (name, interface_name, direction, bandwidth_mbps, burst_kb, priority, protocol, dscp, enabled, comment)
             VALUES ('QoS-VoIP-SIP-Priority', 'any', 'both', 50, 256, 1, 'udp', 'EF', 1, 'Prioridade QoS para telefonia VoIP/SIP')",
            [],
        );
    }
    let mut stmt = conn.prepare(
        "SELECT id, name, interface_name, direction, bandwidth_mbps, burst_kb, priority, target_cidr, protocol, dscp, enabled, comment
         FROM shaper_policies ORDER BY priority ASC, id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ShaperPolicyDto {
                id: r.get(0)?,
                name: r.get(1)?,
                interface_name: r.get(2)?,
                direction: r.get(3)?,
                bandwidth_mbps: r.get(4)?,
                burst_kb: r.get(5)?,
                priority: r.get(6)?,
                target_cidr: r.get(7).ok(),
                protocol: r.get(8)?,
                dscp: r.get(9).ok(),
                enabled: r.get(10)?,
                comment: r.get(11).ok(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_shaper_policy(req: CreateShaperPolicyRequest) -> Result<ShaperPolicyDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Shaper policy name must be 1..64 characters"));
    }
    if let Some(ref cidr) = req.target_cidr {
        if !cidr.trim().is_empty() && !is_valid_ip_or_cidr(cidr.trim()) {
            return Err(anyhow!("Invalid target_cidr"));
        }
    }
    let ifn = req.interface_name.unwrap_or_else(|| "any".into()).trim().to_string();
    if !ifn.eq_ignore_ascii_case("any") && !is_valid_interface_name(&ifn) {
        return Err(anyhow!("Invalid interface_name"));
    }
    let dir = req.direction.unwrap_or_else(|| "both".into()).to_lowercase();
    let bw = req.bandwidth_mbps.clamp(1, 100_000);
    let burst = req.burst_kb.unwrap_or(512).clamp(64, 65535);
    let prio = req.priority.unwrap_or(3).clamp(1, 7);
    let proto = req.protocol.unwrap_or_else(|| "any".into()).to_lowercase();

    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO shaper_policies (name, interface_name, direction, bandwidth_mbps, burst_kb, priority, target_cidr, protocol, dscp, enabled, comment)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10)",
        params![name, ifn, dir, bw, burst, prio, req.target_cidr, proto, req.dscp, req.comment],
    )?;
    let id = conn.last_insert_rowid();
    Ok(ShaperPolicyDto {
        id,
        name,
        interface_name: ifn,
        direction: dir,
        bandwidth_mbps: bw,
        burst_kb: burst,
        priority: prio,
        target_cidr: req.target_cidr,
        protocol: proto,
        dscp: req.dscp,
        enabled: true,
        comment: req.comment,
    })
}

pub fn toggle_shaper_policy(id: i64) -> Result<bool> {
    toggle_bool_column("shaper_policies", id)
}

pub fn delete_shaper_policy(id: i64) -> Result<()> {
    delete_by_id("shaper_policies", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsOverrideDto {
    pub id: i64,
    pub hostname: String,
    pub domain: String,
    pub ip_address: String,
    pub record_type: String,
    pub comment: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDnsOverrideRequest {
    pub hostname: String,
    pub domain: String,
    pub ip_address: String,
    pub record_type: Option<String>,
    pub comment: Option<String>,
}

pub fn list_dns_overrides() -> Result<Vec<DnsOverrideDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, hostname, domain, ip_address, record_type, comment, enabled FROM dns_overrides ORDER BY domain ASC, hostname ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(DnsOverrideDto {
                id: r.get(0)?,
                hostname: r.get(1)?,
                domain: r.get(2)?,
                ip_address: r.get(3)?,
                record_type: r.get(4)?,
                comment: r.get(5).ok(),
                enabled: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_dns_override(req: CreateDnsOverrideRequest) -> Result<DnsOverrideDto> {
    let host = req.hostname.trim().to_string();
    let dom = req.domain.trim().to_string();
    let ip = req.ip_address.trim().to_string();
    if (host != "@" && !is_valid_hostname(&host)) || !is_valid_hostname(&dom) {
        return Err(anyhow!("Valid hostname and domain required"));
    }
    if !is_valid_ip(&ip) {
        return Err(anyhow!("Invalid ip_address"));
    }
    let rtype = req.record_type.unwrap_or_else(|| "A".into()).to_uppercase();
    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO dns_overrides (hostname, domain, ip_address, record_type, comment, enabled) VALUES (?1, ?2, ?3, ?4, ?5, 1)",
        params![host, dom, ip, rtype, req.comment],
    )?;
    let id = conn.last_insert_rowid();
    Ok(DnsOverrideDto {
        id,
        hostname: host,
        domain: dom,
        ip_address: ip,
        record_type: rtype,
        comment: req.comment,
        enabled: true,
    })
}

pub fn delete_dns_override(id: i64) -> Result<()> {
    delete_by_id("dns_overrides", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpScopeDto {
    pub id: i64,
    pub interface_name: String,
    pub subnet_cidr: String,
    pub range_start: String,
    pub range_end: String,
    pub gateway: Option<String>,
    pub dns_servers: Option<String>,
    pub lease_time_sec: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDhcpScopeRequest {
    pub interface_name: String,
    pub subnet_cidr: String,
    pub range_start: String,
    pub range_end: String,
    pub gateway: Option<String>,
    pub dns_servers: Option<String>,
    pub lease_time_sec: Option<i64>,
}

pub fn list_dhcp_scopes() -> Result<Vec<DhcpScopeDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, interface_name, subnet_cidr, range_start, range_end, gateway, dns_servers, lease_time_sec, enabled FROM dhcp_scopes ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(DhcpScopeDto {
                id: r.get(0)?,
                interface_name: r.get(1)?,
                subnet_cidr: r.get(2)?,
                range_start: r.get(3)?,
                range_end: r.get(4)?,
                gateway: r.get(5).ok(),
                dns_servers: r.get(6).ok(),
                lease_time_sec: r.get(7)?,
                enabled: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_dhcp_scope(req: CreateDhcpScopeRequest) -> Result<DhcpScopeDto> {
    let ifn = req.interface_name.trim().to_string();
    let cidr = req.subnet_cidr.trim().to_string();
    let r_start = req.range_start.trim().to_string();
    let r_end = req.range_end.trim().to_string();
    if ifn.is_empty() || !is_valid_ip_or_cidr(&cidr) || !is_valid_ip(&r_start) || !is_valid_ip(&r_end) {
        return Err(anyhow!("Invalid DHCP scope parameters"));
    }
    let lease = req.lease_time_sec.unwrap_or(86400).clamp(60, 2_592_000);
    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO dhcp_scopes (interface_name, subnet_cidr, range_start, range_end, gateway, dns_servers, lease_time_sec, enabled)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
        params![ifn, cidr, r_start, r_end, req.gateway, req.dns_servers, lease],
    )?;
    let id = conn.last_insert_rowid();
    Ok(DhcpScopeDto {
        id,
        interface_name: ifn,
        subnet_cidr: cidr,
        range_start: r_start,
        range_end: r_end,
        gateway: req.gateway,
        dns_servers: req.dns_servers,
        lease_time_sec: lease,
        enabled: true,
    })
}

pub fn delete_dhcp_scope(id: i64) -> Result<()> {
    delete_by_id("dhcp_scopes", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStaticLeaseDto {
    pub id: i64,
    pub mac_address: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub vlan_id: i64,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDhcpStaticLeaseRequest {
    pub mac_address: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub vlan_id: Option<i64>,
    pub comment: Option<String>,
}

pub fn list_dhcp_static_leases() -> Result<Vec<DhcpStaticLeaseDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, mac_address, ip_address, hostname, vlan_id, comment FROM dhcp_static_leases ORDER BY ip_address ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(DhcpStaticLeaseDto {
                id: r.get(0)?,
                mac_address: r.get(1)?,
                ip_address: r.get(2)?,
                hostname: r.get(3).ok(),
                vlan_id: r.get(4)?,
                comment: r.get(5).ok(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_dhcp_static_lease(req: CreateDhcpStaticLeaseRequest) -> Result<DhcpStaticLeaseDto> {
    let mac = req.mac_address.trim().to_ascii_uppercase();
    let ip = req.ip_address.trim().to_string();
    if mac.len() != 17 || !is_valid_ip(&ip) {
        return Err(anyhow!("Valid MAC (XX:XX:XX:XX:XX:XX) and IP required"));
    }
    let vid = req.vlan_id.unwrap_or(0);
    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO dhcp_static_leases (mac_address, ip_address, hostname, vlan_id, comment) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![mac, ip, req.hostname, vid, req.comment],
    )?;
    let id = conn.last_insert_rowid();
    Ok(DhcpStaticLeaseDto {
        id,
        mac_address: mac,
        ip_address: ip,
        hostname: req.hostname,
        vlan_id: vid,
        comment: req.comment,
    })
}

pub fn delete_dhcp_static_lease(id: i64) -> Result<()> {
    delete_by_id("dhcp_static_leases", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnTunnelDto {
    pub id: i64,
    pub name: String,
    pub tunnel_type: String,
    pub status: String,
    pub local_gateway: Option<String>,
    pub remote_gateway: Option<String>,
    pub local_subnet: Option<String>,
    pub remote_subnet: Option<String>,
    pub listen_port: Option<i64>,
    pub public_key: Option<String>,
    pub enabled: bool,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateVpnTunnelRequest {
    pub name: String,
    pub tunnel_type: String,
    pub local_gateway: Option<String>,
    pub remote_gateway: Option<String>,
    pub local_subnet: Option<String>,
    pub remote_subnet: Option<String>,
    pub listen_port: Option<i64>,
    pub public_key: Option<String>,
    pub psk: Option<String>,
    pub comment: Option<String>,
}

pub fn list_vpn_tunnels() -> Result<Vec<VpnTunnelDto>> {
    let conn = open_ngfw_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, type, status, local_gateway, remote_gateway, local_subnet, remote_subnet, listen_port, public_key, COALESCE(enabled, 1), comment
         FROM vpn_tunnels ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(VpnTunnelDto {
                id: r.get(0)?,
                name: r.get(1)?,
                tunnel_type: r.get(2)?,
                status: r.get(3)?,
                local_gateway: r.get(4).ok(),
                remote_gateway: r.get(5).ok(),
                local_subnet: r.get(6).ok(),
                remote_subnet: r.get(7).ok(),
                listen_port: r.get(8).ok(),
                public_key: r.get(9).ok(),
                enabled: r.get::<_, i64>(10).unwrap_or(1) != 0,
                comment: r.get(11).ok(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn create_vpn_tunnel(req: CreateVpnTunnelRequest) -> Result<VpnTunnelDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!("Tunnel name must be 1..64 characters"));
    }
    let ttype = req.tunnel_type.trim().to_lowercase();
    if !matches!(ttype.as_str(), "wireguard" | "ipsec" | "openvpn" | "ssl" | "l2tp") {
        return Err(anyhow!("tunnel_type must be wireguard, ipsec, openvpn, ssl, or l2tp"));
    }
    let conn = open_ngfw_db()?;
    conn.execute(
        "INSERT INTO vpn_tunnels (name, type, status, local_gateway, remote_gateway, local_subnet, remote_subnet, psk, listen_port, public_key, enabled, comment)
         VALUES (?1, ?2, 'configured', ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10)",
        params![
            name,
            ttype,
            req.local_gateway,
            req.remote_gateway,
            req.local_subnet,
            req.remote_subnet,
            req.psk,
            req.listen_port,
            req.public_key,
            req.comment
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok(VpnTunnelDto {
        id,
        name,
        tunnel_type: ttype,
        status: "configured".to_string(),
        local_gateway: req.local_gateway,
        remote_gateway: req.remote_gateway,
        local_subnet: req.local_subnet,
        remote_subnet: req.remote_subnet,
        listen_port: req.listen_port,
        public_key: req.public_key,
        enabled: true,
        comment: req.comment,
    })
}

pub fn toggle_vpn_tunnel(id: i64) -> Result<bool> {
    toggle_bool_column("vpn_tunnels", id)
}

pub fn delete_vpn_tunnel(id: i64) -> Result<()> {
    delete_by_id("vpn_tunnels", id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetdiscoConfigDto {
    pub url: String,
    pub username: String,
    pub password: String,
    pub default_subnet: String,
    pub enabled: bool,
    pub sync_vlan_nodes: bool,
    pub sync_lldp_ports: bool,
    pub last_synced: Option<String>,
    pub last_summary: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveNetdiscoConfigRequest {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub default_subnet: Option<String>,
    pub enabled: Option<bool>,
    pub sync_vlan_nodes: Option<bool>,
    pub sync_lldp_ports: Option<bool>,
}

fn default_netdisco_config() -> NetdiscoConfigDto {
    let url = std::env::var("OPEN_NGFW_NETDISCO_URL").unwrap_or_default();
    let default_subnet = std::env::var("OPEN_NGFW_NETDISCO_SUBNET")
        .unwrap_or_else(|_| "10.0.0.0/8".to_string());
    NetdiscoConfigDto {
        url: url.trim_end_matches('/').to_string(),
        username: String::new(),
        password: String::new(),
        default_subnet,
        enabled: false,
        sync_vlan_nodes: true,
        sync_lldp_ports: true,
        last_synced: None,
        last_summary: None,
    }
}

fn validate_netdisco_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_whitespace) {
        return Err(anyhow!("Invalid Netdisco base URL"));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| anyhow!("Malformed Netdisco URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!("Netdisco URL must use http:// or https://"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!("Netdisco URL must not contain embedded credentials"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Netdisco URL must include a hostname or IP"))?;
    if host.eq_ignore_ascii_case("169.254.169.254") || host.eq_ignore_ascii_case("metadata.google.internal") {
        return Err(anyhow!("Netdisco URL host is blocked for security"));
    }
    Ok(trimmed.to_string())
}

pub fn get_netdisco_config_raw() -> NetdiscoConfigDto {
    get_setting("netdisco_config")
        .and_then(|raw| serde_json::from_str::<NetdiscoConfigDto>(&raw).ok())
        .map(|mut c| {
            if c.url.trim().is_empty() {
                c.url = default_netdisco_config().url;
            }
            if c.default_subnet.trim().is_empty() {
                c.default_subnet = "10.0.0.0/16".to_string();
            }
            c
        })
        .unwrap_or_else(default_netdisco_config)
}

pub fn get_netdisco_config_masked() -> NetdiscoConfigDto {
    let mut cfg = get_netdisco_config_raw();
    if !cfg.password.is_empty() {
        cfg.password = "********".to_string();
    }
    cfg
}

pub fn save_netdisco_config(req: SaveNetdiscoConfigRequest) -> Result<NetdiscoConfigDto> {
    let prev = get_netdisco_config_raw();
    let url = validate_netdisco_url(&req.url)?;
    let default_subnet = req
        .default_subnet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&prev.default_subnet)
        .to_string();
    discovery::is_valid_private_vlan_cidr(&default_subnet)?;

    let username = req
        .username
        .map(|u| u.trim().to_string())
        .unwrap_or(prev.username);
    let password = match req.password {
        Some(p) if p == "********" => prev.password,
        Some(p) => p,
        None => prev.password,
    };

    let cfg = NetdiscoConfigDto {
        url,
        username,
        password,
        default_subnet,
        enabled: req.enabled.unwrap_or(prev.enabled),
        sync_vlan_nodes: req.sync_vlan_nodes.unwrap_or(prev.sync_vlan_nodes),
        sync_lldp_ports: req.sync_lldp_ports.unwrap_or(prev.sync_lldp_ports),
        last_synced: prev.last_synced,
        last_summary: prev.last_summary,
    };
    set_setting("netdisco_config", &serde_json::to_string(&cfg)?)?;

    let mut masked = cfg;
    if !masked.password.is_empty() {
        masked.password = "********".to_string();
    }
    Ok(masked)
}

pub fn update_netdisco_sync_status(summary: &str) {
    let mut cfg = get_netdisco_config_raw();
    cfg.last_synced = Some(chrono::Utc::now().to_rfc3339());
    cfg.last_summary = Some(summary.to_string());
    if let Ok(json_s) = serde_json::to_string(&cfg) {
        let _ = set_setting("netdisco_config", &json_s);
    }
}
