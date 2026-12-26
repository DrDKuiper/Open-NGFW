use std::collections::HashMap;
use std::fs;
use std::path::Path as StdPath;
use std::sync::{Arc, OnceLock};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;

use crate::firewall::Firewall;
use crate::firewall_db::{open_default_db, FirewallRule as DbFirewallRule};
use crate::logging::{Filter, LogManager, LogMetadata, LogType};
use crate::models::{
    AddressingMode, Administrator, AntivirusProfile, CreateRuleRequest, DashboardStatus,
    Direction, FirewallPolicy, FirewallRule, FirewallStatistics, FirewallStatus, LogEntry,
    NatRule, NetworkInterface, NetworkInterfaceInput, Protocol, RoutingMonitor, RuleAction,
    StaticRoute, TrafficLog, WifiSsid,
};
use crate::network::{get_physical_ports, NetworkManager};
use crate::network_db::open_default_network_db;
use crate::utils::{
    constant_time_eq, is_valid_interface_name, is_valid_ip, is_valid_ip_or_cidr,
    is_valid_netmask, is_valid_port, parse_sqlite_datetime,
};

// Type alias for the application state
pub type AppState = (Arc<RwLock<Firewall>>, Arc<RwLock<NetworkManager>>, Arc<LogManager>);

static NAT_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn nat_lock() -> &'static AsyncMutex<()> {
    NAT_LOCK.get_or_init(|| AsyncMutex::new(()))
}

/// Public liveness check endpoint
pub async fn health_check() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// Convert a database firewall rule row to the API/engine FirewallRule model
pub fn db_rule_to_model(db_rule: DbFirewallRule) -> FirewallRule {
    FirewallRule {
        id: db_rule.id.to_string(),
        name: db_rule.name,
        action: match db_rule.action.as_str() {
            "ACCEPT" | "Allow" | "allow" => RuleAction::Allow,
            "DENY" | "Deny" | "deny" => RuleAction::Deny,
            "DROP" | "Drop" | "drop" => RuleAction::Drop,
            _ => RuleAction::Drop,
        },
        protocol: match db_rule.protocol.as_deref() {
            Some("TCP") | Some("tcp") => Protocol::TCP,
            Some("UDP") | Some("udp") => Protocol::UDP,
            Some("ICMP") | Some("icmp") => Protocol::ICMP,
            _ => Protocol::Any,
        },
        source_ip: db_rule.src_ip,
        destination_ip: db_rule.dst_ip,
        source_port: db_rule.src_port.and_then(|p| u16::try_from(p).ok()),
        destination_port: db_rule.dst_port.and_then(|p| u16::try_from(p).ok()),
        direction: match db_rule.direction.as_str() {
            "Inbound" | "inbound" => Direction::Inbound,
            "Outbound" | "outbound" => Direction::Outbound,
            _ => Direction::Both,
        },
        enabled: db_rule.enabled,
        priority: db_rule.priority,
        in_interface: db_rule.in_interface,
        out_interface: db_rule.out_interface,
        src_port_spec: db_rule.src_port_spec,
        dst_port_spec: db_rule.dst_port_spec,
        nat_enabled: db_rule.nat_enabled,
        log_traffic: db_rule.log_traffic,
        rate_limit: db_rule.rate_limit,
        geoip_countries: db_rule.geoip_countries,
        ips_profile: db_rule.ips_profile,
        av_profile: db_rule.av_profile,
        webfilter_profile: db_rule.webfilter_profile,
        appcontrol_profile: db_rule.appcontrol_profile,
        ssl_inspection: db_rule.ssl_inspection,
        schedule: db_rule.schedule,
        category: db_rule.category,
        comment: db_rule.comment,
        hit_count: db_rule.hit_count,
        gateway: db_rule.gateway,
        source_invert: db_rule.source_invert,
        destination_invert: db_rule.destination_invert,
        created_at: parse_sqlite_datetime(&db_rule.created_at),
        updated_at: parse_sqlite_datetime(&db_rule.updated_at),
    }
}

fn validate_optional_ip_or_cidr(val: &Option<String>, field: &str) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if let Some(ref s) = val {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("any") && !is_valid_ip_or_cidr(trimmed) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid IP/CIDR for {}", field) })),
            ));
        }
    }
    Ok(())
}

fn validate_optional_ip(val: &Option<String>, field: &str) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if let Some(ref s) = val {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !is_valid_ip(trimmed) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid IP address for {}", field) })),
            ));
        }
    }
    Ok(())
}

fn validate_optional_netmask(val: &Option<String>, field: &str) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if let Some(ref s) = val {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !is_valid_netmask(trimmed) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid netmask for {}", field) })),
            ));
        }
    }
    Ok(())
}

/// Get all firewall rules from SQLCipher database
#[axum::debug_handler]
pub async fn get_rules(
    State((_firewall, _network_manager, _log_manager)): State<AppState>,
) -> Result<Json<Vec<FirewallRule>>, (StatusCode, Json<serde_json::Value>)> {
    let result = tokio::task::spawn_blocking(|| {
        let db = open_default_db()?;
        db.get_rules()
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(rules) => Ok(Json(rules.into_iter().map(db_rule_to_model).collect())),
        Err(e) => {
            eprintln!("Database error: {}", e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Database error" })),
            ))
        }
    }
}

fn opt_trimmed(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn validate_optional_iface_or_group(
    val: &Option<String>,
    field: &str,
    groups: &[String],
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if let Some(ifn) = opt_trimmed(val) {
        if !ifn.eq_ignore_ascii_case("any")
            && !is_valid_interface_name(&ifn)
            && !groups.iter().any(|g| g == &ifn)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid {} '{}'", field, ifn) })),
            ));
        }
    }
    Ok(())
}

fn build_db_rule_from_request(
    id: i64,
    rule_data: &CreateRuleRequest,
    addr_aliases: &HashMap<String, (String, String)>,
    port_aliases: &HashMap<String, String>,
    group_names: &[String],
) -> Result<DbFirewallRule, (StatusCode, Json<serde_json::Value>)> {
    if rule_data.name.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Rule name must not be empty" })),
        ));
    }
    if let Some(src) = opt_trimmed(&rule_data.source_ip) {
        if !is_valid_ip_or_alias(&src, true, addr_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid source_ip (IP/CIDR or existing address alias)" })),
            ));
        }
    }
    if let Some(dst) = opt_trimmed(&rule_data.destination_ip) {
        if !is_valid_ip_or_alias(&dst, true, addr_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid destination_ip (IP/CIDR or existing address alias)" })),
            ));
        }
    }
    if let Some(port) = rule_data.source_port {
        if !is_valid_port(port) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid source_port (must be 1-65535)" })),
            ));
        }
    }
    if let Some(port) = rule_data.destination_port {
        if !is_valid_port(port) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid destination_port (must be 1-65535)" })),
            ));
        }
    }
    if let Some(sp) = opt_trimmed(&rule_data.src_port_spec) {
        if !is_valid_port_or_alias(&sp, port_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid src_port_spec (port, range, list, or port alias)" })),
            ));
        }
    }
    if let Some(dp) = opt_trimmed(&rule_data.dst_port_spec) {
        if !is_valid_port_or_alias(&dp, port_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid dst_port_spec (port, range, list, or port alias)" })),
            ));
        }
    }
    validate_optional_iface_or_group(&rule_data.in_interface, "in_interface", group_names)?;
    validate_optional_iface_or_group(&rule_data.out_interface, "out_interface", group_names)?;
    if let Some(rl) = opt_trimmed(&rule_data.rate_limit) {
        if !rl.contains('/') || !rl.chars().all(|c| c.is_ascii_alphanumeric() || c == '/') {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid rate_limit (expected e.g. 100/second or 60/minute)" })),
            ));
        }
    }

    Ok(DbFirewallRule {
        id,
        name: rule_data.name.trim().to_string(),
        src_ip: opt_trimmed(&rule_data.source_ip),
        dst_ip: opt_trimmed(&rule_data.destination_ip),
        src_port: rule_data.source_port.map(|p| p as i64),
        dst_port: rule_data.destination_port.map(|p| p as i64),
        protocol: Some(match rule_data.protocol {
            Protocol::TCP => "TCP".to_string(),
            Protocol::UDP => "UDP".to_string(),
            Protocol::ICMP => "ICMP".to_string(),
            Protocol::Any => "ANY".to_string(),
        }),
        action: match rule_data.action {
            RuleAction::Allow => "ACCEPT".to_string(),
            RuleAction::Deny => "DENY".to_string(),
            RuleAction::Drop => "DROP".to_string(),
        },
        direction: match rule_data.direction {
            Direction::Inbound => "Inbound".to_string(),
            Direction::Outbound => "Outbound".to_string(),
            Direction::Both => "Both".to_string(),
        },
        enabled: rule_data.enabled.unwrap_or(true),
        priority: rule_data.priority.unwrap_or(100),
        in_interface: opt_trimmed(&rule_data.in_interface),
        out_interface: opt_trimmed(&rule_data.out_interface),
        src_port_spec: opt_trimmed(&rule_data.src_port_spec),
        dst_port_spec: opt_trimmed(&rule_data.dst_port_spec),
        nat_enabled: rule_data.nat_enabled,
        log_traffic: rule_data.log_traffic,
        rate_limit: opt_trimmed(&rule_data.rate_limit),
        geoip_countries: opt_trimmed(&rule_data.geoip_countries),
        ips_profile: opt_trimmed(&rule_data.ips_profile),
        av_profile: opt_trimmed(&rule_data.av_profile),
        webfilter_profile: opt_trimmed(&rule_data.webfilter_profile),
        appcontrol_profile: opt_trimmed(&rule_data.appcontrol_profile),
        ssl_inspection: opt_trimmed(&rule_data.ssl_inspection),
        schedule: opt_trimmed(&rule_data.schedule),
        category: opt_trimmed(&rule_data.category),
        comment: opt_trimmed(&rule_data.comment),
        gateway: opt_trimmed(&rule_data.gateway),
        source_invert: rule_data.source_invert,
        destination_invert: rule_data.destination_invert,
        ..Default::default()
    })
}

/// Add a new firewall rule
#[axum::debug_handler]
pub async fn add_rule(
    State((firewall, _network_manager, log_manager)): State<AppState>,
    Json(rule_data): Json<CreateRuleRequest>,
) -> Result<(StatusCode, Json<FirewallRule>), (StatusCode, Json<serde_json::Value>)> {
    let rule_clone = rule_data.clone();
    let db_rule = tokio::task::spawn_blocking(move || {
        let addr_aliases = crate::ngfw::resolve_address_alias_map();
        let port_aliases = crate::ngfw::resolve_port_alias_map();
        let group_names: Vec<String> = crate::ngfw::list_interface_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.name)
            .collect();
        build_db_rule_from_request(0, &rule_clone, &addr_aliases, &port_aliases, &group_names)
    })
    .await
    .map_err(srv_err)??;

    let db_res = tokio::task::spawn_blocking(move || -> rusqlite::Result<(i64, Vec<DbFirewallRule>)> {
        let db = open_default_db()?;
        let rule_id = db.add_rule(&db_rule)?;
        let all_rules = db.get_rules()?;
        Ok((rule_id, all_rules))
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    let (rule_id, all_db_rules) = db_res.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to add rule: {}", e) })),
        )
    })?;

    let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
    let created_rule = model_rules
        .iter()
        .find(|r| r.id == rule_id.to_string())
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to retrieve created rule" })),
            )
        })?;

    {
        let mut fw = firewall.write().await;
        fw.sync_rules(model_rules).await;
    }

    let metadata = LogMetadata::rule_event(
        "admin",
        "create",
        &rule_id.to_string(),
        &rule_data.name,
        &format!("{:?}", rule_data.action),
        "127.0.0.1",
    );
    let log_data = json!({
        "event": "rule_created",
        "rule_id": rule_id,
        "rule_name": rule_data.name,
        "rule_action": rule_data.action,
        "source_ip": rule_data.source_ip,
        "destination_ip": rule_data.destination_ip,
        "protocol": rule_data.protocol,
        "source_port": rule_data.source_port,
        "destination_port": rule_data.destination_port
    });
    let _ = log_manager.log_system(metadata, log_data).await;

    Ok((StatusCode::CREATED, Json(created_rule)))
}

/// Delete a firewall rule from SQLCipher database
#[axum::debug_handler]
pub async fn delete_rule(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
    Path(rule_id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let id = rule_id.parse::<i64>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid rule ID" })),
        )
    })?;

    let db_res = tokio::task::spawn_blocking(move || -> rusqlite::Result<(usize, Vec<DbFirewallRule>)> {
        let db = open_default_db()?;
        let affected = db.delete_rule(id)?;
        let all_rules = db.get_rules()?;
        Ok((affected, all_rules))
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match db_res {
        Ok((0, _)) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Rule not found" })),
        )),
        Ok((_, all_db_rules)) => {
            let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
            let mut fw = firewall.write().await;
            fw.sync_rules(model_rules).await;
            Ok((
                StatusCode::OK,
                Json(json!({ "message": "Rule deleted successfully" })),
            ))
        }
        Err(e) => {
            eprintln!("Failed to delete rule: {}", e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to delete rule" })),
            ))
        }
    }
}

/// Toggle a firewall rule's enabled state in SQLCipher database
#[axum::debug_handler]
pub async fn toggle_rule(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
    Path(rule_id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let id = rule_id.parse::<i64>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid rule ID" })),
        )
    })?;

    let db_res = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<(bool, Vec<DbFirewallRule>)>> {
        let db = open_default_db()?;
        let rules = db.get_rules()?;
        if let Some(rule) = rules.into_iter().find(|r| r.id == id) {
            let new_enabled = !rule.enabled;
            let affected = db.toggle_rule(id, new_enabled)?;
            if affected == 0 {
                return Ok(None);
            }
            let all_rules = db.get_rules()?;
            Ok(Some((new_enabled, all_rules)))
        } else {
            Ok(None)
        }
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match db_res {
        Ok(Some((new_enabled, all_db_rules))) => {
            let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
            {
                let mut fw = firewall.write().await;
                fw.sync_rules(model_rules).await;
            }
            let status = if new_enabled { "enabled" } else { "disabled" };
            Ok((
                StatusCode::OK,
                Json(json!({ "message": format!("Rule {} successfully", status), "enabled": new_enabled })),
            ))
        }
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Rule not found" })),
        )),
        Err(e) => {
            eprintln!("Database error: {}", e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Database error" })),
            ))
        }
    }
}

/// Get firewall status
#[axum::debug_handler]
pub async fn get_status(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
) -> Json<FirewallStatus> {
    let firewall = firewall.read().await;
    let status = firewall.get_status().await;
    Json(status)
}

/// Get firewall statistics
#[axum::debug_handler]
pub async fn get_statistics(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
) -> Json<FirewallStatistics> {
    let firewall = firewall.read().await;
    let stats = firewall.get_statistics().await;
    Json(stats)
}

/// Toggle firewall enabled/disabled state
#[axum::debug_handler]
pub async fn toggle_firewall(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut firewall = firewall.write().await;
    let current_status = firewall.get_status().await;
    if current_status.enabled {
        firewall.disable().await;
        (StatusCode::OK, Json(json!({ "message": "Firewall disabled", "status": "disabled" })))
    } else {
        firewall.enable().await;
        (StatusCode::OK, Json(json!({ "message": "Firewall enabled", "status": "enabled" })))
    }
}

// --- Dashboard ---
pub async fn dashboard_status() -> Json<DashboardStatus> {
    let tel = tokio::task::spawn_blocking(crate::telemetry::collect_system_telemetry)
        .await
        .unwrap_or_else(|_| crate::telemetry::collect_system_telemetry());
    let resource_usage = if tel.cpu_usage > 85.0 || tel.memory_usage > 90.0 {
        "High"
    } else if tel.cpu_usage > 55.0 || tel.memory_usage > 75.0 {
        "Moderate"
    } else {
        "Low"
    };
    let health = if tel.load_1m > 16.0 || tel.memory_usage > 95.0 {
        "Degraded"
    } else {
        "Healthy"
    };
    Json(DashboardStatus {
        system_health: health.to_string(),
        resource_usage: resource_usage.to_string(),
        uptime: tel.uptime_human,
        wan_ip: tel.wan_ip,
    })
}

// --- Security Entry ---
pub async fn security_topology() -> Json<serde_json::Value> {
    let topo = tokio::task::spawn_blocking(crate::discovery::build_real_topology)
        .await
        .unwrap_or_else(|_| json!({ "nodes": [], "links": [], "rich_nodes": [], "rich_links": [] }));
    Json(topo)
}

// --- Network ---
pub async fn network_interfaces() -> Json<Vec<NetworkInterface>> {
    Json(vec![
        NetworkInterface {
            id: 1,
            name: "eth0".to_string(),
            alias: Some("WAN".to_string()),
            interface_type: "ethernet".to_string(),
            vrf_id: None,
            role: Some("WAN".to_string()),
            bandwidth_up: Some(1000),
            bandwidth_down: Some(1000),
            addressing_mode: AddressingMode::DHCP,
            status: Some("up".to_string()),
            manual_ip: None,
            manual_netmask: None,
            manual_gateway: None,
            manual_dns: None,
            dhcp_ip: Some("192.168.1.2".to_string()),
            dhcp_netmask: Some("255.255.255.0".to_string()),
            dhcp_gateway: Some("192.168.1.1".to_string()),
            dhcp_dns: Some("8.8.8.8".to_string()),
            pppoe_username: None,
            pppoe_password: None,
            pppoe_ip: None,
            pppoe_netmask: None,
            pppoe_gateway: None,
            pppoe_dns: None,
            last_renewed: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
        NetworkInterface {
            id: 2,
            name: "eth1".to_string(),
            alias: Some("LAN".to_string()),
            interface_type: "ethernet".to_string(),
            vrf_id: None,
            role: Some("LAN".to_string()),
            bandwidth_up: Some(1000),
            bandwidth_down: Some(1000),
            addressing_mode: AddressingMode::Manual,
            status: Some("up".to_string()),
            manual_ip: Some("10.0.0.1".to_string()),
            manual_netmask: Some("255.255.255.0".to_string()),
            manual_gateway: None,
            manual_dns: None,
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
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    ])
}

pub async fn static_routes() -> Json<Vec<StaticRoute>> {
    let routes = tokio::task::spawn_blocking(crate::telemetry::get_live_routes)
        .await
        .unwrap_or_default();
    Json(
        routes
            .into_iter()
            .map(|r| StaticRoute {
                destination: r.destination,
                gateway: r.gateway,
                metric: r.metric,
            })
            .collect(),
    )
}

// --- Policy & Objects ---
pub async fn firewall_policies() -> Json<Vec<FirewallPolicy>> {
    let rules = tokio::task::spawn_blocking(|| -> Vec<DbFirewallRule> {
        open_default_db().and_then(|db| db.get_rules()).unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    Json(
        rules
            .into_iter()
            .map(|r| FirewallPolicy {
                id: r.id as i32,
                policy_id: r.id as i32,
                name: r.name,
                src_zone_id: None,
                dst_zone_id: None,
                src_address: Some(vec![r.src_ip.unwrap_or_else(|| "any".to_string())]),
                dst_address: Some(vec![r.dst_ip.unwrap_or_else(|| "any".to_string())]),
                service: Some(vec![r.protocol.unwrap_or_else(|| "ANY".to_string())]),
                action: r.action.to_ascii_lowercase(),
                status: if r.enabled { "enabled" } else { "disabled" }.to_string(),
                log_traffic: true,
                schedule_id: None,
                nat_enabled: false,
                nat_type: None,
                comments: Some(format!("Direction: {}", r.direction)),
                created_at: parse_sqlite_datetime(&r.created_at),
                updated_at: parse_sqlite_datetime(&r.updated_at),
            })
            .collect(),
    )
}

// --- Security Profiles ---
pub async fn antivirus_profiles() -> Json<Vec<AntivirusProfile>> {
    Json(vec![
        AntivirusProfile { 
            id: 1,
            name: "Default AV".to_string(), 
            status: "enabled".to_string(),
            scan_mode: "proxy".to_string(),
            quarantine: true,
            action: "block".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    ])
}

// --- VPN ---
pub async fn ipsec_tunnels() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "id": "vpn1",
            "name": "Branch Tunnel",
            "status": "up"
        }),
    ])
}

// --- System ---
pub async fn administrators() -> Json<Vec<Administrator>> {
    Json(vec![
        Administrator { 
            id: 1,
            username: "admin".to_string(), 
            password_hash: "hashed_password".to_string(),
            full_name: Some("System Administrator".to_string()),
            email: Some("admin@open-ngfw.local".to_string()),
            role: "super_admin".to_string(), 
            status: "active".to_string(),
            last_login: Some(chrono::Utc::now()),
            login_attempts: 0,
            password_changed_at: chrono::Utc::now(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    ])
}

// --- Log & Report ---
pub async fn local_traffic_logs() -> Json<Vec<TrafficLog>> {
    Json(vec![
        TrafficLog { 
            id: 1,
            timestamp: chrono::Utc::now(),
            src_ip: "192.168.1.10".to_string(), 
            dst_ip: "8.8.8.8".to_string(),
            src_port: Some(54321),
            dst_port: Some(53),
            protocol: "udp".to_string(),
            action: "allow".to_string(),
            policy_id: Some(1),
            bytes_sent: Some(64),
            bytes_received: Some(64),
            packets_sent: Some(1),
            packets_received: Some(1),
            duration: Some(0),
            user: None,
            application: Some("DNS".to_string()),
            threat_level: None,
        },
    ])
}

// --- Monitor ---
pub async fn routing_monitors() -> Json<Vec<RoutingMonitor>> {
    let routes = tokio::task::spawn_blocking(crate::telemetry::get_live_routes)
        .await
        .unwrap_or_default();
    Json(
        routes
            .into_iter()
            .map(|r| RoutingMonitor {
                route: format!("{} via {} ({})", r.destination, r.gateway, r.interface),
                status: if r.source == "kernel" { "active" } else { "configured" }.to_string(),
            })
            .collect(),
    )
}

// --- Wi-Fi & Switch Controller ---
pub async fn wifi_ssids() -> Json<Vec<WifiSsid>> {
    Json(vec![
        WifiSsid { ssid: "OpenNGFW".to_string(), status: "active".to_string() },
    ])
}

// --- Network Hardware Detection ---
/// Get physical ports summary
#[axum::debug_handler]
pub async fn get_physical_ports_summary(
    State((_firewall, network_manager, _log_manager)): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let network_manager = network_manager.read().await;
    match network_manager.get_physical_ports_summary().await {
        Ok(summary) => Ok(Json(summary)),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to get physical ports summary: {}", e) }))
        ))
    }
}

/// Get detailed information for a specific port
#[axum::debug_handler]
pub async fn get_port_details(
    State((_firewall, network_manager, _log_manager)): State<AppState>,
    Path(port_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let network_manager = network_manager.read().await;
    match network_manager.get_port_details(&port_id).await {
        Ok(Some(port)) => Ok(Json(json!(port))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Port {} not found", port_id) }))
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to get port details: {}", e) }))
        ))
    }
}

/// Get real-time statistics for a port
#[axum::debug_handler]
pub async fn get_port_statistics(
    State((_firewall, network_manager, _log_manager)): State<AppState>,
    Path(interface_name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_interface_name(&interface_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid interface name" })),
        ));
    }
    let network_manager = network_manager.read().await;
    match network_manager.get_port_statistics(&interface_name).await {
        Ok(stats) => Ok(Json(stats)),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to get port statistics: {}", e) }))
        ))
    }
}

/// Get all physical ports with detailed information
#[axum::debug_handler]
pub async fn get_all_physical_ports(
    _state: State<AppState> // not needed for this endpoint
) -> Result<Json<Vec<String>>, (StatusCode, Json<serde_json::Value>)> {
    let ports = get_physical_ports();
    Ok(Json(ports))
}

// --- System & Configuration API ---
pub async fn get_system_config() -> Json<serde_json::Value> {
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "Open-NGFW".to_string());
    let sys = crate::utils::get_system_info();
    Json(json!({
        "hostname": host,
        "os": sys.os,
        "kernel": sys.kernel,
        "serial_number": "SN-2024-001",
        "firmware_version": "0.1.0",
        "system_time": chrono::Utc::now().to_rfc3339(),
        "timezone": "UTC",
        "admin_email": "admin@open-ngfw.local",
        "contact_info": "Open-NGFW Team",
        "location": "Data Center",
        "description": "Open Next-Generation Firewall"
    }))
}

pub async fn get_system_licenses() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "license_type": "Enterprise",
            "license_key": "ENT-2024-XXXX-XXXX",
            "status": "active",
            "expiry_date": "2025-12-31",
            "features": ["IPS", "AV", "WebFilter", "DLP"],
            "seats": 100
        }),
        json!({
            "license_type": "Support",
            "license_key": "SUP-2024-XXXX-XXXX",
            "status": "active",
            "expiry_date": "2025-12-31",
            "features": ["24x7 Support", "Updates"],
            "seats": 1
        })
    ])
}

pub async fn get_system_metrics() -> Json<serde_json::Value> {
    let tel = tokio::task::spawn_blocking(crate::telemetry::collect_system_telemetry)
        .await
        .unwrap_or_else(|_| crate::telemetry::collect_system_telemetry());
    Json(json!(tel))
}

// --- User Management API ---
pub async fn get_administrators() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "username": "admin",
            "full_name": "System Administrator",
            "email": "admin@open-ngfw.local",
            "role": "super_admin",
            "status": "active",
            "last_login": chrono::Utc::now().to_rfc3339()
        }),
        json!({
            "username": "operator",
            "full_name": "Network Operator",
            "email": "operator@open-ngfw.local",
            "role": "operator",
            "status": "active",
            "last_login": chrono::Utc::now().to_rfc3339()
        })
    ])
}

pub async fn get_user_groups() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "Administrators",
            "description": "Full system access",
            "permissions": ["read", "write", "delete", "admin"]
        }),
        json!({
            "name": "Operators",
            "description": "Network operations access",
            "permissions": ["read", "write"]
        }),
        json!({
            "name": "Viewers",
            "description": "Read-only access",
            "permissions": ["read"]
        })
    ])
}

// --- Network API ---
pub async fn get_network_interfaces() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "eth0",
            "alias": "WAN",
            "interface_type": "ethernet",
            "status": "up",
            "ip_address": "192.168.1.1",
            "netmask": "255.255.255.0",
            "gateway": "192.168.1.254",
            "mtu": 1500,
            "speed": 1000,
            "duplex": "full"
        }),
        json!({
            "name": "eth1",
            "alias": "LAN",
            "interface_type": "ethernet",
            "status": "up",
            "ip_address": "10.0.0.1",
            "netmask": "255.255.255.0",
            "gateway": null,
            "mtu": 1500,
            "speed": 1000,
            "duplex": "full"
        })
    ])
}

pub async fn get_network_zones() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "WAN",
            "description": "External network zone",
            "interface_count": 1
        }),
        json!({
            "name": "LAN",
            "description": "Internal network zone",
            "interface_count": 1
        }),
        json!({
            "name": "DMZ",
            "description": "Demilitarized zone",
            "interface_count": 0
        })
    ])
}

// --- Firewall & Security API ---
pub async fn get_firewall_policies() -> Json<Vec<serde_json::Value>> {
    let rules = tokio::task::spawn_blocking(|| -> Vec<DbFirewallRule> {
        open_default_db().and_then(|db| db.get_rules()).unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    Json(
        rules
            .into_iter()
            .map(|r| {
                json!({
                    "policy_id": r.id,
                    "name": r.name,
                    "src_address": [r.src_ip.unwrap_or_else(|| "any".to_string())],
                    "dst_address": [r.dst_ip.unwrap_or_else(|| "any".to_string())],
                    "service": [r.protocol.unwrap_or_else(|| "ANY".to_string())],
                    "action": r.action.to_ascii_lowercase(),
                    "direction": r.direction,
                    "status": if r.enabled { "enabled" } else { "disabled" },
                    "log_traffic": true
                })
            })
            .collect(),
    )
}

pub async fn get_address_objects() -> Result<Json<Vec<crate::ngfw::AddressObjectDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_address_objects)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))))?;
    Ok(Json(items))
}

pub async fn get_service_objects() -> Result<Json<Vec<crate::ngfw::ServiceObjectDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_service_objects)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))))?;
    Ok(Json(items))
}

// --- VPN API (SQLCipher-backed) ---
pub async fn get_vpn_tunnels() -> Result<Json<Vec<crate::ngfw::VpnTunnelDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_vpn_tunnels)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

// --- Security Profiles API (SQLCipher-backed) ---
pub async fn get_antivirus_profiles() -> Result<Json<Vec<crate::ngfw::AntivirusProfileDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_antivirus_profiles)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn get_webfilter_profiles() -> Result<Json<Vec<crate::ngfw::WebFilterProfileDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_webfilter_profiles)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

// --- Logging API ---
pub async fn get_system_logs() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "level": "info",
            "facility": "system",
            "message": "System startup completed",
            "source_ip": null,
            "user": "system",
            "session_id": null
        }),
        json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "level": "warning",
            "facility": "network",
            "message": "Interface eth1 link down",
            "source_ip": null,
            "user": "system",
            "session_id": null
        })
    ])
}

pub async fn get_traffic_logs() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "src_ip": "10.0.0.100",
            "dst_ip": "8.8.8.8",
            "src_port": 54321,
            "dst_port": 53,
            "protocol": "udp",
            "action": "allow",
            "policy_id": 1,
            "bytes_sent": 64,
            "bytes_received": 64,
            "packets_sent": 1,
            "packets_received": 1,
            "duration": 0,
            "user": null,
            "application": "DNS",
            "threat_level": null
        }),
        json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "src_ip": "10.0.0.101",
            "dst_ip": "192.168.1.10",
            "src_port": 54322,
            "dst_port": 80,
            "protocol": "tcp",
            "action": "allow",
            "policy_id": 1,
            "bytes_sent": 1024,
            "bytes_received": 2048,
            "packets_sent": 10,
            "packets_received": 8,
            "duration": 5,
            "user": "john.doe",
            "application": "HTTP",
            "threat_level": null
        })
    ])
}

pub async fn get_threat_logs(
    State((_firewall, _network_manager, log_manager)): State<AppState>,
) -> Json<Vec<serde_json::Value>> {
    Json(crate::ngfw::get_ids_and_threat_events(&log_manager).await)
}

// --- Cloud & Entry API ---
pub async fn get_cloud_connections() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "Cloud_Management",
            "cloud_type": "aws",
            "status": "connected",
            "api_key": "***hidden***",
            "api_secret": "***hidden***",
            "region": "us-east-1",
            "account_id": "123456789012",
            "last_sync": chrono::Utc::now().to_rfc3339(),
            "sync_interval": 300
        })
    ])
}

pub async fn get_entry_connections() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "Branch_Switch",
            "device_type": "switch",
            "device_ip": "10.1.0.1",
            "device_serial": "SW-001-ABC123",
            "status": "connected",
            "authorization_key": "***hidden***",
            "last_heartbeat": chrono::Utc::now().to_rfc3339()
        }),
        json!({
            "name": "Office_AP",
            "device_type": "access_point",
            "device_ip": "10.1.0.2",
            "device_serial": "AP-001-DEF456",
            "status": "connected",
            "authorization_key": "***hidden***",
            "last_heartbeat": chrono::Utc::now().to_rfc3339()
        })
    ])
}

// --- Virtualization API ---
pub async fn get_virtual_machines() -> Json<Vec<serde_json::Value>> {
    Json(vec![
        json!({
            "name": "Web_Server_VM",
            "vm_type": "kvm",
            "status": "running",
            "cpu_cores": 2,
            "memory_mb": 4096,
            "disk_size_gb": 50,
            "ip_address": "10.0.0.10",
            "hostname": "web-server-01",
            "license_key": "VM-001-XXX-XXX"
        }),
        json!({
            "name": "Database_VM",
            "vm_type": "kvm",
            "status": "running",
            "cpu_cores": 4,
            "memory_mb": 8192,
            "disk_size_gb": 100,
            "ip_address": "10.0.0.11",
            "hostname": "db-server-01",
            "license_key": "VM-002-XXX-XXX"
        })
    ])
}

fn validate_interface_input(input: &NetworkInterfaceInput) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_interface_name(input.name.trim()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid interface name" })),
        ));
    }
    validate_optional_ip(&input.manual_ip, "manual_ip")?;
    validate_optional_netmask(&input.manual_netmask, "manual_netmask")?;
    validate_optional_ip(&input.manual_gateway, "manual_gateway")?;
    validate_optional_ip(&input.manual_dns, "manual_dns")?;
    validate_optional_ip(&input.dhcp_ip, "dhcp_ip")?;
    validate_optional_netmask(&input.dhcp_netmask, "dhcp_netmask")?;
    validate_optional_ip(&input.dhcp_gateway, "dhcp_gateway")?;
    validate_optional_ip(&input.dhcp_dns, "dhcp_dns")?;
    validate_optional_ip(&input.pppoe_ip, "pppoe_ip")?;
    validate_optional_netmask(&input.pppoe_netmask, "pppoe_netmask")?;
    validate_optional_ip(&input.pppoe_gateway, "pppoe_gateway")?;
    validate_optional_ip(&input.pppoe_dns, "pppoe_dns")?;
    Ok(())
}

fn input_to_interface(id: i32, input: NetworkInterfaceInput, created_at: DateTime<Utc>, updated_at: DateTime<Utc>) -> NetworkInterface {
    NetworkInterface {
        id,
        name: input.name.trim().to_string(),
        alias: input.alias,
        interface_type: input.interface_type,
        vrf_id: input.vrf_id,
        role: input.role,
        bandwidth_up: input.bandwidth_up,
        bandwidth_down: input.bandwidth_down,
        addressing_mode: input.addressing_mode,
        status: input.status,
        manual_ip: input.manual_ip,
        manual_netmask: input.manual_netmask,
        manual_gateway: input.manual_gateway,
        manual_dns: input.manual_dns,
        dhcp_ip: input.dhcp_ip,
        dhcp_netmask: input.dhcp_netmask,
        dhcp_gateway: input.dhcp_gateway,
        dhcp_dns: input.dhcp_dns,
        pppoe_username: input.pppoe_username,
        pppoe_password: input.pppoe_password,
        pppoe_ip: input.pppoe_ip,
        pppoe_netmask: input.pppoe_netmask,
        pppoe_gateway: input.pppoe_gateway,
        pppoe_dns: input.pppoe_dns,
        last_renewed: None,
        created_at,
        updated_at,
    }
}

/// Get all network interfaces
#[axum::debug_handler]
pub async fn get_interfaces() -> Result<Json<Vec<NetworkInterface>>, (StatusCode, Json<serde_json::Value>)> {
    let result = tokio::task::spawn_blocking(|| -> rusqlite::Result<Vec<NetworkInterface>> {
        let db = open_default_network_db()?;
        let _ = db.sync_physical_ports();
        db.get_interfaces()
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(interfaces) => Ok(Json(interfaces)),
        Err(e) => {
            eprintln!("Database error: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Database error" }))))
        }
    }
}

/// Get a network interface by ID
#[axum::debug_handler]
pub async fn get_interface_by_id(Path(id): Path<i32>) -> Result<Json<NetworkInterface>, (StatusCode, Json<serde_json::Value>)> {
    let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<NetworkInterface>> {
        let db = open_default_network_db()?;
        db.get_interface_by_id(id)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(Some(iface)) => Ok(Json(iface)),
        Ok(None) => Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Interface not found" })))),
        Err(e) => {
            eprintln!("Database error: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Database error" }))))
        }
    }
}

/// Add a new network interface
#[axum::debug_handler]
pub async fn add_interface(Json(input): Json<NetworkInterfaceInput>) -> Result<(StatusCode, Json<NetworkInterface>), (StatusCode, Json<serde_json::Value>)> {
    validate_interface_input(&input)?;
    let now = Utc::now();
    let mut iface = input_to_interface(0, input, now, now);

    let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<NetworkInterface> {
        let db = open_default_network_db()?;
        let id = db.add_interface(&iface)?;
        iface.id = id as i32;
        Ok(iface)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(created) => Ok((StatusCode::CREATED, Json(created))),
        Err(e) => {
            eprintln!("Failed to add interface: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Failed to add interface" }))))
        }
    }
}

/// Update a network interface
#[axum::debug_handler]
pub async fn update_interface(Path(id): Path<i32>, Json(input): Json<NetworkInterfaceInput>) -> Result<(StatusCode, Json<NetworkInterface>), (StatusCode, Json<serde_json::Value>)> {
    validate_interface_input(&input)?;
    let now = Utc::now();
    let iface = input_to_interface(id, input, now, now);

    let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<NetworkInterface>> {
        let db = open_default_network_db()?;
        let affected = db.update_interface(&iface)?;
        if affected == 0 {
            return Ok(None);
        }
        db.get_interface_by_id(id)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(Some(updated)) => Ok((StatusCode::OK, Json(updated))),
        Ok(None) => Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Interface not found" })))),
        Err(e) => {
            eprintln!("Failed to update interface: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Failed to update interface" }))))
        }
    }
}

/// Delete a network interface
#[axum::debug_handler]
pub async fn delete_interface(Path(id): Path<i32>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<usize> {
        let db = open_default_network_db()?;
        db.delete_interface(id)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?;

    match result {
        Ok(0) => Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Interface not found" })))),
        Ok(_) => Ok((StatusCode::OK, Json(json!({ "message": "Interface deleted successfully" })))),
        Err(e) => {
            eprintln!("Failed to delete interface: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Failed to delete interface" }))))
        }
    }
}

#[axum::debug_handler]
pub async fn serve_network_interfaces() -> axum::response::Html<&'static str> {
    axum::response::Html(include_str!("../static/network_interfaces.html"))
}

#[axum::debug_handler]
pub async fn serve_dashboard() -> axum::response::Html<&'static str> {
    axum::response::Html(include_str!("../static/dashboard.html"))
}

#[derive(Deserialize)]
pub struct LogQuery {
    pub log_type: Option<String>,
    pub from: Option<String>, // ISO8601
    pub to: Option<String>,   // ISO8601
    pub severity: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[axum::debug_handler]
pub async fn get_logs(
    State((_firewall, _network_manager, log_manager)): State<AppState>,
    Query(params): Query<LogQuery>
) -> Result<Json<Vec<LogEntry>>, (StatusCode, Json<serde_json::Value>)> {
    // Convert query parameters to Filter
    let mut filter = Filter {
        start_time: None,
        end_time: None,
        log_types: None,
        source_ip: None,
        destination_ip: None,
        user: None,
        action: None,
        severity: params.severity.filter(|s| !s.trim().is_empty()),
        limit: params.limit,
        offset: params.offset,
    };

    // Parse time filters
    if let Some(from) = params.from {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&from) {
            filter.start_time = Some(dt.with_timezone(&Utc));
        }
    }
    
    if let Some(to) = params.to {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&to) {
            filter.end_time = Some(dt.with_timezone(&Utc));
        }
    }

    // Parse log type filter
    if let Some(log_type) = params.log_type {
        let log_types = match log_type.as_str() {
            "traffic" => vec![LogType::Traffic],
            "threat" => vec![LogType::Threat],
            "system" => vec![LogType::System],
            "security" => vec![LogType::Security],
            _ => vec![LogType::Traffic, LogType::Threat, LogType::System, LogType::Security],
        };
        filter.log_types = Some(log_types);
    }

    // Query logs using LogManager
    match log_manager.query_logs(&filter).await {
        Ok(log_entries) => {
            // Convert LogManager::LogEntry to models::LogEntry
            let converted_logs: Vec<LogEntry> = log_entries
                .into_iter()
                .enumerate()
                .map(|(idx, entry)| {
                    let log_type = match entry.log_type {
                        LogType::Traffic => "traffic".to_string(),
                        LogType::Threat => "threat".to_string(),
                        LogType::System => "system".to_string(),
                        LogType::Security => "security".to_string(),
                    };
                    LogEntry {
                        id: (idx + 1) as i32,
                        timestamp: entry.timestamp,
                        log_type,
                        message: entry.data.to_string(),
                        severity: entry.severity,
                        source_ip: entry.source_ip,
                        dest_ip: entry.destination_ip,
                        user: entry.user,
                        action: entry.action,
                    }
                })
                .collect();
            Ok(Json(converted_logs))
        },
        Err(e) => {
            eprintln!("Failed to query logs: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))
        }
    }
}

#[derive(Deserialize)]
pub struct CustomReportRequest {
    pub fields: Vec<String>,
    pub filters: Vec<FilterCondition>,
}

fn default_filter_op() -> String {
    "exists".to_string()
}

/// Filtro de relatório. Todos os campos têm valor padrão: a tela antiga enviava {value,label} e isso dava erro 422.
#[derive(Deserialize)]
pub struct FilterCondition {
    #[serde(default)]
    pub field: String,
    #[serde(default = "default_filter_op")]
    pub op: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Deserialize)]
pub struct ExportReportRequest {
    pub fields: Vec<String>,
    pub filters: Vec<FilterCondition>,
    pub format: String,
}

#[derive(Deserialize)]
pub struct ExportComplianceRequest {
    pub type_: String,
}

#[axum::debug_handler]
pub async fn get_traffic_stats() -> Result<axum::Json<Vec<serde_json::Value>>, (StatusCode, axum::Json<serde_json::Value>)> {
    let data = tokio::task::spawn_blocking(crate::telemetry::get_traffic_throughput_series)
        .await
        .unwrap_or_default();
    Ok(axum::Json(data))
}

#[axum::debug_handler]
pub async fn get_application_stats() -> Result<axum::Json<Vec<serde_json::Value>>, (StatusCode, axum::Json<serde_json::Value>)> {
    let data = tokio::task::spawn_blocking(crate::telemetry::get_live_application_stats)
        .await
        .unwrap_or_default();
    Ok(axum::Json(data))
}

#[axum::debug_handler]
pub async fn get_security_stats() -> Result<axum::Json<Vec<serde_json::Value>>, (StatusCode, axum::Json<serde_json::Value>)> {
    let data = tokio::task::spawn_blocking(crate::telemetry::get_live_security_stats)
        .await
        .unwrap_or_default();
    Ok(axum::Json(data))
}

#[axum::debug_handler]
pub async fn get_user_stats() -> Result<axum::Json<Vec<serde_json::Value>>, (StatusCode, axum::Json<serde_json::Value>)> {
    let data = tokio::task::spawn_blocking(crate::telemetry::get_live_top_hosts)
        .await
        .unwrap_or_default();
    Ok(axum::Json(data))
}

#[axum::debug_handler]
pub async fn get_anomaly_stats() -> Result<axum::Json<Vec<serde_json::Value>>, (StatusCode, axum::Json<serde_json::Value>)> {
    let data = tokio::task::spawn_blocking(crate::telemetry::get_live_anomaly_series)
        .await
        .unwrap_or_default();
    Ok(axum::Json(data))
}

// ===========================================================================
// Relatórios: prévia/exportação sobre os LOGS REAIS, mapeamento de conformidade, agendamentos e auditoria.
// (Antes: linha fixa 192.168.1.1/admin, "Exported file content" e "Fake PDF" com Content-Type application/pdf.)
// ===========================================================================
const REPORT_PREVIEW_ROWS: usize = 200;
const REPORT_EXPORT_ROWS: usize = 5000;
const AUDIT_LOG_PATH: &str = "logs/audit.jsonl";
const SCHEDULES_PATH: &str = "data/report_schedules.json";

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn api_err(code: StatusCode, msg: &str) -> ApiErr {
    (code, Json(json!({ "error": msg })))
}

fn valid_report_field(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Valor de um campo do evento: primeiro no nível do evento, depois em `data`. "time" e "application" são apelidos da tela.
fn report_lookup(entry: &serde_json::Value, name: &str) -> serde_json::Value {
    let candidates: &[&str] = match name {
        "time" => &["timestamp"],
        "application" => &["application", "app", "app_name"],
        other => return report_lookup_one(entry, other),
    };
    for c in candidates {
        let v = report_lookup_one(entry, c);
        if !v.is_null() {
            return v;
        }
    }
    serde_json::Value::Null
}

fn report_lookup_one(entry: &serde_json::Value, name: &str) -> serde_json::Value {
    let mut cur = entry;
    for part in name.split('.') {
        match cur.get(part) {
            Some(v) => cur = v,
            None => {
                // não achou no topo: tenta dentro de "data"
                let mut inner = entry.get("data").unwrap_or(&serde_json::Value::Null);
                for p in name.split('.') {
                    match inner.get(p) {
                        Some(v) => inner = v,
                        None => return serde_json::Value::Null,
                    }
                }
                return inner.clone();
            }
        }
    }
    cur.clone()
}

fn cell_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Célula de CSV: aspas/vírgulas escapadas e proteção contra injeção de fórmula (=, +, -, @) em planilhas.
fn csv_cell(s: &str) -> String {
    let mut t = s.replace(['\r', '\n'], " ");
    if matches!(t.chars().next(), Some('=' | '+' | '-' | '@' | '\t')) && t.parse::<f64>().is_err() {
        t.insert(0, '\'');
    }
    if t.contains(',') || t.contains('"') {
        format!("\"{}\"", t.replace('"', "\"\""))
    } else {
        t
    }
}

fn csv_line(cells: &[String]) -> String {
    cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(",")
}

fn validate_report_request(fields: &[String], filters: &[FilterCondition]) -> Result<(), ApiErr> {
    if fields.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Fields required"));
    }
    if fields.len() > 40 || fields.iter().any(|f| !valid_report_field(f)) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid field name"));
    }
    for f in filters {
        if f.field.trim().is_empty() {
            continue;
        }
        if !valid_report_field(f.field.trim()) {
            return Err(api_err(StatusCode::BAD_REQUEST, "Invalid filter field"));
        }
        if !matches!(f.op.as_str(), "exists" | "eq" | "ne" | "contains" | "gt" | "lt") {
            return Err(api_err(StatusCode::BAD_REQUEST, "Invalid filter operator (exists, eq, ne, contains, gt, lt)"));
        }
    }
    Ok(())
}

fn report_row_matches(entry: &serde_json::Value, filters: &[FilterCondition]) -> bool {
    filters.iter().all(|c| {
        if c.field.trim().is_empty() {
            return true;
        }
        let s = cell_text(&report_lookup(entry, c.field.trim()));
        match c.op.as_str() {
            "exists" => !s.is_empty(),
            "eq" => s.eq_ignore_ascii_case(&c.value),
            "ne" => !s.eq_ignore_ascii_case(&c.value),
            "contains" => s.to_lowercase().contains(&c.value.to_lowercase()),
            op => match (s.parse::<f64>(), c.value.parse::<f64>()) {
                (Ok(a), Ok(b)) => if op == "gt" { a > b } else { a < b },
                _ => false,
            },
        }
    })
}

/// Eventos reais do gerenciador de logs, já filtrados, como linhas de texto na ordem de `fields`.
async fn report_rows(
    lm: &LogManager,
    fields: &[String],
    filters: &[FilterCondition],
    max_rows: usize,
) -> Result<Vec<Vec<String>>, ApiErr> {
    // pede mais do que o necessário porque o filtro por campo é aplicado depois
    let filter = Filter {
        start_time: None,
        end_time: None,
        log_types: None,
        source_ip: None,
        destination_ip: None,
        user: None,
        action: None,
        severity: None,
        limit: Some((max_rows * 4).min(50_000)),
        offset: None,
    };
    let entries = lm.query_logs(&filter).await.map_err(srv_err)?;
    let mut rows = Vec::new();
    for e in entries {
        let v = serde_json::to_value(&e).map_err(srv_err)?;
        if !report_row_matches(&v, filters) {
            continue;
        }
        rows.push(fields.iter().map(|f| cell_text(&report_lookup(&v, f))).collect());
        if rows.len() >= max_rows {
            break;
        }
    }
    Ok(rows)
}

#[axum::debug_handler]
pub async fn custom_report_preview(
    State((_fw, _nm, lm)): State<AppState>,
    axum::Json(req): axum::Json<CustomReportRequest>,
) -> Result<axum::Json<Vec<serde_json::Value>>, ApiErr> {
    validate_report_request(&req.fields, &req.filters)?;
    let rows = report_rows(&lm, &req.fields, &req.filters, REPORT_PREVIEW_ROWS).await?;
    Ok(axum::Json(
        rows.into_iter()
            .map(|r| serde_json::Value::Object(req.fields.iter().cloned().zip(r.into_iter().map(serde_json::Value::String)).collect()))
            .collect(),
    ))
}

fn download(content_type: &str, filename: &str, body: String) -> Result<(StatusCode, Response), ApiErr> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", filename))
        .header("X-Content-Type-Options", "nosniff")
        .body(Body::from(body))
        .map_err(srv_err)?;
    Ok((StatusCode::OK, resp))
}

#[axum::debug_handler]
pub async fn export_report(
    State((_fw, _nm, lm)): State<AppState>,
    axum::Json(req): axum::Json<ExportReportRequest>,
) -> Result<(StatusCode, Response), ApiErr> {
    validate_report_request(&req.fields, &req.filters)?;
    let format = req.format.trim().to_ascii_lowercase();
    if format != "csv" && format != "json" {
        return Err(api_err(StatusCode::BAD_REQUEST, "Unsupported format: use csv or json (PDF/XLSX are not implemented)"));
    }
    let rows = report_rows(&lm, &req.fields, &req.filters, REPORT_EXPORT_ROWS).await?;
    log_audit("api", "report_export", &format!("{} fields={} rows={}", format, req.fields.join("+"), rows.len()));
    if format == "json" {
        let arr: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|r| serde_json::Value::Object(req.fields.iter().cloned().zip(r.into_iter().map(serde_json::Value::String)).collect()))
            .collect();
        return download("application/json", "report.json", serde_json::to_string(&arr).map_err(srv_err)?);
    }
    let mut out = csv_line(&req.fields);
    for r in &rows {
        out.push('\n');
        out.push_str(&csv_line(r));
    }
    out.push('\n');
    download("text/csv; charset=utf-8", "report.csv", out)
}

/// (campo do padrão de conformidade, campo do sistema, observação)
fn compliance_table(kind: &str) -> Option<Vec<(&'static str, &'static str, &'static str)>> {
    let t: Vec<(&str, &str, &str)> = match kind.to_ascii_uppercase().as_str() {
        "PCI-DSS" => vec![
            ("User identification (10.2.1)", "user", "Usuário/administrador que originou o evento"),
            ("Type of event (10.2.x)", "event_name", "Nome do evento registrado"),
            ("Date and time (10.3.3)", "timestamp", "Horário UTC do evento"),
            ("Success or failure (10.3.4)", "action", "Ação/resultado registrado"),
            ("Origination of event (10.3.5)", "source_ip", "Endereço de origem"),
            ("Affected resource (10.3.6)", "destination_ip", "Destino do tráfego"),
        ],
        "HIPAA" => vec![
            ("User ID (164.312(b))", "user", "Usuário associado ao evento"),
            ("Event (164.312(b))", "event_name", "Evento de auditoria"),
            ("Timestamp", "timestamp", "Horário UTC"),
            ("Source", "source_ip", "Endereço de origem"),
            ("Outcome", "action", "Ação/resultado"),
        ],
        "GDPR" => vec![
            ("Data subject / user (Art. 30)", "user", "Usuário associado ao processamento"),
            ("Processing activity (Art. 30)", "event_name", "Atividade registrada"),
            ("Timestamp (Art. 32)", "timestamp", "Horário UTC"),
            ("Origin", "source_ip", "Endereço de origem"),
            ("Recipient / destination", "destination_ip", "Destino"),
        ],
        "SOX" => vec![
            ("User (ITGC access)", "user", "Usuário"),
            ("Activity", "event_name", "Atividade registrada"),
            ("Timestamp", "timestamp", "Horário UTC"),
            ("Result", "action", "Ação/resultado"),
            ("Severity", "severity", "Severidade"),
            ("System component", "component", "Componente que gerou o evento"),
        ],
        "NIST" => vec![
            ("What (AU-3)", "event_name", "Tipo de evento"),
            ("When (AU-3)", "timestamp", "Horário UTC"),
            ("Where (AU-3)", "component", "Componente do sistema"),
            ("Source (AU-3)", "source_ip", "Endereço de origem"),
            ("Outcome (AU-3)", "action", "Ação/resultado"),
            ("Identity (AU-3)", "user", "Usuário"),
        ],
        _ => return None,
    };
    Some(t)
}

#[axum::debug_handler]
pub async fn get_compliance_mapping(
    Query(params): Query<HashMap<String, String>>,
) -> Result<axum::Json<Vec<serde_json::Value>>, ApiErr> {
    let kind = params.get("type").cloned().unwrap_or_else(|| "PCI-DSS".to_string());
    let table = compliance_table(&kind).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Unknown compliance type (PCI-DSS, HIPAA, GDPR, SOX, NIST)"))?;
    Ok(axum::Json(
        table.into_iter().map(|(c, s, n)| json!({ "compliance": c, "system": s, "note": n })).collect(),
    ))
}

#[axum::debug_handler]
pub async fn export_compliance_report(
    State((_fw, _nm, lm)): State<AppState>,
    axum::Json(req): axum::Json<ExportComplianceRequest>,
) -> Result<(StatusCode, Response), ApiErr> {
    let table = compliance_table(&req.type_).ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Unknown compliance type (PCI-DSS, HIPAA, GDPR, SOX, NIST)"))?;
    let fields: Vec<String> = table.iter().map(|(_, s, _)| s.to_string()).collect();
    let rows = report_rows(&lm, &fields, &[], REPORT_EXPORT_ROWS).await?;
    log_audit("api", "compliance_export", &format!("{} rows={}", req.type_, rows.len()));
    let mut out = csv_line(&table.iter().map(|(c, _, _)| c.to_string()).collect::<Vec<_>>());
    for r in &rows {
        out.push('\n');
        out.push_str(&csv_line(r));
    }
    out.push('\n');
    download("text/csv; charset=utf-8", &format!("compliance-{}.csv", req.type_.to_ascii_lowercase()), out)
}

// --- Agendamentos: ficam salvos em data/report_schedules.json. A EXECUÇÃO automática não existe (não há agendador). ---
fn read_schedules() -> Vec<serde_json::Value> {
    fs::read_to_string(SCHEDULES_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_schedules(items: &[serde_json::Value]) -> Result<(), ApiErr> {
    let _ = fs::create_dir_all("data");
    let tmp = format!("{}.tmp", SCHEDULES_PATH);
    fs::write(&tmp, serde_json::to_vec_pretty(items).map_err(srv_err)?).map_err(srv_err)?;
    fs::rename(&tmp, SCHEDULES_PATH).map_err(srv_err)
}

#[axum::debug_handler]
pub async fn get_schedules() -> Result<axum::Json<Vec<serde_json::Value>>, ApiErr> {
    Ok(axum::Json(read_schedules()))
}

#[axum::debug_handler]
pub async fn create_or_update_schedule(axum::Json(req): axum::Json<serde_json::Value>) -> Result<axum::Json<serde_json::Value>, ApiErr> {
    let _guard = nat_lock().lock().await;
    let obj = req.as_object().ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "JSON object required"))?;
    let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() || name.len() > 120 {
        return Err(api_err(StatusCode::BAD_REQUEST, "name required (max 120 chars)"));
    }
    let text = |k: &str, d: &str| obj.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty() && s.len() <= 200).unwrap_or(d).to_string();
    let mut items = read_schedules();
    let id = obj.get("id").and_then(|v| v.as_str()).map(str::to_string);
    let existing = id.as_ref().and_then(|i| items.iter().position(|x| x.get("id").and_then(|v| v.as_str()) == Some(i.as_str())));
    let item = json!({
        "id": id.clone().filter(|_| existing.is_some()).unwrap_or_else(|| Uuid::new_v4().to_string()),
        "name": name,
        "type": text("type", "Traffic"),
        "schedule": text("schedule", "Weekly"),
        "recipients": text("recipients", ""),
        "nextRun": "—",
        "status": obj.get("status").and_then(|v| v.as_bool()).unwrap_or(true),
        "executes": false,
    });
    match existing {
        Some(i) => items[i] = item.clone(),
        None => items.push(item.clone()),
    }
    write_schedules(&items)?;
    log_audit("api", "report_schedule_save", &name);
    Ok(axum::Json(json!({ "message": "Schedule saved (stored only: automatic execution is not implemented)", "schedule": item })))
}

#[axum::debug_handler]
pub async fn delete_schedule(Path(id): Path<String>) -> Result<axum::Json<serde_json::Value>, ApiErr> {
    let _guard = nat_lock().lock().await;
    let mut items = read_schedules();
    let before = items.len();
    items.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
    if items.len() == before {
        return Err(api_err(StatusCode::NOT_FOUND, "Schedule not found"));
    }
    write_schedules(&items)?;
    log_audit("api", "report_schedule_delete", &id);
    Ok(axum::Json(json!({ "message": format!("Schedule {} deleted", id) })))
}

#[axum::debug_handler]
pub async fn get_access_list() -> Result<axum::Json<Vec<serde_json::Value>>, ApiErr> {
    // Não existe controle de acesso por locatário: antes devolvia um "admin/admins/hq" fixo como se fosse real.
    Ok(axum::Json(Vec::new()))
}

#[axum::debug_handler]
pub async fn update_access(axum::Json(_req): axum::Json<serde_json::Value>) -> Result<axum::Json<serde_json::Value>, ApiErr> {
    Err(api_err(StatusCode::NOT_IMPLEMENTED, "Per-tenant report access control is not implemented"))
}

#[axum::debug_handler]
pub async fn get_audit_log(Query(_params): Query<HashMap<String, String>>) -> Result<axum::Json<Vec<serde_json::Value>>, ApiErr> {
    // últimas 200 linhas do arquivo de auditoria (mais novas primeiro); lê no máximo os últimos 2 MiB
    use std::io::{Read, Seek, SeekFrom};
    let mut out = Vec::new();
    if let Ok(mut f) = fs::File::open(AUDIT_LOG_PATH) {
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let start = len.saturating_sub(2 * 1024 * 1024);
        let _ = f.seek(SeekFrom::Start(start));
        let mut buf = Vec::new();
        let _ = f.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        for line in text.lines().rev().take(200) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                out.push(json!({
                    "user": v.get("user").cloned().unwrap_or(json!("")),
                    "action": v.get("action").cloned().unwrap_or(json!("")),
                    "time": v.get("time").cloned().unwrap_or(json!("")),
                    "report": v.get("detail").cloned().unwrap_or(json!("")),
                }));
            }
        }
    }
    Ok(axum::Json(out))
}

/// Registro de auditoria: vai para o log da aplicação E para logs/audit.jsonl (consultado em /api/reports/auditlog).
pub fn log_audit(user: &str, action: &str, detail: &str) {
    tracing::info!(target: "AUDIT", user, action, detail);
    let line = json!({ "time": Utc::now().to_rfc3339(), "user": user, "action": action, "detail": detail }).to_string();
    let _ = fs::create_dir_all("logs");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(AUDIT_LOG_PATH) {
        use std::io::Write;
        let _ = writeln!(f, "{}", line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Request, StatusCode};
    use axum::body::Body;
    use axum::response::Response;
    use axum::{Router, routing::{get, post, delete}};
    use tower::ServiceExt; // for .oneshot

    #[tokio::test]
    async fn test_get_traffic_stats() {
        let response = get_traffic_stats().await.unwrap();
        let data = response.0;
        assert!(!data.is_empty());
    }

    #[tokio::test]
    async fn test_custom_report_preview_empty_fields() {
        let result = validate_report_request(&[], &[]);
        assert!(result.is_err());
        let (status, _) = result.err().unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn csv_escapa_e_neutraliza_formula() {
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("diz \"oi\""), "\"diz \"\"oi\"\"\"");
        assert_eq!(csv_cell("=1+1"), "'=1+1");
        assert_eq!(csv_cell("-5"), "-5");
        assert_eq!(csv_cell("l1\nl2"), "l1 l2");
    }

    #[test]
    fn filtro_da_tela_antiga_nao_quebra_e_filtros_sao_validados() {
        let f: FilterCondition = serde_json::from_str(r#"{"value":"protocol","label":"Protocol"}"#).unwrap();
        assert!(f.field.is_empty());
        assert!(validate_report_request(&["time".to_string()], &[f]).is_ok());
        let ruim = FilterCondition { field: "a;b".into(), op: "eq".into(), value: String::new() };
        assert!(validate_report_request(&["time".to_string()], &[ruim]).is_err());
        let op = FilterCondition { field: "user".into(), op: "like".into(), value: String::new() };
        assert!(validate_report_request(&["time".to_string()], &[op]).is_err());
    }

    #[test]
    fn campos_do_relatorio_vem_do_evento_ou_de_data() {
        let e = json!({ "timestamp": "2026-12-21T00:00:00Z", "user": "ana", "data": { "bytes": 10, "app": "dns" } });
        assert_eq!(cell_text(&report_lookup(&e, "time")), "2026-12-21T00:00:00Z");
        assert_eq!(cell_text(&report_lookup(&e, "user")), "ana");
        assert_eq!(cell_text(&report_lookup(&e, "bytes")), "10");
        assert_eq!(cell_text(&report_lookup(&e, "application")), "dns");
        assert_eq!(cell_text(&report_lookup(&e, "inexistente")), "");
    }

    #[test]
    fn conformidade_conhece_os_cinco_padroes() {
        for k in ["PCI-DSS", "hipaa", "GDPR", "SOX", "NIST"] {
            assert!(compliance_table(k).is_some(), "{k}");
        }
        assert!(compliance_table("ISO").is_none());
    }

    #[tokio::test]
    async fn test_router_traffic_stats() {
        let app = Router::new().route("/api/reports/traffic-stats", get(get_traffic_stats));
        let req = Request::builder().uri("/api/reports/traffic-stats").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

// Bearer / X-API-Key authentication middleware using constant-time comparison
pub async fn require_admin(
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }

    let expected_token = match std::env::var("OPEN_NGFW_API_TOKEN") {
        Ok(val) if !val.trim().is_empty() => val,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "Server API token not configured" })),
            )
                .into_response();
        }
    };

    let provided_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or_else(|| {
            req.headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
        });

    match provided_token {
        Some(token) if constant_time_eq(token.as_bytes(), expected_token.trim().as_bytes()) => {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let resp = next.run(req).await;
            // operações que alteram estado ficam no log de auditoria (o token nunca é gravado)
            if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD) {
                log_audit("api", method.as_str(), &format!("{} -> {}", path, resp.status().as_u16()));
            }
            resp
        }
        _ => {
            log_audit("anonymous", "auth_denied", req.uri().path());
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Unauthorized" })),
            )
                .into_response()
        }
    }
}

// --- NAT API ---
const NAT_RULES_PATH: &str = "data/nat_rules.json";
const NAT_RULES_TMP_PATH: &str = "data/nat_rules.json.tmp";

fn is_valid_ip_or_alias(
    val: &str,
    allow_any: bool,
    addr_aliases: &HashMap<String, (String, String)>,
) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    if allow_any && (t.eq_ignore_ascii_case("any") || t == "*") {
        return true;
    }
    if is_valid_ip_or_cidr(t) {
        return true;
    }
    if let Some((atype, resolved)) = addr_aliases.get(t) {
        return matches!(atype.as_str(), "host" | "subnet" | "range" | "wildcard")
            && !resolved.trim().is_empty();
    }
    false
}

fn is_valid_port_or_alias(
    val: &str,
    port_aliases: &HashMap<String, String>,
) -> bool {
    let t = val.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("any") || t == "*" {
        return true;
    }
    if crate::ngfw::is_valid_port_alias_spec(t) {
        return true;
    }
    port_aliases.contains_key(t)
}

async fn validate_nat_rule(rule: &NatRule) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let (addr_aliases, port_aliases, groups) = tokio::task::spawn_blocking(|| {
        (
            crate::ngfw::resolve_address_alias_map(),
            crate::ngfw::resolve_port_alias_map(),
            crate::ngfw::list_interface_groups().unwrap_or_default(),
        )
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Alias lookup failed: {}", e) })),
        )
    })?;

    if !is_valid_ip_or_alias(&rule.original_ip, true, &addr_aliases) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid original_ip (expected IP, CIDR, 'any', or Address Alias)" })),
        ));
    }
    if !is_valid_ip_or_alias(&rule.translated_ip, false, &addr_aliases) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid translated_ip (expected IP, CIDR, or Address Alias)" })),
        ));
    }
    if let Some(ref src) = rule.source_ip {
        if !src.trim().is_empty() && !is_valid_ip_or_alias(src, true, &addr_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid source_ip (expected IP, CIDR, 'any', or Address Alias)" })),
            ));
        }
    }
    if let Some(port) = rule.original_port {
        if !is_valid_port(port) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid original_port (must be 1-65535)" })),
            ));
        }
    }
    if let Some(port) = rule.translated_port {
        if !is_valid_port(port) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid translated_port (must be 1-65535)" })),
            ));
        }
    }
    if let Some(ref sp) = rule.source_port {
        if !is_valid_port_or_alias(sp, &port_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid source_port (expected port, range, list, 'any', or Port Alias)" })),
            ));
        }
    }
    if let Some(ref ops) = rule.original_port_spec {
        if !is_valid_port_or_alias(ops, &port_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid original_port_spec (expected port, range, list, 'any', or Port Alias)" })),
            ));
        }
    }
    if let Some(ref tps) = rule.translated_port_spec {
        if !is_valid_port_or_alias(tps, &port_aliases) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid translated_port_spec (expected port, range, list, 'any', or Port Alias)" })),
            ));
        }
    }
    if let Some(ref ifn) = rule.interface {
        let t = ifn.trim();
        if !t.is_empty()
            && !t.eq_ignore_ascii_case("any")
            && !is_valid_interface_name(t)
            && !groups.iter().any(|g| g.name == t)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid interface or interface group name" })),
            ));
        }
    }
    Ok(())
}

/// List all NAT rules
#[axum::debug_handler]
pub async fn get_nat_rules() -> Result<Json<Vec<NatRule>>, (StatusCode, Json<serde_json::Value>)> {
    let _guard = nat_lock().lock().await;
    let rules = read_nat_rules_from_file().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to read NAT rules: {}", e) })),
        )
    })?;
    Ok(Json(rules))
}

/// Add a new NAT rule
#[axum::debug_handler]
pub async fn add_nat_rule(
    Json(mut new_rule): Json<NatRule>,
) -> Result<(StatusCode, Json<NatRule>), (StatusCode, Json<serde_json::Value>)> {
    validate_nat_rule(&new_rule).await?;
    let _guard = nat_lock().lock().await;
    let mut rules = read_nat_rules_from_file().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to read NAT rules: {}", e) })),
        )
    })?;

    if new_rule.id.trim().is_empty() {
        new_rule.id = Uuid::new_v4().to_string();
    } else if rules.iter().any(|r| r.id == new_rule.id) {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "NAT rule with this ID already exists" })),
        ));
    }

    let now = Utc::now();
    new_rule.created_at = now;
    new_rule.updated_at = now;
    rules.push(new_rule.clone());

    write_nat_rules_to_file(&rules).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to persist NAT rules: {}", e) })),
        )
    })?;
    Ok((StatusCode::CREATED, Json(new_rule)))
}

/// Update a NAT rule by id
#[axum::debug_handler]
pub async fn update_nat_rule(
    Path(id): Path<String>,
    Json(mut updated_rule): Json<NatRule>,
) -> Result<(StatusCode, Json<NatRule>), (StatusCode, Json<serde_json::Value>)> {
    validate_nat_rule(&updated_rule).await?;
    let _guard = nat_lock().lock().await;
    let mut rules = read_nat_rules_from_file().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to read NAT rules: {}", e) })),
        )
    })?;

    if let Some(pos) = rules.iter().position(|r| r.id == id) {
        updated_rule.id = id;
        updated_rule.created_at = rules[pos].created_at;
        updated_rule.updated_at = Utc::now();
        rules[pos] = updated_rule.clone();
        write_nat_rules_to_file(&rules).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to persist NAT rules: {}", e) })),
            )
        })?;
        Ok((StatusCode::OK, Json(updated_rule)))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "NAT rule not found" })),
        ))
    }
}

/// Delete a NAT rule by id
#[axum::debug_handler]
pub async fn delete_nat_rule(
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let _guard = nat_lock().lock().await;
    let mut rules = read_nat_rules_from_file().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to read NAT rules: {}", e) })),
        )
    })?;

    let len_before = rules.len();
    rules.retain(|r| r.id != id);
    if rules.len() < len_before {
        write_nat_rules_to_file(&rules).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to persist NAT rules: {}", e) })),
            )
        })?;
        Ok((StatusCode::OK, Json(json!({ "deleted": true }))))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "deleted": false, "error": "NAT rule not found" })),
        ))
    }
}

fn read_nat_rules_from_file() -> std::io::Result<Vec<NatRule>> {
    if StdPath::new(NAT_RULES_PATH).exists() {
        let data = fs::read_to_string(NAT_RULES_PATH)?;
        if data.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    } else {
        Ok(Vec::new())
    }
}

fn write_nat_rules_to_file(rules: &[NatRule]) -> std::io::Result<()> {
    fs::create_dir_all("data")?;
    let payload = serde_json::to_string_pretty(rules)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(NAT_RULES_TMP_PATH, payload)?;
    fs::rename(NAT_RULES_TMP_PATH, NAT_RULES_PATH)?;
    Ok(())
}

// --- Preflight, Import & Ruleset Export API ---

#[derive(Deserialize)]
pub struct ResetFirewallRequest {
    pub confirm: bool,
    #[serde(default)]
    pub allow_without_backup: bool,
}

#[derive(Deserialize)]
pub struct ExportRulesetQuery {
    pub backend: Option<String>,
}

/// Return the normalized preflight snapshot generated before startup/installation
#[axum::debug_handler]
pub async fn get_preflight_status() -> Result<Json<crate::preflight::PreflightSnapshot>, (StatusCode, Json<serde_json::Value>)> {
    let path = crate::preflight::default_snapshot_path();
    if !StdPath::new(&path).exists() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "Preflight snapshot not found. Run scripts/preflight.sh first.",
                "snapshot_path": path
            })),
        ));
    }
    match crate::preflight::load_snapshot(&path) {
        Ok(snapshot) => Ok(Json(snapshot)),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to read preflight snapshot: {}", e) })),
        )),
    }
}

/// Import interfaces, firewall rules, and NAT rules from a preflight snapshot into Open-NGFW
#[axum::debug_handler]
pub async fn import_preflight_snapshot(
    State((firewall, _network_manager, log_manager)): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<crate::preflight::ImportSummary>, (StatusCode, Json<serde_json::Value>)> {
    let snapshot = if body.iter().all(|b| b.is_ascii_whitespace()) {
        let path = crate::preflight::default_snapshot_path();
        if !StdPath::new(&path).exists() {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "Preflight snapshot not found. Provide snapshot JSON or run scripts/preflight.sh.",
                    "snapshot_path": path
                })),
            ));
        }
        crate::preflight::load_snapshot(&path).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to load preflight snapshot: {}", e) })),
            )
        })?
    } else {
        serde_json::from_slice::<crate::preflight::PreflightSnapshot>(&body).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid preflight snapshot JSON: {}", e) })),
            )
        })?
    };

    let _guard = nat_lock().lock().await;
    let (summary, all_db_rules) = tokio::task::spawn_blocking(move || -> anyhow::Result<(crate::preflight::ImportSummary, Vec<DbFirewallRule>)> {
        let summary = crate::preflight::import_snapshot_into_db(&snapshot)?;
        let db = open_default_db()?;
        let rules = db.get_rules()?;
        Ok((summary, rules))
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Import failed: {}", e) })),
        )
    })?;

    {
        let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
        let mut fw = firewall.write().await;
        fw.sync_rules(model_rules).await;
    }

    let metadata = LogMetadata::system_event("preflight_import", "info", "preflight", "security");
    let _ = log_manager
        .log_system(metadata, json!({ "event": "preflight_imported", "summary": summary }))
        .await;

    Ok(Json(summary))
}

/// Reset all managed firewall and NAT rules (requires confirm=true and a recorded backup unless overridden)
#[axum::debug_handler]
pub async fn reset_firewall_state(
    State((firewall, _network_manager, log_manager)): State<AppState>,
    Json(req): Json<ResetFirewallRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !req.confirm {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Confirmation required: set {\"confirm\": true}" })),
        ));
    }

    let snapshot_path = crate::preflight::default_snapshot_path();
    let backup_dir = if StdPath::new(&snapshot_path).exists() {
        crate::preflight::load_snapshot(&snapshot_path)
            .ok()
            .map(|s| s.backup_dir)
            .filter(|b| !b.trim().is_empty() && StdPath::new(b).exists())
    } else {
        None
    };

    if backup_dir.is_none() && !req.allow_without_backup {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(json!({
                "error": "No verified preflight backup directory found. Run scripts/preflight.sh first or pass allow_without_backup=true."
            })),
        ));
    }

    let _guard = nat_lock().lock().await;
    tokio::task::spawn_blocking(crate::preflight::reset_managed_rules)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Task join error: {}", e) })),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Reset failed: {}", e) })),
            )
        })?;

    {
        let mut fw = firewall.write().await;
        fw.sync_rules(Vec::new()).await;
    }

    let metadata = LogMetadata::system_event("preflight_reset", "warning", "preflight", "security");
    let _ = log_manager
        .log_system(metadata, json!({ "event": "firewall_rules_reset", "backup_dir": backup_dir }))
        .await;

    Ok(Json(json!({
        "reset": true,
        "backup_dir": backup_dir
    })))
}

/// Export managed firewall and NAT rules as nftables or iptables-restore script
#[axum::debug_handler]
pub async fn export_firewall_ruleset(
    Query(query): Query<ExportRulesetQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let backend = query
        .backend
        .unwrap_or_else(|| "nftables".to_string())
        .to_ascii_lowercase();
    if backend != "nftables" && backend != "iptables" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported backend (expected 'nftables' or 'iptables')" })),
        ));
    }

    let _guard = nat_lock().lock().await;
    let (rules, nat_rules, threat_sets) = tokio::task::spawn_blocking(
        || -> anyhow::Result<(Vec<FirewallRule>, Vec<NatRule>, Vec<(String, String, Vec<String>)>)> {
            let db = open_default_db()?;
            let model_rules = db.get_rules()?.into_iter().map(db_rule_to_model).collect();
            let nat = read_nat_rules_from_file()?;
            let sets = crate::ngfw::get_enabled_threat_sets();
            Ok((model_rules, nat, sets))
        },
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Task join error: {}", e) })),
        )
    })?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to export ruleset: {}", e) })),
        )
    })?;

    let ruleset = crate::preflight::export_ruleset_with_sets(&rules, &nat_rules, &threat_sets, &backend);
    Ok(Json(json!({
        "backend": backend,
        "rules_count": rules.len(),
        "nat_rules_count": nat_rules.len(),
        "threat_sets_count": threat_sets.len(),
        "ruleset": ruleset
    })))
}

// ============================================================================
// DISCOVERY, VLANS, LLDP, TELEMETRY, STATES, DIAGNOSTICS, NGFW & INTEGRATIONS
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct StatesQuery {
    pub search: Option<String>,
    pub proto: Option<String>,
    pub limit: Option<usize>,
}

fn bad_req(err: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": err.to_string() })))
}

fn srv_err(err: impl std::fmt::Display) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() })))
}

pub async fn get_vlans() -> Result<Json<Vec<crate::discovery::VlanInfo>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::discovery::list_vlans)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_vlan_handler(
    Json(req): Json<crate::discovery::CreateVlanRequest>,
) -> Result<(StatusCode, Json<crate::discovery::VlanInfo>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::discovery::create_vlan(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    if let Some(cidr) = created.subnet_cidr.clone() {
        tokio::spawn(async move {
            let _ = crate::discovery::run_subnet_discovery(crate::discovery::DiscoveryScanRequest {
                cidr: Some(cidr),
                interface_name: None,
            })
            .await;
            let _ = tokio::task::spawn_blocking(crate::enrichment::enrich_all_hosts_oui).await;
        });
    }
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update_vlan_handler(
    Path(id): Path<i64>,
    Json(req): Json<crate::discovery::CreateVlanRequest>,
) -> Result<Json<crate::discovery::VlanInfo>, (StatusCode, Json<serde_json::Value>)> {
    let updated = tokio::task::spawn_blocking(move || crate::discovery::update_vlan(id, req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    if let Some(cidr) = updated.subnet_cidr.clone() {
        tokio::spawn(async move {
            let _ = crate::discovery::run_subnet_discovery(crate::discovery::DiscoveryScanRequest {
                cidr: Some(cidr),
                interface_name: None,
            })
            .await;
        });
    }
    Ok(Json(updated))
}

pub async fn discover_vlan_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cidr = tokio::task::spawn_blocking(move || crate::discovery::get_vlan_subnet_by_id(id))
        .await
        .map_err(srv_err)?
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "VLAN has no configured IP or subnet_cidr to scan" })),
            )
        })?;
    let scan = crate::discovery::run_subnet_discovery(crate::discovery::DiscoveryScanRequest {
        cidr: Some(cidr.clone()),
        interface_name: None,
    })
    .await
    .map_err(bad_req)?;
    let _ = tokio::task::spawn_blocking(crate::enrichment::enrich_all_hosts_oui).await;
    Ok(Json(json!({ "discovered": true, "cidr": cidr, "scan": scan })))
}

pub async fn delete_vlan_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted = tokio::task::spawn_blocking(move || crate::discovery::delete_vlan(id))
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    if !deleted {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "VLAN config not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}


pub async fn get_discovered_hosts() -> Result<Json<crate::discovery::HostsByVlanResponse>, (StatusCode, Json<serde_json::Value>)> {
    let res = tokio::task::spawn_blocking(crate::discovery::collect_hosts_by_vlan)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(res))
}

pub async fn scan_discovery_hosts(
    Json(req): Json<crate::discovery::DiscoveryScanRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::discovery::run_subnet_discovery(req)
        .await
        .map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn get_lldp_neighbors() -> Result<Json<crate::discovery::LldpResponse>, (StatusCode, Json<serde_json::Value>)> {
    let res = tokio::task::spawn_blocking(crate::discovery::get_lldp_neighbors)
        .await
        .map_err(srv_err)?;
    Ok(Json(res))
}

pub async fn get_all_routes() -> Result<Json<Vec<crate::telemetry::KernelRoute>>, (StatusCode, Json<serde_json::Value>)> {
    let routes = tokio::task::spawn_blocking(crate::telemetry::get_live_routes)
        .await
        .map_err(srv_err)?;
    Ok(Json(routes))
}

pub async fn create_static_route_handler(
    Json(req): Json<crate::telemetry::CreateStaticRouteRequest>,
) -> Result<(StatusCode, Json<crate::telemetry::KernelRoute>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::telemetry::add_static_route(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_static_route_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted = tokio::task::spawn_blocking(move || crate::telemetry::delete_static_route(id))
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    if !deleted {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Static route not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}


pub async fn get_gateways_status() -> Json<Vec<crate::telemetry::GatewayStatus>> {
    Json(crate::telemetry::check_gateways().await)
}

pub async fn get_firewall_states(
    Query(q): Query<StatesQuery>,
) -> Result<Json<crate::telemetry::ConntrackResponse>, (StatusCode, Json<serde_json::Value>)> {
    let limit = q.limit.unwrap_or(200);
    let res = tokio::task::spawn_blocking(move || {
        crate::telemetry::get_conntrack_states(q.search.as_deref(), q.proto.as_deref(), limit)
    })
    .await
    .map_err(srv_err)?;
    Ok(Json(res))
}

pub async fn diagnostics_ping(
    Json(req): Json<crate::telemetry::PingRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::telemetry::run_ping(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn diagnostics_traceroute(
    Json(req): Json<crate::telemetry::TracerouteRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::telemetry::run_traceroute(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn diagnostics_dns(
    Json(req): Json<crate::telemetry::DnsLookupRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::telemetry::run_dns_lookup(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn diagnostics_portprobe(
    Json(req): Json<crate::telemetry::PortProbeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::telemetry::run_port_probe(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn create_address_object_handler(
    Json(req): Json<crate::ngfw::CreateAddressObjectRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::AddressObjectDto>), (StatusCode, Json<serde_json::Value>)> {
    let item = tokio::task::spawn_blocking(move || crate::ngfw::create_address_object(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(item)))
}

pub async fn delete_address_object_handler(
    Path(id): Path<i32>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ok = tokio::task::spawn_blocking(move || crate::ngfw::delete_address_object(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    if !ok {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Address object not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}


pub async fn create_service_object_handler(
    Json(req): Json<crate::ngfw::CreateServiceObjectRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::ServiceObjectDto>), (StatusCode, Json<serde_json::Value>)> {
    let item = tokio::task::spawn_blocking(move || crate::ngfw::create_service_object(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(item)))
}

pub async fn delete_service_object_handler(
    Path(id): Path<i32>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ok = tokio::task::spawn_blocking(move || crate::ngfw::delete_service_object(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    if !ok {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Service object not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}


pub async fn get_threat_feeds() -> Result<Json<Vec<crate::ngfw::ThreatFeedDto>>, (StatusCode, Json<serde_json::Value>)> {
    let feeds = tokio::task::spawn_blocking(crate::ngfw::list_threat_feeds)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(feeds))
}

pub async fn create_threat_feed_handler(
    Json(req): Json<crate::ngfw::CreateThreatFeedRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::ThreatFeedDto>), (StatusCode, Json<serde_json::Value>)> {
    let feed = tokio::task::spawn_blocking(move || crate::ngfw::create_threat_feed(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(feed)))
}

pub async fn toggle_threat_feed_handler(
    Path(id): Path<i64>,
) -> Result<Json<crate::ngfw::ThreatFeedDto>, (StatusCode, Json<serde_json::Value>)> {
    let feed = tokio::task::spawn_blocking(move || crate::ngfw::toggle_threat_feed(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    if feed.enabled && feed.entry_count == 0 {
        if let Ok(synced) = crate::ngfw::sync_threat_feed(id).await {
            return Ok(Json(synced));
        }
    }
    Ok(Json(feed))
}

pub async fn delete_threat_feed_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ok = tokio::task::spawn_blocking(move || crate::ngfw::delete_threat_feed(id))
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    if !ok {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Threat feed not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}


pub async fn sync_threat_feed_handler(
    Path(id): Path<i64>,
) -> Result<Json<crate::ngfw::ThreatFeedDto>, (StatusCode, Json<serde_json::Value>)> {
    let feed = crate::ngfw::sync_threat_feed(id).await.map_err(bad_req)?;
    Ok(Json(feed))
}

pub async fn get_ids_alerts(
    State((_firewall, _network_manager, log_manager)): State<AppState>,
) -> Json<Vec<serde_json::Value>> {
    Json(crate::ngfw::get_ids_and_threat_events(&log_manager).await)
}

pub async fn validate_ruleset_handler() -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let _guard = nat_lock().lock().await;
    let (rules, nat_rules, threat_sets) = tokio::task::spawn_blocking(
        || -> anyhow::Result<(Vec<FirewallRule>, Vec<NatRule>, Vec<(String, String, Vec<String>)>)> {
            let db = open_default_db()?;
            let model_rules = db.get_rules()?.into_iter().map(db_rule_to_model).collect();
            let nat = read_nat_rules_from_file()?;
            let sets = crate::ngfw::get_enabled_threat_sets();
            Ok((model_rules, nat, sets))
        },
    )
    .await
    .map_err(srv_err)?
    .map_err(srv_err)?;

    let ruleset = crate::preflight::export_ruleset_with_sets(&rules, &nat_rules, &threat_sets, "nftables");
    let validation = crate::ngfw::validate_nftables_ruleset(&ruleset).await;
    Ok(Json(validation))
}

pub async fn get_integrations() -> Json<crate::ngfw::IntegrationsConfig> {
    Json(crate::ngfw::get_integrations_masked().await)
}

pub async fn update_integrations_handler(
    Json(cfg): Json<crate::ngfw::IntegrationsConfig>,
) -> Result<Json<crate::ngfw::IntegrationsConfig>, (StatusCode, Json<serde_json::Value>)> {
    let saved = crate::ngfw::update_integrations(cfg).await.map_err(bad_req)?;
    Ok(Json(saved))
}

pub async fn test_integration_handler(
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::ngfw::test_integration(&name).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn prometheus_metrics_handler(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
) -> Response {
    let status = firewall.read().await.get_status().await;
    let body = crate::ngfw::render_prometheus_metrics(
        status.enabled,
        status.total_rules,
        status.active_rules,
    )
    .await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

pub async fn system_config_backup_handler() -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let _guard = nat_lock().lock().await;
    let bundle = crate::ngfw::export_full_config_backup().await.map_err(srv_err)?;
    Ok(Json(bundle))
}

pub async fn system_config_restore_handler(
    Json(bundle): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let _guard = nat_lock().lock().await;
    let res = crate::ngfw::restore_config_backup(bundle).await.map_err(bad_req)?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
pub struct MacLookupQuery {
    pub mac: String,
}

#[derive(Debug, Deserialize)]
pub struct GeoIpQuery {
    pub ip: String,
}

pub async fn get_discovery_modules() -> Json<Vec<crate::enrichment::DiscoveryModule>> {
    Json(crate::enrichment::list_modules().await)
}

pub async fn update_discovery_module(
    Path(id): Path<String>,
    Json(req): Json<crate::enrichment::UpdateModuleRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::update_or_toggle_module(&id, req)
        .await
        .map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn sync_discovery_module(
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::sync_module(&id).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn mac_lookup_handler(
    Query(q): Query<MacLookupQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::lookup_mac_detail(&q.mac).map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn geoip_lookup_handler(
    Query(q): Query<GeoIpQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::lookup_geoip(&q.ip).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn geoip_summary_handler() -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = tokio::task::spawn_blocking(crate::enrichment::get_geoip_summary)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(res))
}

pub async fn port_scan_handler(
    Json(req): Json<crate::enrichment::PortScanRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::scan_host_ports(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn snmp_query_handler(
    Json(req): Json<crate::enrichment::SnmpQueryRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::query_snmp_host(req, true).await.map_err(bad_req)?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
pub struct LiveViewQuery {
    pub limit: Option<usize>,
    pub lookup_hostnames: Option<bool>,
}

pub async fn get_firewall_live_view_handler(
    State((_firewall, _network_manager, log_manager)): State<AppState>,
    Query(q): Query<LiveViewQuery>,
) -> Json<serde_json::Value> {
    let limit = q.limit.unwrap_or(100);
    let lookup_hostnames = q.lookup_hostnames.unwrap_or(false);
    Json(crate::telemetry::get_firewall_live_view(&log_manager, limit, lookup_hostnames).await)
}

pub async fn get_interface_groups_handler() -> Result<Json<Vec<crate::ngfw::InterfaceGroupDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_interface_groups)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_interface_group_handler(
    Json(req): Json<crate::ngfw::CreateInterfaceGroupRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::InterfaceGroupDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_interface_group(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_interface_group_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ok = tokio::task::spawn_blocking(move || crate::ngfw::delete_interface_group(id))
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    if !ok {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Interface group not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}

// ---------- Enterprise NGFW Rule Update & Priority Reorder ----------

#[derive(Debug, Deserialize)]
pub struct ReorderRuleRequest {
    pub direction: String,
}

pub async fn update_rule(
    State((firewall, _network_manager, log_manager)): State<AppState>,
    Path(id): Path<i64>,
    Json(rule_data): Json<CreateRuleRequest>,
) -> Result<Json<FirewallRule>, (StatusCode, Json<serde_json::Value>)> {
    let rule_clone = rule_data.clone();
    let db_rule = tokio::task::spawn_blocking(move || {
        let addr_aliases = crate::ngfw::resolve_address_alias_map();
        let port_aliases = crate::ngfw::resolve_port_alias_map();
        let group_names: Vec<String> = crate::ngfw::list_interface_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.name)
            .collect();
        build_db_rule_from_request(id, &rule_clone, &addr_aliases, &port_aliases, &group_names)
    })
    .await
    .map_err(srv_err)??;

    let (affected, all_db_rules) = tokio::task::spawn_blocking(move || -> rusqlite::Result<(usize, Vec<DbFirewallRule>)> {
        let db = open_default_db()?;
        let affected = db.update_rule(&db_rule)?;
        let all_rules = db.get_rules()?;
        Ok((affected, all_rules))
    })
    .await
    .map_err(srv_err)?
    .map_err(srv_err)?;

    if affected == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Firewall rule #{} not found", id) })),
        ));
    }

    let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
    let updated_rule = model_rules
        .iter()
        .find(|r| r.id == id.to_string())
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({ "error": "Updated rule missing" }))))?;

    {
        let mut fw = firewall.write().await;
        fw.sync_rules(model_rules).await;
    }

    let metadata = LogMetadata::rule_event("admin", "update", &id.to_string(), &rule_data.name, &format!("{:?}", rule_data.action), "127.0.0.1");
    let _ = log_manager.log_system(
        metadata,
        json!({ "event": "rule_updated", "rule_id": id, "rule_name": rule_data.name }),
    ).await;

    Ok(Json(updated_rule))
}

pub async fn reorder_rule(
    State((firewall, _network_manager, _log_manager)): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<ReorderRuleRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let dir = req.direction.trim().to_ascii_lowercase();
    if !matches!(dir.as_str(), "up" | "down" | "top" | "bottom") {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "direction must be up, down, top, or bottom" })),
        ));
    }

    let (found, all_db_rules) = tokio::task::spawn_blocking(move || -> anyhow::Result<(bool, Vec<DbFirewallRule>)> {
        let db = open_default_db()?;
        let found = db.reorder_rule(id, &dir)?;
        let all = db.get_rules()?;
        Ok((found, all))
    })
    .await
    .map_err(srv_err)?
    .map_err(srv_err)?;

    if !found {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Firewall rule #{} not found", id) })),
        ));
    }

    let model_rules: Vec<FirewallRule> = all_db_rules.into_iter().map(db_rule_to_model).collect();
    {
        let mut fw = firewall.write().await;
        fw.sync_rules(model_rules.clone()).await;
    }

    Ok(Json(json!({ "reordered": true, "rules": model_rules })))
}

// ---------- Protect Layer CRUD Handlers ----------

pub async fn create_antivirus_profile_handler(
    Json(req): Json<crate::ngfw::CreateAntivirusProfileRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::AntivirusProfileDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_antivirus_profile(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_antivirus_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_antivirus_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_antivirus_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_antivirus_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn create_webfilter_profile_handler(
    Json(req): Json<crate::ngfw::CreateWebFilterProfileRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::WebFilterProfileDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_webfilter_profile(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_webfilter_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_webfilter_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_webfilter_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_webfilter_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_appcontrol_profiles_handler() -> Result<Json<Vec<crate::ngfw::AppControlProfileDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_appcontrol_profiles)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_appcontrol_profile_handler(
    Json(req): Json<crate::ngfw::CreateAppControlProfileRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::AppControlProfileDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_appcontrol_profile(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_appcontrol_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_appcontrol_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_appcontrol_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_appcontrol_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_dos_policies_handler() -> Result<Json<Vec<crate::ngfw::DosPolicyDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_dos_policies)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_dos_policy_handler(
    Json(req): Json<crate::ngfw::CreateDosPolicyRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::DosPolicyDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_dos_policy(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_dos_policy_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_dos_policy(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_dos_policy_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_dos_policy(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_ssl_inspection_profiles_handler() -> Result<Json<Vec<crate::ngfw::SslInspectionProfileDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_ssl_inspection_profiles)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_ssl_inspection_profile_handler(
    Json(req): Json<crate::ngfw::CreateSslInspectionRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::SslInspectionProfileDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_ssl_inspection_profile(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_ssl_inspection_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_ssl_inspection_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_ssl_inspection_profile_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_ssl_inspection_profile(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

// ---------- SNMP Switch Management Handlers ----------

pub async fn get_snmp_switches_handler() -> Result<Json<Vec<crate::enrichment::SnmpSwitchDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::enrichment::list_snmp_switches)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_snmp_switch_handler(
    Json(req): Json<crate::enrichment::CreateSnmpSwitchRequest>,
) -> Result<(StatusCode, Json<crate::enrichment::SnmpSwitchDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::enrichment::create_snmp_switch(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_snmp_switch_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ok = tokio::task::spawn_blocking(move || crate::enrichment::delete_snmp_switch(id))
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    if !ok {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "SNMP switch not found" }))));
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn poll_snmp_switch_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::poll_snmp_switch(id).await.map_err(bad_req)?;
    Ok(Json(res))
}

// ---------- Netdisco Engine & OPNsense Parity Handlers ----------

pub async fn netdisco_discover_handler(
    Json(req): Json<crate::enrichment::NetdiscoDiscoverRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let res = crate::enrichment::netdisco_discover_seed(req).await.map_err(bad_req)?;
    Ok(Json(res))
}

pub async fn get_topology_links_handler() -> Result<Json<Vec<serde_json::Value>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::enrichment::list_topology_links)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn get_arpnip_cache_handler() -> Result<Json<Vec<serde_json::Value>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::enrichment::list_arpnip_cache)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn get_gateways_config_handler() -> Result<Json<Vec<crate::ngfw::GatewayConfigDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_gateways_config)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_gateway_handler(
    Json(req): Json<crate::ngfw::CreateGatewayRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::GatewayConfigDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_gateway(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_gateway_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_gateway(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_gateway_groups_handler() -> Result<Json<Vec<crate::ngfw::GatewayGroupDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_gateway_groups)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_gateway_group_handler(
    Json(req): Json<crate::ngfw::CreateGatewayGroupRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::GatewayGroupDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_gateway_group(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_gateway_group_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_gateway_group(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

#[derive(Debug, Deserialize)]
pub struct OutboundModePayload {
    pub mode: String,
}

pub async fn get_outbound_nat_mode_handler() -> Json<serde_json::Value> {
    let mode = tokio::task::spawn_blocking(crate::ngfw::get_outbound_nat_mode)
        .await
        .unwrap_or_else(|_| "hybrid".to_string());
    Json(json!({ "mode": mode }))
}

pub async fn set_outbound_nat_mode_handler(
    Json(req): Json<OutboundModePayload>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mode = tokio::task::spawn_blocking(move || crate::ngfw::set_outbound_nat_mode(&req.mode))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "mode": mode })))
}

pub async fn get_ids_settings_handler() -> Json<serde_json::Value> {
    let cfg = tokio::task::spawn_blocking(crate::ngfw::get_ids_settings)
        .await
        .unwrap_or_else(|_| json!({}));
    Json(cfg)
}

pub async fn set_ids_settings_handler(
    Json(req): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = tokio::task::spawn_blocking(move || crate::ngfw::set_ids_settings(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(cfg))
}

pub async fn get_shaper_policies_handler() -> Result<Json<Vec<crate::ngfw::ShaperPolicyDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_shaper_policies)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_shaper_policy_handler(
    Json(req): Json<crate::ngfw::CreateShaperPolicyRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::ShaperPolicyDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_shaper_policy(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_shaper_policy_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_shaper_policy(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_shaper_policy_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_shaper_policy(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_dns_overrides_handler() -> Result<Json<Vec<crate::ngfw::DnsOverrideDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_dns_overrides)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_dns_override_handler(
    Json(req): Json<crate::ngfw::CreateDnsOverrideRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::DnsOverrideDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_dns_override(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_dns_override_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_dns_override(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_dhcp_scopes_handler() -> Result<Json<Vec<crate::ngfw::DhcpScopeDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_dhcp_scopes)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_dhcp_scope_handler(
    Json(req): Json<crate::ngfw::CreateDhcpScopeRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::DhcpScopeDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_dhcp_scope(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_dhcp_scope_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_dhcp_scope(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn get_dhcp_static_leases_handler() -> Result<Json<Vec<crate::ngfw::DhcpStaticLeaseDto>>, (StatusCode, Json<serde_json::Value>)> {
    let items = tokio::task::spawn_blocking(crate::ngfw::list_dhcp_static_leases)
        .await
        .map_err(srv_err)?
        .map_err(srv_err)?;
    Ok(Json(items))
}

pub async fn create_dhcp_static_lease_handler(
    Json(req): Json<crate::ngfw::CreateDhcpStaticLeaseRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::DhcpStaticLeaseDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_dhcp_static_lease(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_dhcp_static_lease_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_dhcp_static_lease(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

pub async fn create_vpn_tunnel_handler(
    Json(req): Json<crate::ngfw::CreateVpnTunnelRequest>,
) -> Result<(StatusCode, Json<crate::ngfw::VpnTunnelDto>), (StatusCode, Json<serde_json::Value>)> {
    let created = tokio::task::spawn_blocking(move || crate::ngfw::create_vpn_tunnel(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn toggle_vpn_tunnel_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let enabled = tokio::task::spawn_blocking(move || crate::ngfw::toggle_vpn_tunnel(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "id": id, "enabled": enabled })))
}

pub async fn delete_vpn_tunnel_handler(
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    tokio::task::spawn_blocking(move || crate::ngfw::delete_vpn_tunnel(id))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(json!({ "deleted": true, "id": id })))
}

#[derive(Debug, Deserialize, Default)]
pub struct NetdiscoSyncRequest {
    pub subnet: Option<String>,
}

pub async fn get_netdisco_config_handler(
) -> Result<Json<crate::ngfw::NetdiscoConfigDto>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = tokio::task::spawn_blocking(crate::ngfw::get_netdisco_config_masked)
        .await
        .map_err(srv_err)?;
    Ok(Json(cfg))
}

pub async fn save_netdisco_config_handler(
    Json(req): Json<crate::ngfw::SaveNetdiscoConfigRequest>,
) -> Result<Json<crate::ngfw::NetdiscoConfigDto>, (StatusCode, Json<serde_json::Value>)> {
    let saved = tokio::task::spawn_blocking(move || crate::ngfw::save_netdisco_config(req))
        .await
        .map_err(srv_err)?
        .map_err(bad_req)?;
    Ok(Json(saved))
}

pub async fn sync_netdisco_handler(
    payload: Option<Json<NetdiscoSyncRequest>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let req_subnet = payload
        .and_then(|Json(p)| p.subnet)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = tokio::task::spawn_blocking(crate::ngfw::get_netdisco_config_raw)
        .await
        .map_err(srv_err)?;
    if let Some(sub) = req_subnet {
        if sub != cfg.default_subnet {
            let res = crate::enrichment::sync_netdisco_full(&sub, cfg.sync_vlan_nodes, cfg.sync_lldp_ports)
                .await
                .map_err(bad_req)?;
            return Ok(Json(res));
        }
    }
    let res = crate::enrichment::sync_module("netdisco")
        .await
        .map_err(bad_req)?;
    Ok(Json(res))
}