mod firewall;
mod api;
mod models;
mod utils;
mod network;
mod logging;
mod firewall_db;
mod network_db;
mod preflight;
mod discovery;
mod telemetry;
mod ngfw;
mod engines;
mod enrichment;

use axum::{
    Router,
    middleware,
    routing::{get, post, delete, put},
    http::{header, HeaderName, HeaderValue, Method},
};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use std::sync::Arc;
use tokio::sync::RwLock;
use crate::firewall::Firewall;
use crate::firewall_db::open_default_db;
use crate::network::NetworkManager;
use crate::api::*;
use crate::logging::{LogManager, LogConfig, RotationConfig, RetentionConfig, PerformanceConfig, RotationInterval, LogMetadata};
use tower_http::services::ServeDir;
use serde_json::json;

#[tokio::main]
async fn main() {
    // Initialize tracing
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!("Starting Open-NGFW Application...");

    // Initialize logging system
    let log_config = LogConfig {
        base_path: std::path::PathBuf::from("./logs"),
        rotation: RotationConfig {
            interval: RotationInterval::Daily,
            max_file_size: 100 * 1024 * 1024, // 100MB
            max_files: 30,
            compression: true,
            compression_level: 6,
        },
        retention: RetentionConfig {
            traffic_logs: std::time::Duration::from_secs(90 * 24 * 60 * 60), // 90 days
            threat_logs: std::time::Duration::from_secs(365 * 24 * 60 * 60), // 365 days
            system_logs: std::time::Duration::from_secs(180 * 24 * 60 * 60), // 180 days
        },
        performance: PerformanceConfig {
            buffer_size: 64 * 1024, // 64KB
            flush_interval: std::time::Duration::from_secs(5),
            max_memory: 512 * 1024 * 1024, // 512MB
        },
    };

    let log_manager = match LogManager::new(log_config).await {
        Ok(manager) => {
            println!("✅ Logging system initialized successfully");
            Arc::new(manager)
        },
        Err(e) => {
            eprintln!("❌ Failed to initialize logging system: {}", e);
            std::process::exit(1);
        }
    };

    // Ghi log hệ thống ra file vật lý khi app khởi động
    let startup_metadata = LogMetadata::system_event(
        "startup",
        "info",
        "core",
        "system"
    );
    let startup_data = json!({
        "event": "system_startup",
        "message": "Open-NGFW application started successfully",
        "component": "core",
        "category": "system",
        "status": "success",
        "version": "1.0.0",
        "uptime": 0
    });
    let _ = log_manager.log_system(startup_metadata, startup_data).await;

    // Apply preflight initialization mode (import or fresh reset) if configured
    let init_mode = std::env::var("OPEN_NGFW_INIT_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if init_mode == "import" {
        let snapshot_path = preflight::default_snapshot_path();
        if std::path::Path::new(&snapshot_path).exists() {
            match preflight::load_snapshot(&snapshot_path)
                .and_then(|snap| preflight::import_snapshot_into_db(&snap))
            {
                Ok(summary) => {
                    tracing::info!(
                        "Preflight import completed: {} interfaces, {} firewall rules, {} NAT rules ({} duplicates skipped)",
                        summary.imported_interfaces,
                        summary.imported_firewall_rules,
                        summary.imported_nat_rules,
                        summary.skipped_duplicates
                    );
                }
                Err(e) => tracing::warn!("Preflight auto-import skipped/failed: {}", e),
            }
        }
    } else if init_mode == "fresh"
        && std::env::var("OPEN_NGFW_RESET_DB_ON_FRESH")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false)
    {
        if let Err(e) = preflight::reset_managed_rules() {
            tracing::warn!("Failed to reset managed rules on fresh mode: {}", e);
        } else {
            tracing::info!("Cleared managed firewall & NAT rules per OPEN_NGFW_INIT_MODE=fresh");
        }
    }

    // Initialize firewall and load persisted rules from encrypted SQLCipher DB
    let firewall = Arc::new(RwLock::new(Firewall::new().await));
    {
        let mut fw = firewall.write().await;
        fw.set_log_manager(log_manager.clone());
        match open_default_db() {
            Ok(db) => match db.get_rules() {
                Ok(db_rules) if !db_rules.is_empty() => {
                    let model_rules = db_rules.into_iter().map(db_rule_to_model).collect();
                    fw.sync_rules(model_rules).await;
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("Failed to read firewall rules from DB: {}", e),
            },
            Err(e) => tracing::warn!("Database unavailable on startup (using in-memory default rules): {}", e),
        }
    }
    let initial_rules_count = firewall.read().await.get_rules().await.len();

    // Log firewall initialization
    let firewall_metadata = LogMetadata::system_event(
        "firewall_init",
        "info",
        "firewall",
        "security"
    );
    let firewall_data = json!({
        "event": "firewall_initialization",
        "message": "Firewall initialized",
        "component": "firewall",
        "category": "security",
        "status": "success",
        "rules_count": initial_rules_count
    });
    let _ = log_manager.log_system(firewall_metadata, firewall_data).await;

    // Log network manager initialization
    let network_metadata = LogMetadata::system_event(
        "network_init",
        "info",
        "network",
        "network"
    );
    let network_data = json!({
        "event": "network_initialization",
        "message": "Network manager initialized",
        "component": "network",
        "category": "network",
        "status": "success"
    });
    let _ = log_manager.log_system(network_metadata, network_data).await;
    
    // Initialize network manager
    let network_manager = Arc::new(RwLock::new(NetworkManager::new().await));
    
    // Configure restricted CORS from environment (defaults to local dashboard/frontend origins)
    let cors_origins_raw = std::env::var("OPEN_NGFW_CORS_ORIGINS")
        .unwrap_or_else(|_| "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8080".to_string());
    let allowed_origins: Vec<HeaderValue> = cors_origins_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("x-api-key"),
        ]);

    // Protected API routes (require Bearer token or X-API-Key)
    let protected_api = Router::new()
        .route("/api/dashboard/status", get(dashboard_status))
        // Legacy Firewall API
        .route("/api/rules", get(get_rules))
        .route("/api/rules", post(add_rule))
        .route("/api/rules/:id", delete(delete_rule).put(api::update_rule))
        .route("/api/rules/:id/toggle", put(toggle_rule))
        .route("/api/rules/:id/reorder", put(api::reorder_rule))
        .route("/api/status", get(get_status))
        .route("/api/statistics", get(get_statistics))
        .route("/api/toggle", post(toggle_firewall))
        // System & Configuration API
        .route("/api/system/config", get(get_system_config))
        .route("/api/system/licenses", get(get_system_licenses))
        .route("/api/system/metrics", get(get_system_metrics))
        // User Management API
        .route("/api/administrators", get(get_administrators))
        .route("/api/user-groups", get(get_user_groups))
        // Network & Interface API
        .route("/api/network/interfaces", get(get_interfaces))
        .route("/api/network/interfaces", post(add_interface))
        .route("/api/network/interfaces/:id", get(get_interface_by_id))
        .route("/api/network/interfaces/:id", put(update_interface))
        .route("/api/network/interfaces/:id", delete(delete_interface))
        .route("/api/network/zones", get(get_network_zones))
        .route("/api/network/static-routes", get(static_routes))
        // Network Hardware Detection API
        .route("/api/network/physical-ports", get(api::get_all_physical_ports))
        .route("/api/network/physical-ports/summary", get(get_physical_ports_summary))
        .route("/api/network/physical-ports/:port_id", get(get_port_details))
        .route("/api/network/physical-ports/:interface_name/statistics", get(get_port_statistics))
        // Firewall & Security API
        .route("/api/firewall/policies", get(get_firewall_policies))
        .route("/api/firewall/address-objects", get(get_address_objects))
        .route("/api/firewall/service-objects", get(get_service_objects))
        // VPN API (SQLCipher-backed)
        .route("/api/vpn/tunnels", get(get_vpn_tunnels).post(api::create_vpn_tunnel_handler))
        .route("/api/vpn/tunnels/:id/toggle", put(api::toggle_vpn_tunnel_handler))
        .route("/api/vpn/tunnels/:id", delete(api::delete_vpn_tunnel_handler))
        // Protect Layer Security Profiles & DoS/SSL Inspection API (SQLCipher-backed)
        .route("/api/security/antivirus-profiles", get(get_antivirus_profiles).post(api::create_antivirus_profile_handler))
        .route("/api/security/antivirus-profiles/:id/toggle", put(api::toggle_antivirus_profile_handler))
        .route("/api/security/antivirus-profiles/:id", delete(api::delete_antivirus_profile_handler))
        .route("/api/security/webfilter-profiles", get(get_webfilter_profiles).post(api::create_webfilter_profile_handler))
        .route("/api/security/webfilter-profiles/:id/toggle", put(api::toggle_webfilter_profile_handler))
        .route("/api/security/webfilter-profiles/:id", delete(api::delete_webfilter_profile_handler))
        .route("/api/security/appcontrol-profiles", get(api::get_appcontrol_profiles_handler).post(api::create_appcontrol_profile_handler))
        .route("/api/security/appcontrol-profiles/:id/toggle", put(api::toggle_appcontrol_profile_handler))
        .route("/api/security/appcontrol-profiles/:id", delete(api::delete_appcontrol_profile_handler))
        .route("/api/security/dos-policies", get(api::get_dos_policies_handler).post(api::create_dos_policy_handler))
        .route("/api/security/dos-policies/:id/toggle", put(api::toggle_dos_policy_handler))
        .route("/api/security/dos-policies/:id", delete(api::delete_dos_policy_handler))
        .route("/api/security/ssl-inspection", get(api::get_ssl_inspection_profiles_handler).post(api::create_ssl_inspection_profile_handler))
        .route("/api/security/ssl-inspection/:id/toggle", put(api::toggle_ssl_inspection_profile_handler))
        .route("/api/security/ssl-inspection/:id", delete(api::delete_ssl_inspection_profile_handler))
        // Monitoring & Logging API
        .route("/api/logs/system", get(get_system_logs))
        .route("/api/logs/traffic", get(get_traffic_logs))
        .route("/api/logs/threats", get(get_threat_logs))
        .route("/api/logs", get(api::get_logs))
        // Cloud & Entry API
        .route("/api/cloud/connections", get(get_cloud_connections))
        .route("/api/entry/connections", get(get_entry_connections))
        // Virtualization API
        .route("/api/virtual-machines", get(get_virtual_machines))
        // Legacy API endpoints (for backward compatibility)
        .route("/api/security/topology", get(security_topology))
        .route("/api/network/interfaces-legacy", get(network_interfaces))
        .route("/api/firewall/policies-legacy", get(firewall_policies))
        .route("/api/security/antivirus-legacy", get(antivirus_profiles))
        .route("/api/vpn/ipsec-tunnels", get(ipsec_tunnels))
        .route("/api/system/administrators-legacy", get(administrators))
        .route("/api/logs/traffic-legacy", get(local_traffic_logs))
        .route("/api/monitor/routing", get(routing_monitors))
        .route("/api/wifi/ssids", get(wifi_ssids))
        // Reports API
        .route("/api/reports/traffic-stats", get(api::get_traffic_stats))
        .route("/api/reports/application-stats", get(api::get_application_stats))
        .route("/api/reports/security-stats", get(api::get_security_stats))
        .route("/api/reports/user-stats", get(api::get_user_stats))
        .route("/api/reports/anomaly-stats", get(api::get_anomaly_stats))
        .route("/api/reports/custom", post(api::custom_report_preview))
        .route("/api/reports/export", post(api::export_report))
        .route("/api/reports/compliance", get(api::get_compliance_mapping))
        .route("/api/reports/export-compliance", post(api::export_compliance_report))
        .route("/api/reports/schedules", get(api::get_schedules))
        .route("/api/reports/schedules", post(api::create_or_update_schedule))
        .route("/api/reports/schedules/:id", delete(api::delete_schedule))
        .route("/api/reports/access", get(api::get_access_list))
        .route("/api/reports/access", post(api::update_access))
        .route("/api/reports/auditlog", get(api::get_audit_log))
        // NAT API
        .route("/api/nat", get(api::get_nat_rules))
        .route("/api/nat", post(api::add_nat_rule))
        .route("/api/nat/:id", put(api::update_nat_rule))
        .route("/api/nat/:id", delete(api::delete_nat_rule))
        // Preflight, Import & Ruleset Export API
        .route("/api/system/preflight", get(api::get_preflight_status))
        .route("/api/system/preflight/import", post(api::import_preflight_snapshot))
        .route("/api/system/preflight/reset", post(api::reset_firewall_state))
        .route("/api/firewall/export-ruleset", get(api::export_firewall_ruleset))
        // Discovery, VLANs & LLDP API
        .route("/api/network/vlans", get(api::get_vlans))
        .route("/api/network/vlans", post(api::create_vlan_handler))
        .route("/api/network/vlans/:id", put(api::update_vlan_handler).delete(api::delete_vlan_handler))
        .route("/api/network/vlans/:id/discover", post(api::discover_vlan_handler))
        .route("/api/discovery/hosts", get(api::get_discovered_hosts))
        .route("/api/discovery/scan", post(api::scan_discovery_hosts))
        .route("/api/discovery/lldp", get(api::get_lldp_neighbors))
        // Live Routing, Gateways, Conntrack States & Diagnostics API
        .route("/api/network/routes", get(api::get_all_routes))
        .route("/api/network/static-routes", post(api::create_static_route_handler))
        .route("/api/network/static-routes/:id", delete(api::delete_static_route_handler))
        .route("/api/network/gateways", get(api::get_gateways_status))
        .route("/api/firewall/states", get(api::get_firewall_states))
        .route("/api/diagnostics/ping", post(api::diagnostics_ping))
        .route("/api/diagnostics/traceroute", post(api::diagnostics_traceroute))
        .route("/api/diagnostics/dns", post(api::diagnostics_dns))
        .route("/api/diagnostics/portprobe", post(api::diagnostics_portprobe))
        // NGFW Objects, Threat Feeds, Dry-Run Validation, Integrations & Config Backup API
        .route("/api/firewall/address-objects", post(api::create_address_object_handler))
        .route("/api/firewall/address-objects/:id", delete(api::delete_address_object_handler))
        .route("/api/firewall/service-objects", post(api::create_service_object_handler))
        .route("/api/firewall/service-objects/:id", delete(api::delete_service_object_handler))
        .route("/api/ngfw/threat-feeds", get(api::get_threat_feeds))
        .route("/api/ngfw/threat-feeds", post(api::create_threat_feed_handler))
        .route("/api/ngfw/threat-feeds/:id/toggle", put(api::toggle_threat_feed_handler))
        .route("/api/ngfw/threat-feeds/:id", delete(api::delete_threat_feed_handler))
        .route("/api/ngfw/threat-feeds/:id/sync", post(api::sync_threat_feed_handler))
        .route("/api/ngfw/ids-alerts", get(api::get_ids_alerts))
        .route("/api/firewall/validate-ruleset", post(api::validate_ruleset_handler))
        .route("/api/integrations", get(api::get_integrations))
        .route("/api/integrations", put(api::update_integrations_handler))
        .route("/api/integrations/netdisco", get(api::get_netdisco_config_handler).put(api::save_netdisco_config_handler))
        .route("/api/integrations/netdisco/sync", post(api::sync_netdisco_handler))
        .route("/api/integrations/:name/test", post(api::test_integration_handler))
        .route("/api/metrics", get(api::prometheus_metrics_handler))
        .route("/api/system/config-backup", get(api::system_config_backup_handler))
        .route("/api/system/config-restore", post(api::system_config_restore_handler))
        // Discovery Modules & Network Enrichment API
        .route("/api/discovery/modules", get(api::get_discovery_modules))
        .route("/api/discovery/modules/:id", put(api::update_discovery_module))
        .route("/api/discovery/modules/:id/sync", post(api::sync_discovery_module))
        .route("/api/discovery/mac-lookup", get(api::mac_lookup_handler))
        .route("/api/discovery/geoip", get(api::geoip_lookup_handler))
        .route("/api/discovery/geoip/summary", get(api::geoip_summary_handler))
        .route("/api/discovery/port-scan", post(api::port_scan_handler))
        .route("/api/discovery/snmp-query", post(api::snmp_query_handler))
        // OPNsense-style Firewall Live View & Interface Groups
        .route("/api/firewall/live-view", get(api::get_firewall_live_view_handler))
        .route("/api/network/interface-groups", get(api::get_interface_groups_handler))
        .route("/api/network/interface-groups", post(api::create_interface_group_handler))
        .route("/api/network/interface-groups/:id", delete(api::delete_interface_group_handler))
        // SNMP Switch Management & Netdisco L2/L3 Discovery Engine
        .route("/api/discovery/switches", get(api::get_snmp_switches_handler).post(api::create_snmp_switch_handler))
        .route("/api/discovery/switches/:id", delete(api::delete_snmp_switch_handler))
        .route("/api/discovery/switches/:id/poll", post(api::poll_snmp_switch_handler))
        .route("/api/discovery/netdisco-discover", post(api::netdisco_discover_handler))
        .route("/api/discovery/topology-links", get(api::get_topology_links_handler))
        .route("/api/discovery/arpnip", get(api::get_arpnip_cache_handler))
        // OPNsense Parity: Multi-WAN Gateways, Outbound Mode, Shaper QoS, IDS Settings, DNS & DHCP
        .route("/api/network/gateways-config", get(api::get_gateways_config_handler).post(api::create_gateway_handler))
        .route("/api/network/gateways-config/:id", delete(api::delete_gateway_handler))
        .route("/api/network/gateway-groups", get(api::get_gateway_groups_handler).post(api::create_gateway_group_handler))
        .route("/api/network/gateway-groups/:id", delete(api::delete_gateway_group_handler))
        .route("/api/nat/outbound-mode", get(api::get_outbound_nat_mode_handler).put(api::set_outbound_nat_mode_handler))
        .route("/api/protect/shaper", get(api::get_shaper_policies_handler).post(api::create_shaper_policy_handler))
        .route("/api/protect/shaper/:id/toggle", put(api::toggle_shaper_policy_handler))
        .route("/api/protect/shaper/:id", delete(api::delete_shaper_policy_handler))
        .route("/api/security/ids-settings", get(api::get_ids_settings_handler).put(api::set_ids_settings_handler))
        .route("/api/services/dns-overrides", get(api::get_dns_overrides_handler).post(api::create_dns_override_handler))
        .route("/api/services/dns-overrides/:id", delete(api::delete_dns_override_handler))
        .route("/api/services/dhcp-scopes", get(api::get_dhcp_scopes_handler).post(api::create_dhcp_scope_handler))
        .route("/api/services/dhcp-scopes/:id", delete(api::delete_dhcp_scope_handler))
        .route("/api/services/dhcp-leases", get(api::get_dhcp_static_leases_handler).post(api::create_dhcp_static_lease_handler))
        .route("/api/services/dhcp-leases/:id", delete(api::delete_dhcp_static_lease_handler))
        .merge(engines::routes())
        .route_layer(middleware::from_fn(require_admin));

    // Public UI/static routes + liveness endpoint + protected API
    let app = Router::new()
        .route("/", get(serve_dashboard))
        .route("/favicon.ico", get(|| async { axum::http::StatusCode::NO_CONTENT }))
        .route("/network/interfaces", get(serve_network_interfaces))
        .route("/network_interfaces.html", get(|| async { axum::response::Html(include_str!("../static/network_interfaces.html")) }))
        .route("/logs.html", get(|| async { axum::response::Html(include_str!("../static/logs.html")) }))
        .route("/analyzer.html", get(|| async { axum::response::Html(include_str!("../static/analyzer.html")) }))
        .route("/reports.html", get(|| async { axum::response::Html(include_str!("../static/reports.html")) }))
        .route("/api/health", get(api::health_check))
        .merge(protected_api)
        .nest_service("/static", ServeDir::new("static"))
        .layer(cors)
        .with_state((firewall, network_manager, log_manager));

    let bind_addr = std::env::var("OPEN_NGFW_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1:3000".to_string());

    if std::env::var("OPEN_NGFW_API_TOKEN").map(|v| v.trim().is_empty()).unwrap_or(true) {
        tracing::warn!("OPEN_NGFW_API_TOKEN is not set; protected /api/* routes will return 503 until configured");
    }

    println!("-> Open-NGFW starting on http://{}", bind_addr);
    println!("-> Dashboard available at http://{}", bind_addr);
    println!("-> Health check available at http://{}/api/health", bind_addr);
    println!("-> Logs stored in ./logs/ directory");
    println!("-> Physical port detection available at /api/network/physical-ports");

    // Spawn real-time kernel telemetry sampler & automatic background discovery/threat-feed sync scheduler
    tokio::spawn(telemetry::start_telemetry_sampler());
    tokio::spawn(enrichment::start_background_sync_scheduler());

    // Start server
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ERRO: não foi possível ouvir em {} ({}). Porta em uso ou OPEN_NGFW_BIND inválido.", bind_addr, e);
            std::process::exit(1);
        }
    };
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("ERRO: servidor HTTP encerrou: {}", e);
        std::process::exit(1);
    }
} 