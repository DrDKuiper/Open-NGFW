use rusqlite::{params, Connection, Result};
use std::fs;
use std::sync::Mutex;

const DEFAULT_DB_PATH: &str = "data/lab_open_ngfw_database_storage.db";
// A migração do schema roda UMA vez. Antes era um OnceLock verificado e só preenchido no fim: na subida vários módulos
// (firewall, rede, GeoIP) abriam o banco ao mesmo tempo, todos viam "não inicializado" e executavam o schema e os
// ALTER TABLE em paralelo, o que gerava "database is locked". Agora quem chega primeiro migra e os demais esperam.
static SCHEMA_DONE: Mutex<bool> = Mutex::new(false);

pub fn get_db_path() -> String {
    std::env::var("OPEN_NGFW_DB_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DB_PATH.to_string())
}

pub fn get_db_passphrase() -> Result<String> {
    let passphrase = std::env::var("SQLCIPHER_PASSPHRASE").unwrap_or_default();
    if passphrase.trim().is_empty() {
        return Err(rusqlite::Error::InvalidParameterName(
            "SQLCIPHER_PASSPHRASE environment variable must be set and non-empty".to_string(),
        ));
    }
    Ok(passphrase)
}

pub fn open_encrypted_connection(db_path: &str, component: &str) -> Result<Connection> {
    if let Some(parent) = std::path::Path::new(db_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let passphrase = get_db_passphrase()?;
    let conn = match Connection::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[{}] Failed to open DB file: {:?}", component, e);
            return Err(e);
        }
    };
    // Wait briefly for concurrent writers (background syncs, API requests) instead of failing fast
    let _ = conn.busy_timeout(std::time::Duration::from_secs(15));
    // Derivar a chave por PBKDF2 (256 mil iterações) a CADA conexão custa ~0,2 s e há dezenas de aberturas por requisição.
    // Com OPEN_NGFW_DB_RAW_KEY=1 e a senha com 64 caracteres hexadecimais (openssl rand -hex 32) ela é usada como chave
    // bruta (x'..'), sem PBKDF2. ATENÇÃO: bancos já criados com a senha em modo normal não abrem neste modo e vice-versa.
    let raw_key = std::env::var("OPEN_NGFW_DB_RAW_KEY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "yes" | "true"))
        .unwrap_or(false)
        && passphrase.len() == 64
        && passphrase.chars().all(|c| c.is_ascii_hexdigit());
    let key_value = if raw_key { format!("x'{}'", passphrase) } else { passphrase.clone() };
    if let Err(e) = conn.pragma_update(None, "key", &key_value) {
        eprintln!("[{}] Failed to set SQLCipher key: {:?}", component, e);
        return Err(e);
    }
    // Verify passphrase immediately so an invalid key fails fast instead of silently later
    if let Err(e) = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)) {
        eprintln!("[{}] SQLCipher key verification failed: {:?}", component, e);
        return Err(e);
    }
    let mut schema_done = SCHEMA_DONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !*schema_done {
        if let Err(e) = conn.execute_batch(include_str!("../database_schema.sql")) {
            eprintln!("[{}] Failed to migrate schema: {:?}", component, e);
            return Err(e);
        }
        // Backfill direction column on existing databases created before this migration
        let _ = conn.execute(
            "ALTER TABLE firewall_rules ADD COLUMN direction TEXT NOT NULL DEFAULT 'Both'",
            [],
        );
        // Backfill parent_interface column on vlan_configs for existing DBs
        let _ = conn.execute(
            "ALTER TABLE vlan_configs ADD COLUMN parent_interface TEXT",
            [],
        );
        // Backfill enrichment columns on discovered_hosts for existing DBs
        for alter_sql in [
            "ALTER TABLE discovered_hosts ADD COLUMN open_ports_json TEXT DEFAULT '[]'",
            "ALTER TABLE discovered_hosts ADD COLUMN snmp_sysname TEXT",
            "ALTER TABLE discovered_hosts ADD COLUMN snmp_sysdescr TEXT",
            "ALTER TABLE discovered_hosts ADD COLUMN snmp_location TEXT",
            "ALTER TABLE discovered_hosts ADD COLUMN previous_mac TEXT",
            "ALTER TABLE discovered_hosts ADD COLUMN mac_changed_at DATETIME",
            "ALTER TABLE discovered_hosts ADD COLUMN enriched_at DATETIME",
            "ALTER TABLE discovered_hosts ADD COLUMN switch_name TEXT",
            "ALTER TABLE discovered_hosts ADD COLUMN switch_port TEXT",
            "ALTER TABLE vlan_configs ADD COLUMN subnet_cidr TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN priority INTEGER NOT NULL DEFAULT 100",
            "ALTER TABLE firewall_rules ADD COLUMN in_interface TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN out_interface TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN src_port_spec TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN dst_port_spec TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN nat_enabled BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE firewall_rules ADD COLUMN log_traffic BOOLEAN NOT NULL DEFAULT 1",
            "ALTER TABLE firewall_rules ADD COLUMN rate_limit TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN geoip_countries TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN ips_profile TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN av_profile TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN webfilter_profile TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN appcontrol_profile TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN ssl_inspection TEXT DEFAULT 'none'",
            "ALTER TABLE firewall_rules ADD COLUMN schedule TEXT DEFAULT 'always'",
            "ALTER TABLE firewall_rules ADD COLUMN category TEXT DEFAULT 'General'",
            "ALTER TABLE firewall_rules ADD COLUMN comment TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN hit_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE webfilter_profiles ADD COLUMN blocked_categories TEXT DEFAULT '[]'",
            "ALTER TABLE webfilter_profiles ADD COLUMN blocked_domains TEXT DEFAULT '[]'",
            "ALTER TABLE webfilter_profiles ADD COLUMN allowed_domains TEXT DEFAULT '[]'",
            "ALTER TABLE app_control_profiles ADD COLUMN blocked_apps TEXT DEFAULT '[]'",
            "ALTER TABLE app_control_profiles ADD COLUMN monitored_apps TEXT DEFAULT '[]'",
            "ALTER TABLE app_control_profiles ADD COLUMN category_actions TEXT DEFAULT '{}'",
            "ALTER TABLE antivirus_profiles ADD COLUMN protocols TEXT DEFAULT 'HTTP,HTTPS,SMTP,FTP'",
            "ALTER TABLE antivirus_profiles ADD COLUMN max_file_size_mb INTEGER DEFAULT 25",
            "ALTER TABLE antivirus_profiles ADD COLUMN engine TEXT DEFAULT 'ClamAV/Flow'",
            "ALTER TABLE switch_mac_table ADD COLUMN is_uplink INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE switch_mac_table ADD COLUMN if_name TEXT",
            "ALTER TABLE snmp_switches ADD COLUMN sys_descr TEXT",
            "ALTER TABLE snmp_switches ADD COLUMN vendor TEXT",
            "ALTER TABLE snmp_switches ADD COLUMN model TEXT",
            "ALTER TABLE snmp_switches ADD COLUMN location TEXT",
            "ALTER TABLE snmp_switches ADD COLUMN lldp_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE snmp_switches ADD COLUMN arp_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE snmp_switches ADD COLUMN defer_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE firewall_rules ADD COLUMN gateway TEXT",
            "ALTER TABLE firewall_rules ADD COLUMN source_invert BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE firewall_rules ADD COLUMN destination_invert BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE vpn_tunnels ADD COLUMN listen_port INTEGER",
            "ALTER TABLE vpn_tunnels ADD COLUMN public_key TEXT",
            "ALTER TABLE vpn_tunnels ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT 1",
            "ALTER TABLE vpn_tunnels ADD COLUMN comment TEXT",
        ] {
            let _ = conn.execute(alter_sql, []);
        }
        *schema_done = true;
    }
    Ok(conn)
}

#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub id: i64,
    pub name: String,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_port: Option<i64>,
    pub protocol: Option<String>,
    pub action: String,
    pub direction: String,
    pub enabled: bool,
    pub priority: i64,
    pub in_interface: Option<String>,
    pub out_interface: Option<String>,
    pub src_port_spec: Option<String>,
    pub dst_port_spec: Option<String>,
    pub nat_enabled: bool,
    pub log_traffic: bool,
    pub rate_limit: Option<String>,
    pub geoip_countries: Option<String>,
    pub ips_profile: Option<String>,
    pub av_profile: Option<String>,
    pub webfilter_profile: Option<String>,
    pub appcontrol_profile: Option<String>,
    pub ssl_inspection: Option<String>,
    pub schedule: Option<String>,
    pub category: Option<String>,
    pub comment: Option<String>,
    pub hit_count: i64,
    pub gateway: Option<String>,
    pub source_invert: bool,
    pub destination_invert: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl Default for FirewallRule {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            protocol: Some("ANY".to_string()),
            action: "DROP".to_string(),
            direction: "Both".to_string(),
            enabled: true,
            priority: 100,
            in_interface: None,
            out_interface: None,
            src_port_spec: None,
            dst_port_spec: None,
            nat_enabled: false,
            log_traffic: true,
            rate_limit: None,
            geoip_countries: None,
            ips_profile: None,
            av_profile: None,
            webfilter_profile: None,
            appcontrol_profile: None,
            ssl_inspection: Some("none".to_string()),
            schedule: Some("always".to_string()),
            category: Some("General".to_string()),
            comment: None,
            hit_count: 0,
            gateway: None,
            source_invert: false,
            destination_invert: false,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }
}

pub struct FirewallDB {
    conn: Connection,
}

impl FirewallDB {
    pub fn new(db_path: &str) -> Result<Self> {
        let conn = open_encrypted_connection(db_path, "FirewallDB")?;
        Ok(FirewallDB { conn })
    }

    pub fn add_rule(&self, rule: &FirewallRule) -> Result<i64> {
        let prio = if rule.priority <= 0 {
            let max_p: i64 = self
                .conn
                .query_row("SELECT COALESCE(MAX(priority), 0) FROM firewall_rules", [], |r| r.get(0))
                .unwrap_or(0);
            max_p + 10
        } else {
            rule.priority
        };
        self.conn.execute(
            "INSERT INTO firewall_rules (
                name, src_ip, dst_ip, src_port, dst_port, protocol, action, direction, enabled,
                priority, in_interface, out_interface, src_port_spec, dst_port_spec,
                nat_enabled, log_traffic, rate_limit, geoip_countries,
                ips_profile, av_profile, webfilter_profile, appcontrol_profile,
                ssl_inspection, schedule, category, comment, hit_count,
                gateway, source_invert, destination_invert
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30)",
            params![
                rule.name,
                rule.src_ip,
                rule.dst_ip,
                rule.src_port,
                rule.dst_port,
                rule.protocol,
                rule.action,
                rule.direction,
                rule.enabled as i64,
                prio,
                rule.in_interface,
                rule.out_interface,
                rule.src_port_spec,
                rule.dst_port_spec,
                rule.nat_enabled as i64,
                rule.log_traffic as i64,
                rule.rate_limit,
                rule.geoip_countries,
                rule.ips_profile,
                rule.av_profile,
                rule.webfilter_profile,
                rule.appcontrol_profile,
                rule.ssl_inspection,
                rule.schedule,
                rule.category,
                rule.comment,
                rule.hit_count,
                rule.gateway,
                rule.source_invert as i64,
                rule.destination_invert as i64
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_rules(&self) -> Result<Vec<FirewallRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, src_ip, dst_ip, src_port, dst_port, protocol, action, direction, enabled,
                    priority, in_interface, out_interface, src_port_spec, dst_port_spec,
                    nat_enabled, log_traffic, rate_limit, geoip_countries,
                    ips_profile, av_profile, webfilter_profile, appcontrol_profile,
                    ssl_inspection, schedule, category, comment, hit_count,
                    gateway, source_invert, destination_invert,
                    created_at, updated_at
             FROM firewall_rules ORDER BY priority ASC, id ASC",
        )?;
        let rules = stmt
            .query_map((), |row| {
                Ok(FirewallRule {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    src_ip: row.get(2).ok(),
                    dst_ip: row.get(3).ok(),
                    src_port: row.get(4).ok(),
                    dst_port: row.get(5).ok(),
                    protocol: row.get(6).ok(),
                    action: row.get(7)?,
                    direction: row.get::<_, String>(8).unwrap_or_else(|_| "Both".to_string()),
                    enabled: row.get::<_, i64>(9)? != 0,
                    priority: row.get::<_, i64>(10).unwrap_or(100),
                    in_interface: row.get(11).ok(),
                    out_interface: row.get(12).ok(),
                    src_port_spec: row.get(13).ok(),
                    dst_port_spec: row.get(14).ok(),
                    nat_enabled: row.get::<_, i64>(15).unwrap_or(0) != 0,
                    log_traffic: row.get::<_, i64>(16).unwrap_or(1) != 0,
                    rate_limit: row.get(17).ok(),
                    geoip_countries: row.get(18).ok(),
                    ips_profile: row.get(19).ok(),
                    av_profile: row.get(20).ok(),
                    webfilter_profile: row.get(21).ok(),
                    appcontrol_profile: row.get(22).ok(),
                    ssl_inspection: row.get(23).ok(),
                    schedule: row.get(24).ok(),
                    category: row.get(25).ok(),
                    comment: row.get(26).ok(),
                    hit_count: row.get::<_, i64>(27).unwrap_or(0),
                    gateway: row.get(28).ok(),
                    source_invert: row.get::<_, i64>(29).unwrap_or(0) != 0,
                    destination_invert: row.get::<_, i64>(30).unwrap_or(0) != 0,
                    created_at: row.get(31)?,
                    updated_at: row.get(32)?,
                })
            })?
            .filter_map(Result::ok)
            .collect();
        Ok(rules)
    }

    pub fn update_rule(&self, rule: &FirewallRule) -> Result<usize> {
        let affected = self.conn.execute(
            "UPDATE firewall_rules SET
                name=?1, src_ip=?2, dst_ip=?3, src_port=?4, dst_port=?5, protocol=?6,
                action=?7, direction=?8, enabled=?9, priority=?10,
                in_interface=?11, out_interface=?12, src_port_spec=?13, dst_port_spec=?14,
                nat_enabled=?15, log_traffic=?16, rate_limit=?17, geoip_countries=?18,
                ips_profile=?19, av_profile=?20, webfilter_profile=?21, appcontrol_profile=?22,
                ssl_inspection=?23, schedule=?24, category=?25, comment=?26,
                gateway=?27, source_invert=?28, destination_invert=?29,
                updated_at=CURRENT_TIMESTAMP
             WHERE id=?30",
            params![
                rule.name,
                rule.src_ip,
                rule.dst_ip,
                rule.src_port,
                rule.dst_port,
                rule.protocol,
                rule.action,
                rule.direction,
                rule.enabled as i64,
                rule.priority,
                rule.in_interface,
                rule.out_interface,
                rule.src_port_spec,
                rule.dst_port_spec,
                rule.nat_enabled as i64,
                rule.log_traffic as i64,
                rule.rate_limit,
                rule.geoip_countries,
                rule.ips_profile,
                rule.av_profile,
                rule.webfilter_profile,
                rule.appcontrol_profile,
                rule.ssl_inspection,
                rule.schedule,
                rule.category,
                rule.comment,
                rule.gateway,
                rule.source_invert as i64,
                rule.destination_invert as i64,
                rule.id
            ],
        )?;
        Ok(affected)
    }

    pub fn reorder_rule(&self, id: i64, dir: &str) -> Result<bool> {
        let rules = self.get_rules()?;
        let Some(pos) = rules.iter().position(|r| r.id == id) else {
            return Ok(false);
        };
        let mut ids: Vec<i64> = rules.iter().map(|r| r.id).collect();
        match dir {
            "up" if pos > 0 => ids.swap(pos, pos - 1),
            "down" if pos + 1 < ids.len() => ids.swap(pos, pos + 1),
            "top" => {
                let item = ids.remove(pos);
                ids.insert(0, item);
            }
            "bottom" => {
                let item = ids.remove(pos);
                ids.push(item);
            }
            _ => return Ok(true),
        }
        for (idx, rid) in ids.iter().enumerate() {
            let new_prio = ((idx + 1) * 10) as i64;
            let _ = self.conn.execute(
                "UPDATE firewall_rules SET priority = ?1 WHERE id = ?2",
                params![new_prio, rid],
            );
        }
        Ok(true)
    }

    pub fn delete_rule(&self, id: i64) -> Result<usize> {
        let affected = self.conn.execute("DELETE FROM firewall_rules WHERE id=?1", params![id])?;
        Ok(affected)
    }

    pub fn toggle_rule(&self, id: i64, enabled: bool) -> Result<usize> {
        let affected = self.conn.execute(
            "UPDATE firewall_rules SET enabled=?1, updated_at=CURRENT_TIMESTAMP WHERE id=?2",
            params![enabled as i64, id],
        )?;
        Ok(affected)
    }

    pub fn clear_rules(&self) -> Result<usize> {
        let affected = self.conn.execute("DELETE FROM firewall_rules", [])?;
        Ok(affected)
    }
}

// Helper to open default DB
pub fn open_default_db() -> Result<FirewallDB> {
    let path = get_db_path();
    FirewallDB::new(&path)
}
