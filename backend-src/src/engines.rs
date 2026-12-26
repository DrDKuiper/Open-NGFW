//! Motores de segurança do gateway: IPS (Suricata em NFQUEUE), filtro web (DNS/Unbound) e antivírus (ClamAV via clamd).
//!
//! O Open-NGFW NÃO executa esses motores: ele guarda as configurações (validadas), gera os arquivos de configuração que cada
//! motor consome e conversa com o clamd. Instalar e reiniciar os serviços é papel do auxiliar privilegiado da VM do gateway
//! (deploy/ngfw-gateway/engines). Tudo aqui é testável sem os motores instalados.

use anyhow::{anyhow, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Query},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::utils::{is_valid_interface_name, is_valid_ip_or_cidr};

type ApiErr = (StatusCode, Json<Value>);
fn err(code: StatusCode, msg: impl Into<String>) -> ApiErr {
    (code, Json(json!({ "error": msg.into() })))
}
fn bad(e: anyhow::Error) -> ApiErr {
    err(StatusCode::BAD_REQUEST, e.to_string())
}
fn srv<E: std::fmt::Display>(e: E) -> ApiErr {
    err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

// ===========================================================================
// IPS (Suricata)
// ===========================================================================

/// Categorias do Emerging Threats Open (nomes dos arquivos .rules), usadas na tela e no disable.conf do suricata-update.
pub const ET_CATEGORIES: &[&str] = &[
    "emerging-activex", "emerging-attack_response", "emerging-botcc", "emerging-chat", "emerging-coinminer",
    "emerging-current_events", "emerging-dns", "emerging-dos", "emerging-exploit", "emerging-exploit_kit",
    "emerging-ftp", "emerging-games", "emerging-hunting", "emerging-icmp", "emerging-icmp_info", "emerging-imap",
    "emerging-inappropriate", "emerging-info", "emerging-ja3", "emerging-malware", "emerging-misc",
    "emerging-mobile_malware", "emerging-netbios", "emerging-p2p", "emerging-phishing", "emerging-policy",
    "emerging-pop3", "emerging-rpc", "emerging-scada", "emerging-scan", "emerging-shellcode", "emerging-smtp",
    "emerging-snmp", "emerging-sql", "emerging-telnet", "emerging-tftp", "emerging-user_agents", "emerging-voip",
    "emerging-web_client", "emerging-web_server", "emerging-web_specific_apps", "emerging-worm",
];

const DEFAULT_EVE: &str = "/var/log/suricata/eve.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpsSettings {
    pub enabled: bool,
    /// "ids" (só alerta) ou "ips" (inline: Suricata decide o veredito via NFQUEUE).
    pub mode: String,
    pub queue_num: u16,
    /// Sem o Suricata ouvindo a fila: true = o tráfego passa (bypass), false = é descartado.
    pub fail_open: bool,
    pub monitored_interfaces: Vec<String>,
    pub home_net: Vec<String>,
    pub eve_log_path: String,
    pub eve_syslog_target: String,
    pub ruleset_et_open: bool,
    pub disabled_categories: Vec<String>,
    pub disabled_sids: Vec<u64>,
}

impl Default for IpsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "ids".into(),
            queue_num: 0,
            fail_open: true,
            monitored_interfaces: vec![],
            home_net: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into(), "192.168.0.0/16".into()],
            eve_log_path: DEFAULT_EVE.into(),
            eve_syslog_target: String::new(),
            ruleset_et_open: true,
            disabled_categories: vec![],
            disabled_sids: vec![],
        }
    }
}

impl IpsSettings {
    /// Aceita o JSON antigo (`ips_inline`) e o novo (`mode`); campos ausentes ficam com o padrão.
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut s = Self::default();
        let o = v.as_object().ok_or_else(|| anyhow!("Settings must be a JSON object"))?;
        let get_bool = |k: &str| o.get(k).and_then(|x| x.as_bool());
        if let Some(b) = get_bool("enabled") { s.enabled = b; }
        if let Some(b) = get_bool("fail_open") { s.fail_open = b; }
        if let Some(b) = get_bool("ruleset_et_open") { s.ruleset_et_open = b; }
        if let Some(m) = o.get("mode").and_then(|x| x.as_str()) {
            s.mode = m.to_string();
        } else if get_bool("ips_inline") == Some(true) {
            s.mode = "ips".into();
        }
        if let Some(n) = o.get("queue_num") {
            let n = n.as_u64().ok_or_else(|| anyhow!("queue_num must be a number"))?;
            s.queue_num = u16::try_from(n).map_err(|_| anyhow!("queue_num must be between 0 and 65535"))?;
        }
        let strs = |k: &str| -> Option<Vec<String>> {
            o.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|i| i.as_str().map(|t| t.trim().to_string())).filter(|t| !t.is_empty()).collect())
        };
        if let Some(v) = strs("monitored_interfaces") { s.monitored_interfaces = v; }
        if let Some(v) = strs("home_net") { s.home_net = v; }
        if let Some(v) = strs("disabled_categories") { s.disabled_categories = v; }
        if let Some(a) = o.get("disabled_sids").and_then(|x| x.as_array()) {
            s.disabled_sids = a.iter().map(|i| i.as_u64().ok_or_else(|| anyhow!("disabled_sids must be numbers"))).collect::<Result<_>>()?;
        }
        if let Some(p) = o.get("eve_log_path").and_then(|x| x.as_str()) { s.eve_log_path = p.trim().to_string(); }
        if let Some(p) = o.get("eve_syslog_target").and_then(|x| x.as_str()) { s.eve_syslog_target = p.trim().to_string(); }
        s.validate()?;
        s.monitored_interfaces.sort();
        s.monitored_interfaces.dedup();
        s.disabled_categories.sort();
        s.disabled_categories.dedup();
        s.disabled_sids.sort_unstable();
        s.disabled_sids.dedup();
        Ok(s)
    }

    pub fn validate(&self) -> Result<()> {
        if self.mode != "ids" && self.mode != "ips" {
            return Err(anyhow!("mode must be 'ids' or 'ips'"));
        }
        if self.monitored_interfaces.len() > 16 || self.monitored_interfaces.iter().any(|i| !is_valid_interface_name(i)) {
            return Err(anyhow!("Invalid monitored interface name"));
        }
        if self.home_net.is_empty() || self.home_net.len() > 64 || self.home_net.iter().any(|n| !is_valid_ip_or_cidr(n)) {
            return Err(anyhow!("home_net must list 1 to 64 valid IPs or CIDRs"));
        }
        // o caminho é lido pelo backend: só arquivos .json sob /var/log/suricata (nada de ler arquivo arbitrário do host)
        let p = &self.eve_log_path;
        if !p.starts_with("/var/log/suricata/") || !p.ends_with(".json") || p.contains("..") || p.len() > 200 {
            return Err(anyhow!("eve_log_path must be a .json file under /var/log/suricata/"));
        }
        let t = &self.eve_syslog_target;
        if t.len() > 100 || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-')) {
            return Err(anyhow!("Invalid eve_syslog_target (host:port)"));
        }
        if self.disabled_categories.len() > 100 || self.disabled_categories.iter().any(|c| !ET_CATEGORIES.contains(&c.as_str())) {
            return Err(anyhow!("Unknown rule category in disabled_categories"));
        }
        if self.disabled_sids.len() > 5000 {
            return Err(anyhow!("Too many disabled_sids (max 5000)"));
        }
        Ok(())
    }

    pub fn is_inline(&self) -> bool {
        self.enabled && self.mode == "ips"
    }

    pub fn load() -> Self {
        crate::ngfw::get_ids_settings_raw().and_then(|v| Self::from_value(&v).ok()).unwrap_or_default()
    }

    pub fn to_value(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        // compatibilidade com o formato antigo
        v["ips_inline"] = json!(self.is_inline());
        v
    }
}

/// Texto da regra nft que manda o tráfego encaminhado para o Suricata (veredito = o do Suricata).
pub fn nft_queue_statement(s: &IpsSettings) -> Option<String> {
    s.is_inline().then(|| format!("queue num {}{}", s.queue_num, if s.fail_open { " bypass" } else { "" }))
}

/// Overlay do suricata.yaml (só mapas: vars e nfq). Carregado com `--include`.
pub fn suricata_overlay(s: &IpsSettings) -> String {
    format!(
        "%YAML 1.1\n---\n# Gerado pelo Open-NGFW. Não edite à mão: as alterações são sobrescritas.\nvars:\n  address-groups:\n    HOME_NET: \"[{}]\"\n    EXTERNAL_NET: \"!$HOME_NET\"\nnfq:\n  mode: accept\n  fail-open: {}\n",
        s.home_net.join(","),
        if s.fail_open { "yes" } else { "no" }
    )
}

/// disable.conf do suricata-update (categorias por `group:` e SIDs individuais).
pub fn suricata_disable_conf(s: &IpsSettings) -> String {
    let mut out = String::from("# Gerado pelo Open-NGFW\n");
    for c in &s.disabled_categories {
        out.push_str(&format!("group:{}.rules\n", c));
    }
    for sid in &s.disabled_sids {
        out.push_str(&format!("{}\n", sid));
    }
    out
}

/// Drop-in do systemd: IPS usa `-q <fila>`; IDS escuta a interface (`--af-packet`).
pub fn suricata_dropin(s: &IpsSettings) -> String {
    let mode_arg = if s.mode == "ips" {
        format!("-q {}", s.queue_num)
    } else {
        format!("--af-packet={}", s.monitored_interfaces.first().map(String::as_str).unwrap_or("eth0"))
    };
    format!(
        "[Service]\nExecStart=\nExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --include /etc/suricata/open-ngfw.yaml {} --pidfile /run/suricata.pid\n",
        mode_arg
    )
}

/// Últimos alertas do eve.json lendo só o final do arquivo (o arquivo pode ter GBs).
pub fn read_eve_alerts_tail(path: &Path, limit: usize) -> Vec<Value> {
    let Ok(mut f) = fs::File::open(path) else { return vec![] };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(4 * 1024 * 1024);
    use std::io::Seek;
    if f.seek(std::io::SeekFrom::Start(start)).is_err() {
        return vec![];
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut out = Vec::new();
    for line in text.lines().rev() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v.get("event_type").and_then(|s| s.as_str()) != Some("alert") {
            continue;
        }
        let a = v.get("alert");
        let sev = match a.and_then(|a| a.get("severity")).and_then(|n| n.as_i64()).unwrap_or(3) {
            1 => "critical",
            2 => "high",
            3 => "medium",
            _ => "low",
        };
        let sv = |o: Option<&Value>, k: &str, d: &str| o.and_then(|x| x.get(k)).and_then(|s| s.as_str()).unwrap_or(d).to_string();
        out.push(json!({
            "timestamp": sv(Some(&v), "timestamp", ""),
            "source": "suricata",
            "threat_type": sv(a, "category", "IDS Alert"),
            "threat_name": sv(a, "signature", "Unknown Signature"),
            "signature_id": a.and_then(|a| a.get("signature_id")).and_then(|n| n.as_u64()),
            "severity": sev,
            "src_ip": sv(Some(&v), "src_ip", "-"),
            "dst_ip": sv(Some(&v), "dest_ip", "-"),
            "proto": sv(Some(&v), "proto", "-"),
            "action_taken": sv(a, "action", "alert"),
        }));
        if out.len() >= limit {
            break;
        }
    }
    out
}

// ===========================================================================
// Filtro web (DNS, Unbound)
// ===========================================================================

const WF_KEY: &str = "webfilter_settings";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebFilterSettings {
    pub enabled: bool,
    pub blocked_categories: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub safe_search: bool,
    pub youtube_restrict: bool,
}

impl Default for WebFilterSettings {
    fn default() -> Self {
        Self { enabled: false, blocked_categories: vec![], blocked_domains: vec![], allowed_domains: vec![], safe_search: false, youtube_restrict: false }
    }
}

/// Apelidos usados pela lista UT1 (eram links simbólicos).
pub fn category_alias(name: &str) -> &str {
    match name {
        "porn" => "adult",
        "violence" | "aggressive" => "agressif",
        "ads" => "publicite",
        "drugs" => "drogue",
        "proxy" => "redirector",
        "mail" => "forums",
        other => other,
    }
}

/// Domínio em minúsculas, sem ponto final, só [a-z0-9.-] e rótulos válidos. None se inválido.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return None;
    }
    for label in d.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return None;
        }
    }
    Some(d)
}

impl WebFilterSettings {
    pub fn from_value(v: &Value) -> Result<Self> {
        let o = v.as_object().ok_or_else(|| anyhow!("Settings must be a JSON object"))?;
        let mut s = Self::default();
        if let Some(b) = o.get("enabled").and_then(|x| x.as_bool()) { s.enabled = b; }
        if let Some(b) = o.get("safe_search").and_then(|x| x.as_bool()) { s.safe_search = b; }
        if let Some(b) = o.get("youtube_restrict").and_then(|x| x.as_bool()) { s.youtube_restrict = b; }
        let list = |k: &str| -> Vec<String> {
            o.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|i| i.as_str().map(|t| t.trim().to_string())).filter(|t| !t.is_empty()).collect()).unwrap_or_default()
        };
        s.blocked_categories = list("blocked_categories");
        for c in &s.blocked_categories {
            if c.is_empty() || c.len() > 64 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')) {
                return Err(anyhow!("Invalid category name"));
            }
        }
        for (key, dst) in [("blocked_domains", &mut s.blocked_domains), ("allowed_domains", &mut s.allowed_domains)] {
            let raw = list(key);
            if raw.len() > 5000 {
                return Err(anyhow!("Too many entries in {} (max 5000)", key));
            }
            let mut v = Vec::new();
            for d in raw {
                v.push(normalize_domain(&d).ok_or_else(|| anyhow!("Invalid domain in {}: {}", key, d.chars().take(60).collect::<String>()))?);
            }
            v.sort();
            v.dedup();
            *dst = v;
        }
        s.blocked_categories.sort();
        s.blocked_categories.dedup();
        Ok(s)
    }

    pub fn load() -> Self {
        crate::ngfw::get_setting_pub(WF_KEY).and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| Self::from_value(&v).ok()).unwrap_or_default()
    }
    pub fn save(&self) -> Result<()> {
        crate::ngfw::set_setting_pub(WF_KEY, &serde_json::to_string(self)?)
    }
}

pub fn lists_dir() -> PathBuf {
    PathBuf::from(std::env::var("OPEN_NGFW_LISTS_DIR").unwrap_or_else(|_| "data/lists/ut1/blacklists".into()))
}

/// Lê o arquivo `domains` de uma categoria como DADOS (nada é executado), validando cada linha.
pub fn read_category_domains(base: &Path, category: &str) -> Result<Vec<String>> {
    let cat = category_alias(category);
    if cat.is_empty() || !cat.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
        return Err(anyhow!("Invalid category name"));
    }
    let path = base.join(cat).join("domains");
    let f = fs::File::open(&path).map_err(|_| anyhow!("Category not found: {}", cat))?;
    let mut out = Vec::new();
    for line in BufReader::new(f).split(b'\n').map_while(|r| r.ok()) {
        let s = String::from_utf8_lossy(&line);
        let s = s.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(d) = normalize_domain(s) {
            out.push(d);
        }
    }
    Ok(out)
}

fn has_parent_in(set: &HashSet<&str>, domain: &str) -> bool {
    let mut rest = domain;
    while let Some(i) = rest.find('.') {
        rest = &rest[i + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

/// Conjunto final de domínios bloqueados: categorias + manuais, sem os liberados (nem seus subdomínios) e sem entradas
/// redundantes (se `exemplo.com` já está bloqueado, `www.exemplo.com` não precisa de linha própria).
pub fn blocked_set(categories: &[Vec<String>], manual: &[String], allowed: &[String]) -> BTreeSet<String> {
    let allowed_set: HashSet<&str> = allowed.iter().map(String::as_str).collect();
    let mut all: BTreeSet<&str> = BTreeSet::new();
    for c in categories {
        for d in c {
            all.insert(d.as_str());
        }
    }
    for d in manual {
        all.insert(d.as_str());
    }
    let blocked_all: HashSet<&str> = all.iter().copied().collect();
    all.iter()
        .filter(|d| !allowed_set.contains(*d) && !has_parent_in(&allowed_set, d) && !has_parent_in(&blocked_all, d))
        .map(|d| d.to_string())
        .collect()
}

/// Configuração do Unbound: bloqueio por NXDOMAIN (vale para os subdomínios) e busca segura por CNAME.
pub fn unbound_conf(s: &WebFilterSettings, blocked: &BTreeSet<String>) -> String {
    let mut out = String::with_capacity(blocked.len() * 40 + 2048);
    out.push_str("# Gerado pelo Open-NGFW. Não edite à mão: as alterações são sobrescritas.\nserver:\n");
    if !s.enabled {
        out.push_str("    # filtro web desativado: nenhuma zona de bloqueio\n");
        return out;
    }
    // nomes redirecionados por CNAME não podem ter também uma zona de bloqueio (o Unbound recusa zona duplicada)
    let mut redirected: Vec<&str> = vec![];
    if s.safe_search {
        redirected.extend(["www.google.com", "www.bing.com", "duckduckgo.com"]);
    }
    if s.youtube_restrict {
        redirected.extend(["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com"]);
    }
    for d in blocked.iter().filter(|d| !redirected.contains(&d.as_str())) {
        out.push_str(&format!("    local-zone: \"{}.\" always_nxdomain\n", d));
    }
    let mut cname = |host: &str, target: &str| {
        out.push_str(&format!("    local-zone: \"{h}.\" typetransparent\n    local-data: \"{h}. 300 IN CNAME {t}.\"\n", h = host, t = target));
    };
    if s.safe_search {
        cname("www.google.com", "forcesafesearch.google.com");
        cname("www.bing.com", "strict.bing.com");
        cname("duckduckgo.com", "safe.duckduckgo.com");
    }
    if s.youtube_restrict {
        for h in ["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com"] {
            cname(h, "restrictmoderate.youtube.com");
        }
    }
    out
}

fn count_lines(path: &Path) -> u64 {
    let Ok(f) = fs::File::open(path) else { return 0 };
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut n = 0u64;
    let mut buf = Vec::new();
    while let Ok(k) = r.read_until(b'\n', &mut buf) {
        if k == 0 {
            break;
        }
        n += 1;
        buf.clear();
    }
    n
}

/// Categorias disponíveis na lista instalada, com contagem de domínios em cache.
pub fn list_categories(base: &Path) -> Vec<Value> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut names: Vec<String> = fs::read_dir(base)
        .map(|d| d.filter_map(|e| e.ok()).filter(|e| e.path().join("domains").is_file()).filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let p = base.join(&n).join("domains");
            let cached = cache.lock().ok().and_then(|c| c.get(&p).copied());
            let count = cached.unwrap_or_else(|| {
                let c = count_lines(&p);
                if let Ok(mut m) = cache.lock() {
                    m.insert(p.clone(), c);
                }
                c
            });
            json!({ "name": n, "domains": count })
        })
        .collect()
}

// ===========================================================================
// Antivírus (clamd)
// ===========================================================================

pub const MAX_SCAN_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", content = "signature")]
pub enum ScanVerdict {
    #[serde(rename = "clean")]
    Clean,
    #[serde(rename = "infected")]
    Infected(String),
    #[serde(rename = "error")]
    Error(String),
}

pub fn clamd_socket_path() -> String {
    std::env::var("OPEN_NGFW_CLAMD_SOCKET").unwrap_or_else(|_| "/run/clamav/clamd.ctl".into())
}

fn clamd_read_reply<S: Read>(s: &mut S) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < 4096 {
        if s.read(&mut b)? == 0 || b[0] == 0 || b[0] == b'\n' {
            break;
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

/// Comando simples (PING, VERSION) no protocolo com terminador NUL.
pub fn clamd_command<S: Read + Write>(s: &mut S, cmd: &str) -> std::io::Result<String> {
    s.write_all(format!("z{}\0", cmd).as_bytes())?;
    clamd_read_reply(s)
}

/// INSTREAM: manda o conteúdo em blocos (4 bytes de tamanho + dados) e interpreta a resposta.
pub fn clamd_instream<S: Read + Write>(s: &mut S, data: &[u8]) -> std::io::Result<ScanVerdict> {
    s.write_all(b"zINSTREAM\0")?;
    for chunk in data.chunks(64 * 1024) {
        s.write_all(&(chunk.len() as u32).to_be_bytes())?;
        s.write_all(chunk)?;
    }
    s.write_all(&0u32.to_be_bytes())?;
    let reply = clamd_read_reply(s)?;
    Ok(parse_clamd_reply(&reply))
}

pub fn parse_clamd_reply(reply: &str) -> ScanVerdict {
    let body = reply.strip_prefix("stream:").unwrap_or(reply).trim();
    if body == "OK" {
        ScanVerdict::Clean
    } else if let Some(sig) = body.strip_suffix(" FOUND") {
        ScanVerdict::Infected(sig.trim().to_string())
    } else {
        ScanVerdict::Error(body.to_string())
    }
}

fn clamd_connect() -> std::io::Result<UnixStream> {
    let s = UnixStream::connect(clamd_socket_path())?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?;
    Ok(s)
}

const AV_KEY: &str = "antivirus_settings";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AvSettings {
    pub enabled: bool,
    pub max_file_mb: u32,
}
impl Default for AvSettings {
    fn default() -> Self {
        Self { enabled: true, max_file_mb: 25 }
    }
}
impl AvSettings {
    pub fn from_value(v: &Value) -> Result<Self> {
        let o = v.as_object().ok_or_else(|| anyhow!("Settings must be a JSON object"))?;
        let mut s = Self::default();
        if let Some(b) = o.get("enabled").and_then(|x| x.as_bool()) { s.enabled = b; }
        if let Some(n) = o.get("max_file_mb") {
            let n = n.as_u64().ok_or_else(|| anyhow!("max_file_mb must be a number"))?;
            if n == 0 || n > 25 {
                return Err(anyhow!("max_file_mb must be between 1 and 25"));
            }
            s.max_file_mb = n as u32;
        }
        Ok(s)
    }
    pub fn load() -> Self {
        crate::ngfw::get_setting_pub(AV_KEY).and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| Self::from_value(&v).ok()).unwrap_or_default()
    }
}

const AV_HISTORY: &str = "logs/antivirus.jsonl";

fn clean_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    base.chars().filter(|c| !c.is_control()).take(100).collect()
}

fn av_history_append(entry: &Value) {
    let _ = fs::create_dir_all("logs");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(AV_HISTORY) {
        let _ = writeln!(f, "{}", entry);
    }
}

// ===========================================================================
// Geração dos arquivos para o auxiliar do gateway
// ===========================================================================

pub fn engines_dir() -> PathBuf {
    PathBuf::from("engines")
}

pub fn generate_files() -> Result<Vec<(String, usize)>> {
    let ips = IpsSettings::load();
    let wf = WebFilterSettings::load();
    let base = lists_dir();
    let mut cats = Vec::new();
    if wf.enabled {
        for c in &wf.blocked_categories {
            cats.push(read_category_domains(&base, c)?);
        }
    }
    let blocked = blocked_set(&cats, &wf.blocked_domains, &wf.allowed_domains);
    let files: Vec<(&str, String)> = vec![
        ("suricata/open-ngfw.yaml", suricata_overlay(&ips)),
        ("suricata/disable.conf", suricata_disable_conf(&ips)),
        ("suricata/suricata-dropin.conf", suricata_dropin(&ips)),
        ("unbound/open-ngfw-webfilter.conf", unbound_conf(&wf, &blocked)),
    ];
    let mut report = Vec::new();
    for (rel, content) in files {
        let path = engines_dir().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content.as_bytes())?;
        fs::rename(&tmp, &path)?;
        report.push((rel.to_string(), content.len()));
    }
    Ok(report)
}

// ===========================================================================
// Rotas
// ===========================================================================

fn unit_active(name: &str) -> bool {
    std::process::Command::new("systemctl").args(["is-active", "--quiet", name]).status().map(|s| s.success()).unwrap_or(false)
}

async fn ips_overview() -> Json<Value> {
    let s = IpsSettings::load();
    let eve = s.eve_log_path.clone();
    let (active, eve_exists) = tokio::task::spawn_blocking(move || (unit_active("suricata"), Path::new(&eve).is_file())).await.unwrap_or((false, false));
    Json(json!({ "settings": s.to_value(), "categories_available": ET_CATEGORIES, "engine": { "suricata_active": active, "eve_log_present": eve_exists } }))
}

async fn ips_set(Json(v): Json<Value>) -> Result<Json<Value>, ApiErr> {
    let s = IpsSettings::from_value(&v).map_err(bad)?;
    let val = s.to_value();
    tokio::task::spawn_blocking(move || crate::ngfw::set_ids_settings_raw(&val)).await.map_err(srv)?.map_err(srv)?;
    Ok(Json(s.to_value()))
}

#[derive(Deserialize)]
struct AlertsQuery {
    limit: Option<usize>,
}
async fn ips_alerts(Query(q): Query<AlertsQuery>) -> Json<Vec<Value>> {
    let s = IpsSettings::load();
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    Json(tokio::task::spawn_blocking(move || read_eve_alerts_tail(Path::new(&s.eve_log_path), limit)).await.unwrap_or_default())
}

async fn wf_get() -> Json<Value> {
    Json(json!({ "settings": WebFilterSettings::load(), "lists_dir_present": lists_dir().is_dir() }))
}
async fn wf_set(Json(v): Json<Value>) -> Result<Json<Value>, ApiErr> {
    let s = WebFilterSettings::from_value(&v).map_err(bad)?;
    if s.enabled {
        let base = lists_dir();
        for c in &s.blocked_categories {
            if !base.join(category_alias(c)).join("domains").is_file() {
                return Err(err(StatusCode::BAD_REQUEST, format!("Category not found in the installed list: {}", c)));
            }
        }
    }
    let s2 = s.clone();
    tokio::task::spawn_blocking(move || s2.save()).await.map_err(srv)?.map_err(srv)?;
    Ok(Json(json!(s)))
}
async fn wf_categories() -> Json<Vec<Value>> {
    Json(tokio::task::spawn_blocking(|| list_categories(&lists_dir())).await.unwrap_or_default())
}

#[derive(Deserialize)]
struct CheckQuery {
    domain: String,
}
/// Diz se um domínio seria bloqueado com as configurações atuais (e por quê).
async fn wf_check(Query(q): Query<CheckQuery>) -> Result<Json<Value>, ApiErr> {
    let domain = normalize_domain(&q.domain).ok_or_else(|| err(StatusCode::BAD_REQUEST, "Invalid domain"))?;
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let s = WebFilterSettings::load();
        let mut candidates = vec![domain.clone()];
        let mut rest = domain.as_str();
        while let Some(i) = rest.find('.') {
            rest = &rest[i + 1..];
            if rest.contains('.') {
                candidates.push(rest.to_string());
            }
        }
        let allowed = candidates.iter().find(|c| s.allowed_domains.contains(c)).cloned();
        let manual = candidates.iter().find(|c| s.blocked_domains.contains(c)).cloned();
        let mut category = None;
        if s.enabled && allowed.is_none() && manual.is_none() {
            let base = lists_dir();
            let wanted: HashSet<&str> = candidates.iter().map(String::as_str).collect();
            'outer: for c in &s.blocked_categories {
                for d in read_category_domains(&base, c)? {
                    if wanted.contains(d.as_str()) {
                        category = Some(c.clone());
                        break 'outer;
                    }
                }
            }
        }
        let blocked = s.enabled && allowed.is_none() && (manual.is_some() || category.is_some());
        Ok(json!({ "domain": domain, "blocked": blocked, "enabled": s.enabled, "allowed_by": allowed, "manual_rule": manual, "category": category }))
    })
    .await
    .map_err(srv)?
    .map_err(bad)?;
    Ok(Json(res))
}

async fn av_status() -> Json<Value> {
    let r = tokio::task::spawn_blocking(|| -> Value {
        match clamd_connect() {
            Ok(mut s) => {
                let ping = clamd_command(&mut s, "PING").unwrap_or_default();
                let mut s2 = match clamd_connect() { Ok(s) => s, Err(_) => return json!({ "engine_reachable": ping == "PONG", "version": null }) };
                let version = clamd_command(&mut s2, "VERSION").ok().filter(|v| v.starts_with("ClamAV"));
                json!({ "engine_reachable": ping == "PONG", "version": version })
            }
            Err(e) => json!({ "engine_reachable": false, "version": null, "detail": e.to_string() }),
        }
    })
    .await
    .unwrap_or_else(|_| json!({ "engine_reachable": false }));
    Json(json!({ "settings": AvSettings::load(), "engine": r, "max_scan_bytes": MAX_SCAN_BYTES }))
}

async fn av_settings_set(Json(v): Json<Value>) -> Result<Json<Value>, ApiErr> {
    let s = AvSettings::from_value(&v).map_err(bad)?;
    let t = serde_json::to_string(&s).map_err(srv)?;
    tokio::task::spawn_blocking(move || crate::ngfw::set_setting_pub(AV_KEY, &t)).await.map_err(srv)?.map_err(srv)?;
    Ok(Json(json!(s)))
}

#[derive(Deserialize)]
struct ScanQuery {
    name: Option<String>,
}
async fn av_scan(Query(q): Query<ScanQuery>, body: Bytes) -> Result<Json<Value>, ApiErr> {
    let cfg = AvSettings::load();
    if !cfg.enabled {
        return Err(err(StatusCode::CONFLICT, "Antivirus is disabled"));
    }
    if body.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Empty file"));
    }
    if body.len() > cfg.max_file_mb as usize * 1024 * 1024 {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, format!("File larger than {} MB", cfg.max_file_mb)));
    }
    let name = clean_name(q.name.as_deref().unwrap_or(""));
    let size = body.len();
    let verdict = tokio::task::spawn_blocking(move || -> Result<ScanVerdict, String> {
        let mut s = clamd_connect().map_err(|e| format!("Antivirus engine unreachable: {}", e))?;
        clamd_instream(&mut s, &body).map_err(|e| format!("Scan failed: {}", e))
    })
    .await
    .map_err(srv)?
    .map_err(|m| err(StatusCode::SERVICE_UNAVAILABLE, m))?;
    let (result, signature) = match &verdict {
        ScanVerdict::Clean => ("clean", None),
        ScanVerdict::Infected(s) => ("infected", Some(s.clone())),
        ScanVerdict::Error(e) => ("error", Some(e.clone())),
    };
    let entry = json!({ "time": chrono::Utc::now().to_rfc3339(), "name": name, "size": size, "result": result, "signature": signature });
    av_history_append(&entry);
    Ok(Json(entry))
}

async fn av_history() -> Json<Vec<Value>> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string(AV_HISTORY) {
        for l in text.lines().rev().take(100) {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                out.push(v);
            }
        }
    }
    Json(out)
}

async fn engines_generate() -> Result<Json<Value>, ApiErr> {
    let files = tokio::task::spawn_blocking(generate_files).await.map_err(srv)?.map_err(bad)?;
    Ok(Json(json!({
        "dir": engines_dir().display().to_string(),
        "files": files.into_iter().map(|(n, s)| json!({ "name": n, "bytes": s })).collect::<Vec<_>>(),
        "note": "Arquivos gerados. Aplicar no gateway é feito pelo auxiliar privilegiado (gk-ngfw-engines), nunca por esta API."
    })))
}

#[derive(Deserialize)]
struct PreviewQuery {
    name: String,
}
async fn engines_preview(Query(q): Query<PreviewQuery>) -> Result<Json<Value>, ApiErr> {
    const ALLOWED: [&str; 4] = ["suricata/open-ngfw.yaml", "suricata/disable.conf", "suricata/suricata-dropin.conf", "unbound/open-ngfw-webfilter.conf"];
    if !ALLOWED.contains(&q.name.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, "Unknown file"));
    }
    let text = fs::read_to_string(engines_dir().join(&q.name)).map_err(|_| err(StatusCode::NOT_FOUND, "File not generated yet: use Generate first"))?;
    let lines: Vec<&str> = text.lines().collect();
    let shown: Vec<&str> = lines.iter().take(80).copied().collect();
    Ok(Json(json!({ "name": q.name, "total_lines": lines.len(), "content": shown.join("\n"), "truncated": lines.len() > 80 })))
}

pub fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/ips/overview", get(ips_overview))
        .route("/api/ips/settings", post(ips_set))
        .route("/api/ips/alerts", get(ips_alerts))
        .route("/api/webfilter/settings", get(wf_get).post(wf_set))
        .route("/api/webfilter/categories", get(wf_categories))
        .route("/api/webfilter/check", get(wf_check))
        .route("/api/antivirus/status", get(av_status))
        .route("/api/antivirus/settings", post(av_settings_set))
        .route("/api/antivirus/scan", post(av_scan).layer(DefaultBodyLimit::max(MAX_SCAN_BYTES + 1024)))
        .route("/api/antivirus/history", get(av_history))
        .route("/api/engines/generate", post(engines_generate))
        .route("/api/engines/preview", get(engines_preview))
}

// Evita aviso de import não usado quando só os testes usam o mapa.
#[allow(dead_code)]
type _Unused = BTreeMap<String, String>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn ips_aceita_formato_antigo_e_valida() {
        let s = IpsSettings::from_value(&json!({ "enabled": true, "ips_inline": true, "monitored_interfaces": ["enX0"], "eve_log_path": "/var/log/suricata/eve.json" })).unwrap();
        assert_eq!(s.mode, "ips");
        assert!(s.is_inline());
        assert!(IpsSettings::from_value(&json!({ "mode": "off" })).is_err());
        assert!(IpsSettings::from_value(&json!({ "eve_log_path": "/etc/shadow" })).is_err());
        assert!(IpsSettings::from_value(&json!({ "eve_log_path": "/var/log/suricata/../../etc/x.json" })).is_err());
        assert!(IpsSettings::from_value(&json!({ "queue_num": 70000 })).is_err());
        assert!(IpsSettings::from_value(&json!({ "monitored_interfaces": ["a b"] })).is_err());
        assert!(IpsSettings::from_value(&json!({ "home_net": ["nao-ip"] })).is_err());
        assert!(IpsSettings::from_value(&json!({ "disabled_categories": ["emerging-inexistente"] })).is_err());
    }

    #[test]
    fn fila_nft_so_em_modo_ips() {
        let mut s = IpsSettings::default();
        assert_eq!(nft_queue_statement(&s), None);
        s.mode = "ips".into();
        s.queue_num = 3;
        assert_eq!(nft_queue_statement(&s).as_deref(), Some("queue num 3 bypass"));
        s.fail_open = false;
        assert_eq!(nft_queue_statement(&s).as_deref(), Some("queue num 3"));
        s.enabled = false;
        assert_eq!(nft_queue_statement(&s), None);
    }

    #[test]
    fn geradores_do_suricata() {
        let mut s = IpsSettings::default();
        s.mode = "ips".into();
        s.queue_num = 2;
        s.disabled_categories = vec!["emerging-p2p".into()];
        s.disabled_sids = vec![2100498];
        assert!(suricata_overlay(&s).contains("HOME_NET: \"[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]\""));
        assert!(suricata_overlay(&s).contains("fail-open: yes"));
        let d = suricata_disable_conf(&s);
        assert!(d.contains("group:emerging-p2p.rules\n") && d.contains("2100498\n"));
        assert!(suricata_dropin(&s).contains("-q 2"));
        s.mode = "ids".into();
        s.monitored_interfaces = vec!["eth1".into()];
        assert!(suricata_dropin(&s).contains("--af-packet=eth1"));
    }

    #[test]
    fn dominios_sao_validados() {
        assert_eq!(normalize_domain("Exemplo.COM.").as_deref(), Some("exemplo.com"));
        assert_eq!(normalize_domain("a-b.c.d.example").as_deref(), Some("a-b.c.d.example"));
        for bad in ["", "semponto", "-x.com", "x-.com", "a..b", "a b.com", "x.com/path", "http://x.com", "x.com;rm", "ü.com"] {
            assert!(normalize_domain(bad).is_none(), "{bad}");
        }
        assert!(WebFilterSettings::from_value(&json!({ "blocked_domains": ["ok.com", "ruim domínio"] })).is_err());
        assert!(WebFilterSettings::from_value(&json!({ "blocked_categories": ["../etc"] })).is_err());
    }

    #[test]
    fn bloqueio_respeita_liberados_e_remove_redundancia() {
        let cats = vec![vec!["ruim.com".to_string(), "www.ruim.com".to_string(), "gov.br.evil.com".to_string(), "x.gov.br".to_string(), "outro.net".to_string()]];
        let manual = vec!["manual.org".to_string()];
        let allowed = vec!["gov.br".to_string(), "outro.net".to_string()];
        let b = blocked_set(&cats, &manual, &allowed);
        assert!(b.contains("ruim.com"));
        assert!(!b.contains("www.ruim.com"), "subdomínio redundante");
        assert!(b.contains("manual.org"));
        assert!(!b.contains("x.gov.br"), "subdomínio de domínio liberado");
        assert!(!b.contains("outro.net"), "domínio liberado");
        assert!(b.contains("gov.br.evil.com"));
    }

    #[test]
    fn unbound_gera_bloqueio_e_busca_segura() {
        let mut s = WebFilterSettings::default();
        let blocked: BTreeSet<String> = ["ruim.com".to_string()].into();
        assert!(!unbound_conf(&s, &blocked).contains("always_nxdomain"), "desativado não bloqueia");
        s.enabled = true;
        s.safe_search = true;
        s.youtube_restrict = true;
        let c = unbound_conf(&s, &blocked);
        assert!(c.contains("local-zone: \"ruim.com.\" always_nxdomain"));
        assert!(c.contains("www.google.com. 300 IN CNAME forcesafesearch.google.com."));
        assert!(c.contains("restrictmoderate.youtube.com."));
    }

    #[test]
    fn busca_segura_nao_duplica_zona() {
        let mut s = WebFilterSettings::default();
        s.enabled = true;
        s.safe_search = true;
        let blocked: BTreeSet<String> = ["www.google.com".to_string(), "ruim.com".to_string()].into();
        let c = unbound_conf(&s, &blocked);
        assert_eq!(c.matches("local-zone: \"www.google.com.\"").count(), 1);
        assert!(c.contains("ruim.com."));
    }

    #[test]
    fn apelidos_da_lista_ut1() {
        assert_eq!(category_alias("porn"), "adult");
        assert_eq!(category_alias("malware"), "malware");
    }

    #[test]
    fn leitura_de_categoria_trata_dados_como_dados() {
        let dir = std::env::temp_dir().join(format!("ngfw-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("adult")).unwrap();
        fs::write(dir.join("adult/domains"), "# comentário\nA.com\n\nruim domínio\n$(reboot).com\nb.org\n").unwrap();
        let v = read_category_domains(&dir, "porn").unwrap();
        assert_eq!(v, vec!["a.com".to_string(), "b.org".to_string()]);
        assert!(read_category_domains(&dir, "../x").is_err());
        assert!(read_category_domains(&dir, "inexistente").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clamd_resposta_interpretada() {
        assert_eq!(parse_clamd_reply("stream: OK"), ScanVerdict::Clean);
        assert_eq!(parse_clamd_reply("stream: Eicar-Test-Signature FOUND"), ScanVerdict::Infected("Eicar-Test-Signature".into()));
        assert!(matches!(parse_clamd_reply("INSTREAM size limit exceeded. ERROR"), ScanVerdict::Error(_)));
    }

    #[test]
    fn clamd_instream_contra_servidor_falso() {
        let path = std::env::temp_dir().join(format!("ngfw-clamd-{}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut c, _) = l.accept().unwrap();
                let mut cmd = [0u8; 10];
                c.read_exact(&mut cmd).unwrap();
                assert_eq!(&cmd, b"zINSTREAM\0");
                let mut data = Vec::new();
                loop {
                    let mut len = [0u8; 4];
                    c.read_exact(&mut len).unwrap();
                    let n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; n];
                    c.read_exact(&mut chunk).unwrap();
                    data.extend(chunk);
                }
                let reply: &[u8] = if data.windows(5).any(|w| w == b"EICAR") { b"stream: Eicar-Test-Signature FOUND\0" } else { b"stream: OK\0" };
                c.write_all(reply).unwrap();
            }
        });
        let mut big = vec![b'a'; 200_000];
        let mut s = UnixStream::connect(&path).unwrap();
        assert_eq!(clamd_instream(&mut s, &big).unwrap(), ScanVerdict::Clean);
        big.extend_from_slice(b"EICAR");
        let mut s = UnixStream::connect(&path).unwrap();
        assert_eq!(clamd_instream(&mut s, &big).unwrap(), ScanVerdict::Infected("Eicar-Test-Signature".into()));
        t.join().unwrap();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nome_de_arquivo_e_limpo() {
        assert_eq!(clean_name("C:\\x\\..\\a.exe"), "a.exe");
        assert_eq!(clean_name("/tmp/b\nc.txt"), "bc.txt");
    }
}
