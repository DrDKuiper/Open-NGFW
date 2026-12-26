use rusqlite::{params, Connection, Result};

const DEFAULT_DB_PATH: &str = "data/lab_open_ngfw_database_storage.db";

fn main() -> Result<()> {
    let db_path = std::env::var("OPEN_NGFW_DB_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DB_PATH.to_string());

    let passphrase = std::env::var("SQLCIPHER_PASSPHRASE").unwrap_or_default();
    if passphrase.trim().is_empty() {
        eprintln!("❌ SQLCIPHER_PASSPHRASE environment variable must be set and non-empty");
        std::process::exit(1);
    }

    let conn = Connection::open(&db_path)?;
    conn.pragma_update(None, "key", &passphrase)?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?;

    for table in ["system_logs", "traffic_logs", "threat_logs"] {
        let sql = format!("DELETE FROM {}", table);
        conn.execute(&sql, params![])?;
    }
    println!("✅ Deleted all logs from system_logs, traffic_logs, and threat_logs");

    let has_sequence: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'",
        [],
        |r| r.get(0),
    )?;
    if has_sequence > 0 {
        conn.execute(
            "DELETE FROM sqlite_sequence WHERE name IN ('system_logs', 'traffic_logs', 'threat_logs')",
            params![],
        )?;
        println!("✅ Reset auto-increment for log tables");
    }

    Ok(())
}
