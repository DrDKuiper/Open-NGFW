use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use chrono::{DateTime, NaiveDateTime, Utc};

/// Validate if a string represents a valid IP address
pub fn is_valid_ip(ip: &str) -> bool {
    IpAddr::from_str(ip).is_ok()
}

/// Validate if a string is a valid IP address or CIDR notation (IPv4/IPv6)
pub fn is_valid_ip_or_cidr(value: &str) -> bool {
    if let Some((ip_str, prefix_str)) = value.split_once('/') {
        let Ok(ip) = IpAddr::from_str(ip_str) else {
            return false;
        };
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            return false;
        };
        match ip {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        is_valid_ip(value)
    }
}

/// Validate a Linux network interface name (safe for sysfs paths and CLI args)
pub fn is_valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains('/')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':'))
}

/// Validate a subnet mask (either CIDR prefix 0..=32 or contiguous IPv4 netmask)
pub fn is_valid_netmask(mask: &str) -> bool {
    if let Ok(prefix) = mask.parse::<u8>() {
        return prefix <= 32;
    }
    if let Ok(ip) = Ipv4Addr::from_str(mask) {
        let bits = u32::from(ip);
        let inv = !bits;
        return (inv & inv.wrapping_add(1)) == 0;
    }
    false
}

/// Validate an RFC-1123 hostname (for safe diagnostics and FQDN aliases)
pub fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

/// Constant-time byte slice equality check for token verification
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = u8::from(a.len() != b.len());
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse datetime strings from SQLite (RFC3339 or SQLite CURRENT_TIMESTAMP)
pub fn parse_sqlite_datetime(s: &str) -> DateTime<Utc> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return dt.with_timezone(&Utc);
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return dt.and_utc();
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return dt.and_utc();
    }
    Utc::now()
}

/// Validate if a port number is within valid range (1-65535)
pub fn is_valid_port(port: u16) -> bool {
    port > 0
}

/// Format bytes into human-readable format (B, KB, MB, GB)
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;
    
    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }
    
    format!("{:.2} {}", size, UNITS[unit_index])
}

/// Format duration in seconds to human-readable format (h m s)
pub fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    
    if hours > 0 {
        format!("{}h {}m {}s", hours, minutes, secs)
    } else if minutes > 0 {
        format!("{}m {}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}

/// Get system information including hostname, OS, and kernel version
pub fn get_system_info() -> SystemInfo {
    SystemInfo {
        hostname: get_hostname(),
        os: get_os_info(),
        kernel: get_kernel_version(),
    }
}

/// System information structure
#[derive(Debug, Clone)]
pub struct SystemInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
}

/// Get the system hostname
fn get_hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
}

/// Get operating system information
fn get_os_info() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
            for line in content.lines() {
                if line.starts_with("PRETTY_NAME=") {
                    return line.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string();
                }
            }
        }
        "Linux".to_string()
    }
    
    #[cfg(target_os = "macos")]
    {
        "macOS".to_string()
    }
    
    #[cfg(target_os = "windows")]
    {
        "Windows".to_string()
    }
    
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "Unknown".to_string()
    }
}

/// Get kernel version information
fn get_kernel_version() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/version") {
            if let Some(version) = content.split_whitespace().nth(2) {
                return version.to_string();
            }
        }
    }
    
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("uname").arg("-r").output() {
            if let Ok(version) = String::from_utf8(output.stdout) {
                return version.trim().to_string();
            }
        }
    }
    
    "Unknown".to_string()
} 