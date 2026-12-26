#!/bin/bash

# Open-NGFW Preflight Validation, Backup & Mode Controller
# Audits network interfaces and existing firewall backends (iptables, ip6tables,
# nftables, firewalld, ufw), creates an atomic backup + restore.sh, and either
# audits (dry-run), exports a normalized import snapshot (import), or safely
# resets host firewall rules while preserving SSH/loopback/established (fresh).

set -euo pipefail

MODE="${OPEN_NGFW_INIT_MODE:-}"
BACKUP_DIR="${OPEN_NGFW_BACKUP_DIR:-/var/backups/open-ngfw}"
OUTPUT_FILE="${OPEN_NGFW_PREFLIGHT_SNAPSHOT:-/opt/open-ngfw/data/preflight_snapshot.json}"
CONFIRM_FLUSH="${OPEN_NGFW_CONFIRM_FLUSH:-no}"
PRESERVE_SSH_PORT="${OPEN_NGFW_PRESERVE_SSH_PORT:-22}"
CHOWN_UID="${OPEN_NGFW_CHOWN_UID:-}"
EXTRA_CHOWN_DIRS=()

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]
  --mode=import|fresh|dry-run   Preflight execution mode (default: prompt on TTY, dry-run otherwise)
  --backup-dir=PATH             Directory to store timestamped backups (default: /var/backups/open-ngfw)
  --output=FILE                 Path to write normalized snapshot JSON
  --confirm-flush               Confirm destructive rule reset when --mode=fresh
  --preserve-ssh-port=PORT      SSH TCP port to keep open during fresh reset (default: 22)
  --chown-uid=UID:GID           Chown output snapshot and backup metadata to UID:GID
  -h, --help                    Show this help message
EOF
}

for arg in "$@"; do
    case "$arg" in
        --mode=*)
            MODE="${arg#*=}"
            ;;
        --backup-dir=*)
            BACKUP_DIR="${arg#*=}"
            ;;
        --output=*)
            OUTPUT_FILE="${arg#*=}"
            ;;
        --confirm-flush)
            CONFIRM_FLUSH="yes"
            ;;
        --preserve-ssh-port=*)
            PRESERVE_SSH_PORT="${arg#*=}"
            ;;
        --chown-uid=*)
            CHOWN_UID="${arg#*=}"
            ;;
        --extra-chown=*)
            EXTRA_CHOWN_DIRS+=("${arg#*=}")
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $arg" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! [[ "$PRESERVE_SSH_PORT" =~ ^[0-9]+$ ]] || (( PRESERVE_SSH_PORT < 1 || PRESERVE_SSH_PORT > 65535 )); then
    echo "[ERROR] Invalid --preserve-ssh-port: $PRESERVE_SSH_PORT" >&2
    exit 1
fi

if [[ -z "$MODE" ]]; then
    if [[ -t 0 && -t 1 ]]; then
        echo "=================================================="
        echo "  Open-NGFW Preflight Validation & Setup Mode"
        echo "=================================================="
        echo "  [1] import  - Audit & import existing interfaces/rules into Open-NGFW"
        echo "  [2] fresh   - Backup existing rules, flush & start clean (keeps SSH:${PRESERVE_SSH_PORT})"
        echo "  [3] dry-run - Audit & backup only (no changes)"
        read -r -p "Select mode [1/2/3] (default 3): " choice
        case "${choice:-3}" in
            1|import) MODE="import" ;;
            2|fresh) MODE="fresh" ;;
            3|dry-run) MODE="dry-run" ;;
            *)
                echo "[ERROR] Invalid selection: $choice" >&2
                exit 1
                ;;
        esac
    else
        MODE="dry-run"
    fi
fi

case "$MODE" in
    import|fresh|dry-run) ;;
    *)
        echo "[ERROR] Invalid --mode '$MODE'. Expected: import, fresh, or dry-run." >&2
        exit 1
        ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 is required for preflight parsing." >&2
    exit 1
fi

TIMESTAMP="$(date +'%Y%m%d-%H%M%S')"
BACKUP_SUBDIR="${BACKUP_DIR%/}/pre-ngfw-${TIMESTAMP}"
mkdir -p "$BACKUP_SUBDIR"
chmod 700 "$BACKUP_DIR" "$BACKUP_SUBDIR"

echo "[INFO] Creating preflight backup in: $BACKUP_SUBDIR"

# 1. Network interfaces, routes, DNS
if command -v ip >/dev/null 2>&1; then
    ip -j addr > "$BACKUP_SUBDIR/ip_addr.json" 2>/dev/null || echo "[]" > "$BACKUP_SUBDIR/ip_addr.json"
    ip -j route > "$BACKUP_SUBDIR/ip_route.json" 2>/dev/null || echo "[]" > "$BACKUP_SUBDIR/ip_route.json"
    ip -j -6 route > "$BACKUP_SUBDIR/ip6_route.json" 2>/dev/null || echo "[]" > "$BACKUP_SUBDIR/ip6_route.json"
else
    echo "[]" > "$BACKUP_SUBDIR/ip_addr.json"
    echo "[]" > "$BACKUP_SUBDIR/ip_route.json"
    echo "[]" > "$BACKUP_SUBDIR/ip6_route.json"
fi

if [[ -r /etc/resolv.conf ]]; then
    cp /etc/resolv.conf "$BACKUP_SUBDIR/resolv.conf" 2>/dev/null || true
fi

# 2. Firewall dumps
if command -v iptables-save >/dev/null 2>&1; then
    iptables-save > "$BACKUP_SUBDIR/iptables.v4.rules" 2>/dev/null || true
fi
if command -v ip6tables-save >/dev/null 2>&1; then
    ip6tables-save > "$BACKUP_SUBDIR/iptables.v6.rules" 2>/dev/null || true
fi
if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "$BACKUP_SUBDIR/nftables.ruleset" 2>/dev/null || true
fi
if command -v firewall-cmd >/dev/null 2>&1; then
    {
        echo "=== ACTIVE ZONES ==="
        firewall-cmd --get-active-zones 2>/dev/null || true
        echo "=== ALL ZONES ==="
        firewall-cmd --list-all-zones 2>/dev/null || true
    } > "$BACKUP_SUBDIR/firewalld_zones.txt" || true
fi

for fwd_dir in /etc/firewalld /host/etc/firewalld; do
    if [[ -d "$fwd_dir" ]]; then
        tar -czf "$BACKUP_SUBDIR/etc_firewalld.tar.gz" -C "$fwd_dir" . 2>/dev/null || true
        break
    fi
done

if command -v ufw >/dev/null 2>&1; then
    ufw status verbose > "$BACKUP_SUBDIR/ufw_status.txt" 2>/dev/null || true
fi
for ufw_dir in /etc/ufw /host/etc/ufw; do
    if [[ -d "$ufw_dir" ]]; then
        tar -czf "$BACKUP_SUBDIR/etc_ufw.tar.gz" -C "$ufw_dir" . 2>/dev/null || true
        break
    fi
done

# 3. Detect active firewall/security services
: > "$BACKUP_SUBDIR/active_services.txt"
if command -v systemctl >/dev/null 2>&1; then
    for svc in firewalld ufw nftables crowdsec-firewall-bouncer fail2ban docker; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo "$svc" >> "$BACKUP_SUBDIR/active_services.txt"
        fi
    done
fi

# 4. Generate restore.sh inside backup directory
RESTORE_SCRIPT="$BACKUP_SUBDIR/restore.sh"
cat > "$RESTORE_SCRIPT" <<'RESTORE_EOF'
#!/bin/bash
set -euo pipefail

BACKUP_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then
    echo "This restore script must be run as root." >&2
    exit 1
fi

echo "[RESTORE] Restoring firewall state from $BACKUP_HERE..."

if [[ -s "$BACKUP_HERE/nftables.ruleset" ]] && command -v nft >/dev/null 2>&1; then
    echo "[RESTORE] Applying nftables ruleset..."
    nft flush ruleset || true
    nft -f "$BACKUP_HERE/nftables.ruleset"
fi

if [[ -s "$BACKUP_HERE/iptables.v4.rules" ]] && command -v iptables-restore >/dev/null 2>&1; then
    echo "[RESTORE] Restoring IPv4 iptables rules..."
    iptables-restore < "$BACKUP_HERE/iptables.v4.rules"
fi

if [[ -s "$BACKUP_HERE/iptables.v6.rules" ]] && command -v ip6tables-restore >/dev/null 2>&1; then
    echo "[RESTORE] Restoring IPv6 ip6tables rules..."
    ip6tables-restore < "$BACKUP_HERE/iptables.v6.rules"
fi

if [[ -f "$BACKUP_HERE/etc_firewalld.tar.gz" ]] && [[ -d /etc/firewalld ]]; then
    echo "[RESTORE] Restoring /etc/firewalld..."
    tar -xzf "$BACKUP_HERE/etc_firewalld.tar.gz" -C /etc/firewalld
fi

if [[ -f "$BACKUP_HERE/etc_ufw.tar.gz" ]] && [[ -d /etc/ufw ]]; then
    echo "[RESTORE] Restoring /etc/ufw..."
    tar -xzf "$BACKUP_HERE/etc_ufw.tar.gz" -C /etc/ufw
fi

if [[ -s "$BACKUP_HERE/active_services.txt" ]] && command -v systemctl >/dev/null 2>&1; then
    while IFS= read -r svc; do
        [[ -z "$svc" ]] && continue
        echo "[RESTORE] Restarting service: $svc"
        systemctl restart "$svc" || true
    done < "$BACKUP_HERE/active_services.txt"
fi

echo "[RESTORE] Completed."
RESTORE_EOF
chmod 700 "$RESTORE_SCRIPT"

# 5. Parse collected dumps into normalized snapshot JSON
mkdir -p "$(dirname "$OUTPUT_FILE")"

python3 - "$BACKUP_SUBDIR" "$OUTPUT_FILE" "$MODE" "$RESTORE_SCRIPT" <<'PY_EOF'
import json
import os
import re
import shlex
import socket
import sys
from datetime import datetime, timezone

backup_dir, output_file, mode, restore_script = sys.argv[1:5]

def read_text(name):
    p = os.path.join(backup_dir, name)
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    return ""

def read_json(name, default):
    raw = read_text(name).strip()
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default

def prefix_to_netmask(prefix):
    try:
        p = int(prefix)
        if 0 <= p <= 32:
            mask = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF if p > 0 else 0
            return ".".join(str((mask >> (8 * i)) & 0xFF) for i in (3, 2, 1, 0))
    except Exception:
        pass
    return None

def parse_dns(resolv_text):
    servers = []
    for line in resolv_text.splitlines():
        line = line.strip()
        if line.startswith("nameserver"):
            parts = line.split()
            if len(parts) >= 2:
                servers.append(parts[1])
    return servers[0] if servers else None

ip_addr_data = read_json("ip_addr.json", [])
ip_route_data = read_json("ip_route.json", [])
resolv_text = read_text("resolv.conf")
default_dns = parse_dns(resolv_text)

gateways_by_dev = {}
for route in ip_route_data:
    if isinstance(route, dict) and route.get("dst") == "default" and route.get("dev") and route.get("gateway"):
        gateways_by_dev[route["dev"]] = route["gateway"]

virtual_prefixes = ("veth", "docker", "br-", "virbr", "tun", "tap", "wg", "dummy", "cni", "flannel")
interfaces = []
for iface in ip_addr_data:
    if not isinstance(iface, dict):
        continue
    name = iface.get("ifname", "")
    if not name or name == "lo":
        continue
    oper = iface.get("operstate", "UNKNOWN")
    mac = iface.get("address")
    iface_type = "virtual" if name.startswith(virtual_prefixes) else "physical"
    ipv4_ip = None
    ipv4_mask = None
    for addr in iface.get("addr_info", []):
        if addr.get("family") == "inet" and addr.get("local"):
            ipv4_ip = addr["local"]
            ipv4_mask = prefix_to_netmask(addr.get("prefixlen"))
            break
    interfaces.append({
        "name": name,
        "interface_type": iface_type,
        "addressing_mode": "Manual" if ipv4_ip else "DHCP",
        "status": "Connected" if str(oper).upper() == "UP" else "Disconnected",
        "manual_ip": ipv4_ip,
        "manual_netmask": ipv4_mask,
        "manual_gateway": gateways_by_dev.get(name),
        "manual_dns": default_dns if gateways_by_dev.get(name) else None,
        "mac_address": mac,
    })

iptables_v4 = read_text("iptables.v4.rules")
iptables_v6 = read_text("iptables.v6.rules")
nft_text = read_text("nftables.ruleset")
fwd_text = read_text("firewalld_zones.txt")
ufw_text = read_text("ufw_status.txt")
services_text = read_text("active_services.txt")
external_services = [s.strip() for s in services_text.splitlines() if s.strip()]

def has_iptables_rules(text):
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("-A "):
            return True
    return False

def has_nft_rules(text):
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and ("chain " in s or "table " in s):
            return True
    return False

detected_backends = {
    "iptables": has_iptables_rules(iptables_v4),
    "ip6tables": has_iptables_rules(iptables_v6),
    "nftables": has_nft_rules(nft_text),
    "firewalld": ("firewalld" in external_services) or ("(active)" in fwd_text),
    "ufw": ("ufw" in external_services) or ("Status: active" in ufw_text),
    "external_services": external_services,
}

warnings = []
for svc in ("crowdsec-firewall-bouncer", "fail2ban", "docker"):
    if svc in external_services:
        warnings.append(f"External service '{svc}' is active and may manage host firewall rules.")
if detected_backends["firewalld"]:
    warnings.append("firewalld appears active; switching to fresh/managed rules should coordinate with firewalld.")
if detected_backends["ufw"]:
    warnings.append("ufw appears active; switching to fresh/managed rules should coordinate with ufw.")

firewall_rules = []
nat_rules = []

def map_action(target):
    t = target.upper()
    if t in ("ACCEPT", "ALLOW"):
        return "Allow"
    if t in ("REJECT", "DENY"):
        return "Deny"
    if t in ("DROP",):
        return "Drop"
    return None

def parse_port_int(val):
    if not val:
        return None
    if val.isdigit():
        p = int(val)
        if 1 <= p <= 65535:
            return p
    return None

def normalize_proto(p):
    if not p:
        return "Any"
    pl = p.lower()
    if pl == "tcp":
        return "TCP"
    if pl == "udp":
        return "UDP"
    if pl in ("icmp", "icmpv6"):
        return "ICMP"
    return "Any"

# Parse iptables-save (*filter and *nat)
current_table = None
rule_idx = 0
nat_idx = 0
for raw_line in iptables_v4.splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#") or line == "COMMIT":
        continue
    if line.startswith("*"):
        current_table = line[1:].strip()
        continue
    if not line.startswith("-A "):
        continue
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
    if len(tokens) < 2:
        continue
    chain = tokens[1].upper()
    proto = "Any"
    src_ip = None
    dst_ip = None
    src_port = None
    dst_port = None
    target = None
    to_source = None
    to_dest = None
    i = 2
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-p", "--protocol") and i + 1 < len(tokens):
            proto = normalize_proto(tokens[i + 1])
            i += 2
        elif tok in ("-s", "--source") and i + 1 < len(tokens):
            src_ip = tokens[i + 1]
            i += 2
        elif tok in ("-d", "--destination") and i + 1 < len(tokens):
            dst_ip = tokens[i + 1]
            i += 2
        elif tok == "--sport" and i + 1 < len(tokens):
            src_port = parse_port_int(tokens[i + 1])
            i += 2
        elif tok == "--dport" and i + 1 < len(tokens):
            dst_port = parse_port_int(tokens[i + 1])
            i += 2
        elif tok in ("-j", "--jump") and i + 1 < len(tokens):
            target = tokens[i + 1]
            i += 2
        elif tok == "--to-source" and i + 1 < len(tokens):
            to_source = tokens[i + 1]
            i += 2
        elif tok == "--to-destination" and i + 1 < len(tokens):
            to_dest = tokens[i + 1]
            i += 2
        else:
            i += 1

    if current_table == "filter" and chain in ("INPUT", "OUTPUT", "FORWARD") and target:
        act = map_action(target)
        if act:
            rule_idx += 1
            direction = "Inbound" if chain == "INPUT" else ("Outbound" if chain == "OUTPUT" else "Both")
            firewall_rules.append({
                "name": f"iptables-{chain.lower()}-{rule_idx}",
                "action": act,
                "protocol": proto,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "direction": direction,
                "enabled": True,
                "origin_backend": "iptables",
                "raw_rule": line,
            })
    elif current_table == "nat" and target:
        tu = target.upper()
        if tu in ("SNAT", "MASQUERADE"):
            nat_idx += 1
            nat_rules.append({
                "id": f"preflight-nat-{nat_idx}",
                "original_ip": src_ip or "0.0.0.0/0",
                "translated_ip": (to_source.split(":")[0] if to_source else "0.0.0.0/0"),
                "nat_type": "SNAT",
                "original_port": src_port,
                "translated_port": None,
                "enabled": True,
                "comment": f"Imported from iptables {chain} ({tu})",
            })
        elif tu == "DNAT" and to_dest:
            nat_idx += 1
            dest_parts = to_dest.split(":")
            nat_rules.append({
                "id": f"preflight-nat-{nat_idx}",
                "original_ip": dst_ip or "0.0.0.0/0",
                "translated_ip": dest_parts[0],
                "nat_type": "DNAT",
                "original_port": dst_port,
                "translated_port": parse_port_int(dest_parts[1]) if len(dest_parts) > 1 else None,
                "enabled": True,
                "comment": f"Imported from iptables {chain} (DNAT)",
            })

# Parse nftables (only if no iptables rules already captured from the same nft backend, or tag origin_backend=nftables)
in_nft_table = ""
in_nft_chain = ""
nft_idx = 0
for raw_line in nft_text.splitlines():
    s = raw_line.strip()
    if s.startswith("table "):
        in_nft_table = s
        continue
    if s.startswith("chain "):
        in_nft_chain = s.split()[1] if len(s.split()) > 1 else ""
        continue
    if not s or s.startswith("#") or s in ("{", "}") or s.startswith("type ") or s.startswith("policy "):
        continue
    # Skip rules inside dynamic/external tables like crowdsec if already noted, or import basic filter/nat rules
    if "snat to " in s or "dnat to " in s or re.search(r"\bmasquerade\b", s):
        if "dnat to " in s:
            m_to = re.search(r"dnat to\s+([0-9a-fA-F.:]+)", s)
            if m_to:
                nat_idx += 1
                t_parts = m_to.group(1).split(":")
                m_dport = re.search(r"(?:tcp|udp)\s+dport\s+(\d+)", s)
                nat_rules.append({
                    "id": f"preflight-nat-{nat_idx}",
                    "original_ip": "0.0.0.0/0",
                    "translated_ip": t_parts[0],
                    "nat_type": "DNAT",
                    "original_port": parse_port_int(m_dport.group(1)) if m_dport else None,
                    "translated_port": parse_port_int(t_parts[1]) if len(t_parts) > 1 else None,
                    "enabled": True,
                    "comment": f"Imported from nftables {in_nft_chain}",
                })
        elif "snat to " in s:
            m_to = re.search(r"snat to\s+([0-9a-fA-F.]+)", s)
            m_saddr = re.search(r"ip\s+saddr\s+([0-9./]+)", s)
            if m_to:
                nat_idx += 1
                nat_rules.append({
                    "id": f"preflight-nat-{nat_idx}",
                    "original_ip": m_saddr.group(1) if m_saddr else "0.0.0.0/0",
                    "translated_ip": m_to.group(1),
                    "nat_type": "SNAT",
                    "original_port": None,
                    "translated_port": None,
                    "enabled": True,
                    "comment": f"Imported from nftables {in_nft_chain}",
                })
        continue

    m_verdict = re.search(r"\b(accept|drop|reject)\b", s)
    if m_verdict and not s.startswith("type "):
        act = map_action(m_verdict.group(1))
        if not act:
            continue
        m_saddr = re.search(r"ip6?\s+saddr\s+([0-9a-fA-F.:/]+)", s)
        m_daddr = re.search(r"ip6?\s+daddr\s+([0-9a-fA-F.:/]+)", s)
        m_dport = re.search(r"\b(tcp|udp)\s+dport\s+(\d+)", s)
        m_sport = re.search(r"\b(tcp|udp)\s+sport\s+(\d+)", s)
        proto = "Any"
        if m_dport:
            proto = normalize_proto(m_dport.group(1))
        elif m_sport:
            proto = normalize_proto(m_sport.group(1))
        elif "icmp" in s:
            proto = "ICMP"
        direction = "Inbound" if "input" in in_nft_chain.lower() else ("Outbound" if "output" in in_nft_chain.lower() else "Both")
        # Only add if it has explicit selector (skip catch-all noise or duplicates)
        if m_saddr or m_daddr or m_dport or m_sport:
            nft_idx += 1
            firewall_rules.append({
                "name": f"nft-{in_nft_chain or 'rule'}-{nft_idx}",
                "action": act,
                "protocol": proto,
                "source_ip": m_saddr.group(1) if m_saddr else None,
                "destination_ip": m_daddr.group(1) if m_daddr else None,
                "source_port": parse_port_int(m_sport.group(2)) if m_sport else None,
                "destination_port": parse_port_int(m_dport.group(2)) if m_dport else None,
                "direction": direction,
                "enabled": True,
                "origin_backend": "nftables",
                "raw_rule": s,
            })

# Parse firewalld zones
current_zone = None
for raw_line in fwd_text.splitlines():
    line = raw_line.strip()
    if line and not raw_line.startswith(" ") and not line.startswith("===") and "(active)" in line:
        current_zone = line.split()[0]
    elif current_zone and line.startswith("ports:"):
        ports_str = line.split(":", 1)[1].strip()
        for item in ports_str.split():
            if "/" in item:
                pnum, pproto = item.split("/", 1)
                firewall_rules.append({
                    "name": f"firewalld-{current_zone}-{pnum}-{pproto}",
                    "action": "Allow",
                    "protocol": normalize_proto(pproto),
                    "source_ip": None,
                    "destination_ip": None,
                    "source_port": None,
                    "destination_port": parse_port_int(pnum),
                    "direction": "Inbound",
                    "enabled": True,
                    "origin_backend": "firewalld",
                    "raw_rule": f"{current_zone}: port {item}",
                })

# Parse ufw status verbose
for raw_line in ufw_text.splitlines():
    m = re.match(r"^\s*([^\s]+)\s+(ALLOW|DENY|REJECT)\s+(IN|OUT)?\s*([^\s]+)?", raw_line.strip())
    if m and not raw_line.strip().startswith("To "):
        to_part, act_raw, dir_raw, from_part = m.groups()
        act = map_action(act_raw)
        if not act:
            continue
        pnum = None
        proto = "Any"
        if "/" in to_part:
            a, b = to_part.split("/", 1)
            pnum = parse_port_int(a)
            proto = normalize_proto(b)
        else:
            pnum = parse_port_int(to_part)
        src_ip = None if not from_part or from_part.lower() == "anywhere" else from_part
        direction = "Outbound" if dir_raw == "OUT" else "Inbound"
        firewall_rules.append({
            "name": f"ufw-{to_part}-{act.lower()}",
            "action": act,
            "protocol": proto,
            "source_ip": src_ip,
            "destination_ip": None,
            "source_port": None,
            "destination_port": pnum,
            "direction": direction,
            "enabled": True,
            "origin_backend": "ufw",
            "raw_rule": raw_line.strip(),
        })

snapshot = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "hostname": socket.gethostname(),
    "mode": mode,
    "backup_dir": backup_dir,
    "restore_script": restore_script,
    "detected_backends": detected_backends,
    "warnings": warnings,
    "interfaces": interfaces,
    "firewall_rules": firewall_rules,
    "nat_rules": nat_rules,
}

tmp_out = output_file + ".tmp"
with open(tmp_out, "w", encoding="utf-8") as f:
    json.dump(snapshot, f, indent=2)
os.replace(tmp_out, output_file)
PY_EOF

# 6. Execute mode
print_summary() {
    python3 - "$OUTPUT_FILE" <<'PY_SUM'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    s = json.load(f)
print("--------------------------------------------------")
print(f"  Mode              : {s['mode']}")
print(f"  Backup directory  : {s['backup_dir']}")
print(f"  Restore script    : {s['restore_script']}")
print(f"  Interfaces found  : {len(s['interfaces'])}")
print(f"  Firewall rules    : {len(s['firewall_rules'])}")
print(f"  NAT rules         : {len(s['nat_rules'])}")
backends = [k for k, v in s["detected_backends"].items() if isinstance(v, bool) and v]
print(f"  Active backends   : {', '.join(backends) if backends else 'none'}")
if s["detected_backends"]["external_services"]:
    print(f"  External services : {', '.join(s['detected_backends']['external_services'])}")
for w in s.get("warnings", []):
    print(f"  [WARN] {w}")
print("--------------------------------------------------")
PY_SUM
}

if [[ "$MODE" == "dry-run" ]]; then
    echo "[PREFLIGHT] Mode is 'dry-run': audit & backup completed, no host rules modified."
    print_summary
elif [[ "$MODE" == "import" ]]; then
    echo "[PREFLIGHT] Mode is 'import': snapshot written to $OUTPUT_FILE for Open-NGFW control."
    print_summary
elif [[ "$MODE" == "fresh" ]]; then
    if [[ ! -x "$RESTORE_SCRIPT" ]]; then
        echo "[ERROR] Refusing fresh reset: backup restore script missing at $RESTORE_SCRIPT" >&2
        exit 1
    fi

    if [[ "$CONFIRM_FLUSH" != "yes" ]]; then
        if [[ -t 0 && -t 1 ]]; then
            echo "[WARNING] 'fresh' mode will flush active firewall rules while preserving loopback, ESTABLISHED/RELATED, and SSH port ${PRESERVE_SSH_PORT}."
            echo "[WARNING] Backup saved at: $BACKUP_SUBDIR (rollback: sudo $RESTORE_SCRIPT)"
            read -r -p "Type YES to confirm flushing existing rules: " ans
            if [[ "$ans" != "YES" ]]; then
                echo "[ABORTED] Fresh flush cancelled. Backup kept at $BACKUP_SUBDIR." >&2
                exit 1
            fi
        else
            echo "[ERROR] --mode=fresh in non-interactive mode requires --confirm-flush (or OPEN_NGFW_CONFIRM_FLUSH=yes)." >&2
            exit 1
        fi
    fi

    echo "[PREFLIGHT] Flushing rules safely (preserving lo, ESTABLISHED/RELATED, SSH TCP/${PRESERVE_SSH_PORT})..."

    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw --force reset || true
        ufw allow "${PRESERVE_SSH_PORT}/tcp" || true
    fi

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        systemctl stop firewalld || true
    fi

    if command -v nft >/dev/null 2>&1; then
        nft flush ruleset || true
    fi

    if command -v iptables >/dev/null 2>&1; then
        iptables -F || true
        iptables -X || true
        iptables -t nat -F || true
        iptables -t nat -X || true
        iptables -t mangle -F || true
        iptables -t mangle -X || true
        iptables -P INPUT DROP || true
        iptables -P FORWARD DROP || true
        iptables -P OUTPUT ACCEPT || true
        iptables -A INPUT -i lo -j ACCEPT
        iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -p tcp --dport "${PRESERVE_SSH_PORT}" -j ACCEPT
    fi

    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -F || true
        ip6tables -X || true
        ip6tables -P INPUT DROP || true
        ip6tables -P FORWARD DROP || true
        ip6tables -P OUTPUT ACCEPT || true
        ip6tables -A INPUT -i lo -j ACCEPT
        ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
            ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        ip6tables -A INPUT -p tcp --dport "${PRESERVE_SSH_PORT}" -j ACCEPT
    fi

    # Update snapshot to reflect fresh state (keep interfaces & backup metadata, clear imported rules)
    python3 - "$OUTPUT_FILE" <<'PY_FRESH'
import json, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
data["mode"] = "fresh"
data["firewall_rules"] = []
data["nat_rules"] = []
with open(path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
import os
os.replace(path + ".tmp", path)
PY_FRESH

    echo "[PREFLIGHT] Fresh reset completed. Rollback available via: $RESTORE_SCRIPT"
    print_summary
fi

if [[ -n "$CHOWN_UID" ]]; then
    chown -R "$CHOWN_UID" "$(dirname "$OUTPUT_FILE")" "$OUTPUT_FILE" "$BACKUP_DIR" 2>/dev/null || true
    for extra_dir in "${EXTRA_CHOWN_DIRS[@]}"; do
        if [[ -e "$extra_dir" ]]; then
            chown -R "$CHOWN_UID" "$extra_dir" 2>/dev/null || true
        fi
    done
fi
