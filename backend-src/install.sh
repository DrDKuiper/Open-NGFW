#!/bin/bash

# Open-NGFW Installer
# For embedded systems and Linux distributions

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
APP_NAME="open-ngfw"
APP_VERSION="0.1.0"
INSTALL_DIR="/opt/open-ngfw"
SERVICE_NAME="open-ngfw"
BINARY_NAME="open-ngfw"

# Logging
LOG_FILE="/var/log/open-ngfw-install.log"
APPLY_IPTABLES=false
INIT_MODE=""
CONFIRM_FLUSH=false
PRESERVE_SSH_PORT="22"
BACKUP_DIR="/var/backups/open-ngfw"
PREFLIGHT_SNAPSHOT="$INSTALL_DIR/data/preflight_snapshot.json"

for arg in "$@"; do
    case "$arg" in
        --apply-iptables)
            APPLY_IPTABLES=true
            ;;
        --mode=*)
            INIT_MODE="${arg#*=}"
            ;;
        --confirm-flush)
            CONFIRM_FLUSH=true
            ;;
        --preserve-ssh-port=*)
            PRESERVE_SSH_PORT="${arg#*=}"
            ;;
        --backup-dir=*)
            BACKUP_DIR="${arg#*=}"
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

log() {
    echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')] $1${NC}" | tee -a "$LOG_FILE"
}

error() {
    echo -e "${RED}[ERROR] $1${NC}" | tee -a "$LOG_FILE"
    exit 1
}

warning() {
    echo -e "${YELLOW}[WARNING] $1${NC}" | tee -a "$LOG_FILE"
}

info() {
    echo -e "${BLUE}[INFO] $1${NC}" | tee -a "$LOG_FILE"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root"
    fi
}

# Detect OS and architecture
detect_system() {
    info "Detecting system..."
    
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        OS=$NAME
        VER=$VERSION_ID
    else
        error "Cannot detect OS"
    fi
    
    ARCH=$(uname -m)
    case $ARCH in
        x86_64) ARCH="x86_64" ;;
        aarch64) ARCH="aarch64" ;;
        armv7l) ARCH="armv7" ;;
        *) error "Unsupported architecture: $ARCH" ;;
    esac
    
    info "OS: $OS $VER"
    info "Architecture: $ARCH"
}

# Install dependencies
install_dependencies() {
    info "Installing dependencies..."
    
    case $OS in
        *"Ubuntu"*|*"Debian"*)
            apt-get update
            apt-get install -y curl wget systemd-sysv
            ;;
        *"CentOS"*|*"Red Hat"*|*"Fedora"*)
            yum install -y curl wget systemd
            ;;
        *"Alpine"*)
            apk add --no-cache curl wget
            ;;
        *)
            warning "Unknown OS, skipping package installation"
            ;;
    esac
}

# Create open-ngfw user
create_user() {
    info "Creating open-ngfw user..."
    
    if ! id "open-ngfw" &>/dev/null; then
        useradd -r -s /bin/false -d /opt/open-ngfw open-ngfw
        log "Created open-ngfw user"
    else
        info "open-ngfw user already exists"
    fi
}

# Create directories
create_directories() {
    info "Creating directories..."
    
    mkdir -p "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR/data"
    mkdir -p "$INSTALL_DIR/logs"
    mkdir -p /etc/open-ngfw
    
    chown -R open-ngfw:open-ngfw "$INSTALL_DIR"
    chmod 755 "$INSTALL_DIR"
    chmod 700 "$INSTALL_DIR/data"
    
    log "Created installation directories"
}

# Install binary
install_binary() {
    info "Installing Open-NGFW application..."
    
    if [[ -f "./$BINARY_NAME" ]]; then
        cp "./$BINARY_NAME" "$INSTALL_DIR/"
        log "Copied binary from distribution package"
    elif [[ -f "./target/release/$BINARY_NAME" ]]; then
        cp "./target/release/$BINARY_NAME" "$INSTALL_DIR/"
        log "Copied binary from local build"
    else
        error "Binary not found. Please build the application first with: cargo build --release"
    fi
    
    # Copy static files and preflight helper script
    if [[ -d "./static" ]]; then
        cp -r ./static "$INSTALL_DIR/"
        log "Copied static files"
    fi

    if [[ -f "./scripts/preflight.sh" ]]; then
        mkdir -p "$INSTALL_DIR/scripts"
        cp ./scripts/preflight.sh "$INSTALL_DIR/scripts/preflight.sh"
        chmod +x "$INSTALL_DIR/scripts/preflight.sh"
        chown -R open-ngfw:open-ngfw "$INSTALL_DIR/scripts"
        log "Copied preflight script"
    fi
    
    # Set permissions
    chown open-ngfw:open-ngfw "$INSTALL_DIR/$BINARY_NAME"
    chmod +x "$INSTALL_DIR/$BINARY_NAME"
    if [[ -d "$INSTALL_DIR/static" ]]; then
        chown -R open-ngfw:open-ngfw "$INSTALL_DIR/static"
    fi
    
    log "Binary installed successfully"
}

# Install systemd service
install_service() {
    info "Installing systemd service..."
    
    if [[ -f "./open-ngfw.service" ]]; then
        cp ./open-ngfw.service /etc/systemd/system/open-ngfw.service
        systemctl daemon-reload
        systemctl enable "$SERVICE_NAME"
        log "Systemd service installed and enabled"
    else
        error "Service file not found"
    fi
}

generate_secret() {
    if command -v openssl &> /dev/null; then
        openssl rand -hex 32
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

# Create configuration and environment secrets
create_config() {
    info "Creating configuration..."
    
    cat > /etc/open-ngfw/config.json << EOF
{
    "server": {
        "host": "127.0.0.1",
        "port": 3000
    },
    "firewall": {
        "default_policy": "DROP",
        "log_level": "info"
    },
    "network": {
        "wan_interface": "eth0",
        "lan_interface": "eth1"
    }
}
EOF
    
    chown open-ngfw:open-ngfw /etc/open-ngfw/config.json
    chmod 600 /etc/open-ngfw/config.json

    if [[ ! -f /etc/open-ngfw/open-ngfw.env ]]; then
        local db_pass
        local api_token
        db_pass=$(generate_secret)
        api_token=$(generate_secret)
        cat > /etc/open-ngfw/open-ngfw.env << EOF
OPEN_NGFW_BIND=127.0.0.1:3000
OPEN_NGFW_DB_PATH=/opt/open-ngfw/data/open_ngfw.db
OPEN_NGFW_PREFLIGHT_SNAPSHOT=${PREFLIGHT_SNAPSHOT}
OPEN_NGFW_INIT_MODE=${INIT_MODE:-dry-run}
SQLCIPHER_PASSPHRASE=${db_pass}
OPEN_NGFW_API_TOKEN=${api_token}
OPEN_NGFW_CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
EOF
        chown open-ngfw:open-ngfw /etc/open-ngfw/open-ngfw.env
        chmod 600 /etc/open-ngfw/open-ngfw.env
        log "Generated /etc/open-ngfw/open-ngfw.env with random SQLCipher passphrase and API token"
    else
        info "Keeping existing /etc/open-ngfw/open-ngfw.env"
    fi
    
    log "Configuration created"
}

# Run preflight audit, backup, and import/fresh choice before starting service
run_preflight() {
    local script_path="$INSTALL_DIR/scripts/preflight.sh"
    if [[ ! -x "$script_path" ]]; then
        warning "Preflight script not found at $script_path, skipping preflight"
        return 0
    fi

    local preflight_args=(
        "--backup-dir=$BACKUP_DIR"
        "--output=$PREFLIGHT_SNAPSHOT"
        "--preserve-ssh-port=$PRESERVE_SSH_PORT"
        "--chown-uid=open-ngfw:open-ngfw"
    )
    if [[ -n "$INIT_MODE" ]]; then
        preflight_args+=("--mode=$INIT_MODE")
    fi
    if [[ "$CONFIRM_FLUSH" == "true" ]]; then
        preflight_args+=("--confirm-flush")
    fi

    info "Running preflight validation and backup..."
    "$script_path" "${preflight_args[@]}"

    if [[ -f "$PREFLIGHT_SNAPSHOT" ]]; then
        local detected_mode
        detected_mode=$(python3 -c "import json; print(json.load(open('$PREFLIGHT_SNAPSHOT')).get('mode','dry-run'))" 2>/dev/null || echo "dry-run")
        INIT_MODE="$detected_mode"
        if grep -q "^OPEN_NGFW_INIT_MODE=" /etc/open-ngfw/open-ngfw.env 2>/dev/null; then
            sed -i "s|^OPEN_NGFW_INIT_MODE=.*|OPEN_NGFW_INIT_MODE=${INIT_MODE}|" /etc/open-ngfw/open-ngfw.env
        else
            echo "OPEN_NGFW_INIT_MODE=${INIT_MODE}" >> /etc/open-ngfw/open-ngfw.env
        fi
        if [[ "$INIT_MODE" == "fresh" ]]; then
            if grep -q "^OPEN_NGFW_RESET_DB_ON_FRESH=" /etc/open-ngfw/open-ngfw.env 2>/dev/null; then
                sed -i "s|^OPEN_NGFW_RESET_DB_ON_FRESH=.*|OPEN_NGFW_RESET_DB_ON_FRESH=true|" /etc/open-ngfw/open-ngfw.env
            else
                echo "OPEN_NGFW_RESET_DB_ON_FRESH=true" >> /etc/open-ngfw/open-ngfw.env
            fi
        fi
    fi
}

# Setup firewall rules (opt-in only to avoid locking out existing hosts)
setup_firewall() {
    if [[ "$APPLY_IPTABLES" != "true" ]]; then
        info "Skipping automatic iptables rules (pass --apply-iptables to configure host iptables)"
        return 0
    fi

    warning "Applying basic host iptables rules (--apply-iptables specified)..."
    if command -v iptables &> /dev/null; then
        # Allow established connections
        iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        # Allow loopback (covers dashboard bound to 127.0.0.1:3000)
        iptables -A INPUT -i lo -j ACCEPT
        # Allow SSH
        iptables -A INPUT -p tcp --dport 22 -j ACCEPT
        # Drop everything else
        iptables -A INPUT -j DROP
        
        if command -v iptables-save &> /dev/null; then
            iptables-save > /etc/iptables/rules.v4 2>/dev/null || \
            iptables-save > /etc/iptables.rules 2>/dev/null || \
            warning "Could not save iptables rules"
        fi
        
        log "Basic firewall rules configured"
    else
        warning "iptables not found, skipping firewall setup"
    fi
}

# Start service
start_service() {
    info "Starting Open-NGFW service..."
    
    systemctl start "$SERVICE_NAME"
    
    # Wait a moment and check status
    sleep 3
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        log "Service started successfully"
    else
        error "Failed to start service"
    fi
}

# Display installation summary
show_summary() {
    echo
    echo "=========================================="
    echo "  Open-NGFW Installation Complete!"
    echo "=========================================="
    echo
    echo "Installation Directory: $INSTALL_DIR"
    echo "Configuration: /etc/open-ngfw/config.json"
    echo "Secrets & Env: /etc/open-ngfw/open-ngfw.env"
    echo "Preflight Mode: ${INIT_MODE:-dry-run}"
    echo "Preflight Snapshot: $PREFLIGHT_SNAPSHOT"
    echo "Firewall Backups: $BACKUP_DIR (see restore.sh inside latest backup folder)"
    echo "Service Name: $SERVICE_NAME"
    echo "Dashboard URL: http://127.0.0.1:3000"
    echo
    echo "Useful commands:"
    echo "  Start service:   systemctl start $SERVICE_NAME"
    echo "  Stop service:    systemctl stop $SERVICE_NAME"
    echo "  Status:          systemctl status $SERVICE_NAME"
    echo "  View logs:       journalctl -u $SERVICE_NAME -f"
    echo
    echo "Log file: $LOG_FILE"
    echo
}

# Main installation function
main() {
    log "Starting Open-NGFW installation..."
    
    check_root
    detect_system
    install_dependencies
    create_user
    create_directories
    install_binary
    install_service
    create_config
    run_preflight
    setup_firewall
    start_service
    show_summary
    
    log "Installation completed successfully!"
}

# Run main function
main "$@" 