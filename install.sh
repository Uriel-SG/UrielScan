#!/usr/bin/env bash
# UrielScan setup for Linux / macOS.
#   ./install.sh                             set up in this folder, then start it with ./start.sh
#   sudo ./install.sh --service [--port N]   Linux server: also creates the service (starts at boot, runs without root).
#                                            Run it again after "git pull" to update.
set -euo pipefail
cd "$(dirname "$0")"

SERVICE=0
PORT=""
UNIT=/etc/systemd/system/urielscan.service
OPT_DIR=/opt/UrielScan

usage() { sed -n '2,5s/^# \{0,1\}//p' "$0"; }
die() { echo "[!] Error: $1" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --service) SERVICE=1 ;;
        --port) shift; PORT="${1:-}" ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
if [ -n "$PORT" ]; then
    [ "$SERVICE" = 1 ] || die "--port goes with --service. Without the service use: ./start.sh --port $PORT"
    [[ "$PORT" =~ ^[1-9][0-9]{3,4}$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || die "--port must be a number from 1024 to 65535."
fi

# ------------------------------------------------------------------ steps shared by both kinds of setup

# "python3 -m venv --help" works on Debian/Ubuntu even without python3-venv: only ensurepip tells them apart
has_venv() { python3 -c "import venv, ensurepip" >/dev/null 2>&1; }

install_system_packages() {
    local need="" sudo_cmd=""
    command -v python3 >/dev/null 2>&1 || need="python3"
    command -v nmap >/dev/null 2>&1 || need="$need nmap"
    if command -v apt-get >/dev/null 2>&1 && ! has_venv; then need="$need python3-venv"; fi
    [ -n "$need" ] || return 0
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || return 0
        sudo_cmd="sudo"; [ -t 0 ] || sudo_cmd="sudo -n"
    fi
    echo "[*] Installing system packages:$( printf ' %s' $need )"
    # Word splitting is wanted for $sudo_cmd and $need. A failure is reported by the checks that follow.
    if command -v apt-get >/dev/null 2>&1; then
        $sudo_cmd apt-get update -qq || true
        $sudo_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/dev/null || true
    elif command -v dnf >/dev/null 2>&1; then
        $sudo_cmd dnf install -y -q $need || true
    elif command -v pacman >/dev/null 2>&1; then
        $sudo_cmd pacman -S --needed --noconfirm ${need/python3/python} || true
    elif command -v zypper >/dev/null 2>&1; then
        $sudo_cmd zypper --non-interactive install $need || true
    fi
}

check_python() {
    command -v python3 >/dev/null 2>&1 || die "python3 not found in PATH. Install Python 3.10+ first."
    python3 -c "import sys; raise SystemExit(sys.version_info < (3, 10))" || die "Python 3.10+ is required (found: $(python3 -V 2>&1))."
    echo "[+] Python detected: $(python3 -V)"
    if ! has_venv; then
        echo "[!] Error: python3-venv module is missing."
        echo "    On Debian/Ubuntu/Kali run: sudo apt update && sudo apt install -y python3-venv python3-pip"
        exit 1
    fi
}

make_venv() {
    if [ ! -x ".venv/bin/python" ] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
        echo "[*] Creating isolated virtual environment (.venv)..."
        python3 -m venv --clear .venv   # --clear: also repairs one left half-made by an interrupted setup
    else
        echo "[+] Existing virtual environment detected (.venv)"
    fi
    echo "[*] Installing Python dependencies from requirements.txt..."
    .venv/bin/python -m pip install --upgrade pip --quiet
    .venv/bin/python -m pip install --quiet -r requirements.txt
}

build_frontend() {
    # frontend/dist is part of the repository: this runs only if it was removed
    if [ -f "frontend/package.json" ] && [ ! -f "frontend/dist/index.html" ]; then
        echo "[*] Frontend dist/ not found. Building UI bundle..."
        command -v npm >/dev/null 2>&1 || die "npm is required to build frontend/dist. Install Node.js LTS or provide prebuilt frontend/dist."
        (cd frontend && npm install && npm run build)
    else
        echo "[+] Prebuilt frontend UI verified (frontend/dist/index.html)"
    fi
}

line() { echo "========================================================================"; }

# ------------------------------------------------------------------ service setup (root, Linux with systemd)

as_service_user() {
    runuser -u "$SVC_USER" -- env HOME="$SVC_HOME" USER="$SVC_USER" LOGNAME="$SVC_USER" PYTHONDONTWRITEBYTECODE=1 "$@"
}

# The service user cannot enter home folders, and must not own the code: move to /opt
move_to_opt() {
    case "$(pwd -P)/" in
        /home/*|/root/*|/tmp/*|/var/tmp/*) ;;
        *) return 0 ;;
    esac
    if [ -e "$OPT_DIR" ] && [ -n "$(ls -A "$OPT_DIR" 2>/dev/null)" ]; then
        die "$OPT_DIR already exists. To update it: cd $OPT_DIR && sudo git pull && sudo ./install.sh --service"
    fi
    echo "[*] Copying UrielScan to $OPT_DIR (a service cannot run from a home folder)..."
    mkdir -p "$OPT_DIR"
    tar -cf - --exclude=./.venv --exclude=./frontend/node_modules . | tar -xf - -C "$OPT_DIR"
    MOVED_FROM="$(pwd -P)"
    cd "$OPT_DIR"
}

# Lets Nmap do SYN, UDP and OS detection scans, and the passive LAN listener use UDP 137, without root: UrielScan
# passes the first one on to Nmap only (backend/privileges.py). Left out where the machine itself does not have them.
NET_CAPS="CAP_NET_RAW CAP_NET_BIND_SERVICE"
net_caps_available() {
    local bounding; bounding="$(sed -nE 's/^CapBnd:[[:space:]]*//p' /proc/self/status)"
    (( (0x$bounding >> 13 & 1) && (0x$bounding >> 10 & 1) ))
}

write_unit() {
    local caps=""
    if net_caps_available; then
        caps="AmbientCapabilities=$NET_CAPS
CapabilityBoundingSet=$NET_CAPS"
    fi
    cat > "$UNIT" <<UNIT_EOF
[Unit]
Description=UrielScan Purple Team Platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
WorkingDirectory=$APP_DIR
ExecStart="$APP_DIR/.venv/bin/python" "$APP_DIR/run.py" --no-browser --host 127.0.0.1 --port ${PORT:-8000}
Restart=always
RestartSec=5
${caps:-# No raw network access on this machine: Nmap uses TCP connect scans}
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT_EOF
}

setup_unit() {
    local old_port
    if [ ! -f "$UNIT" ]; then write_unit; return; fi
    if [ "$KEEP_UNIT" = 1 ] && [ -z "$PORT" ]; then
        # The administrator's own settings stay: only the interpreter and the path are brought up to date
        sed -E "s#^ExecStart=\"?[^ ]+ +\"?[^ ]*run\.py\"?#ExecStart=\"$APP_DIR/.venv/bin/python\" \"$APP_DIR/run.py\"#; s#^WorkingDirectory=.*#WorkingDirectory=$APP_DIR#" "$UNIT" > "$UNIT.new"
        # Capabilities the administrator already decided on, even "AmbientCapabilities=" (none), are not touched
        if net_caps_available && ! grep -qsE '^(AmbientCapabilities|CapabilityBoundingSet)=' "$UNIT" "$UNIT".d/*.conf; then
            sed -i "/^User=/a AmbientCapabilities=$NET_CAPS" "$UNIT.new"
        fi
        if cmp -s "$UNIT" "$UNIT.new"; then rm -f "$UNIT.new"; return; fi
        cp -p "$UNIT" "$UNIT.bak"; cat "$UNIT.new" > "$UNIT"; rm -f "$UNIT.new"
    else
        old_port="$(sed -nE 's/^ExecStart=.*--port[ =]([0-9]+).*/\1/p' "$UNIT" | head -1)"
        PORT="${PORT:-$old_port}"
        cp -p "$UNIT" "$UNIT.bak"; write_unit
    fi
    echo "[+] Service definition updated (previous one: $UNIT.bak)"
}

port_answers() { python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1); s.close()' "$1" 2>/dev/null; }

setup_password() {
    local users
    users="$(as_service_user .venv/bin/python -m backend.manage list-users)" || die "cannot read the database in $APP_DIR/data."
    grep -qE '^admin .*must change password' <<<"$users" || return 0
    if [ -t 0 ]; then
        echo ""
        echo "[*] Choose the password of the \"admin\" user (at least 12 characters):"
        for _ in 1 2 3; do
            if as_service_user .venv/bin/python -m backend.manage set-password admin; then return 0; fi
        done
    fi
    PASSWORD_TODO=1
}

install_service() {
    [ "$(id -u)" -eq 0 ] || die "--service needs root: sudo ./install.sh --service"
    [ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] || die "--service needs Linux with systemd."
    command -v runuser >/dev/null 2>&1 || die "runuser not found (package util-linux)."
    umask 022
    MOVED_FROM=""; PASSWORD_TODO=0; BACKUP=""; KEEP_UNIT=0; SVC_USER=urielscan

    install_system_packages
    check_python
    move_to_opt
    APP_DIR="$(pwd -P)"
    [[ "$APP_DIR" =~ ^[A-Za-z0-9/._-]+$ ]] || die "the folder path contains spaces or symbols: use for example $OPT_DIR"

    if [ -f "$UNIT" ]; then
        local unit_user; unit_user="$(sed -nE 's/^User=(.+)$/\1/p' "$UNIT" | tail -1)"
        if [ -n "$unit_user" ] && [ "$unit_user" != root ] && id "$unit_user" >/dev/null 2>&1; then
            SVC_USER="$unit_user"
            if grep -qE '^ExecStart="?[^ ]+ +"?[^ ]*run\.py' "$UNIT"; then KEEP_UNIT=1; fi
        fi
        echo "[*] Stopping the running service..."
        systemctl stop urielscan 2>/dev/null || true
    fi
    if ! id "$SVC_USER" >/dev/null 2>&1; then
        echo "[*] Creating the system user \"$SVC_USER\"..."
        useradd --system --user-group --home-dir /var/lib/urielscan --create-home --shell /usr/sbin/nologin "$SVC_USER"
    fi
    SVC_HOME="$(getent passwd "$SVC_USER" | cut -d: -f6)"

    mkdir -p data reports bin
    if [ -f data/urielscan.db ]; then
        BACKUP="/var/backups/urielscan/data-$(date +%Y%m%d-%H%M%S).tar.gz"
        mkdir -p /var/backups/urielscan; chmod 700 /var/backups/urielscan
        (umask 077; tar -czf "$BACKUP" --exclude=data/tor_data --exclude=data/wordlists data)
        echo "[+] Data backed up to $BACKUP"
    fi

    # A .venv the service user could write to must not be run by root: rebuild it
    if [ -d .venv ] && [ "$(stat -c %u .venv)" -ne 0 ]; then rm -rf .venv; fi
    # The service can write only its data, reports and engines, not its own code
    find . -mindepth 1 -maxdepth 1 ! -name data ! -name reports ! -name bin -exec chown -R root:root {} + -exec chmod -R u+rwX,go+rX,go-w {} +
    chown root:root .; chmod 755 .
    chown -R "$SVC_USER:" data reports bin
    make_venv
    build_frontend
    chmod -R go+rX .venv

    setup_password

    echo "[*] Installing the scanning engines (about 3 GB, some minutes)..."
    ENGINES_OK=1
    as_service_user .venv/bin/python -m backend.scanners.engine_bootstrap || ENGINES_OK=0

    setup_unit
    PORT="$(sed -nE 's/^ExecStart=.*--port[ =]([0-9]+).*/\1/p' "$UNIT" | head -1)"; PORT="${PORT:-8000}"
    if port_answers "$PORT"; then
        die "port $PORT is already used by another program. Close it, or choose another port: sudo ./install.sh --service --port 8080"
    fi
    systemctl daemon-reload
    systemctl enable --quiet urielscan
    systemctl restart urielscan
    for _ in $(seq 60); do port_answers "$PORT" && break; sleep 1; done
    if ! port_answers "$PORT"; then
        journalctl -u urielscan -n 20 --no-pager || true
        die "the service did not start. Full log: sudo journalctl -u urielscan"
    fi

    echo ""; line
    echo "  URIELSCAN IS RUNNING and will start by itself at boot."
    echo ""
    echo "  Address : http://127.0.0.1:$PORT  (this machine only)"
    echo "            From your PC: ssh -L $PORT:127.0.0.1:$PORT user@this-server, then open the address above."
    echo "            To publish it: docs/CLOUDFLARE_TUNNEL_GUIDE.md"
    echo "  Folder  : $APP_DIR"
    echo "  Log     : sudo journalctl -u urielscan -f"
    echo "  Update  : cd $APP_DIR && sudo git pull && sudo ./install.sh --service"
    if [ -n "$BACKUP" ]; then echo "  Backup  : $BACKUP"; fi
    if [ -n "$MOVED_FROM" ]; then echo ""; echo "  UrielScan now lives in $APP_DIR: $MOVED_FROM is no longer needed."; fi
    if [ "$ENGINES_OK" = 0 ]; then echo ""; echo "  [!] Some engines were not installed: see the summary above, or retry in Settings -> Engines."; fi
    if [ "$PASSWORD_TODO" = 1 ]; then
        echo ""; echo "  [!] Set the admin password before you sign in:"
        echo "      cd $APP_DIR && sudo -u $SVC_USER .venv/bin/python -m backend.manage set-password admin"
    fi
    line
}

# ------------------------------------------------------------------ main

line
echo "  UrielScan - Setup & Engine Provisioning (Linux / macOS)"
line

if [ "$SERVICE" = 1 ]; then
    install_service
    exit 0
fi

install_system_packages
check_python
make_venv
build_frontend
echo "[*] Checking and provisioning scanning engines (Nmap, Nuclei, OWASP ZAP + JRE 17, Tor, recon tools, Prowler)..."
BOOT_RC=0
.venv/bin/python -m backend.scanners.engine_bootstrap || BOOT_RC=$?
chmod +x start.sh install.sh

echo ""; line
if [ "$BOOT_RC" -eq 0 ]; then
    echo "  SETUP COMPLETE: every package and engine is ready."
else
    echo "  SETUP COMPLETE, BUT SOME ENGINES WERE NOT INSTALLED."
    echo "  See the summary above. UrielScan works with the engines it has; retry in Settings -> Engines."
fi
echo "  Start UrielScan with: ./start.sh"
line
