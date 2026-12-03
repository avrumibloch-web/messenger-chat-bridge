#!/usr/bin/env bash
# Messenger Chat bridge - installer and updater.
#
#   curl -fsSL https://raw.githubusercontent.com/avrumibloch-web/messenger-chat-bridge/main/install.sh | bash
#
# Run it again any time to update. Linux with systemd (Raspberry Pi OS,
# Debian, Ubuntu). Installs to /opt/messenger-chat-bridge and runs as a
# service called messenger-chat-bridge. Nothing outside that folder is
# touched except the service file and the `messenger-chat-bridge` command.
#
# Settings (environment variables, all optional):
#   MCB_DIR=/opt/messenger-chat-bridge   where to install
#   MCB_PORT=8765                        local port the bridge listens on
#   MCB_SRC=/path/to/bridge              install from a local copy, not GitHub
#   MCB_NO_RECOVERY=1                    skip the recovery-key step for now
#   MCB_IMPORT_OLD=1 / 0                 take over an old "Chat App" bridge
#                                        without asking / never

set -euo pipefail

main() {
REPO="${MCB_REPO:-https://github.com/avrumibloch-web/messenger-chat-bridge.git}"
BRANCH="${MCB_BRANCH:-main}"
DIR="${MCB_DIR:-/opt/messenger-chat-bridge}"
PORT="${MCB_PORT:-8765}"
SRC="${MCB_SRC:-}"
SVC=messenger-chat-bridge
OLD_SVC=matrix-watch-bridge
OLD_DIR=/opt/matrix-watch-bridge

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die()  { printf '\n\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
has_tty() { ( exec </dev/tty ) 2>/dev/null; }
ask_yn() {  # ask_yn "question" default(y/n)
    local a d="$2"
    if ! has_tty; then [ "$d" = y ]; return; fi
    read -r -p "    $1 [$([ "$d" = y ] && echo Y/n || echo y/N)] " a </dev/tty || a=""
    a="${a:-$d}"; [[ "$a" =~ ^[Yy] ]]
}

[ "$(uname -s)" = Linux ] || die "This installer is for Linux (a Raspberry Pi or a server)."
command -v systemctl >/dev/null || die "systemd is needed."
if [ "$(id -u)" = 0 ]; then
    SUDO=""
    RUN_USER="${SUDO_USER:-}"
    if [ -z "$RUN_USER" ] || [ "$RUN_USER" = root ]; then
        RUN_USER=mcbridge
        id "$RUN_USER" >/dev/null 2>&1 || useradd --system --home-dir "$DIR" --shell /usr/sbin/nologin "$RUN_USER"
    fi
else
    command -v sudo >/dev/null || die "Run as root, or install sudo."
    SUDO=sudo
    RUN_USER="$(id -un)"
fi
as_user() { if [ "$(id -un)" = "$RUN_USER" ]; then "$@"; else $SUDO -u "$RUN_USER" "$@"; fi; }
apt_install() {
    command -v apt-get >/dev/null || return 1
    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq "$@" >/dev/null
}

say "Messenger Chat bridge -> $DIR (runs as $RUN_USER)"
$SUDO mkdir -p "$DIR"
$SUDO chown "$RUN_USER" "$DIR"

# ---- 1. the code ------------------------------------------------------------
if [ -d "$DIR/repo" ] && [ ! -d "$DIR/repo/.git" ] && [ -z "$SRC" ]; then
    $SUDO rm -rf "$DIR/repo"   # an earlier copy-based install; replaced by a git checkout
fi
if [ -n "$SRC" ]; then
    note "from local copy $SRC"
    $SUDO rm -rf "$DIR/repo"
    as_user mkdir -p "$DIR/repo"
    $SUDO cp -R "$SRC"/. "$DIR/repo/"
    $SUDO chown -R "$RUN_USER" "$DIR/repo"
elif [ -d "$DIR/repo/.git" ]; then
    note "updating from $REPO ($BRANCH)"
    as_user git -C "$DIR/repo" fetch -q --depth 1 origin "$BRANCH"
    as_user git -C "$DIR/repo" reset -q --hard FETCH_HEAD
else
    command -v git >/dev/null || apt_install git || die "git is needed."
    note "downloading from $REPO ($BRANCH)"
    as_user git clone -q --depth 1 --branch "$BRANCH" "$REPO" "$DIR/repo"
fi
APP="$DIR/repo"
[ -f "$APP/bridge.py" ] || die "bridge.py not found in $APP"

# ---- 2. Python --------------------------------------------------------------
# The encryption library (python-olm) ships ready-built for Python 3.8-3.12.
# Newer Pythons would have to compile it, so use an older one if there is one.
PY=""
for p in python3.12 python3.11 python3.10 python3.9 python3; do
    if command -v "$p" >/dev/null && "$p" -c 'import sys; sys.exit(0 if (3,8) <= sys.version_info[:2] <= (3,12) else 1)'; then
        PY="$(command -v "$p")"; break
    fi
done
if [ -z "$PY" ]; then
    note "no Python 3.8-3.12 here; fetching Python 3.12 with uv"
    if [ ! -x "$DIR/uv/uv" ]; then
        as_user mkdir -p "$DIR/uv"
        curl -fsSL https://astral.sh/uv/install.sh | as_user env UV_INSTALL_DIR="$DIR/uv" UV_NO_MODIFY_PATH=1 sh >/dev/null
    fi
    as_user env UV_PYTHON_INSTALL_DIR="$DIR/python" "$DIR/uv/uv" python install -q 3.12
    PY="$(as_user env UV_PYTHON_INSTALL_DIR="$DIR/python" "$DIR/uv/uv" python find 3.12)"
fi
note "using $($PY --version)"
if [ ! -x "$DIR/venv/bin/python" ]; then
    as_user "$PY" -m venv "$DIR/venv" 2>/dev/null || {
        apt_install python3-venv && as_user "$PY" -m venv "$DIR/venv"; } || die "Could not create a Python venv."
fi
say "Installing Python packages (first time takes a minute)"
as_user "$DIR/venv/bin/pip" install -q --upgrade pip >/dev/null
if ! as_user "$DIR/venv/bin/pip" install -q -r "$APP/requirements.txt"; then
    note "building the encryption library from source instead"
    apt_install build-essential cmake python3-dev libffi-dev || true
    as_user "$DIR/venv/bin/pip" install -q -r "$APP/requirements.txt" || die "Python packages failed to install."
fi
as_user "$DIR/venv/bin/python" -c "import nio, olm, aiohttp" || die "Python packages are broken."

[ -n "${MCB_PREPARE_ONLY:-}" ] && { say "Prepared (code + packages). Not configured or started."; exit 0; }

# ---- 3. an old bridge? ------------------------------------------------------
IMPORT_ARGS=()
if [ ! -f "$DIR/state/credentials.json" ] && [ -f "$OLD_DIR/credentials.json" ]; then
    say "Found the old Chat App bridge in $OLD_DIR"
    note "The new bridge can take over its device (no password needed)."
    note "The old Chat App watch app stops working once it is replaced."
    if [ "${MCB_IMPORT_OLD:-}" = 1 ] || { [ "${MCB_IMPORT_OLD:-}" != 0 ] && ask_yn "Replace it with the new bridge?" y; }; then
        IMPORT_ARGS=(--import-old "$OLD_DIR")
    fi
fi
if systemctl is-active -q "$OLD_SVC" 2>/dev/null && { [ ${#IMPORT_ARGS[@]} -gt 0 ] || [ -f "$DIR/state/credentials.json" ]; }; then
    note "stopping and disabling $OLD_SVC (its files stay in $OLD_DIR)"
    $SUDO systemctl disable --now -q "$OLD_SVC"
fi

# ---- 4. first-time setup ----------------------------------------------------
if [ ! -f "$DIR/state/credentials.json" ]; then
    say "Setting up (sign-in and recovery key)"
    SUGGEST=""
    if command -v tailscale >/dev/null; then
        DNS="$(tailscale status --json 2>/dev/null | "$DIR/venv/bin/python" -c 'import sys,json; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null || true)"
        [ -n "$DNS" ] && SUGGEST="https://$DNS"
    fi
    REC_ARGS=()
    [ -n "${MCB_NO_RECOVERY:-}" ] && REC_ARGS=(--no-recovery)
    SETUP=(env MCB_CLI=1 MCB_HOME="$DIR" "$DIR/venv/bin/python" "$APP/setup_bridge.py" --port "$PORT"
           ${IMPORT_ARGS[@]+"${IMPORT_ARGS[@]}"} ${REC_ARGS[@]+"${REC_ARGS[@]}"})
    [ -n "$SUGGEST" ] && SETUP+=(--suggest-public-url "$SUGGEST")
    if [ ${#IMPORT_ARGS[@]} -gt 0 ] && [ -n "$SUGGEST" ]; then SETUP+=(--public-url "$SUGGEST"); fi
    if has_tty; then as_user "${SETUP[@]}" </dev/tty; else as_user "${SETUP[@]}"; fi
fi

# ---- 5. the service ---------------------------------------------------------
say "Installing the $SVC service"
$SUDO tee "/etc/systemd/system/$SVC.service" >/dev/null <<EOF
[Unit]
Description=Messenger Chat bridge (encrypted Matrix chats for the watch)
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=$RUN_USER
Environment=MCB_HOME=$DIR
WorkingDirectory=$APP
ExecStart=$DIR/venv/bin/python $APP/bridge.py
Restart=always
RestartSec=5
MemoryMax=300M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$DIR/state

[Install]
WantedBy=multi-user.target
EOF
$SUDO install -m 755 "$APP/messenger-chat-bridge" /usr/local/bin/messenger-chat-bridge
$SUDO systemctl daemon-reload
$SUDO systemctl enable -q "$SVC"
$SUDO systemctl restart "$SVC"
for _ in $(seq 1 30); do
    curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
    sleep 1
done
curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 || {
    $SUDO journalctl -u "$SVC" -n 30 --no-pager; die "The bridge did not start (log above)."; }

PUB="$("$DIR/venv/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("public_url",""))' "$DIR/state/config.json" 2>/dev/null || true)"

# ---- 6. reachable from the watch? ---------------------------------------------
# Over wifi the watch is on the open internet, so the bridge needs a public
# https address. Tailscale Funnel gives one for free; switch it on if asked.
if command -v tailscale >/dev/null; then
    if ! $SUDO tailscale funnel status 2>/dev/null | grep -q "127.0.0.1:$PORT"; then
        say "Making the bridge reachable from your watch"
        note "Tailscale Funnel gives this machine a public https address for the bridge."
        if has_tty && ask_yn "Turn it on now?" y; then
            $SUDO tailscale funnel --bg "$PORT" || note "Tailscale said no - it may ask you to allow Funnel at the link above, then run this again."
        fi
    fi
fi
REACH=""
if [ -n "$PUB" ]; then
    if curl -fsS -m 15 "$PUB/health" >/dev/null 2>&1; then REACH=yes; else REACH=no; fi
fi

say "Done - the bridge is running"
if [ -n "$PUB" ]; then
    note ""
    note "On your watch, set the Bridge address to:"
    note ""
    note "    $PUB"
    note ""
    note "(Garmin Connect app > Messenger Chat > Settings > Bridge address,"
    note " or on the watch: Messenger Chat > Settings > Bridge, typed without https://)"
    if [ "$REACH" = yes ]; then
        note ""
        note "Checked: that address answers from the internet."
    elif [ "$REACH" = no ]; then
        note ""
        note "WARNING: $PUB does not answer yet, so the watch cannot reach it."
        command -v tailscale >/dev/null && note "With Tailscale:  sudo tailscale funnel --bg $PORT"
    fi
else
    note "The watch needs a public https address for this machine. Easiest: install"
    note "Tailscale (https://tailscale.com/download), then run this installer again."
fi
note ""
note "Anything else (status, recovery key, other account, update):  messenger-chat-bridge help"
}

main "$@"
