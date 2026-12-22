#!/usr/bin/env bash
# =============================================================================
# Turn a server into gateway node B or C. Run once, as root, from a checkout
# of this repository on the node (the same /opt/cloudbalancer layout as A):
#
#   sudo ./deploy/provision-ubuntu.sh            # Docker, firewall, users
#   sudo ./deploy/node/provision-node.sh --private-ip 10.10.0.12 \
#        --primary 10.10.0.11 --peers 10.10.0.11,10.10.0.13

# --primary is node A's private address: the panel's API and ACME challenges
# this node cannot answer go there.
#
# It creates the agent's TLS certificate, writes deploy/node/.env, opens the
# agent port to the other nodes only, and prints the fingerprint to paste into
# the panel. Idempotent: an existing certificate and secret are kept.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$HERE/../.." && pwd)"
AGENT_PORT="${AGENT_PORT:-8443}"
PRIVATE_IP=""
PRIMARY=""
PEERS=""

usage() {
    echo "usage: $0 --private-ip ADDRESS --primary ADDRESS --peers ADDRESS[,ADDRESS...]" >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --private-ip) PRIVATE_IP="${2:-}"; shift 2 ;;
        --primary) PRIMARY="${2:-}"; shift 2 ;;
        --peers) PEERS="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "Run this as root." >&2; exit 1; }
[[ -n "$PRIVATE_IP" && -n "$PRIMARY" && -n "$PEERS" ]] || usage
command -v docker >/dev/null || { echo "Docker is missing; run deploy/provision-ubuntu.sh first." >&2; exit 1; }

log() { printf '\n\033[36m==>\033[0m %s\n' "$*"; }

# The agent receives private keys. It must listen on an address that is both
# private and actually on this machine, or it is either exposed or unreachable.
python3 - "$PRIVATE_IP" "$PRIMARY" <<'PY'
import ipaddress, sys
if not ipaddress.ip_address(sys.argv[1]).is_private:
    sys.exit(f"{sys.argv[1]} is not a private address; the agent must not listen publicly")
if not ipaddress.ip_address(sys.argv[2]).is_private:
    sys.exit(f"--primary {sys.argv[2]} is not a private address; use node A's private NIC")
if sys.argv[1] == sys.argv[2]:
    sys.exit("--primary is this node's own address; it must be node A's")
PY
if ! ip -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -qx "$PRIVATE_IP"; then
    echo "$PRIVATE_IP is not configured on any interface of this machine." >&2
    exit 1
fi

log "Agent TLS certificate"
TLS_DIR="$HERE/tls"
mkdir -p "$TLS_DIR"
if [[ ! -s "$TLS_DIR/agent.crt" ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 3650 -subj "/CN=cloudbalancer-agent-$(hostname -s)" \
        -keyout "$TLS_DIR/agent.key" -out "$TLS_DIR/agent.crt" 2>/dev/null
    echo "Created $TLS_DIR/agent.crt (valid 10 years; the panel pins it, no CA is involved)."
else
    echo "Keeping the existing certificate. Delete $TLS_DIR to make a new one."
fi
chown -R 10001:10001 "$TLS_DIR"
chmod 600 "$TLS_DIR/agent.key"
chmod 644 "$TLS_DIR/agent.crt"

log "Config directory"
# The agent (uid 10001) writes the generated files here, as Django does on A.
chown 10001:10001 "$REPO_DIR/gateway/nginx/conf.d"

log "Environment"
ENV_FILE="$HERE/.env"
if [[ ! -f "$ENV_FILE" ]]; then
    sed -e "s/^NODE_PRIVATE_IP=.*/NODE_PRIVATE_IP=$PRIVATE_IP/" \
        -e "s/^NODE_PRIMARY_ADDRESS=.*/NODE_PRIMARY_ADDRESS=$PRIMARY/" \
        -e "s/^AGENT_PORT=.*/AGENT_PORT=$AGENT_PORT/" \
        "$HERE/.env.example" > "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    echo "Wrote $ENV_FILE"
else
    sed -i -e "s/^NODE_PRIVATE_IP=.*/NODE_PRIVATE_IP=$PRIVATE_IP/" "$ENV_FILE"
    if grep -q '^NODE_PRIMARY_ADDRESS=' "$ENV_FILE"; then
        sed -i -e "s/^NODE_PRIMARY_ADDRESS=.*/NODE_PRIMARY_ADDRESS=$PRIMARY/" "$ENV_FILE"
    else
        echo "NODE_PRIMARY_ADDRESS=$PRIMARY" >> "$ENV_FILE"
    fi
    echo "Updated NODE_PRIVATE_IP and NODE_PRIMARY_ADDRESS in the existing $ENV_FILE"
fi

log "Firewall"
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    IFS=',' read -r -a peer_list <<< "$PEERS"
    for peer in "${peer_list[@]}"; do
        ufw allow proto tcp from "$peer" to "$PRIVATE_IP" port "$AGENT_PORT" \
            comment "cloudbalancer agent" >/dev/null
        ufw allow proto tcp from "$peer" to "$PRIVATE_IP" port 8080 \
            comment "cloudbalancer health/metrics" >/dev/null
        echo "Allowed $peer -> $PRIVATE_IP:$AGENT_PORT and :8080"
    done
else
    echo "ufw is not active. Allow TCP $AGENT_PORT and 8080 on $PRIVATE_IP from $PEERS only."
fi

FINGERPRINT="$(openssl x509 -in "$TLS_DIR/agent.crt" -noout -fingerprint -sha256 \
    | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"

cat <<DONE

$(printf '\033[32m')Node prepared.$(printf '\033[0m') Register it in the panel (Nodes -> Register) with:

    Name:         $(hostname -s)
    Address:      $PRIVATE_IP
    Port:         $AGENT_PORT
    Fingerprint:  $FINGERPRINT

On node A, if not done yet: set NODE_PRIMARY_ADDRESS=$PRIMARY and
PEER_BIND=$PRIMARY in A's .env, allow TCP 8082 on $PRIMARY from this node,
and restart nginx and django there (DEPLOY.md, "Adding a gateway node").

The panel shows a secret once. Put it in $ENV_FILE as AGENT_SECRET=..., then:

    cd $HERE && docker compose --env-file .env up -d --build

and press "Check" on the node in the panel. The next deploy reaches it.
DONE
