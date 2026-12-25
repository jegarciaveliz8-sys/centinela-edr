#!/usr/bin/env bash
set -euo pipefail
SERVER_IP="${1:?Uso: quarantine.sh <IP_SERVIDOR> [on|off]}"
ACTION="${2:-on}"

if [[ "$ACTION" == "off" ]]; then
  nft delete table inet centinela_quarantine 2>/dev/null || true
  exit 0
fi

nft -f - <<NFT
table inet centinela_quarantine {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip saddr ${SERVER_IP} tcp sport 8443 accept
  }
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state established,related accept
    ip daddr ${SERVER_IP} tcp dport 8443 accept
  }
}
NFT
