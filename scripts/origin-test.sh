#!/usr/bin/env bash
# PQ readiness test for one origin server (the server behind Cloudflare) or one public hostname. Read-only.
#
# Usage:   ./origin-test.sh <origin-ip-or-host> <hostname-for-SNI> [port]
# Example: ./origin-test.sh 203.0.113.10 www.example.com 443
#          ./origin-test.sh www.example.com www.example.com      (edge chain and edge key exchange)
#
# Run it from a machine that can reach the origin directly. Origins often accept only Cloudflare IPs,
# so the customer may have to run it from inside their network.
# Needs OpenSSL 3.5 or later. If the local OpenSSL is older (or LibreSSL), the script uses the
# alpine/openssl container image through Docker or Podman and prints the version it used.
#
# Exit codes: 0 origin negotiates X25519MLKEM768, 1 it does not, 2 cannot test (no OpenSSL 3.5),
#             3 invalid (TLS-inspecting proxy in the path), 4 no TLS answer.
set -u
ORIGIN=${1:?origin ip or host}
SNI=${2:?hostname for SNI}
PORT=${3:-443}
T=10
CONTROL_HOST=${CONTROL_HOST:-www.cloudflare.com}
IMAGE=alpine/openssl:latest

case "$ORIGIN" in *:*) TARGET="[$ORIGIN]:$PORT" ;; *) TARGET="$ORIGIN:$PORT" ;; esac

local_ok() { openssl version 2>/dev/null | awk '$1=="OpenSSL"{split($2,v,"."); exit !((v[1]>3)||(v[1]==3&&v[2]>=5))} $1!="OpenSSL"{exit 1}'; }
ENGINE=""
if local_ok; then MODE=local
elif command -v docker >/dev/null 2>&1; then MODE=container; ENGINE=docker
elif command -v podman >/dev/null 2>&1; then MODE=container; ENGINE=podman
else MODE=none; fi

ossl() {
  if [ "$MODE" = local ]; then timeout "$T" openssl "$@"
  elif [ "$MODE" = container ]; then timeout $((T + 20)) "$ENGINE" run --rm -i "$IMAGE" "$@"
  else return 99; fi
}
line() { printf '%-34s %s\n' "$1" "$2"; }

echo "Origin PQ test  target=$TARGET  sni=$SNI  date=$(date -u +%FT%TZ)"
if [ "$MODE" = none ]; then
  echo "RESULT: CANNOT_TEST, OpenSSL 3.5+ or Docker/Podman is required. Alternative: bssl client -connect $TARGET -server-name $SNI -curves X25519MLKEM768"
  exit 2
fi
echo "OpenSSL used: $(ossl version </dev/null 2>/dev/null | head -1) ($MODE)"

# Print the chain of a host as "subject | issuer | key" lines, and the issuer of the top certificate.
chain() {
  local host=$1 sni=$2 pem
  pem=$(ossl s_client -connect "$host" -servername "$sni" -showcerts </dev/null 2>/dev/null | awk '/BEGIN CERT/{f=1} f{print} /END CERT/{f=0; print "#END"}')
  [ -z "$pem" ] && return 1
  local i=0 block=""
  while IFS= read -r l; do
    if [ "$l" = "#END" ]; then
      local s is k
      s=$(echo "$block" | ossl x509 -noout -subject -nameopt oneline 2>/dev/null | sed 's/^subject= *//' | cut -c1-90)
      is=$(echo "$block" | ossl x509 -noout -issuer -nameopt oneline 2>/dev/null | sed 's/^issuer= *//' | cut -c1-140)
      k=$(echo "$block" | ossl x509 -noout -text 2>/dev/null | grep -E "Public Key Algorithm|ASN1 OID|Public-Key:" | sed 's/^ *//' | tr '\n' ' ')
      echo "CERT[$i]|$s|$is|$k"; i=$((i + 1)); block=""
    else block="$block$l"$'\n'; fi
  done <<< "$pem"
}

# 1. Control handshake to a public site: is this network inspecting TLS?
INSPECT_RE="Zscaler|Netskope|Forcepoint|Fortinet|FortiGate|Palo Alto|Blue ?Coat|Symantec Web|Sophos|Check Point|Menlo|iboss|Cloudflare Corporate Zero Trust|Gateway CA - Cloudflare Managed"
PUBLIC_RE="Google Trust Services|Let's Encrypt|SSL\.com|DigiCert|Sectigo|GlobalSign|Entrust|Amazon|Microsoft"
CTRL=$(chain "$CONTROL_HOST:443" "$CONTROL_HOST" 2>/dev/null)
CTRL_ISSUER=$(echo "$CTRL" | head -1 | cut -d'|' -f3)
if [ -n "$CTRL_ISSUER" ] && ! echo "$CTRL_ISSUER" | grep -qE "$PUBLIC_RE"; then
  echo "RESULT: INVALID, the control handshake to $CONTROL_HOST shows issuer \"$CTRL_ISSUER\", so this network inspects TLS. Rerun from a network without TLS inspection."
  exit 3
fi

# 2. Origin chain: key type per certificate
CH=$(chain "$TARGET" "$SNI" 2>/dev/null)
if [ -z "$CH" ]; then
  echo "RESULT: NO_TLS_ANSWER, no TLS handshake on $TARGET (firewall allows only Cloudflare IPs, wrong port, or the host is down)."
  exit 4
fi
echo "$CH" | while IFS='|' read -r n s is k; do line "$n:" "$s | issuer: $is | $k"; done
LEAF_ISSUER=$(echo "$CH" | head -1 | cut -d'|' -f3)
if echo "$CH" | cut -d'|' -f3 | grep -qE "$INSPECT_RE" || { [ -n "$CTRL_ISSUER" ] && [ "$LEAF_ISSUER" = "$CTRL_ISSUER" ] && [ "$SNI" != "$CONTROL_HOST" ] && ! echo "$LEAF_ISSUER" | grep -qE "$PUBLIC_RE"; }; then
  echo "RESULT: INVALID, a TLS-inspecting proxy answered instead of the origin (issuer \"$LEAF_ISSUER\"). Rerun from a network without TLS inspection."
  exit 3
fi

# 3. TLS 1.3 with the hybrid PQ group only
OUT=$(ossl s_client -connect "$TARGET" -servername "$SNI" -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1)
if echo "$OUT" | grep -qiE "Negotiated TLS1.3 group: *X25519MLKEM768"; then line "PQ only (X25519MLKEM768):" "PASS"; PQ=1
else line "PQ only (X25519MLKEM768):" "FAIL $(echo "$OUT" | grep -iE 'alert|error' | head -1 | cut -c1-100)"; PQ=0; fi

# 4. What the origin picks when the client offers PQ and classical groups (like Cloudflare does)
OUT2=$(ossl s_client -connect "$TARGET" -servername "$SNI" -groups X25519MLKEM768:X25519:P-256:P-384 </dev/null 2>&1)
line "Preferred group (PQ+classical):" "$(echo "$OUT2" | grep -iE 'Negotiated TLS1.3 group|Server Temp Key' | head -1 | sed 's/^ *//')"
line "Protocol:" "$(echo "$OUT2" | grep -E '^New, ' | head -1)"

# 5. Classical groups only: do non-PQ clients still connect?
OUT3=$(ossl s_client -connect "$TARGET" -servername "$SNI" -groups X25519:P-256:P-384 </dev/null 2>&1)
if echo "$OUT3" | grep -qE "^New, TLS"; then line "Classical groups accepted:" "yes"; else line "Classical groups accepted:" "no"; fi

# 6. TLS 1.2 still offered? (information only)
OUT4=$(ossl s_client -connect "$TARGET" -servername "$SNI" -tls1_2 </dev/null 2>&1)
if echo "$OUT4" | grep -qE "^New, TLS"; then line "TLS 1.2 accepted:" "yes"; else line "TLS 1.2 accepted:" "no"; fi

if [ "$PQ" = 1 ]; then echo "RESULT: PASS, the origin negotiates X25519MLKEM768"; exit 0
else echo "RESULT: FAIL, the origin does not negotiate X25519MLKEM768"; exit 1; fi
