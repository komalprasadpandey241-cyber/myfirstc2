#!/usr/bin/env bash
set -euo pipefail

# Build a configured Sentinel agent binary.
# Usage:
#   ./scripts/build_agent.sh -s http://SERVER:8080 -k MASTER_KEY_HEX [-o out/agent] [--goos linux] [--goarch amd64]
#
# If -k is omitted, reads .master_key from the project root.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER="http://127.0.0.1:8080"
KEY=""
OUT="$ROOT/bin/agent"
GOOS_TARGET="$(go env GOOS)"
GOARCH_TARGET="$(go env GOARCH)"
SLEEP="5"
JITTER="20"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--server) SERVER="$2"; shift 2;;
    -k|--key) KEY="$2"; shift 2;;
    -o|--out) OUT="$2"; shift 2;;
    --goos) GOOS_TARGET="$2"; shift 2;;
    --goarch) GOARCH_TARGET="$2"; shift 2;;
    --sleep) SLEEP="$2"; shift 2;;
    --jitter) JITTER="$2"; shift 2;;
    -h|--help) sed -n '1,20p' "$0"; exit 0;;
    *) echo "Unknown arg: $1" >&2; exit 1;;
  esac
done

if [[ -z "$KEY" ]]; then
  if [[ -f "$ROOT/.master_key" ]]; then
    KEY="$(tr -d '\n' < "$ROOT/.master_key")"
  else
    echo "Master key not provided and $ROOT/.master_key not found. Start the server once or pass -k." >&2
    exit 1
  fi
fi

mkdir -p "$(dirname "$OUT")"
echo "[*] Building agent"
echo "    server : $SERVER"
echo "    os/arch: $GOOS_TARGET/$GOARCH_TARGET"
echo "    out    : $OUT"
cd "$ROOT/agent"
CGO_ENABLED=0 GOOS="$GOOS_TARGET" GOARCH="$GOARCH_TARGET" GOPROXY=off go build \
  -ldflags "-s -w -X main.defaultServer=$SERVER -X main.defaultMaster=$KEY -X main.defaultSleep=$SLEEP -X main.defaultJitter=$JITTER" \
  -o "$OUT" .
echo "[+] Built $OUT"
