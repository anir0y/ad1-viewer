#!/usr/bin/env bash
# Launch the AD1 web viewer. Usage: ./run.sh <image.ad1> [port]
set -euo pipefail
cd "$(dirname "$0")"
IMG="${1:?usage: ./run.sh <image.ad1> [port]}"
PORT="${2:-8000}"
exec python3 -m server.app "$IMG" --port "$PORT"
