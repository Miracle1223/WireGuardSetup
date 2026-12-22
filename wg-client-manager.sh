#!/usr/bin/env bash
# Compatibility entry point for existing automation and documentation.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/vpn-manager.sh" "$@"
