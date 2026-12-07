#!/usr/bin/env bash
# Installs the Cellmate CDP proxy native messaging host.
#
# Usage: ./install.sh [EXTENSION_ID] [BROWSER_CONFIG_DIR]
#
#   EXTENSION_ID      — the Cellmate extension ID from chrome://extensions
#   BROWSER_CONFIG_DIR — top-level user data directory of the browser running
#                        Cellmate (e.g. ~/.config/chromium). The manifest is
#                        written to <BROWSER_CONFIG_DIR>/NativeMessagingHosts/.
#
# Both arguments can also be supplied as environment variables:
#   EXTENSION_ID=...  BROWSER_CONFIG_DIR=...  ./install.sh
#
# Examples:
#   ./install.sh abc123def ~/.config/chromium
#   BROWSER_CONFIG_DIR=~/.config/google-chrome-beta ./install.sh abc123def
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROXY_PY="$SCRIPT_DIR/proxy.py"
MANIFEST_NAME="com.cellmate.cdp_proxy.json"

# ── Resolve extension ID ──────────────────────────────────────────────────────
EXTENSION_ID="${1:-${EXTENSION_ID:-}}"
if [ -z "$EXTENSION_ID" ]; then
  echo "Enter the Cellmate extension ID (find it at chrome://extensions):"
  read -r EXTENSION_ID
fi

# ── Resolve browser config directory ─────────────────────────────────────────
BROWSER_CONFIG_DIR="${2:-${BROWSER_CONFIG_DIR:-}}"

if [ -z "$BROWSER_CONFIG_DIR" ]; then
  # Pick a sensible default for the current OS.
  case "$(uname -s)" in
    Linux*)  BROWSER_CONFIG_DIR="$HOME/.config/google-chrome" ;;
    Darwin*) BROWSER_CONFIG_DIR="$HOME/Library/Application Support/Google/Chrome" ;;
    *)       echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac
  echo "No BROWSER_CONFIG_DIR specified — defaulting to: $BROWSER_CONFIG_DIR"
  echo "If you are running a different browser (e.g. Chromium), pass its config"
  echo "directory as the second argument, e.g.:"
  echo "  ./install.sh $EXTENSION_ID ~/.config/chromium"
  echo ""
fi

# Expand ~ if present (bash doesn't expand it inside variables automatically).
BROWSER_CONFIG_DIR="${BROWSER_CONFIG_DIR/#\~/$HOME}"

NM_HOST_DIR="$BROWSER_CONFIG_DIR/NativeMessagingHosts"

# ── Sanity checks ─────────────────────────────────────────────────────────────
if [ ! -f "$PROXY_PY" ]; then
  echo "proxy.py not found at $PROXY_PY" >&2
  exit 1
fi

if [ ! -d "$BROWSER_CONFIG_DIR" ]; then
  echo "Browser config directory not found: $BROWSER_CONFIG_DIR" >&2
  echo "Check that the browser has been launched at least once, or pass the" >&2
  echo "correct path as the second argument." >&2
  exit 1
fi

# ── Write manifest ────────────────────────────────────────────────────────────
chmod +x "$PROXY_PY"
mkdir -p "$NM_HOST_DIR"

cat > "$NM_HOST_DIR/$MANIFEST_NAME" <<EOF
{
  "name": "com.cellmate.cdp_proxy",
  "description": "Cellmate CDP proxy — bridges BUAs to Chrome's debugger",
  "path": "$PROXY_PY",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${EXTENSION_ID}/"
  ]
}
EOF

echo "Installed: $NM_HOST_DIR/$MANIFEST_NAME"
echo "  proxy path  : $PROXY_PY"
echo "  extension   : $EXTENSION_ID"
echo "  browser dir : $BROWSER_CONFIG_DIR"
echo ""
echo "Reload the Cellmate extension at chrome://extensions to pick up the change."
