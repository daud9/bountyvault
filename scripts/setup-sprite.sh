#!/usr/bin/env bash
# Run INSIDE the Sprite, from the bountyvault directory.
set -euo pipefail
cd "$(dirname "$0")/.."
node --version
node test.js
# Discover the Box connector for this Sprite (Sprites 2). Expect match=connected.
if command -v sprite-env >/dev/null 2>&1; then
  sprite-env connectors find box || true
fi
# Register as a Sprite service so the Sprite URL serves the app and the
# Sprite sleeps when idle (wakes on HTTP). Port must match PORT below.
if command -v sprite-env >/dev/null 2>&1; then
  sprite-env services create bv --http-port 8080 --restart always --env PORT=8080 --env BOUNTYVAULT_DATA=/home/sprite/vault.json -- node "$(pwd)/server.js" || \
    echo "service create failed or exists; start manually: PORT=8080 node server.js"
else
  echo "sprite-env not found; start manually: PORT=8080 node server.js"
fi
echo "BountyVault setup done. Open the Sprite URL."
