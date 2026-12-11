#!/bin/bash
set -euo pipefail

# Single post-switch_root RO USB mount under /run/appliance.lock:
# Hydrates Tier 2 (/v2/cache.tar.gz), user binaries (/v2/bin/* -> /usr/local/bin/),
# and Tier 3 VM disk images (/v2/images/* -> /run/vm/*) with SHA-256 verification and sparse copy.
exec env PYTHONPATH=/usr/local/lib/appliance-web python3 -c "import persistence_mgr, pm_boot; pm_boot.hydrate_boot_tier2_tier3()"
