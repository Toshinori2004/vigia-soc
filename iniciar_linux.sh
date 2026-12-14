#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f data/vigia.db ]]; then python3 -m vigia_soc demo; fi
exec python3 -m vigia_soc serve
