#!/usr/bin/env bash
# Lector SOLO LECTURA de /var/log/auth.log o muestras autorizadas.
# Bash filtra/extrae; Python stdlib escapa JSON correctamente.
set -euo pipefail
simulated=false
if [[ "${1:-}" == '--demo' ]]; then simulated=true; shift; fi
if (( $# != 1 )); then
  printf 'Uso: bash collectors/linux_auth.sh [--demo] RUTA_AUTH_LOG > datos_linux.jsonl\n' >&2
  exit 2
fi
log="$1"
if [[ ! -r "$log" ]]; then
  printf 'ERROR: no hay acceso al registro: %s\n' "$log" >&2
  exit 1
fi
hostname_lab=$(hostname)
year=$(date +%Y)
# awk reduce el trabajo y omite líneas no aplicables; límite de lectura por ejecución.
while IFS= read -r line; do
  [[ $line =~ ^([A-Z][a-z]{2})[[:space:]]+([0-9]{1,2})[[:space:]]+([0-9]{2}:[0-9]{2}:[0-9]{2}) ]] || continue
  month=${BASH_REMATCH[1]}; day=${BASH_REMATCH[2]}; clock=${BASH_REMATCH[3]}
  if [[ $line == *'Failed password'* ]]; then
    kind='auth_failure'
  elif [[ $line == *'Accepted password'* || $line == *'Accepted publickey'* ]]; then
    kind='auth_success'
  else
    continue
  fi
  [[ $line =~ from[[:space:]]+([0-9a-fA-F:.]+) ]] || continue
  ip=${BASH_REMATCH[1]}
  # Syslog tradicional no registra año/zona: se asumen año actual y zona de este host.
  if ! stamp=$(date -u -d "$month $day $year $clock" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null); then
    continue
  fi
  python3 - "$stamp" "$kind" "$hostname_lab" "$ip" "$simulated" <<'PYCODE'
import json,sys
stamp,kind,host,ip,simulated = sys.argv[1:]
print(json.dumps({'timestamp':stamp,'kind':kind,'source':'linux','host':host,
                  'src_ip':ip,'simulated':simulated == 'true', 'details':{'time_assumption':'año actual y zona local del colector'}}))
PYCODE
done < <(grep -E 'sshd.*(Failed password|Accepted password|Accepted publickey)' "$log" | head -n 5000 || true)
