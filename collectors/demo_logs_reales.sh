#!/usr/bin/env bash
# VIGÍA-SOC — Demo con logs REALES de este equipo Linux/Kali.
# Solo lectura: lee el registro de autenticación, lo ingiere en una base
# SEPARADA (data/real.db, no toca la demo sintética) y abre el panel.
#
# Uso:
#   bash collectors/demo_logs_reales.sh                      # usa /var/log/auth.log
#   bash collectors/demo_logs_reales.sh /ruta/a/auth.log     # usa otro registro
#
# Si /var/log/auth.log necesita permisos, ejecútalo con sudo:
#   sudo bash collectors/demo_logs_reales.sh
set -euo pipefail
cd "$(dirname "$0")/.."

LOG="${1:-/var/log/auth.log}"
DB="data/real.db"
OUT="data/datos_linux_reales.jsonl"

if [[ ! -r "$LOG" ]]; then
  echo "ERROR: no puedo leer $LOG."
  echo "Prueba con sudo:  sudo bash collectors/demo_logs_reales.sh \"$LOG\""
  exit 1
fi

echo "[1/4] Leyendo $LOG (solo lectura)..."
bash collectors/linux_auth.sh "$LOG" > "$OUT"
echo "      Eventos extraidos: $(wc -l < "$OUT")"

echo "[2/4] Preparando base separada $DB (no toca la demo)..."
rm -f "$DB" "$DB"-wal "$DB"-shm

echo "[3/4] Ingiriendo y correlacionando..."
python3 -m vigia_soc --db "$DB" ingest "$OUT"
python3 -m vigia_soc --db "$DB" summary

echo "[4/4] Abriendo panel con DATOS REALES en http://127.0.0.1:8765"
echo "      (el panel mostrara 'TELEMETRIA NO SIMULADA'. Ctrl+C para salir.)"
python3 -m vigia_soc --db "$DB" serve
