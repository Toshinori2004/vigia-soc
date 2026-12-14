#!/usr/bin/env bash
# Lanzador sencillo de VIGÍA-SOC para Linux (incluye Kali).
set -euo pipefail
cd "$(dirname "$0")"

PY=python3
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "No se encontró Python 3. Instálalo con: sudo apt install python3"
  exit 1
fi

echo "==============================================="
echo "            V I G I A - S O C"
echo "      Centro de Operaciones de Seguridad"
echo "==============================================="
echo
echo "   [1]  Vigilancia en vivo   (vigila tu red y tu equipo y te avisa)"
echo "   [2]  Analizar ahora       (una foto de tu equipo y tu red)"
echo "   [3]  Ver demostracion     (datos de laboratorio)"
echo "   [4]  Marcar todo como normal (deja de avisar de lo actual)"
echo
read -r -p "Elige una opcion (1-4) y presiona Enter: " op

case "$op" in
  1) echo "Vigilancia en vivo. Se abrira el panel; deten con Ctrl+C."
     exec "$PY" -m vigia_soc --db data/real.db vigilar --panel --intervalo 60 ;;
  2) "$PY" -m vigia_soc --db data/real.db escanear
     echo "Abriendo panel en http://127.0.0.1:8765 (cierra con Ctrl+C)"
     ( command -v xdg-open >/dev/null 2>&1 && xdg-open http://127.0.0.1:8765 >/dev/null 2>&1 & ) || true
     exec "$PY" -m vigia_soc --db data/real.db serve ;;
  3) "$PY" -m vigia_soc demo
     ( command -v xdg-open >/dev/null 2>&1 && xdg-open http://127.0.0.1:8765 >/dev/null 2>&1 & ) || true
     exec "$PY" -m vigia_soc serve ;;
  4) exec "$PY" -m vigia_soc aprender ;;
  *) echo "Opcion no valida."; exit 1 ;;
esac
