#!/usr/bin/env bash
# Сквозная проверка интерфейса при запрещённой исходящей сети серверного процесса.
# Использование: scripts/e2e_offline.sh [порт] [каталог результатов]
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${1:-8599}"
OUT="${2:-$(mktemp -d)}"
mkdir -p "$OUT"
export WHATFIX_DATA_DIR="$OUT/state"
export NETGUARD_LOG="$OUT/netguard.log"
rm -f "$NETGUARD_LOG"
PYTHONPATH="$PWD/scripts/netguard" .venv/bin/whatfix ui --port "$PORT" > "$OUT/server.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true; pkill -f "streamlit run.*--server.port $PORT" 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$PORT/_stcore/health" >/dev/null && break; sleep 0.5; done
node tests/e2e/ui_smoke.cjs "http://127.0.0.1:$PORT" "$OUT"
node tests/e2e/ui_xss.cjs "http://127.0.0.1:$PORT" "$OUT"
echo "Попытки исходящей сети серверного процесса:"
if [ -s "$NETGUARD_LOG" ]; then cat "$NETGUARD_LOG"; exit 1; else echo "  нет (журнал netguard пуст)"; fi
echo "Результаты: $OUT"
