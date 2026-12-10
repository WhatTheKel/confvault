#!/usr/bin/env bash
# Back up many simulated devices and report how long it took.
#
#   cargo build --release -p confvault-cli
#   cargo build --release -p confvault-transport --example ssh_sim
#   DATABASE_URL=postgres://.../bench_empty examples/benchmark.sh
#
# DATABASE_URL must name an EMPTY database: the script fills it. Settings
# (environment): DEVICES (50000), CONCURRENCY (500), CHANGE_PERCENT (5),
# DELAY_MS (0, simulated device latency per command), PSQL (the command
# that runs SQL from stdin, default: psql "$DATABASE_URL").
#
# Needs Linux: the simulated devices are 127.0.x.y addresses.
set -euo pipefail

DEVICES=${DEVICES:-50000}
CONCURRENCY=${CONCURRENCY:-500}
CHANGE_PERCENT=${CHANGE_PERCENT:-5}
DELAY_MS=${DELAY_MS:-0}
PORT=${PORT:-2222}
BIN=${BIN:-target/release}
: "${DATABASE_URL:?set DATABASE_URL to an empty database}"
PSQL=${PSQL:-psql "$DATABASE_URL"}
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

sql() { echo "$1" | $PSQL -qAt; }
now() { python3 -c 'import time; print(time.time())'; }
since() { python3 -c "import sys; print(f'{float(sys.argv[2]) - float(sys.argv[1]):.1f}')" "$1" "$(now)"; }
cpu_s() { awk '{printf "%.1f", ($14 + $15) / 100}' "/proc/$1/stat"; }
rss_mb() { awk '/VmHWM/ {printf "%.0f", $2 / 1024}' "/proc/$1/status"; }

# Wait until no device is due any more and none is being backed up.
wait_pass() {
  while true; do
    left=$(sql "SELECT count(*) FROM devices WHERE enabled AND retired_at IS NULL
                AND (next_run_at <= now() OR lease_until > now())")
    [ "$left" -eq 0 ] && break
    sleep 2
  done
}

export CONFVAULT_MASTER_KEY=${CONFVAULT_MASTER_KEY:-$("$BIN/confvault" keygen | tail -1)}

"$BIN/examples/ssh_sim" --listen "0.0.0.0:$PORT" --delay-ms "$DELAY_MS" \
  --change-percent "$CHANGE_PERCENT" > "$WORK/sim.log" &
SIM=$!

"$BIN/confvault" migrate > /dev/null
CONFVAULT_CRED_PASSWORD=sim "$BIN/confvault" credential set default --username bench > /dev/null
python3 - "$DEVICES" "$PORT" > "$WORK/devices.csv" <<'EOF'
import sys
n, port = int(sys.argv[1]), sys.argv[2]
print("hostname,host,port,driver,group")
for i in range(1, n + 1):
    print(f"sim-{i},127.{i >> 16}.{(i >> 8) & 255}.{i & 255},{port},cisco_ios,g{i % 25}")
EOF
t=$(now)
"$BIN/confvault" device import "$WORK/devices.csv" > /dev/null
echo "imported $DEVICES devices in $(since "$t") s"

t=$(now)
RUST_LOG=warn "$BIN/confvault" worker --concurrency "$CONCURRENCY" --poll 1 > "$WORK/worker.log" 2>&1 &
WORKER=$!
wait_pass
first=$(since "$t")
read -r ok failed < <(sql "SELECT count(*) FILTER (WHERE last_status = 'ok'),
                                  count(*) FILTER (WHERE last_status = 'failed') FROM devices" | tr '|' ' ')
echo "first backup of every device: $first s ($ok ok, $failed failed)"

versions_before=$(sql "SELECT count(*) FROM config_versions")
t=$(now)
sql "UPDATE devices SET next_run_at = now()" > /dev/null
sleep 2
wait_pass
second=$(since "$t")
changed=$(( $(sql "SELECT count(*) FROM config_versions") - versions_before ))
echo "second pass: $second s ($changed configurations changed)"

echo "worker: $(cpu_s $WORKER) s CPU, peak memory $(rss_mb $WORKER) MB"
echo "simulator: $(cpu_s $SIM) s CPU"
echo "database: $(sql "SELECT pg_size_pretty(pg_database_size(current_database()))")"
echo "failures: $(sql "SELECT e || ' (' || n || ')' FROM (SELECT left(last_error, 100) AS e, count(*) AS n
                       FROM devices WHERE last_status = 'failed' GROUP BY 1 ORDER BY 2 DESC LIMIT 3) f")"
