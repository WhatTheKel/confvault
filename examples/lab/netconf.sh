#!/usr/bin/env bash
# Back up a real NETCONF server (netopeer2, in Docker) with the `netconf`
# driver and check the result:
#
#   cargo build --release -p confvault-cli
#   examples/lab/netconf.sh
#
# Checks: the backup succeeds and holds the running configuration, a user
# password added to the server is hidden, and a second backup with nothing
# changed on the server reports no change.
#
# Settings (environment): BIN (target/release), PORT (52830),
# IMAGE (sysrepo/sysrepo-netopeer2:latest). Needs Docker.
set -euo pipefail

BIN=${BIN:-target/release}
PORT=${PORT:-52830}
IMAGE=${IMAGE:-sysrepo/sysrepo-netopeer2:latest}
NAME=confvault-lab-netconf-$$
WORK=$(mktemp -d)
fail() { echo "FAIL: $*" >&2; exit 1; }
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

docker run -d --name "$NAME" -p "127.0.0.1:$PORT:830" "$IMAGE" >/dev/null
# Docker opens the port at once: wait until the server's SSH banner comes.
ready=
for _ in $(seq 1 60); do
  if timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT && head -c 4 <&3" 2>/dev/null | grep -q SSH-; then
    ready=1
    break
  fi
  sleep 1
done
[ -n "$ready" ] || fail "the NETCONF server did not start"

# A user with a password (a throwaway lab value) that the backup must hide.
LAB_PASSWORD=lab-only-not-a-secret
cat > "$WORK/user.xml" <<EOF
<netconf-server xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-server">
  <listen><endpoint><name>default-ssh</name><ssh><ssh-server-parameters>
    <client-authentication><users><user>
      <name>backup-lab</name><password>\$0\$$LAB_PASSWORD</password>
    </user></users></client-authentication>
  </ssh-server-parameters></ssh></endpoint></listen>
</netconf-server>
EOF
docker cp "$WORK/user.xml" "$NAME:/tmp/user.xml"
docker exec "$NAME" sysrepocfg --edit=/tmp/user.xml -d running -m ietf-netconf-server

# netconf/netconf is the image's built-in login.
printf 'hostname,host,driver,transport,port,username,password\nnetopeer2,127.0.0.1,netconf,ssh,%s,netconf,netconf\n' \
  "$PORT" > "$WORK/inventory.csv"

# `run` exits non-zero when a device fails; the summary line says which.
backup() { "$BIN/confvault" run --inventory "$WORK/inventory.csv" --out "$WORK/out" --timeout 20 2>&1 || true; }

first=$(backup)
echo "$first" | tail -1
echo "$first" | grep -q '1 devices.* 1 changed, 0 unchanged, 0 failed' || fail "first backup: $first"
cfg="$WORK/out/netopeer2.cfg"
grep -q '<netconf-server xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-server">' "$cfg" \
  || fail "no running configuration in the backup"
grep -q '<name>backup-lab</name>' "$cfg" || fail "the lab user is missing"
grep -q "$LAB_PASSWORD" "$cfg" && fail "the password is in the backup"
grep -q '<password>&lt;removed&gt;</password>' "$cfg" || fail "the password was not marked as removed"

second=$(backup)
echo "$second" | tail -1
echo "$second" | grep -q '1 devices.* 0 changed, 1 unchanged, 0 failed' || fail "second backup: $second"

echo "OK: netconf driver against $IMAGE"
