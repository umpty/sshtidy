#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
binary=${BINARY:-$here/../../target/release/sshtidy}
images=("$@")
if [ ${#images[@]} -eq 0 ]; then
  images=(debian:trixie-slim debian:bookworm-slim ubuntu:20.04 almalinux:8 alpine:latest)
fi
work=$(mktemp -d)
container=
trap '[ -z "$container" ] || docker rm -f "$container" > /dev/null; rm -rf "$work"' EXIT
failed=0

fail() {
  echo "  WRONG: $1"
  failed=1
}

for image in "${images[@]}"; do
  name=web1
  container=$(docker create --memory 2g --cpus 2 "$image" sleep 1200)
  docker cp -q "$here/server.sh" "$container:/server.sh"
  docker start "$container" > /dev/null
  timeout 900 docker exec "$container" sh /server.sh "$name"
  lab=$work/${image//[:\/]/-}
  docker cp -q "$container:/lab" "$lab"
  docker rm -f "$container" > /dev/null
  container=
  echo "$image, $(cat "$lab/version"), $(wc -l < "$lab/logins") logins"
  [ -s "$lab/logins" ] || fail "no login worked"
  for log in "$lab"/*.log; do
    report=$lab/report.json
    (cd "$lab" && "$binary" ssh --authorized "root@$name.keys" --log "$name=$(basename "$log")" --json) > "$report"
    while read -r key bits fingerprint; do
      found=$(jq -r --arg key "$key" --arg bits "$bits" '.keys[] | select(.path == $key) | "\(.fingerprint) \(.bits // $bits)"' "$report")
      [ "$found" = "$fingerprint $bits" ] || fail "$key is $fingerprint $bits, not $found"
      logins=$(jq --arg key "$key" '[.keys[] | select(.path == $key).accounts[] | select(.listed) | .last_used.logins // 0] | add // -1' "$report")
      expected=0
      ! grep -qx "$key" "$lab/logins" || expected=1
      [ "$logins" = "$expected" ] || fail "$key has $expected logins in $(basename "$log"), not $logins"
    done < "$lab/truth"
    [ "$(jq '.keys | length' "$report")" = "$(wc -l < "$lab/truth" | tr -d ' ')" ] || fail "the number of keys"
  done
done
exit "$failed"
