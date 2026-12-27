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
  container=$(docker create --memory 1g --cpus 2 --pids-limit 200 "$image" sleep 1200)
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
    (cd "$lab" && "$binary" ssh --authorized "root@$name.keys" --log "$name=$(basename "$log")" --json) > "$report" || fail "exit code"
    while read -r key bits fingerprint; do
      found=$(jq -r --arg key "$key" --arg bits "$bits" '.keys[] | select(.path == $key) | "\(.fingerprint) \(.bits // $bits)"' "$report")
      [ "$found" = "$fingerprint $bits" ] || fail "$key is $fingerprint $bits, not $found"
      [ "$key" != second-factor ] && [ "$key" != quiet ] || continue
      logins=$(jq --arg key "$key" '[.keys[] | select(.path == $key).accounts[] | select(.listed) | .last_used.logins // 0] | add // -1' "$report")
      expected=0
      ! grep -qx "$key" "$lab/logins" || expected=1
      [ "$logins" = "$expected" ] || fail "$key has $expected logins in $(basename "$log"), not $logins"
    done < "$lab/truth"
    jq -e '[.keys[] | select(.path == "used-ed25519").accounts[].other_logins.count // 0] | add > 0
      or ([.keys[] | select(.path == "second-factor").accounts[].last_used.logins // 0] | add > 0)' \
      "$report" > /dev/null || fail "the second factor hid a login"
    others=1
    [ ! -e "$lab/pam" ] || others=2
    counted=$(jq '[.logs[].other_logins] | add' "$report")
    [ "$counted" = "$others" ] || fail "$others logins name no key, not $counted"
    jq -e --arg key "$(ssh-keygen -l -f "$lab/authority.pub" | cut -d ' ' -f 2)" \
      '[.elsewhere[] | select(.fingerprint == $key).accounts[].last_used.logins // 0] | add > 0' \
      "$report" > /dev/null || fail "the authority looks unused"
    [ "$(jq '.keys | length' "$report")" = "$(wc -l < "$lab/truth" | tr -d ' ')" ] || fail "the number of keys"
  done
  [ ! -e "$lab/silent" ] || fail "the login on the quiet server did not work"
  [ ! -e "$lab/second" ] || fail "the login with a second factor did not work"
  report=$lab/cases.json
  (cd "$lab" && "$binary" cases --authorized "root@$name=cases.keys" --json) > "$report" 2> /dev/null || true
  while read -r key opened; do
    if jq -e --arg key "$key" 'any(.keys[] | select(.path == $key).accounts[]; .unclear != null)' "$report" > /dev/null; then
      echo "  $key opens the account: $opened, and sshtidy leaves it to the server"
      continue
    fi
    found=$(jq -r --arg key "$key" 'if [.keys[] | select(.path == $key).accounts[] | select(.refused == null)]
      | length > 0 then "yes" else "no" end' "$report")
    [ "$found" = "$opened" ] || fail "$key opens the account: $opened, not $found"
  done < "$lab/opened"
  echo "  $(grep -c yes "$lab/opened") of $(wc -l < "$lab/opened" | tr -d ' ') cases open the account"
done
exit "$failed"
