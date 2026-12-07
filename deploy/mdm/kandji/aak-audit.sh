#!/bin/bash
#
# AgentAuditKit: Kandji custom script, audit (docs/fleet.md).
#
# Runs the AgentAuditKit binary for each local user account (UID 501 and up, with
# a home directory), as that user, never as root:
#
#   aak discover --format json                            -> users/NAME/inventory.json
#   aak scan --machine --format json --fail-on critical   -> users/NAME/scan.json
#
# in OUT_DIR, which only root can read, then merges them with
# `aak inventory merge` into OUT_DIR/host.json and prints one line, which Kandji
# records with the run:
#
#   AgentAuditKit: N servers, M critical
#
# It exits 1 (an audit failure in Kandji) when a scan found a CRITICAL finding or
# did not finish, and on any error, so a failed run never reads as a clean one;
# otherwise 0. The files stay on the Mac, and no agent config is changed. Run it
# daily rather than at every check-in: each run scans every account.
#
# It downloads and installs nothing. Install the macOS binary of a release you
# have verified (docs/verify.md, "The standalone binaries") with your own
# package, so that AAK_BIN below is its `aak`, owned by root and writable by no
# other account, and set AAK_SHA256 to that file's SHA-256 (docs/fleet.md says
# how). The script refuses a binary that is missing, is a link, has another
# SHA-256, or sits where another account could change it.

# ---- settings: set these three before you upload the script ---------------------
AAK_BIN="/Library/Application Support/agent-audit-kit/bin/aak"
AAK_SHA256=""
OUT_DIR="/Library/Application Support/agent-audit-kit/inventory"

# ---- shared with deploy/mdm/jamf/aak-extension-attribute.sh: tests/test_fleet_scripts.py keeps them identical
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
ME="$(id -u)"

# True when $1 and every directory above it belong to root or to this account and
# no other account can write to one, unless its sticky bit stops renames (/tmp).
trusted_dir() {
  dir="$(cd "$1" 2>/dev/null && pwd -P)" || return 1
  while :; do
    [ -n "$(find "$dir" -maxdepth 0 \( -uid 0 -o -uid "$ME" \) -print)" ] || return 1
    [ -z "$(find "$dir" -maxdepth 0 \( -perm -0002 -o -perm -0020 \) ! -perm -1000 -print)" ] || return 1
    [ "$dir" = / ] && return 0
    dir="$(dirname "$dir")"
  done
}

# True when nothing under $1 belongs to another account or can be written by group or others.
trusted_tree() {
  bad="$(find "$1" \( \( ! -uid 0 ! -uid "$ME" \) -o \( ! -type l \( -perm -0002 -o -perm -0020 \) \) \) -print)" ||
    return 1
  [ -z "$bad" ]
}

# Prints why the binary must not run, or nothing when it may.
binary_problem() {
  if [ -z "$AAK_SHA256" ]; then echo "AAK_SHA256 is not set"; return; fi
  if [ ! -f "$AAK_BIN" ] || [ -L "$AAK_BIN" ]; then echo "no AgentAuditKit binary at $AAK_BIN"; return; fi
  bin_dir="$(dirname "$AAK_BIN")"
  if ! trusted_dir "$bin_dir" || ! trusted_tree "$bin_dir"; then
    echo "another account can change $bin_dir"; return
  fi
  actual="$(shasum -a 256 "$AAK_BIN" | awk '{print $1}')"
  wanted="$(printf '%s' "$AAK_SHA256" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$wanted" ]; then echo "$AAK_BIN does not have the SHA-256 in AAK_SHA256"; fi
}

home_of() {
  dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p'
}

# The accounts to inventory, one per line: as root, each local account from UID 501
# with a home directory; run as anyone else, that account alone.
accounts() {
  if [ "$ME" -ne 0 ]; then id -un; return; fi
  dscl . -list /Users UniqueID | while read -r name uid; do
    case "$name" in '' | _* | *[!A-Za-z0-9._-]*) continue ;; esac
    case "$uid" in '' | *[!0-9]*) continue ;; esac
    if [ "$uid" -ge 501 ] && [ -d "$(home_of "$name")" ]; then printf '%s\n' "$name"; fi
  done
}

# Runs the binary with the arguments after $1, as account $1 when this script is root.
aak_as() {
  account="$1"
  shift
  if [ "$ME" -eq 0 ]; then
    (cd / && sudo -n -H -u "$account" -- "$AAK_BIN" "$@")
  else
    (cd / && "$AAK_BIN" "$@")
  fi
}

# Inventories and scans each account into OUT_DIR/users/NAME/, then merges them
# into OUT_DIR/host.json. Prints why it could not, or nothing.
collect() {
  if [ -z "$OUT_DIR" ] || [ "$OUT_DIR" = / ]; then echo "OUT_DIR is not set"; return; fi
  if [ ! -d "$OUT_DIR" ] && ! mkdir -m 700 "$OUT_DIR"; then echo "cannot create $OUT_DIR"; return; fi
  if ! trusted_dir "$OUT_DIR"; then echo "another account can change $OUT_DIR"; return; fi
  stage="$OUT_DIR/users.new"
  if ! rm -r -f "$stage" || ! mkdir -m 700 "$stage"; then echo "cannot create $stage"; return; fi
  found=0
  while IFS= read -r account; do
    [ -n "$account" ] || continue
    if ! mkdir -m 700 "$stage/$account"; then echo "cannot create $stage/$account"; return; fi
    if ! aak_as "$account" discover --format json >"$stage/$account/inventory.json"; then
      echo "aak discover failed for $account"; return
    fi
    aak_as "$account" scan --machine --format json --fail-on critical >"$stage/$account/scan.json"
    code=$?
    if [ "$code" -gt 1 ]; then echo "aak scan failed for $account (exit $code)"; return; fi
    found=$((found + 1))
  done < <(accounts)
  if [ "$found" -eq 0 ]; then echo "no user account to inventory"; return; fi
  if ! rm -r -f "$OUT_DIR/users" || ! mv "$stage" "$OUT_DIR/users"; then echo "cannot replace $OUT_DIR/users"; return; fi
  if ! "$AAK_BIN" inventory merge "$OUT_DIR/users"/*/ --format json >"$OUT_DIR/host.json"; then
    echo "aak inventory merge failed"
  fi
}

# A count from host.json's summary, or nothing when it cannot be read.
summary_count() {
  value="$(plutil -extract "summary.$1" raw -o - "$OUT_DIR/host.json" 2>/dev/null)"
  case "$value" in '' | *[!0-9]*) return 1 ;; esac
  printf '%s\n' "$value"
}
# ---- end of the shared part

fail() {
  echo "AgentAuditKit: error: $1"
  exit 1
}

problem="$(binary_problem)"
[ -z "$problem" ] || fail "$problem"
problem="$(collect)"
[ -z "$problem" ] || fail "$problem"
servers="$(summary_count servers)" || fail "cannot read $OUT_DIR/host.json"
critical="$(summary_count critical)" || fail "cannot read $OUT_DIR/host.json"
incomplete="$(summary_count incompleteScans)" || fail "cannot read $OUT_DIR/host.json"
if [ "$incomplete" -gt 0 ]; then
  echo "AgentAuditKit: $servers servers, $critical critical, scan incomplete"
  exit 1
fi
echo "AgentAuditKit: $servers servers, $critical critical"
if [ "$critical" -gt 0 ]; then exit 1; fi
exit 0
