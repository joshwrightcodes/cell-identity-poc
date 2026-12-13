# Shared helpers of scripts/approve.sh and scripts/approvers.sh. Source this file after scripts/lib.sh and scripts/approver-seed.sh.
# It holds public data only: build/approvers/keys.env, the directory cache and the work directory of one run. No helper reads or
# holds a seed. Every seed read goes through scripts/approver-seed.sh.

source "$ROOT/scripts/script-lib.sh"

key_dir="$BUILD_ROOT/approvers"
keys_env="$key_dir/keys.env"
directory_cache="$key_dir/directory.json"

roles_valid() {
  local r
  [[ -n "$1" ]] || return 1
  for r in ${1//,/ }; do [[ "$r" == platform || "$r" == app ]] || return 1; done
}

# var_of <id> <field> prints the keys.env name of a field of an approver.
var_of() { printf 'APPROVER_%s_%s' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')" "$2"; }

# env_value <id> <field> prints one value of keys.env, or nothing.
env_value() {
  [[ -f "$keys_env" ]] || return 0
  sed -n "s/^$(var_of "$1" "$2")=//p" "$keys_env" | head -n 1
}

# env_ids prints the IDs that keys.env holds, one on each line.
env_ids() {
  [[ -f "$keys_env" ]] || return 0
  sed -n 's/^APPROVER_\(.*\)_NAME=.*/\1/p' "$keys_env" | tr 'A-Z_' 'a-z-'
}

# cache_directory <envelope as JSON> writes the newest adopted directory envelope to build/approvers/directory.json, through a new file.
# The harness restores mgmtd from it (scripts/approvers.sh restore).
cache_directory() {
  mkdir -p "$key_dir" || return 1
  printf '%s\n' "$1" >"$directory_cache.new" && mv "$directory_cache.new" "$directory_cache"
}
