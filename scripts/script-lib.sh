# Helpers that the key set, epoch, resume, approvers and approve scripts share. Source it after scripts/lib.sh. The caller defines
# fail <message>, which prints one JSON error line and exits. It holds public data only.

id_valid() { [[ "$1" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#1} -le 32 && "$1" != mgmtd ]]; }

b64_valid() { [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }

# need_settings <name>... reads .envrc.local when a setting is unset, then fails when one stays unset.
need_settings() {
  local name
  load_local_settings "$@"
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || fail "$name is not set. Copy it from .envrc.local.example to .envrc.local and complete it. direnv loads .envrc.local after you run direnv allow, and this script reads it when a setting is unset"
  done
}

# make_work sets WORK to a new directory under build/work and removes it when the script ends. It holds public data only.
make_work() {
  mkdir -p "$BUILD_ROOT/work" || fail "could not create $BUILD_ROOT/work"
  WORK="$BUILD_ROOT/work/work.$$"
  rm -rf "$WORK"
  mkdir -m 700 "$WORK" || fail "could not create $WORK"
  trap 'rm -rf "$WORK"' EXIT
}
