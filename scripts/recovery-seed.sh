# The seed pipes of the recovery scripts. Source this file from scripts/recovery-key.sh, scripts/keysets.sh, scripts/epoch.sh and scripts/approvers.sh, after scripts/lib.sh, and run from the
# repository root. The read command POC_SECRET_READ_CMD pipes the seed straight into keysetctl, so no file, shell variable, argument
# or log line holds it. Each call reads one seed, and a seed never shares a process with another seed. The caller sets pipefail, so a
# failed read fails the pipe. This file holds every read of a recovery seed. scripts/recovery-key.sh also writes the seed in its
# keygen pipe.

# recovery_key_name_valid <name> succeeds when the name has the form that scripts/recovery-key.sh creates: an item, the section
# recovery-<n> and a UTC time yyyymmddThhmmssZ. The item starts with a letter, digit, dot, underscore, at sign, colon or plus, so a
# secret CLI never reads the name as an option. It holds no white space and no quote.
recovery_key_name_valid() {
  [[ "$1" =~ ^[A-Za-z0-9._@:+][A-Za-z0-9._@:+-]*/recovery-[1-5]/[0-9]{8}T[0-9]{6}Z$ ]]
}

# recovery_seed_pub <remote key name> prints the public key of the seed.
recovery_seed_pub() {
  local name="$1"
  recovery_key_name_valid "$name" || { echo "error: the remote key name is not valid, so no secret is read" >&2; return 1; }
  bash -c "$POC_SECRET_READ_CMD" _ "$name" | mise run keysetctl -- pub
}

# recovery_seed_sign <remote key name> <sign arguments...> prints the output of keysetctl sign, which reads the seed on standard
# input. The pipe names the verb sign, so no caller reaches another verb of keysetctl with a seed. The arguments must hold --expect,
# so a seed never signs a payload that the caller did not build. It refuses the verb keygen.
recovery_seed_sign() {
  local name="$1" arg has_expect=false
  shift
  for arg in "$@"; do
    [[ "$arg" != keygen ]] || { echo "error: recovery_seed_sign signs only, so it refuses keygen" >&2; return 1; }
    [[ "$arg" != --expect ]] || has_expect=true
  done
  [[ "$has_expect" == true ]] || { echo "error: recovery_seed_sign needs --expect, so no secret is read" >&2; return 1; }
  recovery_key_name_valid "$name" || { echo "error: the remote key name is not valid, so no secret is read" >&2; return 1; }
  bash -c "$POC_SECRET_READ_CMD" _ "$name" | mise run keysetctl -- sign "$@"
}

# recovery_seed_genesis <remote key name> <genesis arguments...> prints the output of keysetctl genesis, which reads the seed on
# standard input. One process reads one seed and gives the proof of possession and the signatures over the genesis sets that the
# caller built. The pipe names the verb genesis, so the seed signs no payload that the caller did not build.
recovery_seed_genesis() {
  local name="$1"
  shift
  recovery_key_name_valid "$name" || { echo "error: the remote key name is not valid, so no secret is read" >&2; return 1; }
  bash -c "$POC_SECRET_READ_CMD" _ "$name" | mise run keysetctl -- genesis "$@"
}
