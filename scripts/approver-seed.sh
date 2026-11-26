# The seed pipes of the approver scripts. Source this file from scripts/approver-key.sh and the approve scripts, after
# scripts/lib.sh, and run from the repository root. The read command POC_SECRET_READ_CMD pipes the seed straight into approverctl,
# so no file, variable, argument or log line holds it. The caller sets pipefail, so a failed read fails the pipe. This file holds
# every read of an approver seed. scripts/approver-key.sh also writes the seed in its keygen pipe.

# approver_key_name_valid <name> succeeds when the name has the form that scripts/approver-key.sh creates: a prefix, a slash and a UTC
# time yyyymmddThhmmssZ. The prefix starts with a letter, digit, dot, underscore, at sign, colon or plus, so a secret CLI never reads
# the name as an option. It holds no white space and no quote.
approver_key_name_valid() {
  [[ "$1" =~ ^[A-Za-z0-9._@:+][A-Za-z0-9._@:+/-]*/[0-9]{8}T[0-9]{6}Z$ ]]
}

# approver_seed_pub <remote key name> prints the public key of the seed.
approver_seed_pub() {
  local name="$1"
  approver_key_name_valid "$name" || { echo "error: the remote key name is not valid, so no secret is read" >&2; return 1; }
  bash -c "$POC_SECRET_READ_CMD" _ "$name" | mise run approverctl -- pub
}

# approver_seed_sign <remote key name> <approverctl arguments...> prints the output of approverctl, which reads the seed on standard
# input. Use it for sign and directory sign.
approver_seed_sign() {
  local name="$1"
  shift
  approver_key_name_valid "$name" || { echo "error: the remote key name is not valid, so no secret is read" >&2; return 1; }
  bash -c "$POC_SECRET_READ_CMD" _ "$name" | mise run approverctl -- "$@"
}
