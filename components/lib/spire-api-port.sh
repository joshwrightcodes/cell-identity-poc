# The pod port of the SPIRE server API in this cluster. Source this file from a render script.

SPIRE_GATE_PORT=8082
SPIRE_API_PORT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$SPIRE_API_PORT_ROOT/components/lib/live-cells.sh"

# spire_api_port prints 8082, the port of the attest gate, while a cell of SPIRE_AGENT_CELLS is live, and 8081 otherwise.
# The spire-server render follows the same rule: with a live cell the server binds the loopback behind the gate. When kind
# does not answer, it prints the reason on standard error and returns 1.
spire_api_port() {
  local cells cell live
  read -r -a cells <<<"${SPIRE_AGENT_CELLS:-}"
  if ((${#cells[@]} > 0)); then
    live="$(live_cells)" || return 1
    for cell in $live; do
      [[ " ${cells[*]} " != *" $cell "* ]] || { echo "$SPIRE_GATE_PORT"; return 0; }
    done
  fi
  echo 8081
}
