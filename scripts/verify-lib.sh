# Helpers of cell:verify that scripts/verify.sh sources, so the tests can source them too. Each check
# function prints the reason and the repair command on standard output, and fails.
# check_mgmt_* need scripts/lib.sh and the helpers of components/lib/hostsvc-pin.sh, peer-root.sh and mgmt-key.sh.
# The operator checks need scripts/lib.sh. This file sources components/lib/operator-key.sh itself.
source "$ROOT/components/lib/operator-key.sh"
source "$ROOT/components/lib/keysets.sh"
source "$ROOT/components/lib/spire-api-port.sh"

# pem_lines prints each PEM certificate on standard input as one line, sorted.
pem_lines() {
  awk '/-----BEGIN CERTIFICATE-----/ { b = "" } { b = b $0 } /-----END CERTIFICATE-----/ { print b }' | sort
}

# peer_root_pods_current <namespace> <app> <ConfigMap> <fix command> succeeds when every running pod of the
# workload carries the digest of the ConfigMap in its annotation poc.internal/peer-root-sha256. The process reads
# the roots once at start, so a ConfigMap that is right does not show that the pod trusts the same roots.
peer_root_pods_current() {
  local ns="$1" app="$2" cm="$3" fix="$4" raw want pods bad
  raw="$(k -n "$ns" get configmap "$cm" -o jsonpath='{.data.root\.crt}')" || { echo "could not read ConfigMap $ns/$cm"; return 1; }
  want="$(printf '%s' "$raw" | shasum -a 256 | cut -d' ' -f1)"
  pods="$(k -n "$ns" get pods -l "app.kubernetes.io/name=$app" -o json)" || { echo "could not read the pods of $app in $ns"; return 1; }
  bad="$(jq -r --arg want "$want" '[.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name as $n
      | ((.metadata.annotations["poc.internal/peer-root-sha256"] // "") | if . == "" then "none" else . end) as $got | select($got != $want) | "\($n) carries the root digest \($got)"] | .[]' <<<"$pods")"
  if [[ -z "$(jq -r '[.items[] | select(.metadata.deletionTimestamp == null)] | length | select(. > 0)' <<<"$pods")" ]]; then
    echo "$app has no running pod in $ns."
    echo "Run: $fix"
    return 1
  fi
  if [[ -n "$bad" ]]; then
    echo "$bad"
    echo "ConfigMap $ns/$cm has the digest $want, and a pod reads the roots only at start."
    echo "Run: $fix"
    return 1
  fi
}

node_ip() {
  local facts ip
  facts="$(cd "$ROOT" && mise run hostsvc -- facts --cluster "$1" 2>/dev/null)" || { echo "no host service facts for $1"; return 1; }
  ip="$(jq -r '.nodeIP // ""' <<<"$facts")"
  [[ -n "$ip" ]] || { echo "the host service reports no node address for $1"; return 1; }
  printf '%s\n' "$ip"
}

# The host service serves the live dev root, trusts the keys that mgmtd holds, and knows the spec that mgmtd signed last. The
# served dev_root_sha256 must equal the DER SHA-256 of the live dev root of dev-cp (while dev-cp exists), the served keys must
# equal the SHA-256 of the key that `mise run mgmt -- pubkey` prints and of stagedKey of `mise run mgmt -- status`, and
# spec_revision must equal the signed revision. A mismatch prints mise run hostsvc:serve -- sync, except a spec_revision above the signed one, which prints mise run hostsvc:serve -- spec --reset, and a mgmtd that does not
# answer prints the link of mgmt-api. A kind that does not answer prints the error of kind and the Colima hint, because a sync would
# fail for the same reason.
check_hostsvc_roots() {
  local serve status mgmt pub staged clusters kind_problem="" live_dev want_keys want_rec envd_rec got_rec flag above=0 problems=() link="CELL=management LINK_ONLY=mgmt-api mise run cell:link"
  serve="$(hostsvc_serve_script)"
  status="$("$serve" status)" || { echo "the host service status failed"; return 1; }
  [[ "$(jq -r '.running' <<<"$status")" == true ]] || { echo "the host service does not run."; echo "Run: mise run hostsvc:serve -- start"; return 1; }
  mgmt="$(cd "$ROOT" && mise run mgmt -- status 2>/dev/null)" || mgmt=""
  pub="$(cd "$ROOT" && mise run mgmt -- pubkey 2>/dev/null | jq -r '."spec.pub" // ""')" || pub=""
  if ! jq -e 'type == "object"' >/dev/null 2>&1 <<<"$mgmt" || [[ -z "$pub" ]]; then
    echo "mgmtd does not answer, so the keys and the spec revision of the host service are unchecked."
    echo "Run: $link"
    return 1
  fi
  if ! clusters="$(kind_clusters 2>&1)"; then
    kind_problem="$clusters, so the dev root of the host service is unchecked"
  elif grep -qx dev-cp <<<"$clusters"; then
    live_dev="$(peer_root_pem dev-cp dev.env.poc.internal 2>/dev/null | pem_der_sha256)" || live_dev=""
    [[ -n "$live_dev" && "$(jq -r '.dev_root_sha256' <<<"$status")" == "$live_dev" ]] \
      || problems+=("the host service serves the dev root '$(jq -r '.dev_root_sha256' <<<"$status")', and the live root of dev-cp is '${live_dev:-unknown}'")
  fi
  flag=-d
  printf 'AA==' | base64 -d >/dev/null 2>&1 || flag=-D
  staged="$(jq -r '.stagedKey // ""' <<<"$mgmt")"
  want_keys="$({ printf '%s' "$pub" | base64 "$flag" | shasum -a 256 | cut -d' ' -f1; [[ -z "$staged" ]] || echo "$staged"; } | jq -Rcn '[inputs] | sort')"
  [[ "$(jq -cS '.keys | sort' <<<"$status")" == "$want_keys" ]] \
    || problems+=("the host service trusts the keys $(jq -c '.keys' <<<"$status"), and mgmtd holds $want_keys (the signing key and the staged key)")
  [[ "$(jq -cS '.spec_revision' <<<"$status")" == "$(jq -cS '.signed' <<<"$mgmt")" ]] \
    || problems+=("the host service knows the spec revision $(jq -c '.spec_revision' <<<"$status"), and mgmtd signed $(jq -c '.signed' <<<"$mgmt")")
  want_rec="$(jq -c '.keySets.recovery // null' <<<"$mgmt")"
  envd_rec="$(jq -c '.envdKeySets // null' <<<"$mgmt")"
  got_rec="$(jq -c '.recovery_version // null' <<<"$status")"
  if [[ "$want_rec" != null && "$got_rec" == null ]]; then
    problems+=("mgmtd holds the recovery set $want_rec, and the host service has no recovery pin, so it takes a spec at a higher epoch with no statement")
  elif [[ "$got_rec" != null && ( "$want_rec" != null && "$got_rec" != "$want_rec" || "$envd_rec" != null && "$got_rec" != "$envd_rec" ) ]]; then
    problems+=("the host service pins the recovery set $got_rec, mgmtd holds $want_rec, and envd holds $envd_rec")
  fi
  if jq -ne --argjson s "$status" --argjson m "$mgmt" '($s.spec_revision | type) == "object" and ($m.signed | type) == "object"
    and [$s.spec_revision.epoch, $s.spec_revision.counter] > [$m.signed.epoch, $m.signed.counter]' >/dev/null 2>&1; then
    above=1
  fi
  if [[ -n "$kind_problem" ]]; then
    echo "$kind_problem"
    echo "Check the Colima VM, then run: CELL=management mise run cell:verify"
  fi
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    if ((above)); then
      echo "The host service holds a spec revision above mgmtd, and a sync does not lower it. Run: mise run hostsvc:serve -- spec --reset"
    fi
    echo "Run: mise run hostsvc:serve -- sync. If mgmtd pushes no spec, run: $link"
    return 1
  fi
  [[ -z "$kind_problem" ]]
}

# mgmtd copies the certificate of the host service, the address of the host service, the node address of
# VIEW_CONTROL_PLANE and its root, and the host service copies the root of management. Each can fall behind
# a restart of the host service or a rebuild. A mismatch prints the command that brings it up to date.
check_mgmt_hostsvc_pin() {
  local live got status want
  live="$("$(hostsvc_serve_script)" pin 2>&1)" || { echo "$live"; echo "Run: $(dependents_of hostsvc)"; return 1; }
  got="$(k -n mgmt-system get configmap hostsvc-pin -o jsonpath='{.data.hostsvc\.crt}')" \
    || { echo "could not read ConfigMap mgmt-system/hostsvc-pin"; return 1; }
  if [[ "$(pem_lines <<<"$got")" != "$(pem_lines <<<"$live")" ]]; then
    echo "ConfigMap mgmt-system/hostsvc-pin holds another certificate than the host service presents."
    echo "Run: $(dependents_of hostsvc)"
    return 1
  fi
  status="$("$(hostsvc_serve_script)" status)" || return 1
  want="$(jq -r '.cert_sha256' <<<"$status")"
  got="$(k -n mgmt-system get pod mgmtd-0 -o jsonpath='{.metadata.annotations.poc\.internal/hostsvc-pin-sha256}')" \
    || { echo "could not read the pod mgmtd-0"; return 1; }
  if [[ "$got" != "$want" ]]; then
    echo "mgmtd-0 carries the pin digest '$got', and the host service presents $want."
    echo "Run: $(dependents_of hostsvc)"
    return 1
  fi
}

check_mgmt_hostsvc_root() {
  local status have live
  status="$("$(hostsvc_serve_script)" status)" || return 1
  have="$(jq -r '.root_sha256' <<<"$status")"
  live="$(peer_root_pem "$CELL_NAME" "$SPIRE_TRUST_DOMAIN" | pem_der_sha256)" || { echo "could not read the live root of $CELL_NAME"; return 1; }
  if [[ "$have" != "$live" ]]; then
    echo "the host service trusts the management root $have, and the live root is $live."
    echo "Run: $(dependents_of hostsvc)"
    return 1
  fi
}

check_mgmt_hostsvc_address() {
  local want got arg
  want="$(hostsvc_address "$CELL_NAME" 2>&1)" || { echo "$want"; return 1; }
  got="$(k -n mgmt-system get networkpolicy mgmtd -o json \
    | jq -r --argjson p "$HOSTSVC_PORT" '[.spec.egress[] | select(any(.ports[]; .port == $p)) | .to[].ipBlock.cidr] | join(" ")')" \
    || { echo "could not read NetworkPolicy mgmt-system/mgmtd"; return 1; }
  arg="$(k -n mgmt-system get statefulset mgmtd -o json | jq -r '.spec.template.spec.containers[] | select(.name == "mgmtd") | .args[] | select(startswith("--hostsvc-addr="))')"
  if [[ "$got" != "$want/32" || "$arg" != "--hostsvc-addr=$want:$HOSTSVC_PORT" ]]; then
    echo "host.docker.internal is $want in the node, but the policy admits '$got' and mgmtd runs '$arg'."
    echo "Run: $(fix_command mgmt-api)"
    return 1
  fi
}

check_mgmt_env_address() {
  local want got port clusters
  clusters="$(kind_clusters 2>&1)" \
    || { echo "$clusters, so the check cannot tell whether $VIEW_CONTROL_PLANE exists."; echo "Check the Colima VM, then run: CELL=management mise run cell:verify"; return 1; }
  if ! grep -qx "$VIEW_CONTROL_PLANE" <<<"$clusters"; then
    got="$(k -n mgmt-system get networkpolicy mgmtd -o json | jq -r '[.spec.ingress[] | select(any(.ports[]; .port == 8446)) | .from[].ipBlock.cidr] | join(" ")')"
    [[ -z "$got" ]] || { echo "$VIEW_CONTROL_PLANE does not exist, but the API port admits '$got'."; echo "Run: $(fix_command mgmt-api)"; return 1; }
    return 0
  fi
  want="$(node_ip "$VIEW_CONTROL_PLANE")" || { echo "$want"; return 1; }
  got="$(k -n mgmt-system get networkpolicy mgmtd -o json \
    | jq -r '[.spec.ingress[] | select(any(.ports[]; .port == 8446)) | .from[].ipBlock.cidr] | join(" ")')" \
    || { echo "could not read NetworkPolicy mgmt-system/mgmtd"; return 1; }
  if [[ "$got" != "$want/32" ]]; then
    echo "the $VIEW_CONTROL_PLANE node is $want, but port 8446 admits '$got'."
    echo "Run: $(fix_command mgmt-api)"
    return 1
  fi
}

check_mgmt_peer_root() {
  local live got
  live="$(peer_root_pem "$VIEW_CONTROL_PLANE" dev.env.poc.internal 2>&1)" || { echo "$live"; return 1; }
  got="$(k -n mgmt-system get configmap peer-root -o jsonpath='{.data.root\.crt}' 2>/dev/null | pem_lines)"
  if [[ -z "$got" || "$got" != "$(pem_lines <<<"$live")" ]]; then
    echo "ConfigMap mgmt-system/peer-root is absent or holds other roots than the live bundle of $VIEW_CONTROL_PLANE."
    echo "Run: $(fix_command mgmt-api)"
    return 1
  fi
  peer_root_pods_current mgmt-system mgmtd peer-root "$(fix_command mgmt-api)" || return 1
}


# missing_cell_hint <cell> prints the way out when a live cell cannot read its facts.
missing_cell_hint() {
  echo "Read the facts of the cell: mise run hostsvc -- facts --cluster $1, then run CELL=$1 mise run cell:up and CELL=$CELL_NAME mise run cell:up."
}

# record_jwks <cluster> <cell> prints the sorted keys that the signed record of the cell in ConfigMap
# spire-system/cell-records holds. It fails when the ConfigMap or the record is absent.
record_jwks() {
  local cm raw
  cm="$(kubectl --context "kind-$1" -n spire-system get configmap cell-records -o json 2>/dev/null)" || return 1
  raw="$(jq -er --arg key "$2.dsse.json" '.data[$key]' <<<"$cm")" || return 1
  jq -er .payload <<<"$raw" | base64 -d | jq -cS '.jwks.keys | sort_by(.kid)'
}

# The SPIRE server renders the node address of each live agent cell. envd writes the signed record of each bound cell
# into ConfigMap cell-records. A rebuilt cell has a new service account key, and it can have a new node address. A record
# that holds other keys than the cell publishes is a key check for the management plane. A live cell with no record has
# not bound yet: the check names it in one line and does not fail, because envd writes records only for bound cells. The
# rule of the agent node port is the one for the attest gate port (SPIRE_GATE_PORT), never the first rule, and it is absent while no cell is live.
check_agent_cells_current() {
  local cell ip facts want got cidrs traces want_cidrs=() stale=() keycheck=() live
  live="$(live_cells)" || { echo "$live"; return 1; }
  for cell in $live; do
    ip="$(node_ip "$cell")" || { echo "$ip."; missing_cell_hint "$cell"; return 1; }
    want_cidrs+=("$ip/32")
    if ! record_jwks "$CELL_NAME" "$cell" >/dev/null 2>&1; then
      echo "the record of $cell is not in ConfigMap cell-records yet, so $cell has not bound"
      continue
    fi
    facts="$(cd "$ROOT" && mise run hostsvc -- facts --cluster "$cell" 2>/dev/null)"
    want="$(jq -cS '.jwks.keys | sort_by(.kid)' <<<"$facts")"
    got="$(record_jwks "$CELL_NAME" "$cell")" || got=""
    if [[ -z "$want" || "$got" != "$want" ]]; then
      stale+=("the record of $cell in ConfigMap cell-records holds other service account keys than $cell publishes")
      keycheck+=("mise run mgmt -- keycheck --cell $cell")
    fi
  done
  json="$(k -n spire-system get networkpolicy plane-cells --ignore-not-found -o json)" || { echo "cannot read NetworkPolicy spire-system/plane-cells"; echo "Run: CELL=$CELL_NAME mise run cell:up"; return 1; }
  cidrs=""
  [[ -z "$json" ]] || cidrs="$(jq -r --argjson p "$SPIRE_GATE_PORT" '[.spec.ingress[]? | select(any(.ports[]?; .port == $p)) | .from[]?.ipBlock.cidr] | sort | join(" ")' <<<"$json")"
  # jq sorts both sides, so the comparison does not depend on the locale of sort.
  want="$(printf '%s\n' ${want_cidrs[@]+"${want_cidrs[@]}"} | jq -Rrs 'split("\n") | map(select(length > 0)) | sort | join(" ")')"
  [[ "$cidrs" == "$want" ]] || stale+=("the NetworkPolicy admits '$cidrs', but the agent cell nodes are '$want'")
  if ((${#stale[@]} > 0)); then
    printf '%s\n' "${stale[@]}"
    # While the key rotation test has changed a cell, its keys include the test key, so the node must be
    # repaired first. A node that cannot be read counts as one that needs the repair.
    for cell in $live; do
      if ! traces="$(keytest_leftover "$cell")" || [[ -n "$traces" ]]; then
        printf '%s\n' "$traces"
        echo "Run: mise run gate:m2:repair, and then CELL=$CELL_NAME mise run cell:verify again"
        return 1
      fi
    done
    if ((${#keycheck[@]} > 0)); then
      printf 'Run: %s\n' "${keycheck[@]}"
    else
      echo "Run: CELL=$CELL_NAME mise run cell:up"
    fi
    return 1
  fi
}

# check_admit_lists succeeds when every list that admits cells by node address equals the node addresses of the live cells, in
# both directions: the plane-cells policy of the SPIRE server (the attest gate port), the plane-cells policy of the relay (its route ports), the
# rules of N37 (8450) and N38 (8451) of the gateway, and the --cell-node arguments of the gateway. An address of a cell that has
# no cluster fails the check as well as a live cell that is missing. A policy rule is selected by its port, never by its index.
# While no cell is live, each cell rule is absent and each list is empty.
check_admit_lists() {
  local live cell ip want_cidrs=() want want_nodes=() problems=() got name json port
  live="$(live_cells)" || { echo "$live"; return 1; }
  for cell in $live; do
    ip="$(node_ip "$cell")" || { echo "$ip"; echo "Run: CELL=$CELL_NAME mise run cell:up"; return 1; }
    want_cidrs+=("$ip/32")
    want_nodes+=("--cell-node=$cell=$ip")
  done
  want="$(printf '%s\n' ${want_cidrs[@]+"${want_cidrs[@]}"} | jq -Rrs 'split("\n") | map(select(length > 0)) | sort | join(" ")')"
  list_of() { jq -r --argjson p "$2" '[.spec.ingress[]? | select(any(.ports[]?; .port == $p)) | .from[]?.ipBlock.cidr] | sort | join(" ")' <<<"$1"; }
  got=""
  if json="$(k -n spire-system get networkpolicy plane-cells --ignore-not-found -o json)"; then
    [[ -z "$json" ]] || got="$(list_of "$json" "$SPIRE_GATE_PORT")"
    [[ "$got" == "$want" ]] || problems+=("the SPIRE server admits '$got' on port $SPIRE_GATE_PORT, and the live cells are '$want'")
  else
    problems+=("cannot read NetworkPolicy spire-system/plane-cells")
  fi
  got=""
  if json="$(k -n relay-system get networkpolicy plane-cells --ignore-not-found -o json)"; then
    [[ -z "$json" ]] || got="$(jq -r '[.spec.ingress[]? | .from[]?.ipBlock.cidr] | sort | join(" ")' <<<"$json")"
    [[ "$got" == "$want" ]] || problems+=("the relay plane policy plane-cells admits '$got' on its route ports, and the live cells are '$want'")
  else
    problems+=("cannot read NetworkPolicy relay-system/plane-cells")
  fi
  json="$(k -n gateway-system get networkpolicy cell-gateway -o json 2>/dev/null)" || { problems+=("cannot read NetworkPolicy gateway-system/cell-gateway"); json='{}'; }
  for port in 8450 8451; do
    got="$(list_of "$json" "$port")"
    [[ "$got" == "$want" ]] || problems+=("the gateway admits '$got' on port $port, and the live cells are '$want'")
  done
  got="$(k -n gateway-system get statefulset cell-gateway -o json 2>/dev/null \
    | jq -r '[.spec.template.spec.containers[] | select(.name == "cellgw") | .args[] | select(startswith("--cell-node="))] | sort | join(" ")')" \
    || got=""
  want="$(printf '%s\n' ${want_nodes[@]+"${want_nodes[@]}"} | jq -Rrs 'split("\n") | map(select(length > 0)) | sort | join(" ")')"
  [[ "$got" == "$want" ]] || problems+=("the gateway runs '$got', and the live cells need '$want'")
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: CELL=dev-cp mise run cell:up"
    return 1
  fi
}

# The M2 key rotation test changes the API server of a cell on its node. The node must hold no trace
# of it, and the API server must publish exactly the keys that the record of the cell holds.
check_keytest_clean() {
  local traces live record
  # The node traces come first, because the API server may not answer while the node holds them.
  if ! traces="$(keytest_leftover "$CELL_NAME")" || [[ -n "$traces" ]]; then
    printf '%s\n' "$traces"
    echo "Run: mise run gate:m2:repair"
    return 1
  fi
  live="$(k get --raw /openid/v1/jwks | jq -cS '.keys | sort_by(.kid)')" || { echo "could not read the JWKS of $CELL_NAME"; return 1; }
  record="$(record_jwks "$SPIRE_SERVER_CLUSTER" "$CELL_NAME")" || { echo "could not read the record of $CELL_NAME in ConfigMap cell-records of $SPIRE_SERVER_CLUSTER"; return 1; }
  if [[ -z "$live" || "$live" != "$record" ]]; then
    echo "the API server of $CELL_NAME publishes other keys than its record in $SPIRE_SERVER_CLUSTER."
    echo "Run: mise run mgmt -- keycheck --cell $CELL_NAME"
    return 1
  fi
}

# configmap_applied_spec <namespace> <ConfigMap> [marker] succeeds when envd wrote the ConfigMap for the spec that mgmtd signed
# last: the annotations poc.internal/spec-epoch and poc.internal/spec-counter equal the signed revision, and, when a marker is
# named, the label poc.internal/made-by has that value.
configmap_applied_spec() {
  local ns="$1" name="$2" marker="${3:-}" status signed epoch cm counter stored_epoch made
  status="$(cd "$ROOT" && mise run mgmt -- status 2>/dev/null)" || { echo "mise run mgmt -- status failed: $status"; echo "Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"; return 1; }
  signed="$(jq -er '.signed.counter' <<<"$status")" && epoch="$(jq -er '.signed.epoch' <<<"$status")" \
    || { echo "mgmtd reports no signed revision: $status"; return 1; }
  cm="$(k -n "$ns" get configmap "$name" -o json 2>&1)" \
    || { echo "ConfigMap $ns/$name is absent: $cm"; echo "Read the log of envd: mise x -- kubectl --context kind-$CELL_NAME -n envd-system logs deploy/envd -c envd"; return 1; }
  counter="$(jq -r '.metadata.annotations["poc.internal/spec-counter"] // "none"' <<<"$cm")"
  stored_epoch="$(jq -r '.metadata.annotations["poc.internal/spec-epoch"] // "none"' <<<"$cm")"
  made="$(jq -r '.metadata.labels["poc.internal/made-by"] // "none"' <<<"$cm")"
  if [[ "$counter" != "$signed" || "$stored_epoch" != "$epoch" || -n "$marker" && "$made" != "$marker" ]]; then
    echo "$name holds the spec revision $stored_epoch/$counter${marker:+ and the marker '$made'}, and mgmtd signed $epoch/$signed${marker:+. envd writes it with the marker $marker}."
    echo "Read the status of envd: mise run mgmt -- status, and its log: mise x -- kubectl --context kind-$CELL_NAME -n envd-system logs deploy/envd -c envd"
    return 1
  fi
}

# envd writes the signed counter of the spec as the annotation poc.internal/spec-counter of ConfigMap
# cell-records. The counter must equal the one that mgmtd signed last.
check_envd_applied() { configmap_applied_spec spire-system cell-records; }

# The SPIRE server and envd pin the public key of mgmtd: record_public_keys in the server config, and
# ConfigMap mgmt-spec-key. Both must equal ConfigMap mgmt-signing-pub in management. With no live cell the render drops the
# cluster_jwt plugin, so the server config must hold no record_public_keys line and no cluster_jwt plugin, and only mgmt-spec-key
# must equal the live key.
check_spec_key_pinned() {
  local live conf pinned stored cells
  live="$(mgmt_signing_pub 2>&1)" || { echo "$live"; return 1; }
  conf="$(k -n spire-system get configmap spire-server -o jsonpath='{.data.server\.conf}')" || { echo "could not read ConfigMap spire-server"; return 1; }
  pinned="$(sed -n 's/^ *record_public_keys = \[\(.*\)\]$/\1/p' <<<"$conf" | tr -d ' "')"
  stored="$(k -n envd-system get configmap mgmt-spec-key -o jsonpath='{.data.spec\.pub}')" || { echo "could not read ConfigMap envd-system/mgmt-spec-key"; return 1; }
  cells="$(live_cells)" || { echo "$cells"; return 1; }
  if [[ -z "$cells" ]]; then
    if [[ -n "$pinned" ]] || grep -q 'NodeAttestor "cluster_jwt"' <<<"$conf" || [[ "$stored" != "$live" ]]; then
      echo "no cell is live, so the server config must hold no cluster_jwt plugin and no record_public_keys, and mgmt-spec-key must hold $live."
      echo "The server config pins '$pinned' (cluster_jwt plugin present: $(grep -q 'NodeAttestor "cluster_jwt"' <<<"$conf" && echo yes || echo no)), and mgmt-spec-key holds '$stored'."
      echo "Run: CELL=$CELL_NAME mise run cell:up"
      return 1
    fi
    return 0
  fi
  if [[ "$pinned" != "$live" || "$stored" != "$live" ]]; then
    echo "mgmt-signing-pub holds $live, the server config pins '$pinned', and mgmt-spec-key holds '$stored'."
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# check_attest_hints_exists succeeds when ConfigMap spire-system/attest-hints exists and the server config of the SPIRE server sets
# hint_configmap to it. envd creates the ConfigMap, and the cluster_jwt plugin only patches it, so a missing ConfigMap means that
# every hint of an unknown key ID is lost. With no live cell the render drops the plugin, and the server config must set no
# hint_configmap.
check_attest_hints_exists() {
  local conf set cells
  cells="$(live_cells)" || { echo "$cells"; return 1; }
  conf="$(k -n spire-system get configmap spire-server -o jsonpath='{.data.server\.conf}')" || { echo "could not read ConfigMap spire-server"; return 1; }
  set="$(sed -n 's/^ *hint_configmap = "\(.*\)"$/\1/p' <<<"$conf")"
  if [[ -z "$cells" ]]; then
    if [[ -n "$set" ]]; then
      echo "no cell is live, so the render drops the cluster_jwt plugin, and the server config sets hint_configmap '$set', want none."
      echo "Run: CELL=$CELL_NAME mise run cell:up"
      return 1
    fi
    return 0
  fi
  k -n spire-system get configmap attest-hints -o name >/dev/null 2>&1 \
    || { echo "ConfigMap spire-system/attest-hints is absent, so the SPIRE server cannot hint mgmtd on an unknown key ID."; echo "Run: CELL=$CELL_NAME mise run cell:up"; return 1; }
  if [[ "$set" != spire-system/attest-hints ]]; then
    echo "the server config sets hint_configmap '$set', want spire-system/attest-hints."
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# check_spire_node_port_closed succeeds when the Service of the SPIRE server has no node port 30081. With no live cell the render
# keeps only the ClusterIP Service of the workloads, so nothing listens on the node port, and the node answers a dial with a refusal.
check_spire_node_port_closed() {
  local ports
  ports="$(k -n spire-system get service spire-server -o json | jq -r '[.spec.ports[]? | .nodePort // empty] | join(" ")')" \
    || { echo "could not read Service spire-server"; return 1; }
  if [[ " $ports " == *" 30081 "* ]]; then
    echo "no cell is live, and Service spire-server still has the node port 30081."
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# envd copies the node address of RELAY_TARGET into its upstream argument, and the NetworkPolicy of
# flow N30 admits it. Docker can give a rebuilt node a new address.
check_envd_mgmt_address() {
  local want arg cidrs
  want="$(node_ip "$RELAY_TARGET")" || { echo "$want"; return 1; }
  arg="$(k -n envd-system get deployment envd -o json \
    | jq -r '[.spec.template.spec.containers[] | select(.name == "envd") | .args[] | select(startswith("--upstream="))] | join(" ")')" \
    || { echo "could not read deployment/envd"; return 1; }
  cidrs="$(k -n envd-system get networkpolicy envd -o json \
    | jq -r '[.spec.egress[] | select(any(.ports[]; .port == 31446)) | .to[].ipBlock.cidr] | join(" ")')" \
    || { echo "could not read NetworkPolicy envd-system/envd"; return 1; }
  if [[ "$arg" != "--upstream=$want:31446" || "$cidrs" != "$want/32" ]]; then
    echo "the $RELAY_TARGET node is $want, but envd runs '$arg' and the policy admits '$cidrs'."
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# ConfigMap envd-system/peer-root must hold the live roots of management, and the pod must carry their digest.
check_envd_peer_root() {
  local live got
  live="$(peer_root_pem "$RELAY_TARGET" mgmt.poc.internal 2>&1)" || { echo "$live"; return 1; }
  got="$(k -n envd-system get configmap peer-root -o jsonpath='{.data.root\.crt}' 2>/dev/null | pem_lines)"
  if [[ -z "$got" || "$got" != "$(pem_lines <<<"$live")" ]]; then
    echo "ConfigMap envd-system/peer-root is absent or holds other roots than the live bundle of $RELAY_TARGET."
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
  peer_root_pods_current envd-system envd peer-root "CELL=$CELL_NAME mise run cell:up" || return 1
}

# held_keyset_keys <class> prints the data of each key of the held <class> key set of the cell, one per line, from the envelope in
# ConfigMap cell-ops-system/keyset-state. It prints nothing while the cell holds no such set, and fails when the ConfigMap cannot be read.
held_keyset_keys() {
  local out raw
  out="$(k -n cell-ops-system get configmap keyset-state --ignore-not-found -o json)" || return 1
  [[ -n "$out" ]] || return 0
  raw="$(jq -r '.data["keysets.json"] // ""' <<<"$out")"
  [[ -n "$raw" ]] || return 0
  jq -r --arg c "$1" '.[$c].payload // empty | @base64d | fromjson | .keys[].data' <<<"$raw" 2>/dev/null || return 0
}

# held_keyset_envelope <class> prints the held <class> envelope of the cell as one JSON line, from ConfigMap cell-ops-system/keyset-state. It prints
# nothing while the cell holds no such set, and fails when the ConfigMap cannot be read.
held_keyset_envelope() {
  local out raw
  out="$(k -n cell-ops-system get configmap keyset-state --ignore-not-found -o json)" || return 1
  [[ -n "$out" ]] || return 0
  raw="$(jq -r '.data["keysets.json"] // ""' <<<"$out")"
  [[ -n "$raw" ]] || return 0
  jq -c --arg c "$1" '.[$c] // empty' <<<"$raw" 2>/dev/null || return 0
}

# check_op_key_pinned succeeds when each key in ConfigMap cell-identity-system/mgmt-op-key is the live signing key of
# mgmtd (`mgmt -- pubkey`), the key that mgmtd has staged for the next rotation (the SHA-256 of its bytes equals
# `stagedKey` in `mgmt -- status`), a key of the held mgmt-keys set of the cell, or a key of a set in build/keysets/mgmt-keys.chain.json (the sets
# before the live one), when the live key is among them or in the held set, and when each running celld pod carries the checksum of the
# ConfigMap. celld trusts an operation signed by any key in the mount, and loads the mount only at start. A rotation that no cell pass followed
# leaves the old key in the mount, and that key is in the chain. Any other key in the mount fails.
check_op_key_pinned() {
  local fix="CELL=$CELL_NAME mise run cell:up" live status staged cm name value fp sum got pods bad problems=() found=0 held held_live=0 chain="" earlier=""
  live="$(cd "$ROOT" && mise run mgmt -- pubkey 2>/dev/null | jq -r '."spec.pub" // ""')" || live=""
  [[ -n "$live" ]] || { echo "mise run mgmt -- pubkey gave no key."; echo "Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"; return 1; }
  status="$(cd "$ROOT" && mise run mgmt -- status 2>/dev/null)" || status='{}'
  staged="$(jq -r '.stagedKey // ""' <<<"$status" 2>/dev/null)" || staged=""
  cm="$(k -n cell-identity-system get configmap mgmt-op-key -o json 2>/dev/null)" \
    || { echo "ConfigMap cell-identity-system/mgmt-op-key is absent."; echo "Run: $fix"; return 1; }
  held="$(held_keyset_keys mgmt-keys)" || { echo "could not read ConfigMap cell-ops-system/keyset-state."; echo "Run: $fix"; return 1; }
  grep -qxF -- "$live" <<<"$held" && held_live=1
  if [[ -s "$BUILD_ROOT/keysets/mgmt-keys.chain.json" ]]; then
    chain="$(jq -r '.[]? | .payload | @base64d | fromjson | .keys[].data' "$BUILD_ROOT/keysets/mgmt-keys.chain.json" 2>/dev/null)" \
      || { echo "build/keysets/mgmt-keys.chain.json is no chain of key sets."; echo "Run: mise run keysets -- restore"; return 1; }
  fi
  earlier="$(printf '%s\n%s\n' "$held" "$chain" | sed '/^$/d')"
  while IFS=$'\t' read -r name value; do
    [[ -n "$name" ]] || continue
    if [[ -z "$value" ]]; then
      problems+=("mgmt-op-key holds an empty $name, which is no key")
      continue
    fi
    fp="$(printf '%s' "$value" | base64 -d 2>/dev/null | shasum -a 256 | cut -d' ' -f1)"
    if [[ "$value" == "$live" ]]; then
      found=1
    elif [[ -n "$staged" && "$fp" == "$staged" ]] || grep -qxF -- "$value" <<<"$earlier"; then
      :
    else
      problems+=("mgmt-op-key holds $name = $value, which is neither the live key of mgmtd, nor its staged key, nor a key of an earlier mgmt-keys set")
    fi
  done < <(jq -r '((.data // {}) + ((.binaryData // {}) | map_values(@base64d))) | to_entries[] | select(.key | endswith(".pub")) | [.key, .value] | @tsv' <<<"$cm")
  if ((held_live)); then found=1; fi
  ((found == 1)) || problems+=("mgmt-op-key holds no key that equals the live key $live, and the held mgmt-keys set of the cell does not hold it")
  sum="$(jq -r '.metadata.annotations["poc.internal/op-key-sha256"] // ""' <<<"$cm")"
  pods="$(k -n cell-identity-system get pods -l app.kubernetes.io/name=celld -o json)" || { echo "could not read the pods of celld"; return 1; }
  bad="$(jq -r --arg want "$sum" '.items[] | select(.metadata.deletionTimestamp == null)
    | (.metadata.annotations["poc.internal/op-key-sha256"] // "none") as $got | select($got != $want) | "\(.metadata.name) carries the key checksum \($got)"' <<<"$pods")"
  [[ -z "$bad" ]] || problems+=("$bad, and mgmt-op-key has $sum, which celld reads only at start")
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: $fix"
    return 1
  fi
}

# keyset_pin_trails <class> <pin> <held envelope> <render> succeeds when the pin is a set of the class and env of the cell, at or below the version of
# the held envelope, with the held payload when it is at the held version, and a link of build/keysets/<class>.chain.json (the held envelope also
# counts as a link). Without that file only a pin that equals the held payload or the bytes of the render counts. Otherwise it prints the reason and
# fails. A pin only seeds a class that the cell holds no set of, so a pin that trails the held set is no fault.
keyset_pin_trails() {
  local class="$1" pin="$2" held="$3" render="${4:-}" pv hv pclass penv chain="$BUILD_ROOT/keysets/$1.chain.json" payload held_payload
  read -r pclass penv pv < <(jq -r '(.payload | @base64d | fromjson) | "\(.class) \(.env) \((.version.epoch * 1000000000) + .version.counter)"' <<<"$pin" 2>/dev/null) \
    || { echo "keysets-pin of $CELL_NAME holds no $class set that parses"; return 1; }
  hv="$(jq -r '.payload | @base64d | fromjson | (.version.epoch * 1000000000) + .version.counter' <<<"$held" 2>/dev/null)" \
    || { echo "the held $class set of $CELL_NAME does not parse"; return 1; }
  if [[ "$pclass" != "$class" || "$penv" != "$POC_ENV" ]]; then
    echo "keysets-pin of $CELL_NAME holds a $pclass set of env $penv for the $class pin, and the cell is in env $POC_ENV"
    return 1
  fi
  if ((pv > hv)); then
    echo "keysets-pin of $CELL_NAME holds the $class set above the held version, so celld refused the pin or has not read it"
    return 1
  fi
  payload="$(jq -r '.payload' <<<"$pin")"
  held_payload="$(jq -r '.payload' <<<"$held")"
  if ((pv == hv)) && [[ "$payload" != "$held_payload" ]]; then
    echo "keysets-pin of $CELL_NAME holds a $class set at the held version with another payload than the held set, so celld refuses the pin"
    return 1
  fi
  if [[ "$payload" == "$held_payload" || "$pin" == "$render" ]]; then return 0; fi
  if [[ -s "$chain" ]]; then
    keyset_pin_reachable "$chain" "$held" "$payload" && return 0
    echo "keysets-pin of $CELL_NAME holds a $class set that no link of build/keysets/$class.chain.json joins to the held set"
  else
    echo "keysets-pin of $CELL_NAME holds a $class set that is neither the held set nor the render, and build/keysets/$class.chain.json is absent, so the lineage is unknown"
  fi
  return 1
}

# keyset_pin_reachable <chain file> <held envelope> <pin payload> succeeds when the payload is an entry that real links join to the held set: the
# walk starts at the held set and goes back one entry at a time, and an entry joins the walk to the one before only when previousSHA256 names it.
# The oldest entry of a run of links counts, and a break ends the walk.
keyset_pin_reachable() {
  local with
  with="$(jq -c --argjson h "$2" 'if (.[-1].payload // "") == $h.payload then . else . + [$h] end' "$1" 2>/dev/null | keyset_chain_annotate)" || return 1
  printf '%s' "$with" | jq -e --arg p "$3" '. as $c | [range(length - 1; -1; -1)] as $idx
    | (reduce $idx[] as $i ({go: true, ok: false}; if .go then .ok = (.ok or $c[$i].payload == $p) | .go = $c[$i].linked else . end)) | .ok' >/dev/null 2>&1
}

# check_keysets_pin succeeds when ConfigMap cell-identity-system/keysets-pin holds, for each class, a pin that celld takes, and when each running
# celld pod carries the checksum of the pin. For a class that the cell holds a set of (ConfigMap cell-ops-system/keyset-state), the pin must be a
# set of the same class and env at or below the held version, a link of build/keysets/<class>.chain.json (with no file, the held set or the render), and the held payload at the held version: the pin only seeds the
# class, and a key set change needs no render. For any other class the pin equals the bytes that the render of cell-identity prints
# (mgmt_keyset_pin: the key <class>.json of ConfigMap mgmt-system/keysets in management, and no recovery pin while build/recovery/keys.env is
# absent), so a set that management holds and the pin lacks waits for a render.
check_keysets_pin() {
  local fix="CELL=$CELL_NAME mise run cell:up" got class sum pods bad problems=() sums_want sums_got errf rc held live why
  mgmt_keysets_load || { echo "could not read ConfigMap mgmt-system/keysets in management."; echo "Run: mise run harness:status"; return 1; }
  got="$(k -n cell-identity-system get configmap keysets-pin --ignore-not-found -o json)" \
    || { echo "could not read ConfigMap cell-identity-system/keysets-pin."; echo "Run: $fix"; return 1; }
  errf="$(mktemp)" || return 1
  for class in recovery mgmt-keys env-roots; do
    rc=0
    mgmt_keyset_pin "$class" "$POC_ENV" 2>"$errf" || rc=$?
    if ((rc != 0)); then
      problems+=("the render of cell-identity would stop for the $class set: $(tr '\n' ' ' <"$errf")")
      continue
    fi
    held="$(held_keyset_envelope "$class")" || { rm -f "$errf"; echo "could not read ConfigMap cell-ops-system/keyset-state."; echo "Run: $fix"; return 1; }
    live="$(jq -j --arg k "$class.json" '.data[$k] // ""' <<<"${got:-null}" 2>/dev/null)"
    if [[ -n "$held" && -n "$live" ]]; then
      why="$(keyset_pin_trails "$class" "$live" "$held" "$KEYSET_PIN")" || problems+=("$why")
      continue
    fi
    sums_want="$(printf '%s' "$KEYSET_PIN" | shasum -a 256 | cut -d' ' -f1)"
    sums_got="$(printf '%s' "$live" | shasum -a 256 | cut -d' ' -f1)"
    [[ "$sums_want" == "$sums_got" ]] \
      || problems+=("keysets-pin of $CELL_NAME holds the $class set with SHA-256 $sums_got, and the render would print SHA-256 $sums_want, so a newer set waits for a render")
  done
  rm -f "$errf"
  sum="$(jq -r '.metadata.annotations["poc.internal/keysets-pin-sha256"] // "absent"' <<<"${got:-null}")"
  pods="$(k -n cell-identity-system get pods -l app.kubernetes.io/name=celld -o json)" || { echo "could not read the pods of celld"; return 1; }
  bad="$(jq -r --arg want "$sum" '.items[] | select(.metadata.deletionTimestamp == null)
    | (.metadata.annotations["poc.internal/keysets-pin-sha256"] // "absent") as $got | select($got != $want) | "\(.metadata.name) carries the key set checksum \($got)"' <<<"$pods")"
  [[ -z "$bad" ]] || problems+=("$bad, and keysets-pin has $sum, which celld reads only at start")
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: $fix"
    return 1
  fi
}

# check_cell_trust_bundles succeeds when each of the four ConfigMaps spire-trust-bundle* of the cell holds exactly the roots of the held
# env-roots set. A cell that holds no such set passes while mgmtd publishes no env-roots set (ConfigMap mgmt-system/keysets in management,
# which check_keysets_pin reads too), and fails when mgmtd publishes one, because celld has not taken it: the render has not pinned it, or celld
# reads its pins only at start and has not restarted. celld writes the four ConfigMaps from the held set.
check_cell_trust_bundles() {
  local fix="CELL=$CELL_NAME mise run cell:up" held pin want got target ns name errf rc problems=()
  held="$(held_keyset_keys env-roots)" || { echo "could not read ConfigMap cell-ops-system/keyset-state."; echo "Run: $fix"; return 1; }
  if [[ -z "$held" ]]; then
    mgmt_keysets_load || { echo "could not read ConfigMap mgmt-system/keysets in management, so the check cannot tell whether mgmtd publishes an env-roots set."; echo "Run: mise run harness:status"; return 1; }
    errf="$(mktemp)" || return 1
    rc=0
    mgmt_keyset_pin env-roots "$POC_ENV" 2>"$errf" || rc=$?
    if ((rc != 0)); then
      echo "ConfigMap mgmt-system/keysets in management holds an env-roots set that is no valid pin: $(tr '\n' ' ' <"$errf")"
      rm -f "$errf"
      return 1
    fi
    rm -f "$errf"
    [[ -n "$KEYSET_PIN" ]] || return 0
    pin="$(k -n cell-identity-system get configmap keysets-pin --ignore-not-found -o json)" \
      || { echo "could not read ConfigMap cell-identity-system/keysets-pin."; echo "Run: $fix"; return 1; }
    echo "mgmtd publishes an env-roots set, and keyset-state of $CELL_NAME holds none, so celld did not take it."
    if [[ -n "$pin" && -n "$(jq -r '.data["env-roots.json"] // ""' <<<"$pin")" ]]; then
      echo "ConfigMap cell-identity-system/keysets-pin holds env-roots.json, and celld reads its pins only at start, so cell:up does not restart it."
      echo "Run: HARNESS_ONLY=cell-identity CELL=$CELL_NAME mise run cell:restart"
    else
      echo "ConfigMap cell-identity-system/keysets-pin holds no env-roots.json, so the render has not pinned the set."
      echo "Run: $fix"
    fi
    return 1
  fi
  want="$(while IFS= read -r d; do printf '%s' "$d" | base64 -d | shasum -a 256 | cut -d' ' -f1; done <<<"$held" | sort)"
  for target in argocd/spire-trust-bundle-argocd-agent mesh-view-system/spire-trust-bundle-mesh-view \
    observability-system/spire-trust-bundle-otel-uplink cell-identity-system/spire-trust-bundle; do
    ns="${target%%/*}" name="${target#*/}"
    got="$(k -n "$ns" get configmap "$name" -o jsonpath='{.data.bundle\.crt}')" || { problems+=("could not read ConfigMap $target"); continue; }
    got="$(awk '/-----BEGIN CERTIFICATE-----/ { body = ""; next } /-----END CERTIFICATE-----/ { print body; next } { gsub(/[ \t\r]/, ""); body = body $0 }' <<<"$got" \
      | while IFS= read -r b; do printf '%s' "$b" | base64 -d | shasum -a 256 | cut -d' ' -f1; done | sort)"
    [[ "$got" == "$want" ]] || problems+=("ConfigMap $target holds the roots [$(tr '\n' ' ' <<<"$got" | sed 's/ $//')], and the held env-roots set holds [$(tr '\n' ' ' <<<"$want" | sed 's/ $//')]")
  done
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: $fix"
    return 1
  fi
}

# check_registry_published <namespace> checks ConfigMap cell-registry of the namespace, which mgmtd publishes. It must carry
# only the label poc.internal/made-by=mgmtd, hold the record of each cell that mgmtd serves as compact JSON and no other
# record, and hold the live signing key of mgmtd in signers.pub. mgmtd checks the object again every minute, and writes it
# at once after a bind, so the check reads it again for up to REGISTRY_PUBLISHED_WAIT seconds (default 20) before it fails.
# A mismatch names the status of mgmtd and its log.
check_registry_published() {
  local ns="$1" wait="${REGISTRY_PUBLISHED_WAIT:-20}" end problem="" served cm key cell held pub signers
  local next="Run: mise run mgmt -- status, and read the log of mgmtd-0: kubectl --context kind-management -n mgmt-system logs mgmtd-0 -c mgmtd"
  end=$((SECONDS + wait))
  while :; do
    problem=""
    if ! served="$(cd "$ROOT" && mise run mgmt -- records 2>/dev/null)" || ! jq -e 'type == "object"' >/dev/null 2>&1 <<<"$served"; then
      echo "mise run mgmt -- records failed: ${served:-no output}"; echo "$next"; return 1
    fi
    if ! pub="$(mgmt_signing_pub)"; then
      echo "could not read the signing key of mgmtd"; echo "$next"; return 1
    fi
    if ! cm="$(k -n "$ns" get configmap cell-registry -o json 2>&1)"; then
      problem="could not read ConfigMap $ns/cell-registry: $cm"
    elif [[ "$(jq -c '.metadata.labels // {}' <<<"$cm")" != '{"poc.internal/made-by":"mgmtd"}' ]]; then
      problem="ConfigMap $ns/cell-registry has the labels $(jq -c '.metadata.labels // {}' <<<"$cm"), and mgmtd publishes only poc.internal/made-by=mgmtd"
    else
      # The trailing newline belongs to the value, and a command substitution would drop it.
      signers="$(jq -j '.data["signers.pub"] // ""' <<<"$cm"; echo x)"; signers="${signers%x}"
      [[ "$signers" == "$pub"$'\n' ]] || problem="signers.pub of $ns/cell-registry is '${signers%$'\n'}', and mgmtd signs with $pub"
      for cell in $(jq -r 'keys[]' <<<"$served"); do
        key="$cell.dsse.json"
        held="$(jq -c --arg k "$key" '.data[$k] | fromjson' <<<"$cm" 2>/dev/null)" || held=""
        [[ -n "$held" && "$held" == "$(jq -c --arg c "$cell" '.[$c]' <<<"$served")" ]] || problem+="${problem:+; }$cell has another record than mgmtd serves, or none"
      done
      for key in $(jq -r '.data // {} | keys[] | select(endswith(".dsse.json"))' <<<"$cm"); do
        jq -e --arg c "${key%.dsse.json}" 'has($c)' >/dev/null <<<"$served" || problem+="${problem:+; }$ns/cell-registry holds the record ${key%.dsse.json}, which mgmtd does not serve"
      done
    fi
    [[ -n "$problem" ]] || return 0
    if ((SECONDS >= end)); then
      echo "$problem"; echo "$next"; return 1
    fi
    sleep 2
  done
}

# The gateway checks. check_gateway_* need scripts/gw.sh and the functions of scripts/lib.sh and of this file. A
# mismatch prints the command of dependents_of that brings the gateway up to date.

# gateway_status prints the status that cellgw ctl status answers, or the reason on standard output and fails.
gateway_status() {
  local out
  out="$("$ROOT/scripts/gw.sh" status 2>/dev/null)" || { echo "mise run gw -- status failed: $out"; echo "Run: $(dependents_of gateway-nodes)"; return 1; }
  jq -e 'type == "object" and has("epoch")' <<<"$out" >/dev/null 2>&1 \
    || { echo "mise run gw -- status is no gateway status: $out"; echo "Run: $(dependents_of gateway-nodes)"; return 1; }
  printf '%s\n' "$out"
}

# check_gateway_synced succeeds when the store of the gateway reports no error, and envd synced with it within 2 minutes.
# envd syncs at each round, every 10 seconds.
# GATEWAY_SYNC_MAX_AGE is the age in seconds above which the sync of envd counts as late (2 minutes). harness:status uses the same value.
GATEWAY_SYNC_MAX_AGE=120
check_gateway_synced() {
  local status err synced age now
  status="$(gateway_status)" || { echo "$status"; return 1; }
  now="$(node_now)" || { echo "cannot read the time of the node dev-cp-control-plane, so the age of the sync is unknown. Run: docker ps"; return 1; }
  err="$(jq -r '.storeError // ""' <<<"$status")"
  if [[ -n "$err" ]]; then
    echo "the store of the gateway reports '$err'."
    echo "Run: $(dependents_of gateway-store)"
    return 1
  fi
  synced="$(jq -r '.syncedAt // ""' <<<"$status")"
  age="$(jq -n --argjson now "$now" --arg t "$synced" '($now - ($t | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601? // 0))')"
  if [[ -z "$synced" ]] || ((${age%.*} > GATEWAY_SYNC_MAX_AGE)); then
    echo "envd synced with the gateway at '${synced:-never}', which is more than 2 minutes ago."
    echo "Read the log of envd: mise x -- kubectl --context kind-$CELL_NAME -n envd-system logs deploy/envd -c envd. Then run: $(dependents_of gateway-nodes)"
    return 1
  fi
}

# check_gateway_cells succeeds when the gateway runs a --cell-node argument for each live cell with its current node address,
# and for no other cell. check_admit_lists compares the ingress rules of flows N37 and N38. Docker can give a node a new address.
check_gateway_cells() {
  local live cell want arg args problems=()
  live="$(live_cells)" || { echo "$live"; return 1; }
  args="$(k -n gateway-system get statefulset cell-gateway -o json \
    | jq -r '[.spec.template.spec.containers[] | select(.name == "cellgw") | .args[] | select(startswith("--cell-node="))] | .[]')" \
    || { echo "could not read statefulset/cell-gateway"; return 1; }
  for cell in $live; do
    want="$(node_ip "$cell")" || { echo "$want"; return 1; }
    arg="$(grep -- "^--cell-node=$cell=" <<<"$args" || true)"
    [[ "$arg" == "--cell-node=$cell=$want" ]] || problems+=("the node of $cell is $want, but the gateway runs '${arg:-no --cell-node}'")
  done
  for arg in $args; do
    cell="${arg#--cell-node=}"
    cell="${cell%%=*}"
    grep -qx -- "$cell" <<<"$live" || problems+=("the gateway runs $arg, and $cell has no cluster")
  done
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "After a rebuilt cell, run: $(dependents_of gateway-nodes)"
    echo "After a restart of the VM, rebuild the harness: mise run harness:down, then mise run harness:up"
    return 1
  fi
}

# check_gateway_records succeeds when the revision that the gateway holds for each live cell that has a record equals the revision of the record in
# ConfigMap cell-records, which envd verified under the key of mgmtd.
check_gateway_records() {
  local status cm cell have want cells problems=()
  status="$(gateway_status)" || { echo "$status"; return 1; }
  cm="$(k -n spire-system get configmap cell-records -o json)" || { echo "could not read ConfigMap spire-system/cell-records"; return 1; }
  cells="$(live_cells)" || { echo "$cells"; return 1; }
  for cell in $cells; do
    if ! jq -e --arg c "$cell" '.data[$c + ".dsse.json"] != null' <<<"$cm" >/dev/null; then
      # envd writes a record only for a bound cell, so a live cell with no record has not bound yet.
      echo "cell-records holds no record of $cell yet, so $cell has not bound"
      continue
    fi
    want="$(jq -r --arg c "$cell" '.data[$c + ".dsse.json"] | fromjson | .payload' <<<"$cm" | base64 -d | jq -c '[.epoch, .counter]')" \
      || { echo "could not read the record of $cell in cell-records"; return 1; }
    have="$(jq -c --arg c "$cell" '.records[$c] // null | if . == null then null else [.epoch, .counter] end' <<<"$status")"
    [[ "$have" == "$want" ]] || problems+=("the gateway holds the record revision $have of $cell, and cell-records holds $want")
  done
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Read the log of envd: mise x -- kubectl --context kind-$CELL_NAME -n envd-system logs deploy/envd -c envd. If the store of the gateway is lost or corrupt, run: $(dependents_of gateway-store)"
    return 1
  fi
}

# check_celld_streams succeeds when the gateway holds at least one open stream for each live cell. celld opens one stream when it starts, and again at each new SVID.
check_celld_streams() {
  local status cells cell n problems=()
  status="$(gateway_status)" || { echo "$status"; return 1; }
  cells="$(live_cells)" || { echo "$cells"; return 1; }
  for cell in $cells; do
    n="$(jq -r --arg c "$cell" '.streams[$c] // 0' <<<"$status")"
    ((n >= 1)) || problems+=("the gateway holds no stream of $cell. Run: CELL=$cell mise run cell:up")
  done
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    return 1
  fi
}

# check_gateway_spec_key succeeds when the gateway pins the key that mgmtd signs with: ConfigMap mgmt-spec-key of
# gateway-system, and the pod template checksum that follows it.
check_gateway_spec_key() {
  local live stored sum got
  live="$(mgmt_signing_pub 2>&1)" || { echo "$live"; return 1; }
  stored="$(k -n gateway-system get configmap mgmt-spec-key -o jsonpath='{.data.spec\.pub}')" || { echo "could not read ConfigMap gateway-system/mgmt-spec-key"; return 1; }
  sum="$(printf '%s' "$live" | shasum -a 256 | cut -d' ' -f1)"
  got="$(k -n gateway-system get statefulset cell-gateway -o jsonpath='{.spec.template.metadata.annotations.poc\.internal/spec-key-sha256}')" \
    || { echo "could not read statefulset/cell-gateway"; return 1; }
  if [[ "$stored" != "$live" || "$got" != "$sum" ]]; then
    echo "mgmt-signing-pub holds $live, mgmt-spec-key of the gateway holds '$stored', and the pod template carries '$got'."
    echo "Run: $(dependents_of gateway-nodes)"
    return 1
  fi
}

# The cell controller copies the certificate of the host service and the address of the host service, and pins the keys of
# mgmtd. Each can fall behind a restart of the host service, a rebuild or a rotation, so a check reads the copy and the
# pod that uses it. A mismatch prints the render of the cell controller alone, which reads all four again.
cell_controller_fix="CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up"

# check_cell_controller_pin succeeds when ConfigMap cell-controller-system/hostsvc-pin holds the certificate that the host
# service presents, and every running pod of the cell controller carries its SHA-256 in the annotation
# poc.internal/hostsvc-pin-sha256. The process reads the pin once at start.
check_cell_controller_pin() {
  local live got status want pods bad
  live="$("$(hostsvc_serve_script)" pin 2>&1)" || { echo "$live"; echo "Run: mise run hostsvc:serve -- start"; return 1; }
  got="$(k -n cell-controller-system get configmap hostsvc-pin -o jsonpath='{.data.hostsvc\.crt}')" \
    || { echo "could not read ConfigMap cell-controller-system/hostsvc-pin"; return 1; }
  if [[ "$(pem_lines <<<"$got")" != "$(pem_lines <<<"$live")" ]]; then
    echo "ConfigMap cell-controller-system/hostsvc-pin holds another certificate than the host service presents."
    echo "Run: $cell_controller_fix"
    return 1
  fi
  status="$("$(hostsvc_serve_script)" status)" || return 1
  want="$(jq -r '.cert_sha256' <<<"$status")"
  pods="$(k -n cell-controller-system get pods -l app.kubernetes.io/name=cell-controller -o json)" \
    || { echo "could not read the pods of cell-controller in cell-controller-system"; return 1; }
  if [[ "$(jq -r '[.items[] | select(.metadata.deletionTimestamp == null)] | length' <<<"$pods")" == 0 ]]; then
    echo "cell-controller has no running pod in cell-controller-system."
    echo "Run: $cell_controller_fix"
    return 1
  fi
  bad="$(jq -r --arg want "$want" '.items[] | select(.metadata.deletionTimestamp == null)
    | ((.metadata.annotations["poc.internal/hostsvc-pin-sha256"] // "none")) as $got | select($got != $want)
    | "\(.metadata.name) carries the pin digest \($got)"' <<<"$pods")"
  if [[ -n "$bad" ]]; then
    printf '%s\n' "$bad"
    echo "The host service presents $want, and a pod reads the pin only at start."
    echo "Run: $cell_controller_fix"
    return 1
  fi
}

# check_cell_controller_key succeeds when the cell controller pins the keys that mgmtd signs with: ConfigMap mgmt-spec-key holds
# spec.pub equal to the answer of `mise run mgmt -- pubkey` and, while mgmtd stages a key, next.pub equal to stagedKey, and holds
# no next.pub otherwise. The pod template checksum must follow both files. mgmt_signing_pub and mgmt_signing_next_pub make the two
# comparisons with mgmtd.
check_cell_controller_key() {
  local live next stored stored_next sum got
  live="$(mgmt_signing_pub 2>&1)" || { echo "$live"; return 1; }
  next="$(mgmt_signing_next_pub 2>&1)" || { echo "$next"; return 1; }
  stored="$(k -n cell-controller-system get configmap mgmt-spec-key -o jsonpath='{.data.spec\.pub}')" \
    || { echo "could not read ConfigMap cell-controller-system/mgmt-spec-key"; return 1; }
  stored_next="$(k -n cell-controller-system get configmap mgmt-spec-key -o jsonpath='{.data.next\.pub}')" \
    || { echo "could not read ConfigMap cell-controller-system/mgmt-spec-key"; return 1; }
  sum="$(printf '%s' "$live${next:+$'\n'$next}" | shasum -a 256 | cut -d' ' -f1)"
  got="$(k -n cell-controller-system get deployment cell-controller -o jsonpath='{.spec.template.metadata.annotations.poc\.internal/spec-key-sha256}')" \
    || { echo "could not read deployment/cell-controller"; return 1; }
  if [[ "$stored" != "$live" || "$stored_next" != "$next" || "$got" != "$sum" ]]; then
    echo "mgmtd signs with '$live' and stages '${next:-none}', mgmt-spec-key of the cell controller holds '$stored' and '${stored_next:-none}', and the pod template carries '$got'."
    echo "Run: $cell_controller_fix"
    return 1
  fi
}

# check_cell_steps_current succeeds when envd wrote ConfigMap cell-controller-system/cell-steps for the spec that mgmtd signed last,
# with the label poc.internal/made-by=envd. A test that patches the ConfigMap, as a compromised dev-cp could, makes this check fail until
# envd writes its next change.
check_cell_steps_current() { configmap_applied_spec cell-controller-system cell-steps envd; }

# check_cell_controller_address succeeds when the egress rule of flow N42 admits the one address that host.docker.internal has in the
# node container, on HOSTSVC_PORT only (a rule with another port beside it does not count), and the pod runs --hostsvc-addr with the same address. Docker can give the name another
# address after vm:up.
check_cell_controller_address() {
  local want got arg
  want="$(hostsvc_address "$CELL_NAME" 2>&1)" || { echo "$want"; return 1; }
  got="$(k -n cell-controller-system get networkpolicy cell-controller -o json \
    | jq -r --argjson p "$HOSTSVC_PORT" '[.spec.egress[] | select(any(.ports[]; .port == $p)) | select((.ports | length) == 1) | .to[].ipBlock.cidr] | join(" ")')" \
    || { echo "could not read NetworkPolicy cell-controller-system/cell-controller"; return 1; }
  arg="$(k -n cell-controller-system get deployment cell-controller -o json \
    | jq -r '.spec.template.spec.containers[] | select(.name == "cell-controller") | .args[] | select(startswith("--hostsvc-addr="))')" \
    || { echo "could not read deployment/cell-controller"; return 1; }
  if [[ "$got" != "$want/32" || "$arg" != "--hostsvc-addr=$want:$HOSTSVC_PORT" ]]; then
    echo "host.docker.internal is $want in the node, but the policy admits '$got' and the cell controller runs '$arg'."
    echo "Run: $cell_controller_fix"
    return 1
  fi
}

# The checks of the signed bundle sets. A cluster with the bundle role cell or cp runs all five, and a cluster with the role open (management) runs
# only check_store_proxy, because it has no writer and no set. They need scripts/lib.sh.

# bundle_allow_json prints the path of the allow-list data. BUNDLE_ALLOW_JSON names another file, for the tests.
bundle_allow_json() { printf '%s\n' "${BUNDLE_ALLOW_JSON:-$ROOT/internal/bundle/allow.json}"; }

# check_signed_root succeeds when cosign verifies, on this Mac and offline, that mgmtd signed the root that the bundle state of the cluster records
# (mise run bundle -- verify): with the current key of mgmtd, a held key or a key that a planned set retired. A bootstrap state has no signed root.
check_signed_root() {
  local out reason
  if ! out="$(cd "$ROOT" && mise run bundle -- verify --target "$CELL_NAME" 2>&1)"; then
    reason="$(grep '^error:' <<<"$out" | tail -n 1 || true)"
    reason="${reason:-$(tail -n 1 <<<"$out")}"
    printf '%s\n' "$reason"
    # A new set fixes a bootstrap state, a missing state, or a root that only a removed key signed (an owner action after a review). A root that fails cosign
    # says its own command, a set that was signed but never attached needs bundle -- cosign, and a mirror or mgmtd that does not answer needs the harness first.
    if [[ "$reason" == *"that the quorum removed"* ]]; then
      echo "Run: mise run bundle -- publish --target $CELL_NAME --wait"
    elif [[ "$reason" == *"bootstrap root"* || "$reason" == *"no bundle state"* || "$reason" == *"no root digest"* ]]; then
      echo "Run: mise run bundle -- publish --target $CELL_NAME --wait"
    elif [[ "$reason" == *"no signed statement"* ]]; then
      echo "Run: mise run bundle -- cosign --target $CELL_NAME"
    elif [[ "$reason" != *"cosign"* ]]; then
      echo "Run: mise run harness:status"
    fi
    return 1
  fi
}

# check_bundle_guard succeeds when the admission policies that keep Argo CD away from the harness equal the render of components/lib/bundle-guard.sh
# for the role: bundles-spare-harness and its binding in a cell and in dev-cp, and bundles-app-limits and its binding in a cell.
check_bundle_guard() {
  local role docs names comp out rc doc kind name resource live problems
  role="$(bundle_role)" || return 1
  case "$role" in
    cell) names="bundles-spare-harness and bundles-app-limits" comp=cell-identity ;;
    cp) names="bundles-spare-harness" comp=envd ;;
    *) echo "$CELL_NAME has role $role, so it has no bundle guard"; return 1 ;;
  esac
  docs="$("$ROOT/components/lib/bundle-guard.sh" "$role" 2>&1)" || { echo "could not render the guards of role $role: $docs"; return 1; }
  # The harness apply puts the label of the component on each object, so the render needs it too, or the diff would remove it.
  docs="$(COMP="$comp" yq '.metadata.labels["cell.poc.internal/harness"] = strenv(COMP)' <<<"$docs")" || { echo "could not label the guards of role $role"; return 1; }
  rc=0
  out="$(k diff --server-side --force-conflicts -f - <<<"$docs" 2>&1)" || rc=$?
  case "$rc" in
    0) ;;
    1)
      printf '%s\n' "$out" | head -n 40
      echo "The guards $names of $CELL_NAME differ from the render of components/lib/bundle-guard.sh $role."
      echo "Run: CELL=$CELL_NAME mise run cell:up"
      return 1 ;;
    *) echo "kubectl diff failed: $out"; return 1 ;;
  esac
  # The diff shows a field of the render that differs, and not a field that another manager added. So read each live object too: its match conditions,
  # its validations and its rules must equal the render, and its binding may carry no selector, parameter or extra rule that narrows the guard.
  problems=()
  while IFS= read -r doc; do
    [[ -n "$doc" && "$doc" != --- ]] || continue
    kind="$(jq -r .kind <<<"$doc")" name="$(jq -r .metadata.name <<<"$doc")"
    case "$kind" in
      ValidatingAdmissionPolicy) resource=validatingadmissionpolicy ;;
      ValidatingAdmissionPolicyBinding) resource=validatingadmissionpolicybinding ;;
      *) continue ;;
    esac
    if ! live="$(k get "$resource" "$name" -o json 2>&1)"; then
      problems+=("cannot read $kind $name: $live")
      continue
    fi
    jq -e --argjson r "$doc" '
      def rules: [.spec.matchConstraints.resourceRules[]? | {apiGroups, operations, resources}];
      def checks: [.spec.validations[]? | {expression, message}];
      if .kind == "ValidatingAdmissionPolicy" then
        (.spec.matchConditions // []) == ($r.spec.matchConditions // []) and checks == ($r | checks) and rules == ($r | rules)
        and ((.spec.matchConstraints.namespaceSelector // {}) == {} and (.spec.matchConstraints.objectSelector // {}) == {} and (.spec.matchConstraints.excludeResourceRules // []) == [])
      else
        .spec.policyName == $r.spec.policyName and .spec.validationActions == $r.spec.validationActions and (.spec.paramRef // null) == null
        and ((.spec.matchResources // {}) | (.namespaceSelector // {}) == {} and (.objectSelector // {}) == {} and (.resourceRules // []) == [] and (.excludeResourceRules // []) == [])
      end' >/dev/null <<<"$live" || problems+=("$kind $name differs from the render, or narrows its match (a selector, a parameter, an extra condition or another rule)")
  done <<<"$("$ROOT/components/lib/bundle-guard.sh" "$role")"
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# check_store_proxy succeeds when the proxy in front of the bundle store admits the one writer of the role and the reader that Argo CD uses (the
# token client of the repo server), with the audience bundle-store. A cluster with no writer (role open) lists none.
check_store_proxy() {
  local role want sts repo problems
  role="$(bundle_role)" || return 1
  want="$(bundle_store_writer_of "$role")" || return 1
  sts="$(k -n cell-system get statefulset/bundle-store -o json)" || { echo "could not read statefulset/bundle-store in cell-system"; return 1; }
  problems="$(jq -r --arg want "${want:+--writer=$want}" --arg cluster "$CELL_NAME" '
    [.spec.template.spec.containers[] | select(.name == "store-proxy")] as $c
    | if ($c | length) != 1 then "statefulset/bundle-store has no container store-proxy"
      else ($c[0].args // []) as $a
        | ([$a[] | select(startswith("--writer="))]) as $w
        | (if ($a | index("--audience=bundle-store")) == null then "store-proxy lacks --audience=bundle-store" else empty end),
          (if ($a | index("--reader=system:serviceaccount:argocd:argocd-repo-server")) == null then "store-proxy lacks --reader=system:serviceaccount:argocd:argocd-repo-server" else empty end),
          (if $want == "" then (if ($w | length) > 0 then "\($cluster) has no bundle writer, but store-proxy admits \($w | join(" "))" else empty end)
           elif $w != [$want] then "store-proxy admits the writers \(if ($w | length) == 0 then "none" else $w | join(" ") end), want \($want)" else empty end)
      end' <<<"$sts")" || { echo "could not read the arguments of store-proxy"; return 1; }
  repo="$(k -n argocd get deployment/argocd-repo-server -o json)" || { echo "could not read deployment/argocd-repo-server in argocd"; return 1; }
  jq -e --arg up "--upstream=$BUNDLE_STORE_SERVICE" 'any(.spec.template.spec.containers[]; .name == "store-token" and ((.args // []) | index($up)) != null)' >/dev/null <<<"$repo" \
    || problems+="${problems:+$'\n'}deployment/argocd-repo-server has no container store-token with --upstream=$BUNDLE_STORE_SERVICE"
  if [[ -n "$problems" ]]; then
    printf '%s\n' "$problems"
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# check_plane_policies succeeds when each harness plane policy that the allow list names for the role exists with the label
# cell.poc.internal/harness. The apply engine spares these policies, so a missing one is not restored by a bundle.
# With no live cell, the envd render leaves out both plane-cells policies (components/envd/render.sh), so they are not required
# then. check_admit_lists compares their lists with the live cells.
check_plane_policies() {
  local role ns name json live problems=()
  role="$(bundle_role)" || return 1
  live="$(live_cells)" || { echo "$live"; return 1; }
  while read -r ns name; do
    [[ -n "$name" ]] || continue
    [[ "$name" != plane-cells || -n "$live" ]] || continue
    if ! json="$(k -n "$ns" get networkpolicy "$name" -o json 2>/dev/null)"; then
      problems+=("NetworkPolicy $ns/$name is absent")
    elif ! jq -e '(.metadata.labels["cell.poc.internal/harness"] // "") != ""' >/dev/null <<<"$json"; then
      problems+=("NetworkPolicy $ns/$name has no label cell.poc.internal/harness")
    fi
  done < <(jq -r --arg role "$role" '.roles[$role].planePolicies[]? | "\(.namespace) \(.name)"' "$(bundle_allow_json)")
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
}

# check_allow_list_version succeeds when the allow-list digest that the applier of the cluster reports to mgmtd (allowSHA256 of mise run mgmt -- status)
# equals the annotation poc.internal/allow-sha256 of each AppProject of the role, so the project limits and the engine read one list.
check_allow_list_version() {
  local role st reported name ann problems=()
  role="$(bundle_role)" || return 1
  st="$(CELL=management mise run mgmt -- status 2>/dev/null)" || { echo "could not read mise run mgmt -- status. Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"; return 1; }
  case "$role" in
    cell) reported="$(jq -r --arg c "$CELL_NAME" '[.cells[]? | select(.name == $c) | .bundleStatus.allowSHA256 // empty][0] // ""' <<<"$st")" ;;
    cp) reported="$(jq -r '.planeBundleStatus.allowSHA256 // ""' <<<"$st")" ;;
    *) echo "$CELL_NAME has role $role, so it has no allow list"; return 1 ;;
  esac || { echo "mise run mgmt -- status printed no JSON object"; return 1; }
  if [[ -z "$reported" ]]; then
    echo "mgmtd holds no allowSHA256 for $CELL_NAME, so its applier has not reported a bundle state."
    echo "Run: mise run bundle -- publish --target $CELL_NAME --wait"
    return 1
  fi
  for name in $(jq -r --arg role "$role" '.roles[$role].appProjects[]?' "$(bundle_allow_json)"); do
    ann="$(k -n argocd get appproject "$name" -o jsonpath='{.metadata.annotations.poc\.internal/allow-sha256}')" \
      || { echo "could not read AppProject $name in argocd"; return 1; }
    if [[ -z "$ann" ]]; then
      problems+=("AppProject $name has no annotation poc.internal/allow-sha256, and the applier of $CELL_NAME reports allowSHA256 $reported")
    elif [[ "$ann" != "$reported" ]]; then
      problems+=("AppProject $name carries allowSHA256 $ann, and the applier of $CELL_NAME reports allowSHA256 $reported")
    fi
  done
  if ((${#problems[@]} > 0)); then
    printf '%s\n' "${problems[@]}"
    echo "Run: mise run bundle -- publish --target $CELL_NAME --wait"
    # A build does not deploy: the applier reports the allow list of the binary that runs. A named images run leaves build/images.stamp alone, so the
    # next hydrate would refuse. So the hint runs the full images task, rolls the applier of the role and mgmtd, and then publishes.
    echo "If the images of celld, envd and mgmtd are older than this checkout, run first: mise run images (a named run leaves the stamp unchanged), then roll the applier: CELL=$CELL_NAME HARNESS_ONLY=$([[ "$role" == cp ]] && echo envd || echo cell-identity) mise run cell:up, and mgmtd: CELL=management LINK_ONLY=mgmt-api mise run cell:link"
    return 1
  fi
}

# overlay_inputs prints one JSON line for each key of ConfigMap envd-system/local-revocations in dev-cp: {key, ok, reason} for an entry
# that does not verify, and {key, ok, id, cell, record, issuedAt} for one that does. An entry verifies when one of the operator keys
# that envd pins signed it, it names the env of the harness, and its key is <id>.json. The keys file holds public keys only. A
# failed read prints the reason on standard error and returns 1. An absent ConfigMap prints nothing.
overlay_inputs() {
  local cm pinned dir item key value out
  cm="$(kubectl --context kind-dev-cp -n envd-system get configmap local-revocations --ignore-not-found -o json)" \
    || { echo "could not read ConfigMap envd-system/local-revocations in dev-cp. Run: mise run harness:status" >&2; return 1; }
  [[ -n "$cm" ]] || return 0
  pinned="$(operator_pin dev-cp envd)" \
    || { echo "could not read the pin $(operator_pin_name dev-cp envd). Run: mise run harness:status" >&2; return 1; }
  dir="$(mktemp -d)" || { echo "could not make a temporary directory" >&2; return 1; }
  printf '%s\n' "$pinned" | tr , '\n' >"$dir/keys"
  while IFS= read -r item; do
    key="$(jq -r .key <<<"$item")"
    value="$(jq -r .value <<<"$item")"
    if [[ -z "$pinned" ]]; then
      jq -nc --arg key "$key" '{key: $key, ok: false, reason: "envd pins no operator key"}'
    elif ! out="$(printf '%s' "$value" | (cd "$ROOT" && mise run operatorctl -- verify --keys "$dir/keys") 2>/dev/null)"; then
      jq -nc --arg key "$key" '{key: $key, ok: false, reason: "the entry does not verify against the pinned operator keys"}'
    else
      jq -c --arg key "$key" --arg env "${POC_ENV:-}" 'if .env != $env then {key: $key, ok: false, reason: "the entry names the env \(.env), and the harness is \($env)"}
        elif $key != "\(.id).json" then {key: $key, ok: false, reason: "the key is not <id>.json of the entry"}
        else {key: $key, ok: true, id, cell, record, issuedAt} end' <<<"$out"
    fi
  done < <(jq -c '(.data // {}) | to_entries[]' <<<"$cm")
  rm -rf "$dir"
}

# check_overlay_inputs fails when a key of ConfigMap envd-system/local-revocations in dev-cp holds no entry that verifies against the
# operator keys that envd pins. envd refuses such an entry and counts it.
check_overlay_inputs() {
  local lines bad
  lines="$(overlay_inputs)" || return 1
  bad="$(jq -r 'select(.ok | not) | "\(.key): \(.reason)"' <<<"$lines")" || { echo "could not read the entries of the overlay inputs"; return 1; }
  [[ -z "$bad" ]] && return 0
  echo "ConfigMap envd-system/local-revocations in dev-cp holds entries that envd refuses:"
  echo "$bad"
  echo "Delete each key with: mise x -- kubectl --context kind-dev-cp -n envd-system patch configmap local-revocations --type=merge -p '{\"data\":{\"<key>\":null}}'. Then sign the revocation again with: mise run revoke -- local --cell <cell>"
  return 1
}

# check_operator_pins compares every operator key pin with ConfigMap mgmt-system/operator-pub of management: envd, the gateway and
# the SPIRE server of dev-cp, and mgmtd in management. The server pin does not apply while no cell is live, because server.conf then
# has no cluster_jwt section.
check_operator_pins() {
  local cm keys want which cluster pinned applies differ=() mgmtd_differs=false
  cm="$(operator_pub_cm)" || { echo "could not read ConfigMap mgmt-system/operator-pub in management. Run: mise run harness:status"; return 1; }
  [[ -n "$cm" ]] || { echo "ConfigMap mgmt-system/operator-pub is absent in management. The owner creates the operator key once with: mise run operator:create-key. To rebuild with the existing key, run: mise run operator:restore-key"; return 1; }
  keys="$(operator_keys_of "$cm" 2>&1)" || { echo "$keys"; return 1; }
  want="$(printf '%s\n' "$keys" | LC_ALL=C sort | paste -sd, -)"
  for which in envd gateway server mgmtd; do
    cluster=dev-cp
    [[ "$which" != mgmtd ]] || cluster=management
    if [[ "$which" == server ]]; then
      applies="$(operator_server_pin dev-cp)" || { echo "could not read the pin $(operator_pin_name dev-cp server). Run: mise run harness:status"; return 1; }
      [[ "$applies" != none ]] || continue
    fi
    pinned="$(operator_pin "$cluster" "$which")" || { echo "could not read the pin $(operator_pin_name "$cluster" "$which"). Run: mise run harness:status"; return 1; }
    [[ "$pinned" != "$want" ]] || continue
    if [[ -z "$pinned" ]]; then differ+=("$(operator_pin_name "$cluster" "$which") (absent)"); else differ+=("$(operator_pin_name "$cluster" "$which")"); fi
    [[ "$which" != mgmtd ]] || mgmtd_differs=true
  done
  ((${#differ[@]} > 0)) || return 0
  echo "these pins hold other keys than ConfigMap mgmt-system/operator-pub: $(printf '%s; ' "${differ[@]}" | sed 's/; $//')."
  echo "Compare them with the secret manager: mise run operator:check-key. If operator-pub holds the right key, render the pins with: OPERATOR_KEY_ACCEPT_CHANGE=1 CELL=dev-cp mise run cell:up"
  [[ "$mgmtd_differs" != true ]] || echo "Then render the pin of mgmtd with: OPERATOR_KEY_ACCEPT_CHANGE=1 CELL=management LINK_ONLY=mgmt-api mise run cell:link"
  return 1
}

# approvers_version_of <envelope JSON> prints "<env> <epoch>.<counter>" of an approver directory envelope, or fails when it is no directory.
approvers_version_of() {
  jq -er 'select(.payloadType == "application/vnd.poc.approver-directory+json") | .payload | @base64d | fromjson
    | select((.env | type) == "string" and (.version.epoch | type) == "number" and (.version.counter | type) == "number")
    | "\(.env) \(.version.epoch).\(.version.counter)"' <<<"$1" 2>/dev/null
}

# The harness applies its components without Argo CD, so cell:verify compares them with the bundle. Some fields are not a plain render: the pins of
# cell-identity only anchor a first set and may lag behind what mgmtd holds, and celld writes the trust bundles of its four components from the held
# env-roots set. The comparison follows the live value of those fields, and the dedicated checks stay the authority (check_approvers_pin,
# check_keysets_pin, check_op_key_pinned and check_cell_trust_bundles). Every other field, and every other object, stays in the comparison.
check_harness_drift() {
  local bundle="$BUNDLES/$1/manifests.yaml" file out rc
  [[ -f "$bundle" ]] || { echo "no $bundle. Run: $(fix_command "$1")"; return 1; }
  file="$bundle"
  case "$1" in
    cell-identity|otel-uplink|mesh-view|argocd-agent)
      file="$(mktemp)" || { echo "could not make a temporary file"; return 1; }
      follow_live_anchors "$1" "$bundle" "$file" || { rm -f "$file"; return 1; }
      ;;
  esac
  out="$(k diff --server-side --force-conflicts -f "$file" 2>&1)"
  rc=$?
  [[ "$file" == "$bundle" ]] || rm -f "$file"
  case "$rc" in
    0) return 0 ;;
    1) printf '%s\n' "$out" | head -n 40; echo "Run: $(fix_command "$1")"; return 1 ;;
    *) echo "kubectl diff failed: $out"; return 1 ;;
  esac
}

# yq_set <file> <selector> <path> <value> sets the string at the path of the documents that the selector picks.
yq_set() {
  VAL="$4" yq -i "(select($2) | $3) = strenv(VAL)" "$1"
}

# follow_live_cm <file> <name> <data key>... gives ConfigMap <name> of the file the live data of the keys, and the live digest annotation
# poc.internal/<annotation>. An absent object keeps the render, so the diff shows it as missing.
follow_live_cm() {
  local file="$1" name="$2" ann="$3" cm key val sum sel
  shift 3
  cm="$(k -n cell-identity-system get configmap "$name" --ignore-not-found -o json)" || { echo "could not read ConfigMap $name in cell-identity-system"; return 1; }
  [[ -n "$cm" ]] || return 0
  sel=".kind == \"ConfigMap\" and .metadata.name == \"$name\""
  for key in "$@"; do
    val="$(jq -j --arg k "$key" '.data[$k] // empty' <<<"$cm"; printf x)"
    val="${val%x}"
    [[ -z "$val" ]] || yq_set "$file" "$sel" ".data[\"$key\"]" "$val" || return 1
  done
  sum="$(jq -r --arg k "$ann" '.metadata.annotations[$k] // empty' <<<"$cm")"
  [[ -z "$sum" ]] || yq_set "$file" "$sel" ".metadata.annotations[\"$ann\"]" "$sum" || return 1
}

# follow_live_anchors <component> <bundle> <out> writes the bundle with the live value in place of the render for the fields that the component
# does not own. For cell-identity: the data and the digest annotation of ConfigMaps approvers-pin, keysets-pin and mgmt-op-key, and the same
# annotations in the pod template of Deployment celld. For the four components with a trust bundle, while the cell holds an env-roots set: the
# bundle.crt of each ConfigMap spire-trust-bundle*, which celld writes.
follow_live_anchors() {
  local comp="$1" ann dep tsum entry ns name cm pem
  cp "$2" "$3" || return 1
  if [[ "$comp" == cell-identity ]]; then
    follow_live_cm "$3" approvers-pin poc.internal/approvers-pin-sha256 directory.json || return 1
    follow_live_cm "$3" keysets-pin poc.internal/keysets-pin-sha256 recovery.json mgmt-keys.json env-roots.json || return 1
    follow_live_cm "$3" mgmt-op-key poc.internal/op-key-sha256 op.pub op.next.pub || return 1
    dep="$(k -n cell-identity-system get deployment celld --ignore-not-found -o json)" || { echo "could not read Deployment celld in cell-identity-system"; return 1; }
    if [[ -n "$dep" ]]; then
      for ann in poc.internal/approvers-pin-sha256 poc.internal/keysets-pin-sha256 poc.internal/op-key-sha256; do
        tsum="$(jq -r --arg k "$ann" '.spec.template.metadata.annotations[$k] // empty' <<<"$dep")"
        [[ -z "$tsum" ]] || yq_set "$3" '.kind == "Deployment" and .metadata.name == "celld"' ".spec.template.metadata.annotations[\"$ann\"]" "$tsum" || return 1
      done
    fi
  fi
  [[ -n "$(held_keyset_keys env-roots)" ]] || return 0
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    ns="${entry%%/*}" name="${entry#*/}"
    cm="$(k -n "$ns" get configmap "$name" --ignore-not-found -o json)" || { echo "could not read ConfigMap $name in $ns"; return 1; }
    [[ -n "$cm" ]] || continue
    pem="$(jq -j '.data["bundle.crt"] // empty' <<<"$cm"; printf x)"
    pem="${pem%x}"
    [[ -z "$pem" ]] || yq_set "$3" ".kind == \"ConfigMap\" and .metadata.name == \"$name\"" '.data["bundle.crt"]' "$pem" || return 1
  done < <(yq 'select(.kind == "ConfigMap" and (.metadata.name | test("^spire-trust-bundle"))) | .metadata.namespace + "/" + .metadata.name' "$2")
}

# check_approvers_pin succeeds when ConfigMap approvers-pin of cell-identity-system holds a directory envelope that parses, names the env of the harness
# and has a version at or below the one that celld holds in ConfigMap cell-ops-system/approval-state. A cell with no pin and no held directory passes, because
# the owner has not made the directory yet (harness:status reports a cell that lacks the directory of mgmtd).
check_approvers_pin() {
  local pin held pv hv env
  pin="$(k -n cell-identity-system get configmap approvers-pin --ignore-not-found -o 'jsonpath={.data.directory\.json}')" \
    || { echo "could not read ConfigMap approvers-pin in cell-identity-system. Run: mise run harness:status"; return 1; }
  held="$(k -n cell-ops-system get configmap approval-state --ignore-not-found -o 'jsonpath={.data.directory\.json}')" \
    || { echo "could not read ConfigMap approval-state in cell-ops-system. Run: mise run harness:status"; return 1; }
  if [[ -z "$pin" ]]; then
    [[ -z "$held" ]] && return 0
    echo "ConfigMap approvers-pin of $CELL_NAME is absent, and celld holds a directory. Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
  pv="$(approvers_version_of "$pin")" || { echo "ConfigMap approvers-pin of $CELL_NAME holds no approver directory envelope that parses. Run: mise run approvers -- show, then CELL=$CELL_NAME mise run cell:up"; return 1; }
  env="${pv%% *}"
  if [[ "$env" != "$POC_ENV" ]]; then
    echo "ConfigMap approvers-pin of $CELL_NAME names the env $env, and the harness runs the env $POC_ENV. Run: CELL=$CELL_NAME mise run cell:up"
    return 1
  fi
  [[ -n "$held" ]] || return 0
  hv="$(approvers_version_of "$held")" || { echo "ConfigMap approval-state of $CELL_NAME holds no approver directory envelope that parses. $(approval_state_recovery "$CELL_NAME")"; return 1; }
  if ! jq -en --arg p "${pv#* }" --arg h "${hv#* }" '($p | split(".") | map(tonumber)) as $a | ($h | split(".") | map(tonumber)) as $b | $a <= $b' >/dev/null; then
    echo "the pin of $CELL_NAME is version ${pv#* }, which is above version ${hv#* } that celld holds, so celld has refused the directory or has not read it yet. Read the line approvers_refused in the log of celld: mise x -- kubectl --context kind-$CELL_NAME -n cell-identity-system logs deploy/celld. Then run: mise run harness:status. A cell more than 8 changes behind needs this recovery. $(approval_state_recovery "$CELL_NAME")"
    return 1
  fi
}

# check_root_guard succeeds when ConfigMap bundle-state of the cluster carries no annotation cell.poc.internal/root-guard. The break glass of
# BUNDLE_PUBLISH_UNSIGNED=1 sets it, and the next write of the bundle engine drops it. While it stays, the root guard does not restore a moved root tag.
check_root_guard() {
  local role ns value
  role="$(bundle_role)" || return 1
  ns="$(bundle_state_ns "$role")" || return 1
  value="$(k -n "$ns" get configmap bundle-state --ignore-not-found -o 'jsonpath={.metadata.annotations.cell\.poc\.internal/root-guard}')" \
    || { echo "could not read ConfigMap bundle-state in $ns of $CELL_NAME. Run: mise run harness:status"; return 1; }
  [[ -z "$value" ]] && return 0
  echo "ConfigMap bundle-state of $CELL_NAME carries cell.poc.internal/root-guard=$value, so the root guard does not restore a moved root tag."
  echo "Run: mise run bundle -- publish --target $CELL_NAME --wait, or remove the pause with: mise x -- kubectl --context kind-$CELL_NAME -n $ns annotate configmap bundle-state cell.poc.internal/root-guard-"
  return 1
}

# check_agent_ban fails unless the container agent-ban in each SPIRE server pod of dev-cp is Ready and has restart count 0. The
# container has no probe of its own, so a stopped ban loop shows only here. With no live cell the render leaves the container out,
# so an absent container passes then, and a present container must still be Ready.
check_agent_ban() {
  local pods pod json state cells bad=()
  cells="$(live_cells)" || { echo "$cells"; return 1; }
  pods="$(spire_server_pods dev-cp 2>&1)" || { echo "$pods"; return 1; }
  for pod in $pods; do
    if ! json="$(kubectl --context kind-dev-cp -n spire-system get pod "$pod" -o json)"; then
      bad+=("could not read pod $pod in dev-cp. Run: mise run harness:status")
      continue
    fi
    if ! state="$(jq -r '[.status.containerStatuses[]? | select(.name == "agent-ban")][0] | if . == null then "absent" else "\(.ready) \(.restartCount)" end' <<<"$json")"; then
      bad+=("pod $pod in dev-cp is no JSON object")
      continue
    fi
    case "$state" in
      "true 0") ;;
      absent) [[ -z "$cells" ]] \
        || bad+=("pod $pod in dev-cp has no container agent-ban, so nothing bans the agents of a revoked cell. Run: CELL=dev-cp mise run cell:up") ;;
      *) bad+=("container agent-ban in $pod of dev-cp reports ready=${state% *} and restart count ${state#* }, and it has no probe of its own. Read its log: mise x -- kubectl --context kind-dev-cp -n spire-system logs $pod -c agent-ban. Then run: CELL=dev-cp mise run cell:restart") ;;
    esac
  done
  ((${#bad[@]} > 0)) || return 0
  printf '%s\n' "${bad[@]}"
  return 1
}

# spire_pod_state <pods JSON> <pod> prints ready, not-ready, terminating or absent for the pod of the list.
spire_pod_state() {
  jq -r --arg p "$2" '[.items[]? | select(.metadata.name == $p)][0] | if . == null then "absent"
    elif .metadata.deletionTimestamp != null then "terminating"
    elif any(.status.conditions[]?; .type == "Ready" and .status == "True") then "ready" else "not-ready" end' <<<"$1"
}

# check_spire_servers fails unless each SPIRE server pod of SPIRE_SERVER_REPLICAS is Ready, every pod serves the same trust bundle, and,
# with SPIRE_UPSTREAM=disk, each pod signs through an intermediate CA of its own. For each ordinal n, Secret spire-upstream must then hold
# intermediate-cert-<n>, valid for more than 7 days, and the active X.509 authority of spire-server-<n> must chain to it. A missing key
# names the owner step that makes the pair of each ordinal. The check reads only the certificates of the Secret.
check_spire_servers() {
  local pods pod n list state bundle first="" ski seen=" " certs='{}' cert info left want bad=() owner
  owner="The owner runs: CELL=$CELL_NAME mise run pki:rotate-intermediate -- --all. It reads the root CA key, so no unattended step runs it."
  pods="$(spire_server_pods 2>&1)" || { echo "$pods"; return 1; }
  list="$(k -n spire-system get pods -l app.kubernetes.io/name=spire-server -o json 2>/dev/null)" \
    || { echo "could not list the SPIRE server pods of $CELL_NAME. Run: mise run harness:status"; return 1; }
  if [[ "${SPIRE_UPSTREAM:-}" == disk ]]; then
    certs="$(k -n spire-system get secret spire-upstream -o json 2>/dev/null | jq -c '.data // {} | with_entries(select(.key | startswith("intermediate-cert-")))')" \
      || { echo "could not read Secret spire-system/spire-upstream. Run: CELL=$CELL_NAME mise run secrets:connect"; return 1; }
  fi
  for pod in $pods; do
    n="${pod#spire-server-}"
    state="$(spire_pod_state "$list" "$pod")"
    if [[ "$state" != ready ]]; then
      bad+=("pod $pod of $CELL_NAME is $state. Read: mise x -- kubectl --context kind-$CELL_NAME -n spire-system describe pod $pod")
      continue
    fi
    bundle="$(k -n spire-system exec "$pod" -c spire-server -- /opt/spire/bin/spire-server bundle show -socketPath /run/spire/sockets/api.sock -format pem 2>/dev/null | pem_lines)"
    if [[ -z "$bundle" ]]; then
      bad+=("could not read the trust bundle of $pod")
      continue
    fi
    if [[ -z "$first" ]]; then
      first="$bundle"
    elif [[ "$bundle" != "$first" ]]; then
      bad+=("$pod serves another trust bundle than the first Ready server, so an agent sees another root set on each server. Run: CELL=$CELL_NAME mise run cell:restart")
    fi
    [[ "${SPIRE_UPSTREAM:-}" == disk ]] || continue
    ski="$(k -n spire-system exec "$pod" -c spire-server -- /opt/spire/bin/spire-server localauthority x509 show -socketPath /run/spire/sockets/api.sock -output json 2>/dev/null \
      | jq -r '.active.upstream_authority_subject_key_id // ""' 2>/dev/null)" || ski=""
    if [[ -z "$ski" ]]; then
      bad+=("could not read the active X.509 authority of $pod")
      continue
    fi
    [[ "$seen" != *" $ski "* ]] || bad+=("$pod signs through the intermediate $ski of another server, so one key serves two servers. $owner")
    seen+="$ski "
    cert="$(jq -r --arg k "intermediate-cert-$n" '.[$k] // empty' <<<"$certs")"
    if [[ -z "$cert" ]]; then
      bad+=("Secret spire-system/spire-upstream holds no intermediate-cert-$n, so $pod has no intermediate CA of its own. $owner")
      continue
    fi
    if ! info="$(printf '%s' "$cert" | base64 -d | (cd "$ROOT" && mise run pki -- info) 2>/dev/null)"; then
      bad+=("pkigen could not read intermediate-cert-$n of Secret spire-system/spire-upstream")
      continue
    fi
    left="$(jq -r '((.not_after | fromdateiso8601) - now) / 86400 | floor' <<<"$info")"
    want="$(jq -r .subject_key_id <<<"$info")"
    ((left > 7)) || bad+=("the intermediate CA of $pod expires at $(jq -r .not_after <<<"$info"), in $left days. The owner runs: CELL=$CELL_NAME mise run pki:rotate-intermediate -- --server $n. It reads the root CA key, so no unattended step runs it.")
    # The server reads its files only when it signs a CA, so its active CA can still chain to an older intermediate than the Secret holds.
    [[ "$ski" == "$want" ]] || bad+=("the active X.509 authority of $pod has the upstream authority '$ski', and intermediate-cert-$n holds $want. Run: CELL=$CELL_NAME mise run cell:restart")
  done
  ((${#bad[@]} > 0)) || return 0
  printf '%s\n' "${bad[@]}"
  return 1
}

# check_spire_datastore fails unless, with SPIRE_DATASTORE=postgres, StatefulSet spire-datastore is Ready at its current revision, its
# volume claim is Bound, Secret spire-datastore holds the key password, and no password rotation stopped halfway (build/gate/m13-rotation).
# The check reads only the names of the keys of the Secret. With SQLite it passes.
check_spire_datastore() {
  local sts phase keys bad=()
  [[ "${SPIRE_DATASTORE:-sqlite3}" == postgres ]] || return 0
  sts="$(k -n spire-system get statefulset spire-datastore -o json 2>/dev/null)" \
    || { echo "StatefulSet spire-system/spire-datastore of $CELL_NAME cannot be read. Run: CELL=$CELL_NAME mise run cell:up"; return 1; }
  jq -e '(.status.readyReplicas // 0) == 1 and .status.currentRevision == .status.updateRevision' >/dev/null 2>&1 <<<"$sts" \
    || bad+=("statefulset/spire-datastore of $CELL_NAME is not Ready at its current revision. Read: mise x -- kubectl --context kind-$CELL_NAME -n spire-system describe pod spire-datastore-0")
  phase="$(k -n spire-system get pvc data-spire-datastore-0 -o json 2>/dev/null | jq -r '.status.phase // ""' 2>/dev/null)" || phase=""
  [[ "$phase" == Bound ]] || bad+=("PersistentVolumeClaim spire-system/data-spire-datastore-0 is '${phase:-missing}', not Bound. Read: mise x -- kubectl --context kind-$CELL_NAME -n spire-system describe pvc data-spire-datastore-0")
  keys="$(k -n spire-system get secret spire-datastore -o json 2>/dev/null | jq -r '.data // {} | keys | join(" ")' 2>/dev/null)" || keys=""
  [[ " $keys " == *" password "* ]] \
    || bad+=("Secret spire-system/spire-datastore holds no key password, so no server can sign in. Wait for ExternalSecret spire-datastore, or run: mise run spire:rotate-datastore-password -- --init. Then run: mise run spire:rotate-datastore-password")
  [[ ! -e "$BUILD_ROOT/gate/m13-rotation" ]] \
    || bad+=("a password rotation of the datastore did not finish, because build/gate/m13-rotation exists. Run: mise run spire:rotate-datastore-password")
  ((${#bad[@]} > 0)) || return 0
  printf '%s\n' "${bad[@]}"
  return 1
}

# check_attest_gate compares the live gate with the rule of the render. While a cell of SPIRE_AGENT_CELLS is live, the server config must
# bind 127.0.0.1 and trust PROXY headers from 127.0.0.1/32 alone, Service spire-server must send its one port 8081 to the container port
# gate, and the container attest-gate of each server pod must be Ready. With no live cell, the server binds 0.0.0.0 with no trusted CIDR,
# and the Service targets grpc.
check_attest_gate() {
  local port conf ports list pods pod state bad=() fix="Run: CELL=$CELL_NAME mise run cell:up"
  port="$(spire_api_port 2>&1)" || { echo "$port"; return 1; }
  conf="$(k -n spire-system get configmap spire-server -o jsonpath='{.data.server\.conf}' 2>/dev/null)" \
    || { echo "could not read ConfigMap spire-system/spire-server of $CELL_NAME"; return 1; }
  ports="$(k -n spire-system get service spire-server -o json 2>/dev/null | jq -c '[.spec.ports[]? | {port, targetPort}]' 2>/dev/null)" \
    || { echo "could not read Service spire-system/spire-server of $CELL_NAME"; return 1; }
  if [[ "$port" != 8082 ]]; then
    { grep -qE '^[[:space:]]*bind_address = "0\.0\.0\.0"$' <<<"$conf" && [[ "$(grep -cE '^[[:space:]]*bind_address' <<<"$conf")" == 1 ]]; } || bad+=("no cell is live, and the server config of $CELL_NAME does not bind 0.0.0.0. $fix")
    ! grep -q 'proxy_protocol_trusted_cidrs' <<<"$conf" || bad+=("no cell is live, and the server config of $CELL_NAME still trusts PROXY headers. $fix")
    jq -e '. == [{"port": 8081, "targetPort": "grpc"}]' >/dev/null <<<"$ports" || bad+=("no cell is live, and Service spire-server sends $ports, not port 8081 to grpc. $fix")
  else
    { grep -qE '^[[:space:]]*bind_address = "127\.0\.0\.1"$' <<<"$conf" && [[ "$(grep -cE '^[[:space:]]*bind_address' <<<"$conf")" == 1 ]]; } \
      || bad+=("a cell is live, and the server config of $CELL_NAME does not bind 127.0.0.1, so a client can skip the attest gate. $fix")
    [[ "$(grep -E '^[[:space:]]*proxy_protocol_trusted_cidrs' <<<"$conf" | tr -d '[:space:]')" == 'proxy_protocol_trusted_cidrs=["127.0.0.1/32"]' ]] \
      || bad+=("a cell is live, and the server config of $CELL_NAME does not trust PROXY headers from 127.0.0.1/32 alone. $fix")
    jq -e '. == [{"port": 8081, "targetPort": "gate"}]' >/dev/null <<<"$ports" \
      || bad+=("a cell is live, and Service spire-server sends $ports, not its one port 8081 to the container port gate. $fix")
    pods="$(spire_server_pods 2>&1)" || { echo "$pods"; return 1; }
    list="$(k -n spire-system get pods -l app.kubernetes.io/name=spire-server -o json 2>/dev/null)" \
      || { echo "could not list the SPIRE server pods of $CELL_NAME"; return 1; }
    for pod in $pods; do
      state="$(jq -r --arg p "$pod" '[.items[]? | select(.metadata.name == $p)][0] as $i | if $i == null then "absent"
        else ([$i.status.containerStatuses[]? | select(.name == "attest-gate")][0] | if . == null then "no-gate" elif .ready then "ready" else "not-ready" end) end' <<<"$list")"
      case "$state" in
        ready) ;;
        absent) bad+=("pod $pod of $CELL_NAME does not exist, so its attest gate does not run") ;;
        no-gate) bad+=("pod $pod of $CELL_NAME has no container attest-gate. $fix") ;;
        *) bad+=("the container attest-gate of $pod is not Ready, so its loopback dial to the server fails. Read: mise x -- kubectl --context kind-$CELL_NAME -n spire-system logs $pod -c attest-gate") ;;
      esac
    done
  fi
  ((${#bad[@]} > 0)) || return 0
  printf '%s\n' "${bad[@]}"
  return 1
}

# spire_status <cluster> prints the field spire of the status of the cluster as one JSON object: servers {ready, want} (the Ready pods of
# SPIRE_SERVER_REPLICAS in cells/<cluster>.env), datastore (true when spire-datastore-0 is Ready, null without SPIRE_DATASTORE=postgres),
# gate (for each pod: true when its container attest-gate is Ready, false when it is not, null when the pod has none), limitedSources (for
# each pod: the last value of cluster_jwt.sources.limited in the Prometheus of lgtm, null when it cannot be read) and problems. A source
# with an empty failure bucket is a refusal by design, so limitedSources only reports.
spire_status() {
  local cluster="$1" pods list='' datastore_on=false ds='' limited='' query problems=()
  pods="$(spire_server_pods "$cluster" 2>&1)" || { jq -nc --arg e "$pods" '{servers: null, datastore: null, gate: {}, limitedSources: null, problems: [$e]}'; return 0; }
  [[ "$(sed -n 's/^SPIRE_DATASTORE=//p' "$ROOT/cells/$cluster.env" 2>/dev/null | tail -n 1)" != postgres ]] || datastore_on=true
  list="$(kubectl --context "kind-$cluster" -n spire-system get pods -l app.kubernetes.io/name=spire-server -o json 2>/dev/null)" \
    || { problems+=("could not list the SPIRE server pods of $cluster. Run: CELL=$cluster mise run cell:verify"); list=''; }
  if [[ "$datastore_on" == true ]]; then
    ds="$(kubectl --context "kind-$cluster" -n spire-system get pod spire-datastore-0 -o json 2>/dev/null)" || ds=''
  fi
  query="max by (service_instance_id) (last_over_time(cluster_jwt_sources_limited{k8s_cluster_name=\"$cluster\"}[2m]))"
  limited="$(kubectl --context kind-management -n observability-system exec lgtm-0 -c lgtm -- curl -s --max-time 20 \
    --data-urlencode "query=$query" http://127.0.0.1:9090/api/v1/query 2>/dev/null \
    | jq -c '[.data.result[]? | select(.metric.service_instance_id != null) | {key: .metric.service_instance_id, value: (.value[1] | tonumber)}] | from_entries' 2>/dev/null)" || limited=''
  jq -nc --arg cluster "$cluster" --arg pods "$pods" --arg list "$list" --argjson dson "$datastore_on" --arg ds "$ds" --arg limited "$limited" \
    --argjson problems "$(printf '%s\n' "${problems[@]+"${problems[@]}"}" | jq -Rsc 'split("\n") | map(select(length > 0))')" '
    def ready: .metadata.deletionTimestamp == null and any(.status.conditions[]?; .type == "Ready" and .status == "True");
    ($pods | split("\n") | map(select(length > 0))) as $want
    | (try ($list | fromjson | .items) catch null) as $items
    | (if $items == null then null else [$items[] | select(.metadata.name as $n | $want | index($n)) | select(ready)] | length end) as $ready
    | (if $dson | not then null elif $ds == "" then false else (try ($ds | fromjson | ready) catch false) end) as $datastore
    | (if $items == null then {} else reduce $want[] as $p ({}; .[$p] = ([$items[] | select(.metadata.name == $p)][0]
        | if . == null then null else ([.status.containerStatuses[]? | select(.name == "attest-gate")][0] | if . == null then null else .ready end) end)) end) as $gate
    | {servers: (if $ready == null then null else {ready: $ready, want: ($want | length)} end),
       datastore: $datastore,
       gate: $gate,
       limitedSources: (if $limited == "" then null else (try ($limited | fromjson) catch null) end),
       problems: ($problems
         + (if $ready != null and $ready < ($want | length) then ["\($ready) of \($want | length) SPIRE servers of \($cluster) are Ready, so the agents lose their spare server. Run: CELL=\($cluster) mise run cell:verify"] else [] end)
         + (if $datastore == false then ["the datastore spire-datastore-0 of \($cluster) is not Ready, so no SPIRE server can read or write entries and agents. Read: mise x -- kubectl --context kind-\($cluster) -n spire-system describe pod spire-datastore-0"] else [] end)
         + [$gate | to_entries[] | select(.value == false) | "the container attest-gate of \(.key) in \($cluster) is not Ready. Read: mise x -- kubectl --context kind-\($cluster) -n spire-system logs \(.key) -c attest-gate"])}'
}

# The checks of the least privilege policies (admission_bound to store_settings_legacy) read the render of the component admission in
# build/<cluster>/bundles/admission and the rules file internal/admission/rules.json (ADMISSION_RULES_JSON names another one).

# admission_binding_names prints the name of each ValidatingAdmissionPolicyBinding that the render of admission holds for $CELL, one on each line.
# The count follows the render of the bundle role, so no check holds a number.
admission_binding_names() {
  local bundle="$BUNDLES/admission/manifests.yaml"
  [[ -f "$bundle" ]] || { echo "no $bundle. Run: $(fix_command admission)"; return 1; }
  yq -N 'select(.kind == "ValidatingAdmissionPolicyBinding") | .metadata.name' "$bundle" | sort
}

# admission_bindings_live prints the ValidatingAdmissionPolicyBindings with the harness label admission, as one JSON list.
admission_bindings_live() {
  k get validatingadmissionpolicybindings -l "$HARNESS_LABEL=admission" -o json || { echo "could not list the admission bindings of $CELL_NAME"; return 1; }
}

# check_admission_bound succeeds when each binding of the render of admission exists in the cluster and its actions include Deny.
check_admission_bound() {
  local names live bad
  names="$(admission_binding_names)" || { echo "$names"; return 1; }
  [[ -n "$names" ]] || { echo "the render of admission holds no ValidatingAdmissionPolicyBinding. Run: $(fix_command admission)"; return 1; }
  live="$(admission_bindings_live)" || { echo "$live"; return 1; }
  bad="$(jq -r --arg names "$names" '. as $l | ($names | split("\n") | map(select(. != ""))) | .[]
    | . as $n | ([$l.items[] | select(.metadata.name == $n)][0]) as $b
    | if $b == null then "binding \($n) is missing"
      elif ((($b.spec.validationActions // []) | index("Deny")) == null) then "binding \($n) has the actions \(($b.spec.validationActions // []) | join(","))" else empty end' <<<"$live")" \
    || { echo "could not read the admission bindings"; return 1; }
  [[ -z "$bad" ]] && return 0
  printf '%s\n' "$bad"
  if grep -q 'namespace-default-deny is missing' <<<"$bad"; then
    echo "A missing binding namespace-default-deny is the break glass of default deny, or the second stage of cell:up did not run."
  fi
  echo "Run: HARNESS_ONLY=admission $(fix_command admission)"
  return 1
}

# check_admission_warn_only fails while a binding of admission carries the action Warn, which ADMISSION_WARN_ONLY=1 in cell:up writes.
check_admission_warn_only() {
  local live warn
  live="$(admission_bindings_live)" || { echo "$live"; return 1; }
  warn="$(jq -r '[.items[] | select((.spec.validationActions // []) | index("Warn") != null) | .metadata.name] | join(" ")' <<<"$live")" \
    || { echo "could not read the admission bindings"; return 1; }
  [[ -z "$warn" ]] && return 0
  echo "the bindings $warn warn and do not only deny. Run, with ADMISSION_WARN_ONLY unset: HARNESS_ONLY=admission $(fix_command admission)"
  return 1
}

# check_no_bootstrap_token fails while kube-system holds a Secret of type bootstrap.kubernetes.io/token. kind leaves one after kubeadm init,
# and a peer on the kind network can use it to ask for a node client certificate. The check reads names only and prints no token.
check_no_bootstrap_token() {
  local names
  names="$(set -o pipefail; k -n kube-system get secrets --field-selector type=bootstrap.kubernetes.io/token -o json | jq -r '[.items[].metadata.name] | join(" ")')" \
    || { echo "could not list the bootstrap token Secrets of kube-system in $CELL_NAME"; return 1; }
  [[ -z "$names" ]] && return 0
  echo "kube-system of $CELL_NAME holds the bootstrap token Secret $names, so a peer on the kind network may ask for a node client certificate. Run: mise run hostsvc -- up --only $CELL_NAME"
  return 1
}

# check_default_deny_everywhere fails for each live namespace with no NetworkPolicy default-deny of the required shape. It covers the binding
# namespace-default-deny, whose refusal counter does not count a missing policy.
check_default_deny_everywhere() {
  local gaps
  gaps="$(default_deny_gaps)" || { echo "$gaps"; return 1; }
  [[ -z "$gaps" ]] && return 0
  printf 'namespace %s has no default-deny that selects every pod (podSelector {}; in kube-system only the exact pair tier DoesNotExist and k8s-app NotIn [kube-proxy]), lists Ingress and Egress and holds no rule\n' $gaps
  echo "Add the policy to each namespace, then run: HARNESS_ONLY=admission $(fix_command admission)"
  return 1
}

# check_hostnetwork_not_in_policy fails when a NetworkPolicy selects a pod with hostNetwork true, and names the policy and the pod. kindnet
# puts the IP of every selected pod in its set podips-v4, so a selected hostNetwork pod puts the node IP in the set. The lists go through files
# and --slurpfile, because their size passes the limit of arguments.
check_hostnetwork_not_in_policy() {
  local dir out rc=0
  dir="$(mktemp -d)" || { echo "could not make a scratch directory"; return 1; }
  out="$(hostnetwork_policy_hits "$dir")" || rc=$?
  rm -rf "$dir"
  if ((rc != 0)); then echo "$out"; return 1; fi
  [[ -z "$out" ]] && return 0
  echo "$out"
  echo "Select only pods without hostNetwork in these policies, then run: HARNESS_ONLY=admission $(fix_command admission)"
  return 1
}

hostnetwork_policy_hits() {
  local dir="$1"
  k get pods -A -o json >"$dir/pods" || { echo "could not list the pods of $CELL_NAME"; return 1; }
  k get networkpolicies -A -o json >"$dir/np" || { echo "could not list the NetworkPolicies of $CELL_NAME"; return 1; }
  jq -rn --slurpfile pods "$dir/pods" --slurpfile np "$dir/np" '
    def selects($sel; $labels):
      (($sel.matchLabels // {}) | to_entries | all(.[]; $labels[.key] == .value))
      and (($sel.matchExpressions // []) | all(.[];
        . as $x | ($labels | has($x.key)) as $has | ($labels[$x.key]) as $v
        | if $x.operator == "In" then $has and (($x.values // []) | index($v) != null)
          elif $x.operator == "NotIn" then ($has | not) or (($x.values // []) | index($v) == null)
          elif $x.operator == "Exists" then $has
          elif $x.operator == "DoesNotExist" then ($has | not)
          else false end));
    [$pods[0].items[] | select(.spec.hostNetwork == true)] as $host
    | $np[0].items[] | . as $p
    | $host[] | select(.metadata.namespace == $p.metadata.namespace and selects($p.spec.podSelector // {}; .metadata.labels // {}))
    | "NetworkPolicy \($p.metadata.namespace)/\($p.metadata.name) selects the hostNetwork pod \(.metadata.namespace)/\(.metadata.name)"'
}

# check_node_ip_not_in_podips fails when the nft set podips-v4 of kindnet on a node of the cluster holds the InternalIP of any node of the cluster,
# and names the IP and the node. The set holds the IP of every pod that a NetworkPolicy selects, so a node IP in it queues the traffic of the node
# in NFQUEUE, where kindnet fails open under a flood. It reads the set with docker exec, read-only.
check_node_ip_not_in_podips() {
  local dir out rc=0
  dir="$(mktemp -d)" || { echo "could not make a scratch directory"; return 1; }
  out="$(node_ip_in_podips "$dir")" || rc=$?
  rm -rf "$dir"
  if ((rc != 0)); then echo "$out"; return 1; fi
  [[ -z "$out" ]] && return 0
  echo "$out"
  echo "Make sure no NetworkPolicy selects a hostNetwork pod (check_hostnetwork_not_in_policy), then run: HARNESS_ONLY=admission $(fix_command admission)"
  return 1
}

node_ip_in_podips() {
  local dir="$1" node
  k get nodes -o json >"$dir/nodes" || { echo "could not list the nodes of $CELL_NAME"; return 1; }
  local names
  names="$(jq -r '.items[].metadata.name' "$dir/nodes")" || { echo "could not read the nodes of $CELL_NAME"; return 1; }
  [[ -n "$names" ]] || { echo "$CELL_NAME has no nodes"; return 1; }
  for node in $names; do
    docker exec "$node" nft -j list set inet kindnet-network-policies podips-v4 >"$dir/set.$node" 2>"$dir/err" \
      || { echo "could not read the set podips-v4 on $node: $(cat "$dir/err")"; return 1; }
    jq -r --slurpfile nodes "$dir/nodes" --arg node "$node" '
      [$nodes[0].items[].status.addresses[]? | select(.type == "InternalIP") | .address] as $ips
      | [.nftables[]?.set?.elem[]? | .. | strings] as $elems
      | $ips[] | select(. as $ip | $elems | index($ip) != null)
      | "the node IP \(.) is in the set podips-v4 of kindnet on \($node)"' "$dir/set.$node" || { echo "could not read the set podips-v4 on $node"; return 1; }
  done
}

# identity_accounts prints the accounts that the platform trusts as workload identity for $CELL, as <namespace>/<account>, one on each line:
# SPIRE_CELL_SUBJECTS of SPIRE_SERVER_CLUSTER for the role cell, and SPIRE_LOCAL_WORKLOADS for the others.
identity_accounts() {
  local list
  if [[ "$(bundle_role)" == cell ]]; then
    [[ -f "$ROOT/cells/${SPIRE_SERVER_CLUSTER:-}.env" ]] || { echo "no cells/${SPIRE_SERVER_CLUSTER:-}.env for SPIRE_SERVER_CLUSTER"; return 1; }
    list="$(set -a; source "$ROOT/cells/$SPIRE_SERVER_CLUSTER.env"; printf '%s' "${SPIRE_CELL_SUBJECTS:-}")"
    printf '%s\n' $list | sed -e 's/=.*$//'
  else
    printf '%s\n' ${SPIRE_LOCAL_WORKLOADS:-} | sed -e 's/^[^=]*=//'
  fi
}

# check_privileged_listed fails for each ServiceAccount that a binding (not named system:*) ties to a role with a right of the list below,
# when the rules file lists the account neither in privileged of the role nor as an identity account. The rights are: pod create, read of
# Secrets in all namespaces (a ClusterRoleBinding), serviceaccounts/token create, a verb *, a write of RBAC objects, impersonate, escalate
# and bind, a write of admission policies and webhook configurations, and nodes/proxy.
check_privileged_listed() {
  local tmp rc=0
  tmp="$(mktemp -d)" || { echo "could not make a scratch directory"; return 1; }
  privileged_listed_in "$tmp" || rc=$?
  rm -rf "$tmp"
  return "$rc"
}

# privileged_listed_in <dir> holds the work of check_privileged_listed. The live lists go through files of <dir> and --slurpfile, because
# their size passes the limit of arguments.
privileged_listed_in() {
  local dir="$1" role rules identity found
  role="$(bundle_role)"
  rules="$(jq -c --arg r "$role" '.roles[$r].privileged // empty | map(.namespace + "/" + .account)' "$(admission_rules)")" \
    || { echo "could not read the privileged list of $(admission_rules)"; return 1; }
  [[ -n "$rules" ]] || { echo "$(admission_rules) has no role $role"; return 1; }
  identity="$(identity_accounts)" || { echo "$identity"; return 1; }
  k get clusterrolebindings -o json >"$dir/crb" && k get rolebindings -A -o json >"$dir/rb" && k get clusterroles -o json >"$dir/cr" \
    && k get roles -A -o json >"$dir/rl" \
    || { echo "could not read the RBAC objects of $CELL_NAME"; return 1; }
  found="$(jq -rn --slurpfile crb "$dir/crb" --slurpfile rb "$dir/rb" --slurpfile cr "$dir/cr" --slurpfile rl "$dir/rl" --argjson listed "$rules" \
    --arg identity "$identity" '
    def bootstrap($b): ($b.metadata.labels["kubernetes.io/bootstrapping"] // "") == "rbac-defaults"
      and all(($b.subjects // [])[]; if .kind == "ServiceAccount" then (.namespace // $b.metadata.namespace) == "kube-system"
        elif .kind == "Group" then (.name | startswith("system:serviceaccounts") | not) else true end);
    def has($a; $x): ($a // []) | index($x) != null;
    def hasAny($a; $xs): any($xs[]; . as $x | has($a; $x));
    def wild($a): has($a; "*");
    def on($r; $res; $groups): (wild($r.resources) or hasAny($r.resources; $res)) and (($r.apiGroups // []) | (index("*") != null or any(. as $g | $groups | index($g) != null)));
    def verb($r; $vs): wild($r.verbs) or hasAny($r.verbs; $vs);
    def strong($r; $cluster):
      ($r.nonResourceURLs // null) == null and (
        wild($r.verbs)
        or (on($r; ["pods"]; [""]) and verb($r; ["create"]))
        or ($cluster and on($r; ["secrets"]; [""]) and verb($r; ["get", "list", "watch"]))
        or (on($r; ["serviceaccounts/token"]; [""]) and verb($r; ["create"]))
        or (on($r; ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]; ["rbac.authorization.k8s.io"]) and verb($r; ["create", "update", "patch", "delete", "escalate", "bind"]))
        or (on($r; ["users", "groups", "serviceaccounts", "uids"]; [""]) and verb($r; ["impersonate"]))
        or (on($r; ["validatingadmissionpolicies", "validatingadmissionpolicybindings", "validatingwebhookconfigurations", "mutatingwebhookconfigurations"]; ["admissionregistration.k8s.io"]) and verb($r; ["create", "update", "patch", "delete"]))
        or (on($r; ["nodes/proxy"]; [""]) and verb($r; ["get", "create", "update", "patch", "delete"])));
    ([$cr[0].items[] | {key: .metadata.name, value: .rules}] | from_entries) as $croles
    | ([$rl[0].items[] | {key: (.metadata.namespace + "/" + .metadata.name), value: .rules}] | from_entries) as $roles
    | ($identity | split("\n") | map(select(. != ""))) as $ids
    | ([$crb[0].items[] | . as $b | select(bootstrap($b) | not)
        | select([($croles[$b.roleRef.name] // [])[] | strong(.; true)] | any)
        | ($b.subjects // [])[] | select(.kind == "ServiceAccount" or (.kind == "Group" and (.name | startswith("system:serviceaccounts"))))
        | {account: (if .kind == "Group" then "group " + .name else .namespace + "/" + .name end), via: "ClusterRoleBinding/\($b.metadata.name)"}]
      + [$rb[0].items[] | . as $b | select(bootstrap($b) | not)
        | select([(if $b.roleRef.kind == "ClusterRole" then ($croles[$b.roleRef.name] // []) else ($roles[$b.metadata.namespace + "/" + $b.roleRef.name] // []) end)[] | strong(.; false)] | any)
        | ($b.subjects // [])[] | select(.kind == "ServiceAccount" or (.kind == "Group" and (.name | startswith("system:serviceaccounts"))))
        | {account: (if .kind == "Group" then "group " + .name else (.namespace // $b.metadata.namespace) + "/" + .name end), via: "RoleBinding/\($b.metadata.namespace)/\($b.metadata.name)"}])
    | map(select(. as $o | (($listed | index($o.account)) == null) and (($ids | index($o.account)) == null)))
    | unique_by(.account + .via) | .[] | "\(.account) holds a strong right through \(.via), and the rules file lists it neither as privileged nor as an identity account"')" \
    || { echo "could not evaluate the RBAC objects of $CELL_NAME"; return 1; }
  [[ -z "$found" ]] && return 0
  printf '%s\n' "$found"
  echo "Delete the binding, or list the account in privileged of role $role in internal/admission/rules.json."
  return 1
}

# check_exposure_listed fails for each Service of type NodePort or LoadBalancer, each Service with externalIPs, and each pod with hostNetwork, hostPort,
# hostPath, hostPID or hostIPC that the exposure list of the role does not name. A pod belongs to the entry of its workload, or of its Deployment
# through its ReplicaSet. A mirror pod (owner Node) and a pod of a namespace with the label cell.poc.internal/e2e=true are skipped, as the policy does,
# and so is a pod in the namespace of a pod creator with host paths below its prefix.
check_exposure_listed() {
  local tmp rc=0
  tmp="$(mktemp -d)" || { echo "could not make a scratch directory"; return 1; }
  exposure_listed_in "$tmp" || rc=$?
  rm -rf "$tmp"
  return "$rc"
}

# exposure_listed_in <dir> holds the work of check_exposure_listed. The live lists go through files of <dir> and --slurpfile, because their size
# passes the limit of arguments.
exposure_listed_in() {
  local dir="$1" role exposure found
  role="$(bundle_role)"
  exposure="$(jq -c --arg r "$role" '.roles[$r].exposure // empty' "$(admission_rules)")" \
    || { echo "could not read the exposure list of $(admission_rules)"; return 1; }
  [[ -n "$exposure" ]] || { echo "$(admission_rules) has no exposure list for role $role"; return 1; }
  k get services -A -o json >"$dir/svcs" && k get pods -A -o json >"$dir/pods" && k get replicasets -A -o json >"$dir/rss" \
    && k get namespaces -o json >"$dir/nss" \
    || { echo "could not read the Services and pods of $CELL_NAME"; return 1; }
  found="$(jq -rn --argjson e "$exposure" --slurpfile svcs "$dir/svcs" --slurpfile pods "$dir/pods" --slurpfile rss "$dir/rss" --slurpfile nss "$dir/nss" '
    ([$nss[0].items[] | select(.metadata.labels["cell.poc.internal/e2e"] == "true") | .metadata.name]) as $e2e
    | ([$rss[0].items[] | {key: (.metadata.namespace + "/" + .metadata.name), value: ([(.metadata.ownerReferences // [])[] | select(.kind == "Deployment")][0].name // "")}] | from_entries) as $rsowner
    | ([$e.workloads[] | {key: (.namespace + "/" + .kind + "/" + .name), value: .}] | from_entries) as $wl
    | ([$svcs[0].items[] | select((.metadata.namespace as $n | $e2e | index($n)) == null)
        | . as $s | ($s.spec.type // "ClusterIP") as $t
        | ($s.metadata.namespace + "/" + $s.metadata.name) as $key
        | (([$e.services[] | select(.namespace + "/" + .name == $key)][0]) // null) as $entry
        | if ((($s.spec.externalIPs // []) | length) > 0) then "Service \($key) sets externalIPs"
          elif ($t == "NodePort" or $t == "LoadBalancer") then
            if $entry == null then "Service \($key) is a \($t) and the exposure list has no entry for it"
            elif $t == "LoadBalancer" then "Service \($key) is a LoadBalancer"
            elif any(($s.spec.ports // [])[]; (.nodePort // 0) as $p | ($entry.nodePorts | index($p)) == null) then "Service \($key) uses a node port that its entry does not list (\([($s.spec.ports // [])[].nodePort] | join(",")))"
            else empty end
          else empty end])
    + ([$pods[0].items[] | select((.metadata.namespace as $n | $e2e | index($n)) == null)
        | select(([(.metadata.ownerReferences // [])[] | select(.kind == "Node")] | length) == 0)
        | . as $p | ($p.metadata.namespace) as $ns | ($p.spec) as $s
        | ([($s.volumes // [])[] | select(.hostPath != null) | .hostPath.path]) as $paths
        | ([($s.containers // [])[], ($s.initContainers // [])[] | (.ports // [])[] | select((.hostPort // 0) != 0) | .hostPort]) as $hports
        | (($s.hostNetwork // false) or ($paths | length) > 0 or ($hports | length) > 0 or ($s.hostPID // false) or ($s.hostIPC // false)) as $host
        | select($host)
        | ([(.metadata.ownerReferences // [])[] | select(.controller == true)][0]) as $o
        | ([$ns + "/Pod/" + $p.metadata.name]
          + (if $o == null then [] elif $o.kind == "ReplicaSet" then (($rsowner[$ns + "/" + $o.name] // "") | if . == "" then [] else [$ns + "/Deployment/" + .] end) else [$ns + "/" + $o.kind + "/" + $o.name] end)) as $keys
        | ([$keys[] | $wl[.] | select(. != null)][0]) as $w
        | ([$e.podCreators[] | select(.namespace == $ns)][0]) as $creator
        | ($ns + "/" + $p.metadata.name) as $name
        | (if ($s.hostPID // false) or ($s.hostIPC // false) then ["pod \($name) uses hostPID or hostIPC"] else [] end)
          + (if $w == null and ($creator == null) then ["pod \($name) uses host fields, and no exposure entry names its workload \($keys | join(" or "))"]
             elif $w == null then
               [$paths[] | select(. as $path | ($creator.hostPathPrefix as $pre | $path == $pre or ($path | startswith($pre + "/")) | not)) | "pod \($name) mounts the host path \(.) outside \($creator.hostPathPrefix)"]
               + (if ($s.hostNetwork // false) or ($hports | length) > 0 then ["pod \($name) uses hostNetwork or a hostPort, and no exposure entry names its workload"] else [] end)
             else
               (if ($s.hostNetwork // false) and ($w.hostNetwork | not) then ["pod \($name) uses hostNetwork, and the entry of \($keys[0]) does not allow it"] else [] end)
               + [$paths[] | select(. as $path | (($w.hostPaths // []) | index($path)) == null) | "pod \($name) mounts the host path \(.), and the entry of its workload does not list it"]
               + [$hports[] | select(. as $hp | (($w.hostPorts // []) | index($hp)) == null) | "pod \($name) uses the host port \(.), and the entry of its workload does not list it"]
             end)
        | .[]])
    | unique | .[]')" || { echo "could not evaluate the Services and pods of $CELL_NAME"; return 1; }
  [[ -z "$found" ]] && return 0
  printf '%s\n' "$found"
  echo "Delete the object, or list it in exposure of role $role in internal/admission/rules.json."
  return 1
}

# check_controller_role_narrow fails when the application controller of Argo CD may impersonate users, groups, serviceaccounts or uids
# (uids.authentication.k8s.io), or escalate or bind clusterroles or roles. It passes only when each answer is exactly "no" on standard output.
# kubectl prints warnings on standard error, which stay apart from the answer.
check_controller_role_narrow() {
  local who="system:serviceaccount:argocd:argocd-application-controller" verb res out err rc=0 bad=() err_file
  err_file="$(mktemp)" || { echo "could not make a scratch file"; return 1; }
  for verb in impersonate escalate bind; do
    case "$verb" in
      impersonate) set -- users groups serviceaccounts uids.authentication.k8s.io ;;
      *) set -- clusterroles roles ;;
    esac
    for res in "$@"; do
      out="$(k auth can-i "$verb" "$res" --as="$who" 2>"$err_file")" || true
      case "$out" in
        no) ;;
        yes) bad+=("$verb $res") ;;
        *) echo "could not ask whether $who may $verb $res: ${out:-no answer} $(tr '\n' ' ' <"$err_file")"; rc=1 ;;
      esac
    done
  done
  rm -f "$err_file"
  ((rc == 0)) || return 1
  ((${#bad[@]} == 0)) && return 0
  echo "the controller of Argo CD in $CELL_NAME may ${bad[*]}, and its ClusterRole must not grant impersonate, escalate or bind. Run: $(fix_command argocd)"
  return 1
}

# check_encryption_active succeeds when the plugin of the cluster answers and etcd holds no plain Secret (kms:encrypt -- status).
check_encryption_active() {
  local out st
  out="$(cd "$ROOT" && mise run kms:encrypt -- status --cluster "$CELL_NAME" 2>/dev/null)" || { echo "kms:encrypt -- status failed for $CELL_NAME. Run: mise run kms:encrypt -- status --cluster $CELL_NAME"; return 1; }
  st="$(tail -n 1 <<<"$out")"
  jq -e 'type == "object" and .plugin == true and (.plain == 0)' >/dev/null 2>&1 <<<"$st" && return 0
  jq -e 'type == "object"' >/dev/null 2>&1 <<<"$st" || { echo "kms:encrypt -- status printed no JSON object for $CELL_NAME"; return 1; }
  if [[ "$(jq -r '.plugin // false' <<<"$st")" != true ]]; then
    echo "encryption at rest in $CELL_NAME is not active: the KMS plugin is not connected, so the count of plain Secrets is unknown. Run: mise run kms:encrypt -- init --cluster $CELL_NAME"
    return 1
  fi
  echo "encryption at rest in $CELL_NAME is not active: plugin true, plain Secrets $(jq -r '.plain' <<<"$st"). Run: mise run kms:encrypt -- init --cluster $CELL_NAME"
  return 1
}

# store_settings_legacy_warning prints a warning, and succeeds, while POC_SECRET_STORE_PROVIDER has the one-block form. It never prints the value.
store_settings_legacy_warning() {
  local clusters
  load_local_settings POC_SECRET_STORE_PROVIDER 2>/dev/null
  [[ -n "${POC_SECRET_STORE_PROVIDER:-}" ]] || return 0
  clusters="$(yq -o=json -I=0 '[.clusters[].name]' "$ROOT/harness/topology.yaml")" || return 0
  if jq -e --argjson clusters "$clusters" 'type == "object" and length > 0 and all(keys[]; . as $k | $clusters | index($k))' >/dev/null 2>&1 <<<"$POC_SECRET_STORE_PROVIDER"; then
    return 0
  fi
  echo "store_settings_legacy: POC_SECRET_STORE_PROVIDER is the one-block form. Use one block for each cluster name"
}

# admission_namespaces prints each namespace that the render of admission holds an object in, plus kube-system, one on each line.
admission_namespaces() {
  local bundle="$BUNDLES/admission/manifests.yaml"
  { echo kube-system; [[ -f "$bundle" ]] && yq -N -r '.metadata.namespace // ""' "$bundle"; } | sed '/^$/d' | sort -u
}
