package admission

import (
	"strings"
	"testing"
)

func exposureVariable(t *testing.T, role, name string) string {
	t.Helper()
	return renderTest(t, role, false)["ValidatingAdmissionPolicy/exposure-limits"].variable(t, name)
}

func TestEveryRoleRendersExposureAndDefaultDeny(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		for _, warn := range []bool{false, true} {
			docs := renderTest(t, role, warn)
			for _, n := range []string{"exposure-limits", "namespace-default-deny"} {
				p, ok := docs["ValidatingAdmissionPolicy/"+n]
				if !ok {
					t.Errorf("role %s: no policy %s", role, n)
					continue
				}
				if _, ok := docs["ValidatingAdmissionPolicyBinding/"+n]; !ok {
					t.Errorf("role %s: no binding %s", role, n)
				}
				if p.Spec.FailurePolicy != "Fail" {
					t.Errorf("role %s: %s failurePolicy = %q", role, n, p.Spec.FailurePolicy)
				}
				if p.Metadata.Labels[harnessLabelKey] != harnessLabelValue {
					t.Errorf("role %s: %s has no harness label", role, n)
				}
				for _, v := range p.Spec.Validations {
					if !strings.HasPrefix(v.Message, n+": ") {
						t.Errorf("role %s: message %q lacks prefix %s:", role, v.Message, n)
					}
				}
			}
		}
	}
}

func TestExposureServiceRules(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	if !p.covers("CREATE", "", "services") || !p.covers("UPDATE", "", "services") {
		t.Error("services CREATE and UPDATE are not matched")
	}
	if !p.covers("UPDATE", "", "services/status") {
		t.Error("services/status UPDATE is not matched")
	}
	typ := validationOf(t, p, "exposure-limits: only a listed NodePort Service")
	for _, want := range []string{"['NodePort', 'LoadBalancer']", "variables.svcExempt", "variables.harnessE2E"} {
		if !strings.Contains(typ, want) {
			t.Errorf("type validation lacks %s: %s", want, typ)
		}
	}
	ips := validationOf(t, p, "exposure-limits: a Service may not set externalIPs")
	if !strings.Contains(ips, "!variables.svcExternalIPs") || strings.Contains(ips, "svcExempt") {
		t.Errorf("externalIPs validation = %s", ips)
	}
	if got := p.variable(t, "svcExternalIPs"); got != "has(object.spec.externalIPs) && size(object.spec.externalIPs) > 0" {
		t.Errorf("svcExternalIPs = %s", got)
	}
	status := validationOf(t, p, "exposure-limits: only a listed Service gets load balancer ingress")
	for _, want := range []string{"variables.statusWrite", "variables.lbIngress", "in variables.exposedServices"} {
		if !strings.Contains(status, want) {
			t.Errorf("status validation lacks %s: %s", want, status)
		}
	}
	if got := p.variable(t, "lbIngress"); !strings.Contains(got, "object.status.loadBalancer.ingress") {
		t.Errorf("lbIngress = %s", got)
	}
}

func TestExposureServiceExemptPinsNodePorts(t *testing.T) {
	if got := exposureVariable(t, RoleCP, "exposedServices"); got !=
		"{'gateway-system/cell-gateway-bind': [30451], 'gateway-system/cell-gateway-stream': [30450], 'relay-system/relay-telemetry': [30444], 'relay-system/relay-view': [30443, 30445], 'spire-system/spire-server': [30081]}" {
		t.Errorf("cp exposedServices = %s", got)
	}
	if got := exposureVariable(t, RoleCell, "exposedServices"); got != "{}" {
		t.Errorf("cell exposedServices = %s", got)
	}
	got := exposureVariable(t, RoleOpen, "exposedServices")
	for _, want := range []string{"'mgmt-system/mgmt-api': [31446]", "'central-view-system/view-listener': [31443]", "'observability-system/otel-collector-kmsd': [31447]"} {
		if !strings.Contains(got, want) {
			t.Errorf("open exposedServices lacks %s: %s", want, got)
		}
	}
	exempt := exposureVariable(t, RoleCP, "svcExempt")
	for _, want := range []string{"variables.svcType == 'NodePort'", "has(p.nodePort)", "p.nodePort in variables.exposedServices[request.namespace + '/' + request.name]", "object.spec.ports.all("} {
		if !strings.Contains(exempt, want) {
			t.Errorf("svcExempt lacks %s: %s", want, exempt)
		}
	}
}

func TestExposureHostFields(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	for _, rs := range []struct{ group, resource string }{
		{"", "pods"}, {"", "podtemplates"}, {"", "replicationcontrollers"},
		{"apps", "deployments"}, {"apps", "replicasets"}, {"apps", "statefulsets"}, {"apps", "daemonsets"},
		{"batch", "jobs"}, {"batch", "cronjobs"},
	} {
		for _, op := range []string{"CREATE", "UPDATE"} {
			if !p.covers(op, rs.group, rs.resource) {
				t.Errorf("%s of %s/%s is not matched", op, rs.group, rs.resource)
			}
		}
	}
	net := validationOf(t, p, "exposure-limits: hostNetwork")
	if !strings.Contains(net, "variables.spec.hostNetwork") || !strings.Contains(net, "k in variables.exemptNet") {
		t.Errorf("hostNetwork validation = %s", net)
	}
	port := validationOf(t, p, "exposure-limits: hostPort")
	for _, list := range []string{"containers", "initContainers"} {
		if !strings.Contains(port, "variables.spec."+list+".all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort)") {
			t.Errorf("hostPort validation does not check %s: %s", list, port)
		}
	}
	if !strings.Contains(port, "p.hostPort in variables.exemptPorts[k]") {
		t.Errorf("hostPort validation = %s", port)
	}
	path := validationOf(t, p, "exposure-limits: hostPath")
	for _, want := range []string{"variables.spec.volumes.all(v, !has(v.hostPath)", "v.hostPath.path in variables.exemptPaths[k]", "startsWith(variables.creators[variables.creatorKey] + '/')", "!v.hostPath.path.contains('..')"} {
		if !strings.Contains(path, want) {
			t.Errorf("hostPath validation lacks %s: %s", want, path)
		}
	}
	if got := exposureVariable(t, RoleCell, "creators"); got != "{'local-path-storage|system:serviceaccount:local-path-storage:local-path-provisioner-service-account': '/var/local-path-provisioner'}" {
		t.Errorf("creators = %s", got)
	}
	if got := p.variable(t, "spec"); !strings.HasPrefix(got, "request.kind.kind == 'Service' ? {}") {
		t.Errorf("spec = %s", got)
	}
}

func TestExposureExemptsSystemWorkloads(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		accounts := exposureVariable(t, role, "exemptAccounts")
		net := exposureVariable(t, role, "exemptNet")
		paths := exposureVariable(t, role, "exemptPaths")
		for _, w := range r.Roles[role].Exposure.Workloads {
			key := celStr(w.Namespace + "/" + w.Kind + "/" + w.Name)
			if !strings.Contains(accounts, key+": "+celStr(w.ServiceAccount)) {
				t.Errorf("%s: exemptAccounts lacks %s: %s", role, key, accounts)
			}
			if w.HostNetwork != strings.Contains(net, key) {
				t.Errorf("%s: exemptNet for %s = %s, want hostNetwork %v", role, key, net, w.HostNetwork)
			}
			if !strings.Contains(paths, key+": "+celList(w.HostPaths)) {
				t.Errorf("%s: exemptPaths lacks %s: %s", role, key, paths)
			}
		}
		if len(r.Roles[role].Exposure.Workloads) != 3 {
			t.Errorf("%s: workload entries = %d", role, len(r.Roles[role].Exposure.Workloads))
		}
	}
	for _, name := range []string{"istio-system/DaemonSet/istio-cni-node", "kube-system/DaemonSet/kindnet", "kube-system/DaemonSet/kube-proxy"} {
		if !strings.Contains(exposureVariable(t, RoleCell, "exemptAccounts"), name) {
			t.Errorf("no exemption for %s", name)
		}
	}
	p := policyOf(t, "exposure-limits")
	if got := p.variable(t, "mirror"); got != "request.kind.kind == 'Pod' && 'system:nodes' in request.userInfo.groups" {
		t.Errorf("mirror = %s", got)
	}
	if got := p.variable(t, "skipPrivileged"); !strings.Contains(got, "variables.mirror") || !strings.Contains(got, "!variables.changed") {
		t.Errorf("skip = %s", got)
	}
	for _, prefix := range []string{"exposure-limits: hostNetwork", "exposure-limits: hostPort", "exposure-limits: hostPath"} {
		if e := validationOf(t, p, prefix); !strings.Contains(e, "variables.skip") {
			t.Errorf("%s does not honour skip: %s", prefix, e)
		}
	}
	if got := p.variable(t, "candidates"); !strings.Contains(got, "variables.controller && has(object.metadata.ownerReferences)") {
		t.Errorf("owner references are not limited to controllers: %s", got)
	}
	if got := p.variable(t, "matched"); !strings.Contains(got, "variables.accountConsistent") || !strings.Contains(got, "== variables.account") {
		t.Errorf("matched = %s", got)
	}
}

func TestExposureHarnessOnlyInE2ENamespace(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	if got := p.variable(t, "e2e"); got != "has(namespaceObject.metadata.labels) && 'cell.poc.internal/e2e' in namespaceObject.metadata.labels && namespaceObject.metadata.labels['cell.poc.internal/e2e'] == 'true'" {
		t.Errorf("e2e = %s", got)
	}
	if got := p.variable(t, "harnessE2E"); got != "variables.harness && variables.e2e" {
		t.Errorf("harnessE2E = %s", got)
	}
	if got := p.variable(t, "skipPrivileged"); !strings.Contains(got, "variables.harnessE2E") || strings.Contains(strings.ReplaceAll(got, "variables.harnessE2E", ""), "variables.harness") {
		t.Errorf("skip = %s", got)
	}
	for _, v := range p.Spec.Validations {
		if strings.Contains(v.Expression, "variables.harness ") || strings.Contains(v.Expression, "variables.harness)") {
			t.Errorf("validation lets the harness through in any namespace: %s", v.Expression)
		}
	}
	for _, prefix := range []string{"exposure-limits: only a listed NodePort Service", "exposure-limits: a Service may not", "exposure-limits: only a listed"} {
		if e := validationOf(t, p, prefix); !strings.Contains(e, "variables.harnessE2E") {
			t.Errorf("%s has no e2e exemption: %s", prefix, e)
		}
	}
}

func TestExposureHostPIDAndIPCHaveNoExemption(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	for _, field := range []string{"hostPID", "hostIPC"} {
		e := validationOf(t, p, "exposure-limits: "+field+" is not allowed")
		want := "request.kind.kind == 'Service' || variables.skip || !has(variables.spec." + field + ") || !variables.spec." + field
		if e != want {
			t.Errorf("%s validation = %s", field, e)
		}
	}
}

func TestExposurePrivilegedExemptions(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := "{'kube-system/DaemonSet/kube-proxy': ['kube-proxy']}"
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		if got := exposureVariable(t, role, "exemptPrivileged"); got != want {
			t.Errorf("%s exemptPrivileged = %s", role, got)
		}
		n := 0
		for _, w := range r.Roles[role].Exposure.Workloads {
			n += len(w.PrivilegedContainers)
		}
		if n != 1 {
			t.Errorf("%s: privileged container entries = %d", role, n)
		}
	}
	p := policyOf(t, "exposure-limits")
	e := validationOf(t, p, "exposure-limits: a privileged container")
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if !strings.Contains(e, "variables.spec."+list+".all(c, !has(c.securityContext)") {
			t.Errorf("privileged validation does not check %s", list)
		}
	}
	if !strings.Contains(e, "c.name in variables.exemptPrivileged[k]") || strings.Contains(e, "variables.skip ||") {
		t.Errorf("privileged validation = %s", e)
	}
	if !p.covers("UPDATE", "", "pods/ephemeralcontainers") {
		t.Error("pods/ephemeralcontainers UPDATE is not matched")
	}
}

func TestRulesRefuseUnsortedPrivilegedContainers(t *testing.T) {
	_, err := parse(mutate(t, func(m map[string]any) {
		for _, w := range m["roles"].(map[string]any)["cp"].(map[string]any)["exposure"].(map[string]any)["workloads"].([]any) {
			w.(map[string]any)["privilegedContainers"] = []any{"b", "a"}
		}
	}))
	if err == nil || !strings.Contains(err.Error(), "privilegedContainers") {
		t.Errorf("err = %v", err)
	}
}

func TestExposureCapabilityAllowList(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := "{'istio-system/DaemonSet/istio-cni-node|install-cni': ['NET_ADMIN', 'NET_RAW', 'SYS_ADMIN', 'SYS_PTRACE'], 'kube-system/DaemonSet/kindnet|kindnet-cni': ['NET_ADMIN', 'NET_RAW']}"
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		if got := exposureVariable(t, role, "exemptCaps"); got != want {
			t.Errorf("%s exemptCaps = %s", role, got)
		}
		if got := exposureVariable(t, role, "capBaseline"); got !=
			"['AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD', 'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT']" {
			t.Errorf("%s capBaseline = %s", role, got)
		}
		n := 0
		for _, w := range r.Roles[role].Exposure.Workloads {
			n += len(w.CapabilityContainers)
		}
		if n != 2 {
			t.Errorf("%s: capability container entries = %d", role, n)
		}
	}
	p := policyOf(t, "exposure-limits")
	e := validationOf(t, p, "exposure-limits: a capability outside the baseline set")
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if !strings.Contains(e, "variables.spec."+list+".all(c, !has(c.securityContext) || !has(c.securityContext.capabilities)") {
			t.Errorf("capability validation does not check %s", list)
		}
	}
	for _, want := range []string{
		"(x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) != 'ALL'",
		"in variables.capBaseline",
		"(k + '|' + c.name) in variables.exemptCaps",
	} {
		if !strings.Contains(e, want) {
			t.Errorf("capability validation lacks %s", want)
		}
	}
	if strings.Contains(e, "variables.skip ||") {
		t.Errorf("capability validation uses skip: %s", e)
	}
}

func TestRulesRefuseBadCapabilityContainers(t *testing.T) {
	cases := map[string][]any{
		"unsorted":    {"B", "A"},
		"ALL":         {"ALL"},
		"CAP_ prefix": {"CAP_SYS_ADMIN"},
		"lower case":  {"sys_admin"},
	}
	for name, add := range cases {
		_, err := parse(mutate(t, func(m map[string]any) {
			for _, w := range m["roles"].(map[string]any)["cp"].(map[string]any)["exposure"].(map[string]any)["workloads"].([]any) {
				w.(map[string]any)["capabilityContainers"] = []any{map[string]any{"container": "c", "add": add}}
			}
		}))
		if err == nil || !strings.Contains(err.Error(), "capabilityContainers") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
