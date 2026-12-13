package admission

import "testing"

// Exact text of every variable and validation of exposure-limits for role cell.

var exposureVariables = []struct{ name, expr string }{
	{"harness", `request.userInfo.username == 'kubernetes-admin' && 'kubeadm:cluster-admins' in request.userInfo.groups`},
	{"e2e", `has(namespaceObject.metadata.labels) && 'cell.poc.internal/e2e' in namespaceObject.metadata.labels && namespaceObject.metadata.labels['cell.poc.internal/e2e'] == 'true'`},
	{"harnessE2E", `variables.harness && variables.e2e`},
	{"statusWrite", `has(request.subResource) && request.subResource == 'status'`},
	{"mirror", `request.kind.kind == 'Pod' && 'system:nodes' in request.userInfo.groups`},
	{"controller", `request.userInfo.username in ['system:serviceaccount:kube-system:cronjob-controller', 'system:serviceaccount:kube-system:daemon-set-controller', 'system:serviceaccount:kube-system:deployment-controller', 'system:serviceaccount:kube-system:job-controller', 'system:serviceaccount:kube-system:persistent-volume-binder', 'system:serviceaccount:kube-system:replicaset-controller', 'system:serviceaccount:kube-system:replication-controller', 'system:serviceaccount:kube-system:statefulset-controller']`},
	{"spec", `request.kind.kind == 'Service' ? {} : request.kind.kind == 'Pod' ? object.spec : (request.kind.kind == 'CronJob' ? object.spec.jobTemplate.spec.template : request.kind.kind == 'PodTemplate' ? object.template : object.spec.template).spec`},
	{"changed", `request.operation == 'CREATE' || (request.kind.kind == 'Service' ? true : request.kind.kind == 'Pod' ? object.spec != oldObject.spec : (request.kind.kind == 'CronJob' ? object.spec.jobTemplate.spec.template : request.kind.kind == 'PodTemplate' ? object.template : object.spec.template) != (request.kind.kind == 'CronJob' ? oldObject.spec.jobTemplate.spec.template : request.kind.kind == 'PodTemplate' ? oldObject.template : oldObject.spec.template))`},
	{"ephemeralWrite", `has(request.subResource) && request.subResource == 'ephemeralcontainers'`},
	{"skipPrivileged", `variables.harnessE2E || variables.mirror || !variables.changed`},
	{"skip", `variables.skipPrivileged || variables.ephemeralWrite`},
	{"exposedServices", `{}`},
	{"svcType", `has(object.spec.type) ? object.spec.type : 'ClusterIP'`},
	{"svcExternalIPs", `has(object.spec.externalIPs) && size(object.spec.externalIPs) > 0`},
	{"svcExempt", `variables.svcType == 'NodePort' && (request.namespace + '/' + request.name) in variables.exposedServices && has(object.spec.ports) && object.spec.ports.all(p, has(p.nodePort) && p.nodePort in variables.exposedServices[request.namespace + '/' + request.name])`},
	{"lbIngress", `has(object.status) && has(object.status.loadBalancer) && has(object.status.loadBalancer.ingress) && size(object.status.loadBalancer.ingress) > 0`},
	{"exemptAccounts", `{'istio-system/DaemonSet/istio-cni-node': 'istio-cni', 'kube-system/DaemonSet/kindnet': 'kindnet', 'kube-system/DaemonSet/kube-proxy': 'kube-proxy'}`},
	{"exemptNet", `['kube-system/DaemonSet/kindnet', 'kube-system/DaemonSet/kube-proxy']`},
	{"exemptPaths", `{'istio-system/DaemonSet/istio-cni-node': ['/etc/cni/net.d', '/opt/cni/bin', '/proc', '/var/run/istio-cni', '/var/run/netns'], 'kube-system/DaemonSet/kindnet': ['/etc/cni/net.d', '/lib/modules', '/run/xtables.lock', '/var/run/nri'], 'kube-system/DaemonSet/kube-proxy': ['/lib/modules', '/run/xtables.lock']}`},
	{"exemptPorts", `{}`},
	{"exemptPrivileged", `{'kube-system/DaemonSet/kube-proxy': ['kube-proxy']}`},
	{"capBaseline", `['AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD', 'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT']`},
	{"exemptCaps", `{'istio-system/DaemonSet/istio-cni-node|install-cni': ['NET_ADMIN', 'NET_RAW', 'SYS_ADMIN', 'SYS_PTRACE'], 'kube-system/DaemonSet/kindnet|kindnet-cni': ['NET_ADMIN', 'NET_RAW']}`},
	{"account", `has(variables.spec.serviceAccountName) ? variables.spec.serviceAccountName : ''`},
	{"accountConsistent", `!has(variables.spec.serviceAccount) || variables.spec.serviceAccount == variables.account`},
	{"candidates", `[request.namespace + '/' + request.kind.kind + '/' + request.name] + (variables.controller && has(object.metadata.ownerReferences) ? object.metadata.ownerReferences.map(o, request.namespace + '/' + o.kind + '/' + o.name) : [''])`},
	{"matched", `variables.candidates.filter(k, variables.accountConsistent && k in variables.exemptAccounts && variables.exemptAccounts[k] == variables.account)`},
	{"creators", `{'local-path-storage|system:serviceaccount:local-path-storage:local-path-provisioner-service-account': '/var/local-path-provisioner'}`},
	{"creatorKey", `request.namespace + '|' + request.userInfo.username`},
}

var exposureValidations = []struct{ message, expr string }{
	{"exposure-limits: only a listed NodePort Service with pinned node ports may expose a node port", `request.kind.kind != 'Service' || variables.statusWrite || variables.harnessE2E || !(variables.svcType in ['NodePort', 'LoadBalancer']) || variables.svcExempt`},
	{"exposure-limits: a Service may not set externalIPs", `request.kind.kind != 'Service' || variables.statusWrite || variables.harnessE2E || !variables.svcExternalIPs`},
	{"exposure-limits: only a listed Service gets load balancer ingress", `request.kind.kind != 'Service' || !variables.statusWrite || variables.harnessE2E || !variables.lbIngress || (request.namespace + '/' + request.name) in variables.exposedServices`},
	{"exposure-limits: hostNetwork needs an exact workload entry", `request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostNetwork) || !variables.spec.hostNetwork || variables.matched.exists(k, k in variables.exemptNet)`},
	{"exposure-limits: hostPort needs an exact workload entry", `request.kind.kind == 'Service' || variables.skip || ((!has(variables.spec.containers) || variables.spec.containers.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0 || variables.matched.exists(k, k in variables.exemptPorts && p.hostPort in variables.exemptPorts[k])))) && (!has(variables.spec.initContainers) || variables.spec.initContainers.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0 || variables.matched.exists(k, k in variables.exemptPorts && p.hostPort in variables.exemptPorts[k])))))`},
	{"exposure-limits: hostPID is not allowed", `request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostPID) || !variables.spec.hostPID`},
	{"exposure-limits: hostIPC is not allowed", `request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostIPC) || !variables.spec.hostIPC`},
	{"exposure-limits: a privileged container needs an exact workload entry with its container name", `request.kind.kind == 'Service' || variables.skipPrivileged || ((variables.ephemeralWrite || ((!has(variables.spec.containers) || variables.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged || variables.matched.exists(k, k in variables.exemptPrivileged && c.name in variables.exemptPrivileged[k]))) && (!has(variables.spec.initContainers) || variables.spec.initContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged || variables.matched.exists(k, k in variables.exemptPrivileged && c.name in variables.exemptPrivileged[k]))))) && (!has(variables.spec.ephemeralContainers) || variables.spec.ephemeralContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged || variables.matched.exists(k, k in variables.exemptPrivileged && c.name in variables.exemptPrivileged[k]))))`},
	{"exposure-limits: a capability outside the baseline set needs an exact workload entry with its container name", `request.kind.kind == 'Service' || variables.skipPrivileged || ((variables.ephemeralWrite || ((!has(variables.spec.containers) || variables.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(x, (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) != 'ALL' && ((x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.capBaseline || variables.matched.exists(k, (k + '|' + c.name) in variables.exemptCaps && (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.exemptCaps[k + '|' + c.name]))))) && (!has(variables.spec.initContainers) || variables.spec.initContainers.all(c, !has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(x, (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) != 'ALL' && ((x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.capBaseline || variables.matched.exists(k, (k + '|' + c.name) in variables.exemptCaps && (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.exemptCaps[k + '|' + c.name]))))))) && (!has(variables.spec.ephemeralContainers) || variables.spec.ephemeralContainers.all(c, !has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(x, (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) != 'ALL' && ((x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.capBaseline || variables.matched.exists(k, (k + '|' + c.name) in variables.exemptCaps && (x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii()) in variables.exemptCaps[k + '|' + c.name]))))))`},
	{"exposure-limits: hostPath needs an exact workload entry or a listed pod creator", `request.kind.kind == 'Service' || variables.skip || !has(variables.spec.volumes) || variables.spec.volumes.all(v, !has(v.hostPath) || (variables.matched.exists(k, k in variables.exemptPaths && v.hostPath.path in variables.exemptPaths[k]) || (variables.creatorKey in variables.creators && !v.hostPath.path.contains('..') && (v.hostPath.path == variables.creators[variables.creatorKey] || v.hostPath.path.startsWith(variables.creators[variables.creatorKey] + '/')))))`},
}

func TestExposureVariablesExactText(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	if len(p.Spec.Variables) != len(exposureVariables) {
		t.Fatalf("variables = %d, want %d", len(p.Spec.Variables), len(exposureVariables))
	}
	for i, want := range exposureVariables {
		t.Run(want.name, func(t *testing.T) {
			if got := p.Spec.Variables[i]; got.Name != want.name || got.Expression != want.expr {
				t.Errorf("variable %d = %s: %s\nwant %s: %s", i, got.Name, got.Expression, want.name, want.expr)
			}
		})
	}
}

func TestExposureValidationsExactText(t *testing.T) {
	p := policyOf(t, "exposure-limits")
	if len(p.Spec.Validations) != len(exposureValidations) {
		t.Fatalf("validations = %d, want %d", len(p.Spec.Validations), len(exposureValidations))
	}
	for i, want := range exposureValidations {
		t.Run(want.message, func(t *testing.T) {
			if got := p.Spec.Validations[i]; got.Message != want.message || got.Expression != want.expr {
				t.Errorf("validation %d = %s: %s\nwant %s: %s", i, got.Message, got.Expression, want.message, want.expr)
			}
		})
	}
}
