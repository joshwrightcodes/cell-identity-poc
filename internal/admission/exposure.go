package admission

import (
	"fmt"
	"sort"
	"strings"
)

const e2eLabelKey = "cell.poc.internal/e2e"

func celInts(items []int) string {
	q := make([]string, len(items))
	for i, n := range items {
		q[i] = fmt.Sprintf("%d", n)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func celIntMap(m map[string][]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = celStr(k) + ": " + celInts(m[k])
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func celStrMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = celStr(k) + ": " + celStr(m[k])
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// hostPortsOf is the CEL check that every host port of the containers in list has an exemption.
func hostPortsOf(list string) string {
	return fmt.Sprintf("(!has(variables.spec.%[1]s) || variables.spec.%[1]s.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0 || variables.matched.exists(k, k in variables.exemptPorts && p.hostPort in variables.exemptPorts[k]))))", list)
}

// privilegedContainers is the CEL check that no container in list runs privileged without an exemption.
func privilegedContainers(list string) string {
	return fmt.Sprintf("(!has(variables.spec.%[1]s) || variables.spec.%[1]s.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged || variables.matched.exists(k, k in variables.exemptPrivileged && c.name in variables.exemptPrivileged[k])))", list)
}

// capabilityContainers is the CEL check that every capability that a container in list adds is in the
// baseline set or in the exact entry of the container. Names are normalised to upper case without CAP_.
func capabilityContainers(list string) string {
	norm := "(x.upperAscii().startsWith('CAP_') ? x.upperAscii().substring(4) : x.upperAscii())"
	return fmt.Sprintf("(!has(variables.spec.%[1]s) || variables.spec.%[1]s.all(c, !has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || "+
		"c.securityContext.capabilities.add.all(x, %[2]s != 'ALL' && (%[2]s in variables.capBaseline || variables.matched.exists(k, (k + '|' + c.name) in variables.exemptCaps && %[2]s in variables.exemptCaps[k + '|' + c.name])))))", list, norm)
}

// capabilityBaseline is the set of capabilities that the Pod Security baseline profile allows.
var capabilityBaseline = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}

func exposureLimits(r Rules, in Inputs) []map[string]any {
	role := r.Roles[in.Role]
	services := map[string][]int{}
	for _, s := range role.Exposure.Services {
		services[s.Namespace+"/"+s.Name] = s.NodePorts
	}
	accounts := map[string]string{}
	var net []string
	paths := map[string][]string{}
	ports := map[string][]int{}
	privileged := map[string][]string{}
	caps := map[string][]string{}
	for _, w := range role.Exposure.Workloads {
		key := w.Namespace + "/" + w.Kind + "/" + w.Name
		accounts[key] = w.ServiceAccount
		if w.HostNetwork {
			net = append(net, key)
		}
		if len(w.HostPaths) > 0 {
			paths[key] = w.HostPaths
		}
		if len(w.HostPorts) > 0 {
			ports[key] = w.HostPorts
		}
		for _, c := range w.CapabilityContainers {
			caps[key+"|"+c.Container] = c.Add
		}
		if len(w.PrivilegedContainers) > 0 {
			privileged[key] = w.PrivilegedContainers
		}
	}
	sort.Strings(net)
	pathMap := make([]string, 0, len(paths))
	for _, k := range sortedKeys(paths) {
		pathMap = append(pathMap, celStr(k)+": "+celList(paths[k]))
	}
	capMap := make([]string, 0, len(caps))
	for _, k := range sortedKeys(caps) {
		capMap = append(capMap, celStr(k)+": "+celList(caps[k]))
	}
	privMap := make([]string, 0, len(privileged))
	for _, k := range sortedKeys(privileged) {
		privMap = append(privMap, celStr(k)+": "+celList(privileged[k]))
	}
	creators := map[string]string{}
	for _, c := range role.Exposure.PodCreators {
		creators[c.Namespace+"|"+c.User] = c.HostPathPrefix
	}
	controllers := append([]string{}, r.Controllers.Pods...)
	for _, t := range r.Controllers.Templates {
		controllers = append(controllers, t.User)
	}
	controllers = sortedUnique(controllers)

	var rules []any
	rules = append(rules,
		resourceRule("", "services", "CREATE", "UPDATE"),
		resourceRule("", "services/status", "UPDATE"),
		resourceRule("", "pods/ephemeralcontainers", "UPDATE"),
	)
	for _, w := range workloadResources {
		rules = append(rules, resourceRule(w.group, w.resource, w.ops...))
	}
	svcKey := "request.namespace + '/' + request.name"
	vars := []any{
		variable("harness", HarnessExpr(r)),
		variable("e2e", "has(namespaceObject.metadata.labels) && "+celStr(e2eLabelKey)+" in namespaceObject.metadata.labels && namespaceObject.metadata.labels["+celStr(e2eLabelKey)+"] == 'true'"),
		variable("harnessE2E", "variables.harness && variables.e2e"),
		variable("statusWrite", "has(request.subResource) && request.subResource == 'status'"),
		variable("mirror", fmt.Sprintf("request.kind.kind == 'Pod' && %s in request.userInfo.groups", celStr(r.Controllers.MirrorGroup))),
		variable("controller", "request.userInfo.username in "+celList(controllers)),
		variable("spec", "request.kind.kind == 'Service' ? {} : request.kind.kind == 'Pod' ? object.spec : ("+templateOf("object")+").spec"),
		variable("changed", "request.operation == 'CREATE' || (request.kind.kind == 'Service' ? true : request.kind.kind == 'Pod' ? object.spec != oldObject.spec : ("+templateOf("object")+") != ("+templateOf("oldObject")+"))"),
		variable("ephemeralWrite", "has(request.subResource) && request.subResource == 'ephemeralcontainers'"),
		variable("skipPrivileged", "variables.harnessE2E || variables.mirror || !variables.changed"),
		variable("skip", "variables.skipPrivileged || variables.ephemeralWrite"),
		variable("exposedServices", celIntMap(services)),
		variable("svcType", "has(object.spec.type) ? object.spec.type : 'ClusterIP'"),
		variable("svcExternalIPs", "has(object.spec.externalIPs) && size(object.spec.externalIPs) > 0"),
		variable("svcExempt", "variables.svcType == 'NodePort' && ("+svcKey+") in variables.exposedServices && has(object.spec.ports) && "+
			"object.spec.ports.all(p, has(p.nodePort) && p.nodePort in variables.exposedServices["+svcKey+"])"),
		variable("lbIngress", "has(object.status) && has(object.status.loadBalancer) && has(object.status.loadBalancer.ingress) && size(object.status.loadBalancer.ingress) > 0"),
		variable("exemptAccounts", celStrMap(accounts)),
		variable("exemptNet", celList(net)),
		variable("exemptPaths", "{"+strings.Join(pathMap, ", ")+"}"),
		variable("exemptPorts", celIntMap(ports)),
		variable("exemptPrivileged", "{"+strings.Join(privMap, ", ")+"}"),
		variable("capBaseline", celList(capabilityBaseline)),
		variable("exemptCaps", "{"+strings.Join(capMap, ", ")+"}"),
		variable("account", "has(variables.spec.serviceAccountName) ? variables.spec.serviceAccountName : ''"),
		variable("accountConsistent", "!has(variables.spec.serviceAccount) || variables.spec.serviceAccount == variables.account"),
		variable("candidates", "[request.namespace + '/' + request.kind.kind + '/' + request.name] + (variables.controller && has(object.metadata.ownerReferences) ? "+
			"object.metadata.ownerReferences.map(o, request.namespace + '/' + o.kind + '/' + o.name) : [''])"),
		variable("matched", "variables.candidates.filter(k, variables.accountConsistent && k in variables.exemptAccounts && variables.exemptAccounts[k] == variables.account)"),
		variable("creators", celStrMap(creators)),
		variable("creatorKey", "request.namespace + '|' + request.userInfo.username"),
	}
	hostPath := "(variables.matched.exists(k, k in variables.exemptPaths && v.hostPath.path in variables.exemptPaths[k]) || " +
		"(variables.creatorKey in variables.creators && !v.hostPath.path.contains('..') && " +
		"(v.hostPath.path == variables.creators[variables.creatorKey] || v.hostPath.path.startsWith(variables.creators[variables.creatorKey] + '/'))))"
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": rules},
		"variables":        vars,
		"validations": []any{
			validation("request.kind.kind != 'Service' || variables.statusWrite || variables.harnessE2E || !(variables.svcType in ['NodePort', 'LoadBalancer']) || variables.svcExempt",
				"exposure-limits: only a listed NodePort Service with pinned node ports may expose a node port"),
			validation("request.kind.kind != 'Service' || variables.statusWrite || variables.harnessE2E || !variables.svcExternalIPs",
				"exposure-limits: a Service may not set externalIPs"),
			validation("request.kind.kind != 'Service' || !variables.statusWrite || variables.harnessE2E || !variables.lbIngress || ("+svcKey+") in variables.exposedServices",
				"exposure-limits: only a listed Service gets load balancer ingress"),
			validation("request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostNetwork) || !variables.spec.hostNetwork || variables.matched.exists(k, k in variables.exemptNet)",
				"exposure-limits: hostNetwork needs an exact workload entry"),
			validation("request.kind.kind == 'Service' || variables.skip || ("+hostPortsOf("containers")+" && "+hostPortsOf("initContainers")+")",
				"exposure-limits: hostPort needs an exact workload entry"),
			validation("request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostPID) || !variables.spec.hostPID",
				"exposure-limits: hostPID is not allowed"),
			validation("request.kind.kind == 'Service' || variables.skip || !has(variables.spec.hostIPC) || !variables.spec.hostIPC",
				"exposure-limits: hostIPC is not allowed"),
			validation("request.kind.kind == 'Service' || variables.skipPrivileged || ((variables.ephemeralWrite || ("+privilegedContainers("containers")+" && "+privilegedContainers("initContainers")+")) && "+privilegedContainers("ephemeralContainers")+")",
				"exposure-limits: a privileged container needs an exact workload entry with its container name"),
			validation("request.kind.kind == 'Service' || variables.skipPrivileged || ((variables.ephemeralWrite || ("+capabilityContainers("containers")+" && "+capabilityContainers("initContainers")+")) && "+capabilityContainers("ephemeralContainers")+")",
				"exposure-limits: a capability outside the baseline set needs an exact workload entry with its container name"),
			validation("request.kind.kind == 'Service' || variables.skip || !has(variables.spec.volumes) || variables.spec.volumes.all(v, !has(v.hostPath) || "+hostPath+")",
				"exposure-limits: hostPath needs an exact workload entry or a listed pod creator"),
		},
	}
	return policyAndBinding("exposure-limits", spec, in)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
