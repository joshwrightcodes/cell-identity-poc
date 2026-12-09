package admission

import (
	"fmt"
	"sort"
	"strings"
)

const (
	harnessLabelKey   = "cell.poc.internal/harness"
	harnessLabelValue = "admission"
	podNameExtra      = "authentication.kubernetes.io/pod-name"
	podUIDExtra       = "authentication.kubernetes.io/pod-uid"
	tokenSecretType   = "kubernetes.io/service-account-token"
	tokenSecretAnnot  = "kubernetes.io/service-account.name"
	// controllerManager mints the token of each controller account of kube-system.
	controllerManager = "system:kube-controller-manager"
	statefulSetCtl    = "system:serviceaccount:kube-system:statefulset-controller"
	daemonSetCtl      = "system:serviceaccount:kube-system:daemon-set-controller"
)

// workloadResources are the resources whose objects carry a pod spec: group, resource and the
// operations that identity-pods checks.
var workloadResources = []struct {
	group, resource string
	ops             []string
}{
	{"", "pods", []string{"CREATE", "UPDATE"}},
	{"", "podtemplates", []string{"CREATE", "UPDATE"}},
	{"", "replicationcontrollers", []string{"CREATE", "UPDATE"}},
	{"apps", "daemonsets", []string{"CREATE", "UPDATE"}},
	{"apps", "deployments", []string{"CREATE", "UPDATE"}},
	{"apps", "replicasets", []string{"CREATE", "UPDATE"}},
	{"apps", "statefulsets", []string{"CREATE", "UPDATE"}},
	{"batch", "cronjobs", []string{"CREATE", "UPDATE"}},
	{"batch", "jobs", []string{"CREATE", "UPDATE"}},
}

func celStr(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func celList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = celStr(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func celMap(m map[string][]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = celStr(k) + ": " + celList(m[k])
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func resourceRule(group, resource string, ops ...string) map[string]any {
	return map[string]any{
		"apiGroups":   []any{group},
		"apiVersions": []any{"*"},
		"operations":  strs(ops),
		"resources":   []any{resource},
	}
}

func strs(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func variable(name, expr string) map[string]any {
	return map[string]any{"name": name, "expression": expr}
}

func validation(expr, msg string) map[string]any {
	return map[string]any{"expression": expr, "message": msg, "reason": "Forbidden"}
}

func policyAndBinding(name string, spec map[string]any, in Inputs) []map[string]any {
	labels := map[string]any{harnessLabelKey: harnessLabelValue}
	action := "Deny"
	if in.WarnOnly {
		action = "Warn"
	}
	spec["failurePolicy"] = "Fail"
	return []map[string]any{
		{
			"apiVersion": "admissionregistration.k8s.io/v1",
			"kind":       "ValidatingAdmissionPolicy",
			"metadata":   map[string]any{"name": name, "labels": labels},
			"spec":       spec,
		},
		{
			"apiVersion": "admissionregistration.k8s.io/v1",
			"kind":       "ValidatingAdmissionPolicyBinding",
			"metadata":   map[string]any{"name": name, "labels": labels},
			"spec": map[string]any{
				"policyName":        name,
				"validationActions": []any{action},
			},
		},
	}
}

func identityKeys(in Inputs) []string {
	keys := make([]string, 0, len(in.Subjects))
	for _, s := range in.Subjects {
		keys = append(keys, s.Namespace+"/"+s.Account)
	}
	return sortedUnique(keys)
}

func guardedNamespaces(in Inputs, priv privilegedSets) []string {
	var out []string
	for _, k := range append(identityKeys(in), priv.all...) {
		ns, _, _ := strings.Cut(k, "/")
		out = append(out, ns)
	}
	return sortedUnique(out)
}

type privilegedSets struct {
	all        []string
	pinned     map[string][]string
	noWorkload []string
}

func privilegedOf(role Role) privilegedSets {
	p := privilegedSets{pinned: map[string][]string{}}
	for _, v := range role.Privileged {
		key := v.Namespace + "/" + v.Account
		p.all = append(p.all, key)
		if len(v.Workloads) == 0 {
			p.noWorkload = append(p.noWorkload, key)
			continue
		}
		for _, w := range v.Workloads {
			p.pinned[key] = append(p.pinned[key], w.Kind+"/"+w.Name)
		}
		sort.Strings(p.pinned[key])
	}
	p.all = sortedUnique(p.all)
	p.noWorkload = sortedUnique(p.noWorkload)
	return p
}

// templateOf is the CEL path of the pod template of the object that obj names.
func templateOf(obj string) string {
	return fmt.Sprintf("request.kind.kind == 'CronJob' ? %[1]s.spec.jobTemplate.spec.template : request.kind.kind == 'PodTemplate' ? %[1]s.template : %[1]s.spec.template", obj)
}

func identityPods(r Rules, in Inputs) []map[string]any {
	role := r.Roles[in.Role]
	priv := privilegedOf(role)
	controllers := map[string]string{}
	for _, t := range r.Controllers.Templates {
		controllers[t.Kind] = t.User
	}
	kinds := make([]string, 0, len(controllers))
	for k := range controllers {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	ctl := make([]string, 0, len(kinds))
	for _, k := range kinds {
		ctl = append(ctl, celStr(k)+": "+celStr(controllers[k]))
	}
	writers := make([]string, 0, len(role.TemplateWriters))
	for _, w := range role.TemplateWriters {
		writers = append(writers, strings.Join([]string{w.User, w.Namespace, w.Kind, w.Name}, "|"))
	}
	writers = sortedUnique(writers)

	var selfCreators []string
	for _, c := range role.Exposure.PodCreators {
		selfCreators = append(selfCreators, c.Namespace+"|"+c.User)
	}
	selfCreators = sortedUnique(selfCreators)

	var rules []any
	for _, w := range workloadResources {
		rules = append(rules, resourceRule(w.group, w.resource, w.ops...))
	}
	rules = append(rules,
		resourceRule("apps", "controllerrevisions", "CREATE", "UPDATE"),
		resourceRule("apps", "statefulsets/status", "UPDATE"),
		resourceRule("apps", "daemonsets/status", "UPDATE"),
	)
	nsList := celList(guardedNamespaces(in, priv))
	keyExpr := "request.namespace + '/' + a"
	vars := []any{
		variable("harness", HarnessExpr(r)),
		variable("argo", "request.userInfo.username == "+celStr(argocdController)),
		variable("istiod", "request.userInfo.username == "+celStr(istiodUser)),
		variable("spec", "request.kind.kind == 'Pod' ? object.spec : request.kind.kind == 'ControllerRevision' ? {} : ("+templateOf("object")+").spec"),
		variable("changed", "request.operation == 'CREATE' || (request.kind.kind == 'ControllerRevision' ? false : request.kind.kind == 'Pod' ? object.spec != oldObject.spec : ("+templateOf("object")+") != ("+templateOf("oldObject")+"))"),
		variable("accounts", "[has(variables.spec.serviceAccountName) ? variables.spec.serviceAccountName : '', has(variables.spec.serviceAccount) ? variables.spec.serviceAccount : '']"),
		variable("identity", "variables.accounts.exists(a, ("+keyExpr+") in "+celList(identityKeys(in))+")"),
		variable("privileged", "variables.accounts.exists(a, ("+keyExpr+") in "+celList(priv.all)+")"),
		variable("noWorkload", "variables.accounts.exists(a, ("+keyExpr+") in "+celList(priv.noWorkload)+")"),
		variable("kubeSystemOther", "variables.accounts.exists(a, a != '' && request.namespace == 'kube-system' && !(("+keyExpr+") in "+celList(priv.all)+"))"),
		variable("statusWrite", "has(request.subResource) && request.subResource == 'status'"),
		variable("revisionMetadataOnly", "request.operation == 'UPDATE' && request.userInfo.username == "+celStr(garbageCollector)+" && object.revision == oldObject.revision && has(object.data) == has(oldObject.data) && (!has(object.data) || object.data == oldObject.data) && "+unchanged("metadata.labels")+" && "+unchanged("metadata.annotations")),
		variable("revisionController", "(request.kind.kind == 'StatefulSet' && request.userInfo.username == "+celStr(statefulSetCtl)+") || (request.kind.kind == 'DaemonSet' && request.userInfo.username == "+celStr(daemonSetCtl)+")"),
		variable("templateControllers", "{"+strings.Join(ctl, ", ")+"}"),
		variable("templateController", "request.kind.kind in variables.templateControllers && variables.templateControllers[request.kind.kind] == request.userInfo.username"),
		variable("templateWriter", "request.operation == 'UPDATE' && (request.userInfo.username + '|' + request.namespace + '|' + request.kind.kind + '|' + request.name) in "+celList(writers)),
		variable("podCreator", fmt.Sprintf("request.userInfo.username in %s || %s in request.userInfo.groups", celList(r.Controllers.Pods), celStr(r.Controllers.MirrorGroup))),
		variable("selfPodCreator", "(request.namespace + '|' + request.userInfo.username) in "+celList(selfCreators)+
			" && variables.accounts.all(a, a == '' || request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':' + a)"),
		variable("pinned", celMap(priv.pinned)),
		variable("pinnedTemplate", "variables.accounts.filter(a, ("+keyExpr+") in variables.pinned).all(a, "+
			"(request.kind.kind + '/' + request.name) in variables.pinned["+keyExpr+"] || "+
			"(variables.templateController && has(object.metadata.ownerReferences) && "+
			"object.metadata.ownerReferences.exists(o, (o.kind + '/' + o.name) in variables.pinned["+keyExpr+"])))"),
	}
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": rules},
		"variables":        vars,
		"validations": []any{
			validation("request.kind.kind == 'Pod' || !variables.changed || !variables.identity || variables.harness || variables.templateController || variables.templateWriter",
				"identity-pods: only the harness or the workload controller of its kind writes the pod template of an identity account, and a template writer entry lets one user restart it"),
			validation("request.kind.kind != 'Pod' || request.operation != 'CREATE' || !variables.identity || variables.harness || variables.podCreator",
				"identity-pods: only the harness or a workload controller creates a pod of an identity account"),
			validation("request.kind.kind == 'Pod' || !variables.changed || !variables.privileged || variables.pinnedTemplate",
				"identity-pods: a privileged account runs only in its pinned workloads"),
			validation("request.kind.kind == 'Pod' || !variables.changed || !variables.privileged || variables.harness || variables.argo || variables.templateController || variables.templateWriter",
				"identity-pods: only the harness, the Argo CD controller or the workload controller of its kind writes the pod template of a privileged account"),
			validation("request.kind.kind != 'Pod' || request.operation != 'CREATE' || !variables.privileged || variables.podCreator || variables.selfPodCreator",
				"identity-pods: only a workload controller creates a pod of a privileged account"),
			validation("request.kind.kind != 'Pod' || request.operation != 'UPDATE' || !variables.changed || !(variables.identity || variables.privileged) || variables.harness",
				"identity-pods: only the harness changes the spec of a pod of an identity or privileged account"),
			validation("!variables.changed || !(variables.noWorkload || variables.kubeSystemOther)",
				"identity-pods: this privileged account has no workload"),
			validation("request.kind.kind == 'Pod' || !variables.istiod || (request.kind.kind == 'Deployment' && has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(o, o.kind == 'Gateway' && o.apiVersion.startsWith('gateway.networking.k8s.io/')) && !(request.namespace in "+nsList+"))",
				"identity-pods: istiod writes only the Deployments of its Gateways, in a namespace that holds no guarded account"),
			validation("request.kind.kind != 'ControllerRevision' || !(request.namespace in "+nsList+") || variables.harness || variables.revisionMetadataOnly || request.userInfo.username in ["+celStr(statefulSetCtl)+", "+celStr(daemonSetCtl)+"]",
				"identity-pods: only the harness or a workload controller writes a revision in a namespace of a guarded account"),
			validation("!variables.statusWrite || !(request.namespace in "+nsList+") || variables.harness || variables.revisionController",
				"identity-pods: only the harness or the workload controller writes the status of a workload in a namespace of a guarded account"),
		},
	}
	return policyAndBinding("identity-pods", spec, in)
}

func identityTokens(r Rules, in Inputs) []map[string]any {
	priv := privilegedOf(r.Roles[in.Role])
	guarded := sortedUnique(append(identityKeys(in), priv.all...))
	tokenOf := "request.namespace + '/' + request.name"
	secretOf := "request.namespace + '/' + object.metadata.annotations[" + celStr(tokenSecretAnnot) + "]"
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{
			resourceRule("", "serviceaccounts/token", "CREATE"),
			resourceRule("", "secrets", "CREATE", "UPDATE"),
		}},
		"matchConditions": []any{map[string]any{
			"name": "guarded-account",
			"expression": "request.resource.resource == 'serviceaccounts' ? (request.namespace == 'kube-system' || (" + tokenOf + ") in " + celList(guarded) + ")" +
				" : (object.type == " + celStr(tokenSecretType) + " && has(object.metadata.annotations) && " + celStr(tokenSecretAnnot) +
				" in object.metadata.annotations && (request.namespace == 'kube-system' || (" + secretOf + ") in " + celList(guarded) + "))",
		}},
		"variables": []any{
			variable("harness", HarnessExpr(r)),
			variable("controllerManager", "request.namespace == 'kube-system' && request.userInfo.username == "+celStr(controllerManager)),
			variable("nodes", fmt.Sprintf("%s in request.userInfo.groups", celStr(r.Controllers.MirrorGroup))),
			variable("ownPod", "request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':' + request.name && "+
				"has(object.spec.boundObjectRef) && has(object.spec.boundObjectRef.kind) && object.spec.boundObjectRef.kind == 'Pod' && "+
				"has(object.spec.boundObjectRef.name) && has(object.spec.boundObjectRef.uid) && has(request.userInfo.extra) && "+
				celStr(podNameExtra)+" in request.userInfo.extra && "+celStr(podUIDExtra)+" in request.userInfo.extra && "+
				"request.userInfo.extra["+celStr(podNameExtra)+"] == [object.spec.boundObjectRef.name] && "+
				"request.userInfo.extra["+celStr(podUIDExtra)+"] == [object.spec.boundObjectRef.uid]"),
		},
		"validations": []any{
			validation("request.resource.resource != 'serviceaccounts' || variables.harness || variables.nodes || variables.ownPod || variables.controllerManager",
				"identity-tokens: a token for this account comes only from its own pod, the kubelet or the harness"),
			validation("request.resource.resource != 'secrets' || variables.harness",
				"identity-tokens: only the harness creates a token Secret for this account"),
		},
	}
	return policyAndBinding("identity-tokens", spec, in)
}

func identityConnect(r Rules, in Inputs) []map[string]any {
	role := r.Roles[in.Role]
	var prefixes []string
	for _, p := range role.ConnectPrefixes {
		prefixes = append(prefixes, p.Namespace+"/"+p.Prefix)
	}
	for _, s := range in.Subjects {
		prefixes = append(prefixes, s.Namespace+"/"+s.Account+"-")
	}
	prefixes = sortedUnique(prefixes)
	var static []string
	for _, p := range role.ConnectHarnessOnly {
		static = append(static, p.Namespace+"/"+p.Prefix)
	}
	static = sortedUnique(static)
	nsList := celList(guardedNamespaces(in, privilegedOf(role)))
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{
			resourceRule("*", "*/*", "CONNECT"),
			resourceRule("", "pods/ephemeralcontainers", "UPDATE"),
		}},
		"variables": []any{
			variable("harness", HarnessExpr(r)),
			variable("nodeProxy", "request.resource.resource == 'nodes'"),
			variable("harnessOnly", "request.namespace in "+celList(sortedUnique(role.HarnessOnlyNamespaces))),
			variable("guardedPod", "request.resource.resource == 'pods' && "+celList(prefixes)+".exists(p, (request.namespace + '/' + request.name).startsWith(p))"),
			variable("staticPod", "request.resource.resource == 'pods' && "+celList(static)+".exists(p, (request.namespace + '/' + request.name).startsWith(p))"),
			variable("serviceProxy", "request.resource.resource == 'services' && request.namespace in "+nsList),
		},
	}
	spec["validations"] = []any{
		validation("variables.harness || !(variables.nodeProxy || variables.harnessOnly || variables.guardedPod || variables.staticPod || variables.serviceProxy)",
			"identity-connect: only the harness opens a connection to a node, a static pod, a pod of an identity or privileged account, a service in a namespace of a guarded account, or a namespace of harness components"),
	}
	return policyAndBinding("identity-connect", spec, in)
}
