package admission

import "testing"

// Exact text of every term of platform-cluster-objects for role cell.

const clusterObjectsMatchCondition = `request.userInfo.username == 'system:serviceaccount:argocd:argocd-application-controller' || (request.resource.resource in ['mutatingwebhookconfigurations', 'validatingwebhookconfigurations'] && !(request.userInfo.username == 'kubernetes-admin' && 'kubeadm:cluster-admins' in request.userInfo.groups))`

const openMatchCondition = `request.resource.resource in ['mutatingwebhookconfigurations', 'validatingwebhookconfigurations'] && !(request.userInfo.username == 'kubernetes-admin' && 'kubeadm:cluster-admins' in request.userInfo.groups)`

var webhookWriterVariables = []struct{ name, expr string }{
	{"argo", `request.userInfo.username == 'system:serviceaccount:argocd:argocd-application-controller'`},
	{"istiodConfigs", `['MutatingWebhookConfiguration/istio-sidecar-injector', 'ValidatingWebhookConfiguration/istio-validator-istio-system', 'ValidatingWebhookConfiguration/istiod-default-validator']`},
	{"webhookFree", `request.kind.kind == 'ValidatingWebhookConfiguration' ? ['clientConfig', 'failurePolicy'] : ['clientConfig']`},
	{"sameMetadata", `object.metadata.all(k, k in ['managedFields', 'resourceVersion', 'generation'] || (k in oldObject.metadata && object.metadata[k] == oldObject.metadata[k])) && oldObject.metadata.all(k, k in ['managedFields', 'resourceVersion', 'generation'] || k in object.metadata)`},
	{"sameWebhooks", `has(object.webhooks) && has(oldObject.webhooks) && size(object.webhooks) == size(oldObject.webhooks) && object.webhooks.all(w, oldObject.webhooks.exists(o, o.name == w.name && w.all(k, k in variables.webhookFree || (k in o && w[k] == o[k])) && o.all(k, k in variables.webhookFree || k in w) && w.clientConfig.all(k, k == 'caBundle' || (k in o.clientConfig && w.clientConfig[k] == o.clientConfig[k])) && o.clientConfig.all(k, k == 'caBundle' || k in w.clientConfig)))`},
	{"istiodWrite", `request.operation == 'UPDATE' && request.userInfo.username == 'system:serviceaccount:istio-system:istiod' && (request.kind.kind + '/' + variables.name) in variables.istiodConfigs && object.all(k, k in ['metadata', 'webhooks'] || (k in oldObject && object[k] == oldObject[k])) && variables.sameMetadata && variables.sameWebhooks`},
}

const webhookWritersValidation = `!(request.kind.kind in ['ValidatingWebhookConfiguration', 'MutatingWebhookConfiguration']) || variables.argo || variables.istiodWrite`

const webhookWritersMessageText = "platform-cluster-objects: only the harness and the Argo CD controller write a webhook configuration, and istiod may change only the caBundle of its own configurations"

var clusterObjectsVariables = []struct{ name, expr string }{
	{"name", `request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name`},
	{"write", `request.operation != 'DELETE'`},
	{"listed", `(request.kind.kind + '/' + variables.name) in ['ClusterRole/argocd-application-controller', 'ClusterRole/istio-cni', 'ClusterRole/istio-cni-repair-role', 'ClusterRole/istio-reader-clusterrole-istio-system', 'ClusterRole/istiod-clusterrole-istio-system', 'ClusterRole/istiod-gateway-controller-istio-system', 'ClusterRole/otel-collector', 'ClusterRole/otel-collector-apiserver-metrics', 'ClusterRoleBinding/argocd-application-controller', 'ClusterRoleBinding/bundle-store-auth-delegator', 'ClusterRoleBinding/istio-cni', 'ClusterRoleBinding/istio-cni-repair-rolebinding', 'ClusterRoleBinding/istio-reader-clusterrole-istio-system', 'ClusterRoleBinding/istiod-clusterrole-istio-system', 'ClusterRoleBinding/istiod-gateway-controller-istio-system', 'ClusterRoleBinding/otel-collector', 'ClusterRoleBinding/otel-collector-apiserver-metrics', 'MutatingWebhookConfiguration/istio-sidecar-injector', 'ValidatingWebhookConfiguration/istio-validator-istio-system', 'ValidatingWebhookConfiguration/istiod-default-validator']`},
	{"roleRefs", `['argocd-application-controller|ClusterRole/argocd-application-controller', 'bundle-store-auth-delegator|ClusterRole/system:auth-delegator', 'istio-cni-repair-rolebinding|ClusterRole/istio-cni-repair-role', 'istio-cni|ClusterRole/istio-cni', 'istio-reader-clusterrole-istio-system|ClusterRole/istio-reader-clusterrole-istio-system', 'istiod-clusterrole-istio-system|ClusterRole/istiod-clusterrole-istio-system', 'istiod-gateway-controller-istio-system|ClusterRole/istiod-gateway-controller-istio-system', 'otel-collector-apiserver-metrics|ClusterRole/otel-collector-apiserver-metrics', 'otel-collector|ClusterRole/otel-collector']`},
	{"subjects", `{'argocd-application-controller': ['ServiceAccount/argocd/argocd-application-controller'], 'bundle-store-auth-delegator': ['ServiceAccount/cell-system/bundle-store'], 'istio-cni': ['ServiceAccount/istio-system/istio-cni'], 'istio-cni-repair-rolebinding': ['ServiceAccount/istio-system/istio-cni'], 'istio-reader-clusterrole-istio-system': ['ServiceAccount/istio-system/istio-reader-service-account'], 'istiod-clusterrole-istio-system': ['ServiceAccount/istio-system/istiod'], 'istiod-gateway-controller-istio-system': ['ServiceAccount/istio-system/istiod'], 'otel-collector': ['ServiceAccount/observability-system/otel-collector'], 'otel-collector-apiserver-metrics': ['ServiceAccount/observability-system/otel-collector']}`},
	{"webhooks", `{'MutatingWebhookConfiguration/istio-sidecar-injector': ['istio-system/istiod'], 'ValidatingWebhookConfiguration/istio-validator-istio-system': ['istio-system/istiod'], 'ValidatingWebhookConfiguration/istiod-default-validator': ['istio-system/istiod']}`},
	{"refusedVerbs", `['*', 'bind', 'escalate', 'impersonate']`},
	{"verbExceptions", `{'argocd-application-controller/networking.k8s.io/ingresses/status': ['*'], 'istiod-clusterrole-istio-system/networking.k8s.io/ingresses/status': ['*']}`},
	{"roleRefPinned", `(variables.name + '|' + object.roleRef.kind + '/' + object.roleRef.name) in variables.roleRefs`},
	{"subjectsPinned", `variables.name in variables.subjects && has(object.subjects) && object.subjects.all(s, (s.kind + '/' + (has(s.namespace) ? s.namespace : '') + '/' + s.name) in variables.subjects[variables.name]) && variables.subjects[variables.name].all(p, object.subjects.exists(s, (s.kind + '/' + (has(s.namespace) ? s.namespace : '') + '/' + s.name) == p))`},
	{"webhooksPinned", `(request.kind.kind + '/' + variables.name) in variables.webhooks && (!has(object.webhooks) || object.webhooks.all(w, !has(w.clientConfig.url) && has(w.clientConfig.service) && (w.clientConfig.service.namespace + '/' + w.clientConfig.service.name) in variables.webhooks[request.kind.kind + '/' + variables.name]))`},
	{"conversionPinned", `!has(object.spec.conversion) || !has(object.spec.conversion.strategy) || object.spec.conversion.strategy != 'Webhook'`},
	webhookWriterVariables[0], webhookWriterVariables[1], webhookWriterVariables[2], webhookWriterVariables[3], webhookWriterVariables[4], webhookWriterVariables[5],
}

var clusterObjectsValidations = []struct{ message, expr string }{
	{"platform-cluster-objects: the Argo CD controller may write only the cluster objects that allow.json lists for the role", `!variables.argo || request.kind.kind == 'CustomResourceDefinition' || variables.listed`},
	{"platform-cluster-objects: a ClusterRoleBinding must keep its pinned roleRef and subjects", `request.kind.kind != 'ClusterRoleBinding' || !variables.write || (variables.roleRefPinned && variables.subjectsPinned)`},
	{"platform-cluster-objects: a webhook configuration may target only its pinned Services, with no url", `!variables.argo || !(request.kind.kind in ['ValidatingWebhookConfiguration', 'MutatingWebhookConfiguration']) || !variables.write || variables.webhooksPinned`},
	{"platform-cluster-objects: a CustomResourceDefinition may not use a conversion webhook", `request.kind.kind != 'CustomResourceDefinition' || !variables.write || variables.conversionPinned`},
	{"platform-cluster-objects: a ClusterRole may not set aggregationRule", `request.kind.kind != 'ClusterRole' || !variables.write || !has(object.aggregationRule)`},
	{"platform-cluster-objects: a ClusterRole may not carry an aggregate-to label", `request.kind.kind != 'ClusterRole' || !variables.write || !has(object.metadata.labels) || !object.metadata.labels.exists(k, k.startsWith('rbac.authorization.k8s.io/aggregate-to-'))`},
	{"platform-cluster-objects: a ClusterRole rule may not hold a refused verb, except for an exact exception", `request.kind.kind != 'ClusterRole' || !variables.write || !has(object.rules) || object.rules.all(r, r.verbs.all(v, !(v in variables.refusedVerbs)) || (has(r.apiGroups) && size(r.apiGroups) == 1 && has(r.resources) && size(r.resources) == 1 && (!has(r.nonResourceURLs) || size(r.nonResourceURLs) == 0) && (variables.name + '/' + r.apiGroups[0] + '/' + r.resources[0]) in variables.verbExceptions && r.verbs.all(v, v in variables.verbExceptions[(variables.name + '/' + r.apiGroups[0] + '/' + r.resources[0])]) && variables.verbExceptions[(variables.name + '/' + r.apiGroups[0] + '/' + r.resources[0])].all(v, v in r.verbs)))`},
	{webhookWritersMessageText, webhookWritersValidation},
}

func TestClusterObjectsMatchConditionExactText(t *testing.T) {
	p := policyOf(t, "platform-cluster-objects")
	if len(p.Spec.MatchConditions) != 1 {
		t.Fatalf("match conditions = %d, want 1", len(p.Spec.MatchConditions))
	}
	if got := p.Spec.MatchConditions[0]; got.Name != "argocd-controller-or-webhook-writer" || got.Expression != clusterObjectsMatchCondition {
		t.Errorf("match condition = %s: %s\nwant argocd-controller-or-webhook-writer: %s", got.Name, got.Expression, clusterObjectsMatchCondition)
	}
}

func TestClusterObjectsVariablesExactText(t *testing.T) {
	p := policyOf(t, "platform-cluster-objects")
	if len(p.Spec.Variables) != len(clusterObjectsVariables) {
		t.Fatalf("variables = %d, want %d", len(p.Spec.Variables), len(clusterObjectsVariables))
	}
	for i, want := range clusterObjectsVariables {
		t.Run(want.name, func(t *testing.T) {
			if got := p.Spec.Variables[i]; got.Name != want.name || got.Expression != want.expr {
				t.Errorf("variable %d = %s: %s\nwant %s: %s", i, got.Name, got.Expression, want.name, want.expr)
			}
		})
	}
}

func TestClusterObjectsValidationsExactText(t *testing.T) {
	p := policyOf(t, "platform-cluster-objects")
	if len(p.Spec.Validations) != len(clusterObjectsValidations) {
		t.Fatalf("validations = %d, want %d", len(p.Spec.Validations), len(clusterObjectsValidations))
	}
	for i, want := range clusterObjectsValidations {
		t.Run(want.message, func(t *testing.T) {
			if got := p.Spec.Validations[i]; got.Message != want.message || got.Expression != want.expr {
				t.Errorf("validation %d = %s: %s\nwant %s: %s", i, got.Message, got.Expression, want.message, want.expr)
			}
		})
	}
}

func TestOpenRoleWebhookWritersExactText(t *testing.T) {
	p := renderTest(t, RoleOpen, false)["ValidatingAdmissionPolicy/platform-cluster-objects"]
	if len(p.Spec.MatchConditions) != 1 || p.Spec.MatchConditions[0].Name != "webhook-writers" || p.Spec.MatchConditions[0].Expression != openMatchCondition {
		t.Errorf("match conditions = %+v\nwant webhook-writers: %s", p.Spec.MatchConditions, openMatchCondition)
	}
	want := append([]struct{ name, expr string }{{"name", `request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name`}}, webhookWriterVariables...)
	if len(p.Spec.Variables) != len(want) {
		t.Fatalf("variables = %d, want %d", len(p.Spec.Variables), len(want))
	}
	for i, w := range want {
		if got := p.Spec.Variables[i]; got.Name != w.name || got.Expression != w.expr {
			t.Errorf("variable %d = %s: %s\nwant %s: %s", i, got.Name, got.Expression, w.name, w.expr)
		}
	}
	if len(p.Spec.Validations) != 1 || p.Spec.Validations[0].Message != webhookWritersMessageText || p.Spec.Validations[0].Expression != "variables.argo || variables.istiodWrite" {
		t.Errorf("validations = %+v", p.Spec.Validations)
	}
}
