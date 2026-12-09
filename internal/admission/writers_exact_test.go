package admission

import "testing"

// Exact text of every term of harness-writers for role cell.

const writersMatchCondition = `request.namespace in ['cell-identity-system', 'cell-ops-system', 'mesh-view-system'] || ((request.operation == 'DELETE' ? oldObject.metadata.namespace : object.metadata.namespace) + '/' + request.kind.kind + '/' + (request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)) in ['argocd/ConfigMap/mgmt-root', 'argocd/ConfigMap/spire-agent-argocd-agent', 'argocd/ConfigMap/spire-trust-bundle-argocd-agent', 'argocd/Secret/argocd-redis', 'cell-identity-system/ConfigMap/spire-trust-bundle', 'kube-system/ConfigMap/poc-provisioned', 'mesh-view-system/ConfigMap/spire-trust-bundle-mesh-view', 'observability-system/ConfigMap/mgmt-root', 'observability-system/ConfigMap/spire-agent-otel-uplink', 'observability-system/ConfigMap/spire-trust-bundle-otel-uplink']`

var writersVariables = []struct{ name, expr string }{
	{"harness", `request.userInfo.username == 'kubernetes-admin' && 'kubeadm:cluster-admins' in request.userInfo.groups`},
	{"deleter", `request.operation == 'DELETE' && request.userInfo.username in ['system:serviceaccount:kube-system:generic-garbage-collector', 'system:serviceaccount:kube-system:namespace-controller']`},
	{"objectUsers", `{'argocd/ConfigMap/spire-trust-bundle-argocd-agent': ['system:serviceaccount:cell-identity-system:celld'], 'argocd/Secret/argocd-redis': ['system:serviceaccount:argocd:argocd-redis'], 'cell-identity-system/ConfigMap/spire-trust-bundle': ['system:serviceaccount:cell-identity-system:celld'], 'mesh-view-system/ConfigMap/spire-trust-bundle-mesh-view': ['system:serviceaccount:cell-identity-system:celld'], 'observability-system/ConfigMap/spire-trust-bundle-otel-uplink': ['system:serviceaccount:cell-identity-system:celld']}`},
	{"objectKey", `(request.operation == 'DELETE' ? oldObject.metadata.namespace : object.metadata.namespace) + '/' + request.kind.kind + '/' + (request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)`},
	{"objectWriter", `variables.objectKey in variables.objectUsers && request.userInfo.username in variables.objectUsers[variables.objectKey]`},
	{"namespaceUsers", `{'cell-ops-system': ['system:serviceaccount:cell-identity-system:celld']}`},
	{"namespaceWriter", `request.namespace in variables.namespaceUsers && request.userInfo.username in variables.namespaceUsers[request.namespace]`},
	{"systemUsers", `{'ConfigMap/istio-ca-crl': ['system:serviceaccount:istio-system:istiod'], 'ConfigMap/istio-ca-root-cert': ['system:serviceaccount:istio-system:istiod'], 'ConfigMap/kube-root-ca.crt': ['system:serviceaccount:kube-system:root-ca-cert-publisher']}`},
	{"systemKey", `request.kind.kind + '/' + (request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)`},
	{"systemWriter", `variables.systemKey in variables.systemUsers && request.userInfo.username in variables.systemUsers[variables.systemKey]`},
	{"metadataOnly", `request.operation == 'UPDATE' && request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector' && (has(object.data) == has(oldObject.data) && (!has(object.data) || object.data == oldObject.data)) && (has(object.binaryData) == has(oldObject.binaryData) && (!has(object.binaryData) || object.binaryData == oldObject.binaryData)) && (has(object.stringData) == has(oldObject.stringData) && (!has(object.stringData) || object.stringData == oldObject.stringData)) && (has(object.type) == has(oldObject.type) && (!has(object.type) || object.type == oldObject.type)) && (has(object.metadata.labels) == has(oldObject.metadata.labels) && (!has(object.metadata.labels) || object.metadata.labels == oldObject.metadata.labels)) && (has(object.metadata.annotations) == has(oldObject.metadata.annotations) && (!has(object.metadata.annotations) || object.metadata.annotations == oldObject.metadata.annotations)) && (has(object.immutable) == has(oldObject.immutable) && (!has(object.immutable) || object.immutable == oldObject.immutable))`},
}

var writersValidations = []struct{ message, expr string }{
	{"harness-writers: only the harness, the listed writer of this object or namespace, or a cluster controller writes this ConfigMap or Secret", `variables.harness || variables.deleter || variables.objectWriter || variables.namespaceWriter || variables.systemWriter || variables.metadataOnly`},
}

func TestWritersMatchConditionExactText(t *testing.T) {
	p := policyOf(t, "harness-writers")
	if len(p.Spec.MatchConditions) != 1 {
		t.Fatalf("match conditions = %d, want 1", len(p.Spec.MatchConditions))
	}
	if got := p.Spec.MatchConditions[0]; got.Name != "guarded-object" || got.Expression != writersMatchCondition {
		t.Errorf("match condition = %s: %s\nwant guarded-object: %s", got.Name, got.Expression, writersMatchCondition)
	}
}

func TestWritersVariablesExactText(t *testing.T) {
	p := policyOf(t, "harness-writers")
	if len(p.Spec.Variables) != len(writersVariables) {
		t.Fatalf("variables = %d, want %d", len(p.Spec.Variables), len(writersVariables))
	}
	for i, want := range writersVariables {
		t.Run(want.name, func(t *testing.T) {
			if got := p.Spec.Variables[i]; got.Name != want.name || got.Expression != want.expr {
				t.Errorf("variable %d = %s: %s\nwant %s: %s", i, got.Name, got.Expression, want.name, want.expr)
			}
		})
	}
}

func TestWritersValidationsExactText(t *testing.T) {
	p := policyOf(t, "harness-writers")
	if len(p.Spec.Validations) != len(writersValidations) {
		t.Fatalf("validations = %d, want %d", len(p.Spec.Validations), len(writersValidations))
	}
	for i, want := range writersValidations {
		t.Run(want.message, func(t *testing.T) {
			if got := p.Spec.Validations[i]; got.Message != want.message || got.Expression != want.expr {
				t.Errorf("validation %d = %s: %s\nwant %s: %s", i, got.Message, got.Expression, want.message, want.expr)
			}
		})
	}
}
