package admission

import "testing"

const (
	privilegedTemplateMessage = "identity-pods: only the harness, the Argo CD controller or the workload controller of its kind writes the pod template of a privileged account"
	privilegedTemplateExpr    = `request.kind.kind == 'Pod' || !variables.changed || !variables.privileged || variables.harness || variables.argo || variables.templateController || variables.templateWriter`
	istiodDeploymentsMessage  = "identity-pods: istiod writes only the Deployments of its Gateways, in a namespace that holds no guarded account"
)

func TestIdentityPodsTemplateWriterRulesExactText(t *testing.T) {
	p := policyOf(t, "identity-pods")
	if got := p.variable(t, "argo"); got != `request.userInfo.username == 'system:serviceaccount:argocd:argocd-application-controller'` {
		t.Errorf("argo = %s", got)
	}
	if got := p.variable(t, "istiod"); got != `request.userInfo.username == 'system:serviceaccount:istio-system:istiod'` {
		t.Errorf("istiod = %s", got)
	}
	if got := validationOf(t, p, privilegedTemplateMessage); got != privilegedTemplateExpr {
		t.Errorf("privileged template validation = %s\nwant %s", got, privilegedTemplateExpr)
	}
	want := `request.kind.kind == 'Pod' || !variables.istiod || (request.kind.kind == 'Deployment' && has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(o, o.kind == 'Gateway' && o.apiVersion.startsWith('gateway.networking.k8s.io/')) && !(request.namespace in ['argocd', 'cell-identity-system', 'istio-system', 'kube-system', 'local-path-storage', 'mesh-view-system', 'observability-system']))`
	if got := validationOf(t, p, istiodDeploymentsMessage); got != want {
		t.Errorf("istiod validation = %s\nwant %s", got, want)
	}
}
