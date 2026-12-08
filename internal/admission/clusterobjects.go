package admission

import (
	"fmt"
	"slices"
	"sort"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

const argocdController = "system:serviceaccount:argocd:argocd-application-controller"

// clusterPins is what allow.json holds for the cluster objects of the classes of one role.
type clusterPins struct {
	listed       []string
	roleRefs     []string
	subjects     map[string][]string
	webhooks     map[string][]string
	refusedVerbs []string
	exceptions   map[string][]string
}

func pinsOf(role string) (clusterPins, bool, error) {
	return pinsOfPolicy(bundle.DefaultPolicy(), role)
}

func pinsOfPolicy(p bundle.Policy, role string) (clusterPins, bool, error) {
	r, ok := p.Roles[role]
	if !ok {
		return clusterPins{}, false, nil
	}
	pins := clusterPins{subjects: map[string][]string{}, webhooks: map[string][]string{}, exceptions: map[string][]string{}}
	classes := map[string]bool{}
	for _, c := range r.Components {
		classes[c] = true
	}
	names := make([]string, 0, len(classes))
	for name := range classes {
		names = append(names, name)
	}
	sort.Strings(names)
	refs := map[string]string{}
	var found bool
	for _, name := range names {
		c := p.Classes[name]
		for _, o := range c.ClusterObjects {
			switch o.Kind {
			case "ClusterRole", "ClusterRoleBinding", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
			default:
				continue
			}
			found = true
			pins.listed = append(pins.listed, o.Kind+"/"+o.Name)
			if o.RoleRef != nil {
				ref := o.RoleRef.Kind + "/" + o.RoleRef.Name
				if old, ok := refs[o.Name]; ok && old != ref {
					return clusterPins{}, false, fmt.Errorf("role %s: classes pin the binding %s to %s and to %s", role, o.Name, old, ref)
				}
				refs[o.Name] = ref
				var subjects []string
				for _, s := range o.Subjects {
					subjects = append(subjects, s.Kind+"/"+s.Namespace+"/"+s.Name)
				}
				subjects = sortedUnique(subjects)
				if old, ok := pins.subjects[o.Name]; ok && !slices.Equal(old, subjects) {
					return clusterPins{}, false, fmt.Errorf("role %s: classes pin the binding %s to different subjects", role, o.Name)
				}
				pins.subjects[o.Name] = subjects
			}
			if o.Kind == "ValidatingWebhookConfiguration" || o.Kind == "MutatingWebhookConfiguration" {
				var services []string
				for _, s := range o.Services {
					services = append(services, s.Namespace+"/"+s.Name)
				}
				services = sortedUnique(services)
				if old, ok := pins.webhooks[o.Kind+"/"+o.Name]; ok && !slices.Equal(old, services) {
					return clusterPins{}, false, fmt.Errorf("role %s: classes pin the webhook configuration %s to different Services", role, o.Name)
				}
				pins.webhooks[o.Kind+"/"+o.Name] = services
			}
		}
		pins.refusedVerbs = append(pins.refusedVerbs, c.ClusterRoleVerbsRefused...)
		for _, e := range c.ClusterRoleVerbExceptions {
			verbs := append([]string{}, e.Verbs...)
			sort.Strings(verbs)
			key := e.Name + "/" + e.APIGroup + "/" + e.Resource
			if old, ok := pins.exceptions[key]; ok && !slices.Equal(old, verbs) {
				return clusterPins{}, false, fmt.Errorf("role %s: classes give the exception %s different verbs", role, key)
			}
			pins.exceptions[key] = verbs
		}
	}
	for n, ref := range refs {
		pins.roleRefs = append(pins.roleRefs, n+"|"+ref)
	}
	pins.listed = sortedUnique(pins.listed)
	pins.roleRefs = sortedUnique(pins.roleRefs)
	pins.refusedVerbs = sortedUnique(pins.refusedVerbs)
	return pins, found, nil
}

const (
	webhookKinds = "['ValidatingWebhookConfiguration', 'MutatingWebhookConfiguration']"
	subjectKey   = "(s.kind + '/' + (has(s.namespace) ? s.namespace : '') + '/' + s.name)"
	exceptionKey = "(variables.name + '/' + r.apiGroups[0] + '/' + r.resources[0])"
)

// platformClusterObjects returns the policy that limits the cluster objects that the Argo CD controller
// writes. A role whose classes list no cluster object gets none. The content digests of allow.json stay with
// the bundle engine, because CEL has no hash function.
func platformClusterObjects(in Inputs) ([]map[string]any, error) {
	pins, ok, err := pinsOf(in.Role)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	ops := []string{"CREATE", "UPDATE", "DELETE"}
	ruleAllowed := "r.verbs.all(v, !(v in variables.refusedVerbs)) || (has(r.apiGroups) && size(r.apiGroups) == 1 && has(r.resources) && size(r.resources) == 1 && (!has(r.nonResourceURLs) || size(r.nonResourceURLs) == 0) && " + exceptionKey + " in variables.verbExceptions && r.verbs.all(v, v in variables.verbExceptions[" + exceptionKey + "]) && variables.verbExceptions[" + exceptionKey + "].all(v, v in r.verbs))"
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{
			resourceRule("rbac.authorization.k8s.io", "clusterrolebindings", ops...),
			resourceRule("rbac.authorization.k8s.io", "clusterroles", ops...),
			resourceRule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", ops...),
			resourceRule("admissionregistration.k8s.io", "validatingwebhookconfigurations", ops...),
			resourceRule("apiextensions.k8s.io", "customresourcedefinitions", ops...),
		}},
		"matchConditions": []any{map[string]any{
			"name":       "argocd-controller",
			"expression": "request.userInfo.username == " + celStr(argocdController),
		}},
		"variables": []any{
			variable("name", "request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name"),
			variable("write", "request.operation != 'DELETE'"),
			variable("listed", "(request.kind.kind + '/' + variables.name) in "+celList(pins.listed)),
			variable("roleRefs", celList(pins.roleRefs)),
			variable("subjects", celMap(pins.subjects)),
			variable("webhooks", celMap(pins.webhooks)),
			variable("refusedVerbs", celList(pins.refusedVerbs)),
			variable("verbExceptions", celMap(pins.exceptions)),
			variable("roleRefPinned", "(variables.name + '|' + object.roleRef.kind + '/' + object.roleRef.name) in variables.roleRefs"),
			variable("subjectsPinned", "variables.name in variables.subjects && has(object.subjects) && object.subjects.all(s, "+subjectKey+" in variables.subjects[variables.name]) && variables.subjects[variables.name].all(p, object.subjects.exists(s, "+subjectKey+" == p))"),
			variable("webhooksPinned", "(request.kind.kind + '/' + variables.name) in variables.webhooks && (!has(object.webhooks) || object.webhooks.all(w, !has(w.clientConfig.url) && has(w.clientConfig.service) && (w.clientConfig.service.namespace + '/' + w.clientConfig.service.name) in variables.webhooks[request.kind.kind + '/' + variables.name]))"),
			variable("conversionPinned", "!has(object.spec.conversion) || !has(object.spec.conversion.strategy) || object.spec.conversion.strategy != 'Webhook'"),
		},
		"validations": []any{
			validation("request.kind.kind == 'CustomResourceDefinition' || variables.listed",
				"platform-cluster-objects: the Argo CD controller may write only the cluster objects that allow.json lists for the role"),
			validation("request.kind.kind != 'ClusterRoleBinding' || !variables.write || (variables.roleRefPinned && variables.subjectsPinned)",
				"platform-cluster-objects: a ClusterRoleBinding must keep its pinned roleRef and subjects"),
			validation("!(request.kind.kind in "+webhookKinds+") || !variables.write || variables.webhooksPinned",
				"platform-cluster-objects: a webhook configuration may target only its pinned Services, with no url"),
			validation("request.kind.kind != 'CustomResourceDefinition' || !variables.write || variables.conversionPinned",
				"platform-cluster-objects: a CustomResourceDefinition may not use a conversion webhook"),
			validation("request.kind.kind != 'ClusterRole' || !variables.write || !has(object.aggregationRule)",
				"platform-cluster-objects: a ClusterRole may not set aggregationRule"),
			validation("request.kind.kind != 'ClusterRole' || !variables.write || !has(object.rules) || object.rules.all(r, "+ruleAllowed+")",
				"platform-cluster-objects: a ClusterRole rule may not hold a refused verb, except for an exact exception"),
		},
	}
	return policyAndBinding("platform-cluster-objects", spec, in), nil
}
