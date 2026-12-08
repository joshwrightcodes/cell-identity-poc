package admission

import (
	"sort"
)

const (
	rootCAPublisher    = "system:serviceaccount:kube-system:root-ca-cert-publisher"
	istiodUser         = "system:serviceaccount:istio-system:istiod"
	garbageCollector   = "system:serviceaccount:kube-system:generic-garbage-collector"
	namespaceCtl       = "system:serviceaccount:kube-system:namespace-controller"
	rootCertMapName    = "kube-root-ca.crt"
	istioRootCertName  = "istio-ca-root-cert"
	istioRevocationCRL = "istio-ca-crl"
)

func objectKey(o WriterObject) string { return o.Namespace + "/" + o.Kind + "/" + o.Name }

// harnessWriters returns the policy that limits who writes ConfigMaps and Secrets of the harness. A
// namespace entry guards every object of the namespace. An object entry guards that object only and
// never widens to its namespace.
func harnessWriters(r Rules, in Inputs) []map[string]any {
	role := r.Roles[in.Role]
	var namespaces []string
	nsUsers := map[string][]string{}
	for ns, users := range role.Writers.Namespaces {
		namespaces = append(namespaces, ns)
		if len(users) > 0 {
			nsUsers[ns] = users
		}
	}
	sort.Strings(namespaces)
	var keys []string
	objUsers := map[string][]string{}
	for _, o := range role.Writers.Objects {
		keys = append(keys, objectKey(o))
		if len(o.Users) > 0 {
			objUsers[objectKey(o)] = o.Users
		}
	}
	keys = sortedUnique(keys)
	system := map[string][]string{
		"ConfigMap/" + rootCertMapName:    {rootCAPublisher},
		"ConfigMap/" + istioRootCertName:  {istiodUser},
		"ConfigMap/" + istioRevocationCRL: {istiodUser},
	}
	deleters := []string{garbageCollector, namespaceCtl}
	sort.Strings(deleters)

	user := "request.userInfo.username"
	nsOf := "(request.operation == 'DELETE' ? oldObject.metadata.namespace : object.metadata.namespace)"
	nameOf := "(request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)"
	spec := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{
			resourceRule("", "configmaps", "CREATE", "UPDATE", "DELETE"),
			resourceRule("", "secrets", "CREATE", "UPDATE", "DELETE"),
		}},
		"matchConditions": []any{map[string]any{
			"name":       "guarded-object",
			"expression": "request.namespace in " + celList(namespaces) + " || (" + nsOf + " + '/' + request.kind.kind + '/' + " + nameOf + ") in " + celList(keys),
		}},
		"variables": []any{
			variable("harness", HarnessExpr(r)),
			variable("deleter", "request.operation == 'DELETE' && "+user+" in "+celList(deleters)),
			variable("objectUsers", celMap(objUsers)),
			variable("objectKey", nsOf+" + '/' + request.kind.kind + '/' + "+nameOf),
			variable("objectWriter", "variables.objectKey in variables.objectUsers && "+user+" in variables.objectUsers[variables.objectKey]"),
			variable("namespaceUsers", celMap(nsUsers)),
			variable("namespaceWriter", "request.namespace in variables.namespaceUsers && "+user+" in variables.namespaceUsers[request.namespace]"),
			variable("systemUsers", celMap(system)),
			variable("systemKey", "request.kind.kind + '/' + "+nameOf),
			variable("systemWriter", "variables.systemKey in variables.systemUsers && "+user+" in variables.systemUsers[variables.systemKey]"),
		variable("metadataOnly", "request.operation == 'UPDATE' && "+user+" == "+celStr(garbageCollector)+" && "+unchanged("data")+" && "+unchanged("binaryData")+" && "+unchanged("stringData")+" && "+unchanged("type")),
		},
		"validations": []any{
			validation("variables.harness || variables.deleter || variables.objectWriter || variables.namespaceWriter || variables.systemWriter || variables.metadataOnly",
				"harness-writers: only the harness, the listed writer of this object or namespace, or a cluster controller writes this ConfigMap or Secret"),
		},
	}
	return policyAndBinding("harness-writers", spec, in)
}

// unchanged is the CEL term that a top-level field of the object has the same presence and value as in oldObject.
func unchanged(field string) string {
	return "(has(object." + field + ") == has(oldObject." + field + ") && (!has(object." + field + ") || object." + field + " == oldObject." + field + "))"
}
