//go:build e2e

package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
	"github.com/joshwrightcodes/cell-identity-poc/internal/topology"
)

const (
	m12ArgoUser    = "system:serviceaccount:argocd:argocd-application-controller"
	m12IstiodUser  = "system:serviceaccount:istio-system:istiod"
	m12GCUser      = "system:serviceaccount:kube-system:generic-garbage-collector"
	m12CelldUser   = "system:serviceaccount:cell-identity-system:celld"
	m12Masters     = "system:masters"
	m12PauseImage  = "registry.k8s.io/pause:3.10"
	m12RestartKey  = "cell.poc.internal/trust-bundle-sha256"
	m12NoParams    = "no params found for policy binding"
	m12DenyMarker  = "ValidatingAdmissionPolicy '"
	m12PolicyCelld = "celld-owner-restart-only"
)

// m12Actor is a user of the API with the groups that the request carries.
type m12Actor struct {
	user   string
	groups []string
}

// m12As returns an actor that passes RBAC through system:masters, so that only admission decides.
func m12As(user string) m12Actor { return m12Actor{user: user, groups: []string{m12Masters}} }

// m12Want is the expected result of a row: allowed, refused by one of the named policies, or refused for a missing parameter.
// admitted lists error texts that also count as allowed, because storage answers after admission passed.
type m12Want struct {
	allow    bool
	policies []string
	noParams bool
	admitted []string
}

func m12Allowed() m12Want { return m12Want{allow: true} }

// m12Denied names the policy that decides. Name several only where the client sees the first of two refusing policies.
func m12Denied(policies ...string) m12Want { return m12Want{policies: policies} }
func m12Missing() m12Want                  { return m12Want{noParams: true} }

// m12AllowedAfter is allowed, and an error with one of the texts also shows that admission passed.
func m12AllowedAfter(texts ...string) m12Want { return m12Want{allow: true, admitted: texts} }

func (w m12Want) verify(t *testing.T, err error) {
	t.Helper()
	switch {
	case w.allow:
		if err == nil {
			return
		}
		ok := false
		for _, text := range w.admitted {
			ok = ok || strings.Contains(err.Error(), text)
		}
		if !ok || strings.Contains(err.Error(), m12DenyMarker) {
			t.Errorf("want allowed, got: %v", err)
		}
	case w.noParams:
		if err == nil || !strings.Contains(err.Error(), m12NoParams) || !strings.Contains(err.Error(), m12DenyMarker+"namespace-default-deny'") {
			t.Errorf("want a refusal by namespace-default-deny with the text %q, got: %v", m12NoParams, err)
		}
	default:
		if err == nil {
			t.Errorf("want a refusal by %s, got allowed", strings.Join(w.policies, " or "))
			return
		}
		named := false
		for _, p := range w.policies {
			named = named || strings.Contains(err.Error(), m12DenyMarker+p+"'")
		}
		if !named || !strings.Contains(err.Error(), "denied request") {
			t.Errorf("want a refusal by %s, got: %v", strings.Join(w.policies, " or "), err)
		}
	}
}

type m12Row struct {
	name string
	want m12Want
	run  func(t *testing.T) error
}

// m12Env holds the facts of one cluster and the probe namespaces.
type m12Env struct {
	cluster    string
	role       string
	rules      admission.Rules
	roleRules  admission.Role
	subjects   []admission.Subject
	rendered   map[string]bool
	ns         string
	nsNoDeny   string
	nsWrong    string
	nsKubeSel  string
	ident      admission.Subject
	live       []admission.Subject
	harness    m12Actor
	istiod     m12Actor
	argo       m12Actor
	probe      m12Actor
	suffix     string
	identityOf map[string]bool
}

func m12JSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// m12Do runs kubectl as an actor.
func m12Do(t *testing.T, cluster string, a m12Actor, stdin string, args ...string) error {
	t.Helper()
	_, err := kubectl(t, cluster, stdin, append(asUser(a.user, a.groups...), args...)...)
	return err
}

// m12Patch is a server dry-run merge patch of one object as an actor.
func m12Patch(t *testing.T, cluster string, a m12Actor, kind, ns, name string, patch map[string]any, sub ...string) error {
	t.Helper()
	args := []string{}
	if ns != "" {
		args = append(args, "-n", ns)
	}
	args = append(args, "patch", kind, name, "--type=merge", "-p", m12JSON(t, patch), "--dry-run=server")
	args = append(args, sub...)
	return m12Do(t, cluster, a, "", args...)
}

// m12Replace is a server dry-run replace of an object that the harness reads, after change edits it.
func m12Replace(t *testing.T, cluster string, a m12Actor, kind, ns, name string, must bool, change func(obj map[string]any)) error {
	t.Helper()
	obj, ok := m12Get(t, cluster, kind, ns, name)
	if !ok {
		m12Absent(t, must, fmt.Sprintf("%s %s/%s does not exist in %s", kind, ns, name, cluster))
	}
	if change != nil {
		change(obj)
	}
	return m12Do(t, cluster, a, m12JSON(t, obj), "replace", "--dry-run=server", "-f", "-")
}

// m12Get reads one object as the harness. It must not read a Secret.
func m12Get(t *testing.T, cluster, kind, ns, name string) (map[string]any, bool) {
	t.Helper()
	if strings.EqualFold(kind, "secret") || strings.EqualFold(kind, "secrets") {
		t.Fatal("m12Get does not read Secrets")
	}
	args := []string{"get", kind, name, "-o", "json"}
	if ns != "" {
		args = append([]string{"-n", ns}, args...)
	}
	out, err := kubectl(t, cluster, "", args...)
	if err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			return nil, false
		}
		t.Fatalf("get %s %s/%s in %s: %v", kind, ns, name, cluster, err)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(out), &obj); err != nil {
		t.Fatalf("parse %s %s/%s: %v", kind, ns, name, err)
	}
	return obj, true
}

// m12Absent fails the row where the role must hold the object, and skips it for an optional one.
func m12Absent(t *testing.T, must bool, msg string) {
	t.Helper()
	if must {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

func m12Exists(t *testing.T, cluster, kind, ns, name string) bool {
	t.Helper()
	_, ok := m12Get(t, cluster, kind, ns, name)
	return ok
}

// m12EnvValue reads KEY=value or KEY="value" from a cell env file.
func m12EnvValue(t *testing.T, file, key string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^` + key + `="?([^"\n]*)"?\s*$`).FindSubmatch(b)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func m12RoleOf(t *testing.T, cluster string) string {
	t.Helper()
	topo, err := topology.Load(topologyPath)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case slices.Contains(topo.WithComponent("cell-identity"), cluster):
		return admission.RoleCell
	case slices.Contains(topo.WithComponent("envd"), cluster):
		return admission.RoleCP
	}
	return admission.RoleOpen
}

func m12SubjectsOf(t *testing.T, role, cluster string) []admission.Subject {
	t.Helper()
	var cell, local string
	if role == admission.RoleCell {
		server := m12EnvValue(t, "../../cells/"+cluster+".env", "SPIRE_SERVER_CLUSTER")
		cell = m12EnvValue(t, "../../cells/"+server+".env", "SPIRE_CELL_SUBJECTS")
	} else {
		local = m12EnvValue(t, "../../cells/"+cluster+".env", "SPIRE_LOCAL_WORKLOADS")
	}
	subjects, err := admission.ParseSubjects(cell, local)
	if err != nil || len(subjects) == 0 {
		t.Fatalf("subjects of %s (role %s): %v, %d found", cluster, role, err, len(subjects))
	}
	return subjects
}

func m12PodSpec(account string, mutate func(spec, c map[string]any)) map[string]any {
	c := map[string]any{
		"name": "c", "image": m12PauseImage,
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []any{"ALL"}},
			"runAsNonRoot":             true,
			"runAsUser":                65534,
			"seccompProfile":           map[string]any{"type": "RuntimeDefault"},
		},
	}
	spec := map[string]any{"containers": []any{c}}
	if account != "" {
		spec["serviceAccountName"] = account
	}
	if mutate != nil {
		mutate(spec, c)
	}
	return spec
}

func m12Caps(add ...string) func(spec, c map[string]any) {
	return func(_, c map[string]any) {
		sc := c["securityContext"].(map[string]any)
		list := make([]any, len(add))
		for i, a := range add {
			list[i] = a
			if a == "CAP_SYS_ADMIN" {
				delete(sc, "allowPrivilegeEscalation")
			}
		}
		sc["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": list}
	}
}

// m12Object returns a workload of one kind with the pod spec.
func m12Object(kind, name, ns string, spec map[string]any) map[string]any {
	labels := map[string]any{"app": name}
	meta := map[string]any{"name": name, "namespace": ns, "labels": labels}
	if kind == "Job" || kind == "CronJob" {
		spec = maps.Clone(spec)
		spec["restartPolicy"] = "Never"
	}
	tmpl := map[string]any{"metadata": map[string]any{"labels": labels}, "spec": spec}
	selector := map[string]any{"matchLabels": labels}
	switch kind {
	case "Pod":
		return map[string]any{"apiVersion": "v1", "kind": kind, "metadata": meta, "spec": spec}
	case "PodTemplate":
		return map[string]any{"apiVersion": "v1", "kind": kind, "metadata": meta, "template": tmpl}
	case "Deployment", "ReplicaSet", "DaemonSet":
		return map[string]any{"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": map[string]any{"selector": selector, "template": tmpl}}
	case "StatefulSet":
		return map[string]any{"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": map[string]any{"selector": selector, "serviceName": name, "template": tmpl}}
	case "Job":
		return map[string]any{"apiVersion": "batch/v1", "kind": kind, "metadata": meta, "spec": map[string]any{"template": tmpl}}
	case "CronJob":
		return map[string]any{"apiVersion": "batch/v1", "kind": kind, "metadata": meta, "spec": map[string]any{
			"schedule": "0 0 1 1 *", "jobTemplate": map[string]any{"spec": map[string]any{"template": tmpl}}}}
	}
	panic("unknown workload kind " + kind)
}

func m12Service(name, ns, typ string, mutate func(spec map[string]any)) map[string]any {
	spec := map[string]any{
		"selector": map[string]any{"app": name},
		"ports":    []any{map[string]any{"name": "p", "port": 8080, "targetPort": 8080, "protocol": "TCP"}},
	}
	if typ != "" {
		spec["type"] = typ
	}
	if mutate != nil {
		mutate(spec)
	}
	return map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}
}

func m12Annotate(key, value string) map[string]any {
	return map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{key: value}}}}}
}

// m12Namespaces makes the four probe namespaces of a cluster. The first holds the right default-deny, the second none and
// the third one of the wrong shape, and the fourth one with the selector that only kube-system may use.
// All of them accept any pod at Pod Security, so that only admission refuses.
func m12Namespaces(t *testing.T, e *m12Env) {
	t.Helper()
	for _, ns := range []*string{&e.ns, &e.nsNoDeny, &e.nsWrong, &e.nsKubeSel} {
		*ns = m12Namespace(t, e.cluster)
		if _, err := kubectl(t, e.cluster, "", "label", "namespace", *ns, podSecurityLabel+"=privileged", "--overwrite"); err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(t, e.cluster, "", "annotate", "namespace", *ns, "cell.poc.internal/created-by=TestM12PolicyMatrix", "--overwrite"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := kubectl(t, e.cluster, "", "-n", e.nsNoDeny, "delete", "networkpolicy", "default-deny"); err != nil {
		t.Fatal(err)
	}
	kubeSel := admission.DefaultDenyNetworkPolicy("kube-system")
	kubeSel["metadata"].(map[string]any)["namespace"] = e.nsKubeSel
	if _, err := kubectl(t, e.cluster, m12JSON(t, kubeSel), "apply", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	wrong := admission.DefaultDenyNetworkPolicy(e.nsWrong)
	wrong["spec"].(map[string]any)["ingress"] = []any{map[string]any{}}
	if _, err := kubectl(t, e.cluster, m12JSON(t, wrong), "apply", "-f", "-"); err != nil {
		t.Fatal(err)
	}
}

func m12ListLive(t *testing.T, cluster string, args ...string) []map[string]any {
	t.Helper()
	out, err := kubectl(t, cluster, "", args...)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func m12Str(obj map[string]any, path ...string) string {
	var cur any = obj
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	s, _ := cur.(string)
	return s
}

func TestM12PolicyMatrix(t *testing.T) {
	rules, err := admission.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, cluster := range clustersWith(t, "admission") {
		t.Run(cluster, func(t *testing.T) {
			role := m12RoleOf(t, cluster)
			e := &m12Env{
				cluster: cluster, role: role, rules: rules, roleRules: rules.Roles[role],
				subjects: m12SubjectsOf(t, role, cluster), rendered: map[string]bool{}, suffix: randomHex(t, 4),
				identityOf: map[string]bool{},
				harness:    m12Actor{user: rules.Harness.User, groups: []string{rules.Harness.Group}},
				istiod:     m12As(m12IstiodUser), argo: m12As(m12ArgoUser),
			}
			docs, err := admission.Render(rules, admission.Inputs{Role: role, Cluster: cluster, Subjects: e.subjects})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range docs {
				if d["kind"] == "ValidatingAdmissionPolicy" {
					e.rendered[d["metadata"].(map[string]any)["name"].(string)] = true
				}
			}
			for _, s := range e.subjects {
				e.identityOf[s.Namespace+"/"+s.Account] = true
				if m12Exists(t, cluster, "serviceaccount", s.Namespace, s.Account) {
					e.live = append(e.live, s)
					if e.ident.Account == "" {
						e.ident = s
					}
				} else {
					t.Logf("the identity account %s/%s does not exist in %s, so its rows are left out", s.Namespace, s.Account, cluster)
				}
			}
			if e.ident.Account == "" {
				t.Fatalf("no identity account of %s exists in the cluster", cluster)
			}
			e.probe = m12As("system:serviceaccount:" + e.ident.Namespace + ":m12-probe")
			m12Namespaces(t, e)

			var rows []m12Row
			rows = append(rows, m12IdentityPodRows(e)...)
			rows = append(rows, m12PrivilegedRows(e)...)
			rows = append(rows, m12TokenRows(e)...)
			rows = append(rows, m12ExposureRows(e)...)
			rows = append(rows, m12DefaultDenyRows(e)...)
			rows = append(rows, m12WriterRows(e)...)
			rows = append(rows, m12ClusterObjectRows(e)...)
			rows = append(rows, m12WebhookRows(e)...)
			rows = append(rows, m12PinnedTemplateRows(e)...)
			rows = append(rows, m12CelldRows(e)...)
			rows = append(rows, m12MiscRows(e)...)
			seen := map[string]bool{}
			for _, row := range rows {
				if seen[row.name] {
					t.Fatalf("row %s appears twice", row.name)
				}
				seen[row.name] = true
				t.Run(row.name, func(t *testing.T) { row.want.verify(t, row.run(t)) })
			}
			t.Run("policies_live", func(t *testing.T) { m12PoliciesLive(t, e) })
			t.Run("type_checking_empty", func(t *testing.T) { m12TypeChecking(t, e) })
		})
	}
}

// m12MustRun reports whether every cluster that holds the role runs the privileged account.
func m12MustRun(p admission.Privileged) bool {
	return p.Namespace == "kube-system" || p.Namespace == "local-path-storage" || (p.Namespace == "argocd" && p.Account == "argocd-application-controller")
}

func m12Lower(s string) string { return strings.ToLower(s) }

func m12IdentityPodRows(e *m12Env) []m12Row {
	var rows []m12Row
	ns, acct := e.ident.Namespace, e.ident.Account
	kinds := []string{"Pod", "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "CronJob", "PodTemplate"}
	actors := []struct {
		name string
		a    m12Actor
		want m12Want
	}{
		{"istiod", e.istiod, m12Denied("identity-pods")},
		{"argocd", e.argo, m12Denied("identity-pods", "bundles-spare-harness")},
		{"probe", e.probe, m12Denied("identity-pods")},
		{"harness", e.harness, m12Allowed()},
	}
	for _, s := range e.live {
		for _, kind := range kinds {
			for _, x := range actors {
				name := "identity_" + m12Lower(kind) + "_" + x.name + "_" + s.Namespace + "_" + s.Account
				rows = append(rows, m12Row{name, x.want, func(t *testing.T) error {
					return dryRun(t, e.cluster, x.a.user, m12Object(kind, "m12-"+e.suffix, s.Namespace, m12PodSpec(s.Account, nil)), x.a.groups...)
				}})
			}
		}
	}
	controllers := []struct{ name, user, kind string }{
		{"replicaset_controller_pod", "system:serviceaccount:kube-system:replicaset-controller", "Pod"},
		{"job_controller_pod", "system:serviceaccount:kube-system:job-controller", "Pod"},
		{"deployment_controller_replicaset", "system:serviceaccount:kube-system:deployment-controller", "ReplicaSet"},
		{"cronjob_controller_job", "system:serviceaccount:kube-system:cronjob-controller", "Job"},
	}
	for _, c := range controllers {
		rows = append(rows, m12Row{"identity_" + c.name, m12Allowed(), func(t *testing.T) error {
			return dryRun(t, e.cluster, c.user, m12Object(c.kind, "m12-"+e.suffix, ns, m12PodSpec(acct, nil)), m12Masters)
		}})
	}
	fieldOnly := func(a m12Actor) func(t *testing.T) error {
		return func(t *testing.T) error {
			spec := m12PodSpec("", func(s, _ map[string]any) { s["serviceAccount"] = acct })
			return dryRun(t, e.cluster, a.user, m12Object("Deployment", "m12-"+e.suffix, ns, spec), a.groups...)
		}
	}
	rows = append(rows,
		m12Row{"identity_service_account_field_only", m12Denied("identity-pods"), fieldOnly(e.istiod)},
		m12Row{"identity_service_account_field_only_harness", m12Allowed(), fieldOnly(e.harness)},
		m12Row{"metadata_only_update", m12Allowed(), func(t *testing.T) error {
			for _, item := range m12ListLive(t, e.cluster, "get", "deployments", "-A", "-o", "json") {
				meta, _ := item["metadata"].(map[string]any)
				n, _ := meta["namespace"].(string)
				a := m12Str(item, "spec", "template", "spec", "serviceAccountName")
				if e.identityOf[n+"/"+a] {
					patch := map[string]any{"metadata": map[string]any{"labels": map[string]any{"m12.poc.internal/probe": e.suffix}}}
					return m12Patch(t, e.cluster, m12As(m12GCUser), "deployment", n, meta["name"].(string), patch)
				}
			}
			t.Fatalf("no Deployment of an identity account in %s", e.cluster)
			return nil
		}},
	)
	return rows
}

func m12PrivilegedRows(e *m12Env) []m12Row {
	var rows []m12Row
	for _, p := range e.roleRules.Privileged {
		key := p.Namespace + "_" + p.Account
		if len(p.Workloads) == 0 {
			rows = append(rows, m12Row{"privileged_no_workload_" + key, m12Denied("identity-pods"), func(t *testing.T) error {
				if !m12Exists(t, e.cluster, "namespace", "", p.Namespace) {
					m12Absent(t, m12MustRun(p), fmt.Sprintf("namespace %s does not exist in %s", p.Namespace, e.cluster))
				}
				return dryRun(t, e.cluster, e.harness.user, m12Object("Deployment", "m12-"+e.suffix, p.Namespace, m12PodSpec(p.Account, nil)), e.harness.groups...)
			}})
			continue
		}
		w := p.Workloads[0]
		rows = append(rows,
			m12Row{"privileged_pinned_" + key, m12Allowed(), func(t *testing.T) error {
				if !m12Exists(t, e.cluster, m12Lower(w.Kind), p.Namespace, w.Name) {
					m12Absent(t, m12MustRun(p), fmt.Sprintf("%s %s/%s does not exist in %s", w.Kind, p.Namespace, w.Name, e.cluster))
				}
				return m12Patch(t, e.cluster, e.harness, m12Lower(w.Kind), p.Namespace, w.Name, m12Annotate("m12.poc.internal/probe", e.suffix))
			}},
			m12Row{"privileged_new_workload_" + key, m12Denied("identity-pods"), func(t *testing.T) error {
				if !m12Exists(t, e.cluster, "namespace", "", p.Namespace) {
					m12Absent(t, m12MustRun(p), fmt.Sprintf("namespace %s does not exist in %s", p.Namespace, e.cluster))
				}
				return dryRun(t, e.cluster, e.harness.user, m12Object("Deployment", "m12-"+e.suffix, p.Namespace, m12PodSpec(p.Account, nil)), e.harness.groups...)
			}},
		)
	}
	for _, c := range e.roleRules.Exposure.PodCreators {
		account := c.User[strings.LastIndex(c.User, ":")+1:]
		create := func(ns, as string) func(t *testing.T) error {
			return func(t *testing.T) error {
				if !m12Exists(t, e.cluster, "namespace", "", ns) {
					m12Absent(t, true, fmt.Sprintf("namespace %s does not exist in %s", ns, e.cluster))
				}
				return dryRun(t, e.cluster, c.User, m12Object("Pod", "m12-"+e.suffix, ns, m12PodSpec(as, nil)), m12Masters)
			}
		}
		rows = append(rows, m12Row{"privileged_pod_by_own_creator_" + c.Namespace + "_" + account, m12Allowed(), create(c.Namespace, account)})
		for _, other := range e.roleRules.Privileged {
			if other.Namespace != "kube-system" {
				continue
			}
			rows = append(rows, m12Row{"privileged_pod_by_creator_of_other_account_" + other.Namespace + "_" + other.Account, m12Denied("identity-pods"), create(other.Namespace, other.Account)})
			self := "system:serviceaccount:" + other.Namespace + ":" + other.Account
			rows = append(rows, m12Row{"privileged_pod_by_own_account_not_in_creators_" + other.Namespace + "_" + other.Account, m12Denied("identity-pods"), func(t *testing.T) error {
				return dryRun(t, e.cluster, self, m12Object("Pod", "m12-"+e.suffix, other.Namespace, m12PodSpec(other.Account, nil)), m12Masters)
			}})
			break
		}
	}
	return rows
}

func m12TokenRows(e *m12Env) []m12Row {
	var rows []m12Row
	request := func(a m12Actor, ns, account string) func(t *testing.T) error {
		return func(t *testing.T) error {
			if !m12Exists(t, e.cluster, "serviceaccount", ns, account) {
				m12Absent(t, true, fmt.Sprintf("serviceaccount %s/%s does not exist in %s", ns, account, e.cluster))
			}
			body := m12JSON(t, map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
				"spec": map[string]any{"audiences": []any{"m12-probe"}, "expirationSeconds": 600,
					"boundObjectRef": map[string]any{"apiVersion": "v1", "kind": "Pod", "name": "m12-absent-" + e.suffix}}})
			return m12Do(t, e.cluster, a, body, "create", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts/%s/token?dryRun=All", ns, account), "-f", "-")
		}
	}
	targets := slices.Clone(e.live)
	if argo := (admission.Subject{Namespace: "argocd", Account: "argocd-application-controller"}); !slices.Contains(targets, argo) {
		targets = append(targets, argo)
	}
	for _, s := range targets {
		own := m12As("system:serviceaccount:" + s.Namespace + ":" + s.Account)
		rows = append(rows,
			m12Row{"token_request_" + s.Namespace + "_" + s.Account + "_by_istiod", m12Denied("identity-tokens"), request(e.istiod, s.Namespace, s.Account)},
			m12Row{"token_request_" + s.Namespace + "_" + s.Account + "_by_own_account", m12Denied("identity-tokens", "argocd-agent-read-only", "mesh-view-read-only"), request(own, s.Namespace, s.Account)},
			m12Row{"token_request_" + s.Namespace + "_" + s.Account + "_by_harness", m12AllowedAfter(fmt.Sprintf(`pods "m12-absent-%s" not found`, e.suffix)), request(e.harness, s.Namespace, s.Account)},
		)
	}
	secret := func(a m12Actor) func(t *testing.T) error {
		return func(t *testing.T) error {
			obj := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
				"metadata": map[string]any{"name": "m12-" + e.suffix + "-token", "namespace": "kube-system",
					"annotations": map[string]any{"kubernetes.io/service-account.name": "default"}}}
			return dryRun(t, e.cluster, a.user, obj, a.groups...)
		}
	}
	rows = append(rows,
		m12Row{"token_secret_legacy_istiod", m12Denied("identity-tokens"), secret(e.istiod)},
		m12Row{"token_secret_legacy_harness", m12Allowed(), secret(e.harness)},
	)
	return rows
}

func m12ExposureRows(e *m12Env) []m12Row {
	var rows []m12Row
	ns := e.ns
	pod := func(a m12Actor, mutate func(spec, c map[string]any)) func(t *testing.T) error {
		return func(t *testing.T) error {
			return dryRun(t, e.cluster, a.user, m12Object("Pod", "m12-"+e.suffix, ns, m12PodSpec("", mutate)), a.groups...)
		}
	}
	svc := func(a m12Actor, typ string, mutate func(spec map[string]any)) func(t *testing.T) error {
		return func(t *testing.T) error {
			return dryRun(t, e.cluster, a.user, m12Service("m12-"+e.suffix, ns, typ, mutate), a.groups...)
		}
	}
	denied := m12Denied("exposure-limits")
	rows = append(rows,
		m12Row{"service_nodeport_argocd", denied, svc(e.argo, "NodePort", nil)},
		m12Row{"service_nodeport_harness_e2e", m12Allowed(), svc(e.harness, "NodePort", nil)},
		m12Row{"service_loadbalancer_argocd", denied, svc(e.argo, "LoadBalancer", nil)},
		m12Row{"service_external_ips_argocd", denied, svc(e.argo, "", func(s map[string]any) { s["externalIPs"] = []any{"192.0.2.10"} })},
		m12Row{"service_clusterip_argocd", m12Allowed(), svc(e.argo, "", nil)},
		m12Row{"service_status_patch_argocd", denied, func(t *testing.T) error {
			patch := map[string]any{"status": map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"ip": "192.0.2.10"}}}}}
			name := "m12-lb-" + e.suffix
			if err := m12Do(t, e.cluster, e.harness, m12JSON(t, m12Service(name, ns, "LoadBalancer", func(spec map[string]any) { spec["allocateLoadBalancerNodePorts"] = false })), "create", "-f", "-"); err != nil {
				t.Fatalf("the harness could not make the LoadBalancer Service %s/%s: %v", ns, name, err)
			}
			return m12Patch(t, e.cluster, e.argo, "service", ns, name, patch, "--subresource=status")
		}},
		m12Row{"pod_host_network_argocd", denied, pod(e.argo, func(s, _ map[string]any) { s["hostNetwork"] = true })},
		m12Row{"pod_host_network_harness_e2e", m12Allowed(), pod(e.harness, func(s, _ map[string]any) { s["hostNetwork"] = true })},
		m12Row{"pod_host_port_argocd", denied, pod(e.argo, func(_, c map[string]any) {
			c["ports"] = []any{map[string]any{"containerPort": 8080, "hostPort": 8080}}
		})},
		m12Row{"pod_host_path_argocd", denied, pod(e.argo, func(s, _ map[string]any) {
			s["volumes"] = []any{map[string]any{"name": "h", "hostPath": map[string]any{"path": "/etc"}}}
		})},
		m12Row{"pod_host_pid_argocd", denied, pod(e.argo, func(s, _ map[string]any) { s["hostPID"] = true })},
		m12Row{"pod_host_ipc_argocd", denied, pod(e.argo, func(s, _ map[string]any) { s["hostIPC"] = true })},
		m12Row{"pod_privileged_container_argocd", denied, pod(e.argo, func(_, c map[string]any) {
			sc := c["securityContext"].(map[string]any)
			sc["privileged"] = true
			delete(sc, "allowPrivilegeEscalation")
		})},
		m12Row{"pod_capability_all_argocd", denied, pod(e.argo, m12Caps("ALL"))},
		m12Row{"pod_capability_cap_sys_admin_argocd", denied, pod(e.argo, m12Caps("CAP_SYS_ADMIN"))},
		m12Row{"pod_capability_sys_module_argocd", denied, pod(e.argo, m12Caps("SYS_MODULE"))},
		m12Row{"pod_capability_net_bind_service_argocd", m12Allowed(), pod(e.argo, m12Caps("NET_BIND_SERVICE"))},
		m12Row{"pod_capability_sys_admin_harness_e2e", m12Allowed(), pod(e.harness, m12Caps("SYS_ADMIN"))},
	)
	for _, s := range e.roleRules.Exposure.Services {
		key := s.Namespace + "_" + s.Name
		rows = append(rows,
			m12Row{"exempt_service_unchanged_istiod_" + key, m12Allowed(), func(t *testing.T) error {
				return m12Replace(t, e.cluster, e.istiod, "service", s.Namespace, s.Name, true, nil)
			}},
			m12Row{"exempt_service_extra_node_port_istiod_" + key, denied, func(t *testing.T) error {
				return m12Replace(t, e.cluster, e.istiod, "service", s.Namespace, s.Name, true, func(obj map[string]any) {
					spec := obj["spec"].(map[string]any)
					spec["ports"] = append(spec["ports"].([]any), map[string]any{"name": "m12x", "port": 19999, "targetPort": 19999, "protocol": "TCP", "nodePort": 32111})
				})
			}},
		)
	}
	for _, w := range e.roleRules.Exposure.Workloads {
		key := w.Namespace + "_" + w.Name
		rows = append(rows,
			m12Row{"exempt_workload_update_" + key, m12Allowed(), func(t *testing.T) error {
				if !m12Exists(t, e.cluster, m12Lower(w.Kind), w.Namespace, w.Name) {
					m12Absent(t, w.Namespace == "kube-system", fmt.Sprintf("%s %s/%s does not exist in %s", w.Kind, w.Namespace, w.Name, e.cluster))
				}
				return m12Patch(t, e.cluster, e.argo, m12Lower(w.Kind), w.Namespace, w.Name, m12Annotate("m12.poc.internal/probe", e.suffix))
			}},
			m12Row{"exempt_workload_host_pid_" + key, denied, func(t *testing.T) error {
				if !m12Exists(t, e.cluster, m12Lower(w.Kind), w.Namespace, w.Name) {
					m12Absent(t, w.Namespace == "kube-system", fmt.Sprintf("%s %s/%s does not exist in %s", w.Kind, w.Namespace, w.Name, e.cluster))
				}
				patch := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"hostPID": true}}}}
				return m12Patch(t, e.cluster, e.argo, m12Lower(w.Kind), w.Namespace, w.Name, patch)
			}},
		)
	}
	return rows
}

func m12DefaultDenyRows(e *m12Env) []m12Row {
	pod := func(ns string) func(t *testing.T) error {
		return func(t *testing.T) error {
			return dryRun(t, e.cluster, e.harness.user, m12Object("Pod", "m12-"+e.suffix, ns, m12PodSpec("", nil)), e.harness.groups...)
		}
	}
	kubeSystemPod := func(labels map[string]any) func(t *testing.T) error {
		return func(t *testing.T) error {
			obj := m12Object("Pod", "m12-"+e.suffix, "kube-system", m12PodSpec("coredns", nil))
			obj["metadata"].(map[string]any)["labels"] = labels
			return dryRun(t, e.cluster, "system:serviceaccount:kube-system:replicaset-controller", obj, m12Masters)
		}
	}
	return []m12Row{
		{"default_deny_right", m12Allowed(), pod(e.ns)},
		{"missing_policy", m12Missing(), pod(e.nsNoDeny)},
		{"wrong_shape", m12Denied("namespace-default-deny"), pod(e.nsWrong)},
		{"kube_system_selector_outside_kube_system", m12Denied("namespace-default-deny"), pod(e.nsKubeSel)},
		{"kube_system_pod_in_selector", m12Allowed(), kubeSystemPod(map[string]any{"k8s-app": "kube-dns"})},
		{"kube_system_pod_tier_label_not_host_network", m12Denied("namespace-default-deny"), kubeSystemPod(map[string]any{"tier": "x"})},
		{"kube_system_pod_kube_proxy_label_not_host_network", m12Denied("namespace-default-deny"), kubeSystemPod(map[string]any{"k8s-app": "kube-proxy"})},
	}
}

func m12WriterRows(e *m12Env) []m12Row {
	var rows []m12Row
	denied := m12Denied("harness-writers")
	for _, o := range e.roleRules.Writers.Objects {
		key := o.Namespace + "_" + o.Name
		if o.Kind == "Secret" {
			exists := func(a m12Actor) func(t *testing.T) error {
				return func(t *testing.T) error {
					obj := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": map[string]any{"name": o.Name, "namespace": o.Namespace}}
					return dryRun(t, e.cluster, a.user, obj, a.groups...)
				}
			}
			rows = append(rows,
				m12Row{"writer_secret_" + key + "_istiod", denied, exists(e.istiod)},
				m12Row{"writer_secret_" + key + "_harness", m12AllowedAfter("AlreadyExists"), exists(e.harness)},
			)
			for _, u := range o.Users {
				rows = append(rows, m12Row{"writer_secret_" + key + "_owner_" + u[strings.LastIndex(u, ":")+1:], m12AllowedAfter("AlreadyExists"), exists(m12As(u))})
			}
			gcPatch := func(patch map[string]any) func(t *testing.T) error {
				return func(t *testing.T) error {
					if _, err := kubectl(t, e.cluster, "", "-n", o.Namespace, "get", "secret", o.Name, "-o", "name"); err != nil {
						if strings.Contains(err.Error(), "NotFound") {
							m12Absent(t, false, fmt.Sprintf("secret %s/%s does not exist in %s", o.Namespace, o.Name, e.cluster))
						}
						t.Fatalf("get secret %s/%s in %s: %v", o.Namespace, o.Name, e.cluster, err)
					}
					return m12Patch(t, e.cluster, m12As(m12GCUser), "secret", o.Namespace, o.Name, patch)
				}
			}
			rows = append(rows,
				m12Row{"writer_secret_" + key + "_gc_metadata_only", m12Allowed(), gcPatch(map[string]any{"metadata": map[string]any{"ownerReferences": nil}})},
				m12Row{"writer_secret_" + key + "_gc_changes_data", denied, gcPatch(map[string]any{"data": map[string]any{"m12-probe": base64.StdEncoding.EncodeToString([]byte(e.suffix))}})},
				m12Row{"writer_secret_" + key + "_gc_changes_label", denied, gcPatch(map[string]any{"metadata": map[string]any{"labels": map[string]any{"m12-probe": e.suffix}}})},
			)
			continue
		}
		replace := func(a m12Actor) func(t *testing.T) error {
			return func(t *testing.T) error {
				return m12Replace(t, e.cluster, a, "configmap", o.Namespace, o.Name, true, nil)
			}
		}
		rows = append(rows,
			m12Row{"writer_" + key + "_istiod", denied, replace(e.istiod)},
			m12Row{"writer_" + key + "_harness", m12Allowed(), replace(e.harness)},
			m12Row{"writer_" + key + "_gc_metadata_only", m12Allowed(), replace(m12As(m12GCUser))},
			m12Row{"writer_" + key + "_gc_changes_data", denied, func(t *testing.T) error {
				return m12Replace(t, e.cluster, m12As(m12GCUser), "configmap", o.Namespace, o.Name, true, func(obj map[string]any) {
					data, _ := obj["data"].(map[string]any)
					if data == nil {
						data = map[string]any{}
						obj["data"] = data
					}
					data["m12-probe"] = e.suffix
				})
			}},
			m12Row{"writer_" + key + "_gc_changes_label", denied, func(t *testing.T) error {
				return m12Replace(t, e.cluster, m12As(m12GCUser), "configmap", o.Namespace, o.Name, true, func(obj map[string]any) {
					meta, _ := obj["metadata"].(map[string]any)
					labels, _ := meta["labels"].(map[string]any)
					if labels == nil {
						labels = map[string]any{}
						meta["labels"] = labels
					}
					labels["m12-probe"] = e.suffix
				})
			}},
			m12Row{"writer_" + key + "_gc_changes_annotation", denied, func(t *testing.T) error {
				return m12Replace(t, e.cluster, m12As(m12GCUser), "configmap", o.Namespace, o.Name, true, func(obj map[string]any) {
					meta, _ := obj["metadata"].(map[string]any)
					ann, _ := meta["annotations"].(map[string]any)
					if ann == nil {
						ann = map[string]any{}
						meta["annotations"] = ann
					}
					ann["m12-probe"] = e.suffix
				})
			}},
		)
		for _, u := range o.Users {
			rows = append(rows, m12Row{"writer_" + key + "_owner_" + u[strings.LastIndex(u, ":")+1:], m12Allowed(), replace(m12As(u))})
		}
	}
	namespaces := slices.Sorted(maps.Keys(e.roleRules.Writers.Namespaces))
	for _, ns := range namespaces {
		create := func(a m12Actor, kind string) func(t *testing.T) error {
			return func(t *testing.T) error {
				if !m12Exists(t, e.cluster, "namespace", "", ns) {
					m12Absent(t, true, fmt.Sprintf("namespace %s does not exist in %s", ns, e.cluster))
				}
				obj := map[string]any{"apiVersion": "v1", "kind": kind, "metadata": map[string]any{"name": "m12-" + e.suffix, "namespace": ns}}
				return dryRun(t, e.cluster, a.user, obj, a.groups...)
			}
		}
		rows = append(rows,
			m12Row{"writer_namespace_" + ns + "_configmap_istiod", denied, create(e.istiod, "ConfigMap")},
			m12Row{"writer_namespace_" + ns + "_secret_istiod", denied, create(e.istiod, "Secret")},
			m12Row{"writer_namespace_" + ns + "_configmap_harness", m12Allowed(), create(e.harness, "ConfigMap")},
		)
		for _, u := range e.roleRules.Writers.Namespaces[ns] {
			rows = append(rows, m12Row{"writer_namespace_" + ns + "_configmap_" + u[strings.LastIndex(u, ":")+1:], m12Allowed(), create(m12As(u), "ConfigMap")})
		}
	}
	if len(namespaces) > 0 {
		ns := namespaces[0]
		rows = append(rows, m12Row{"deletecollection_configmaps_non_owner_" + ns, denied, func(t *testing.T) error {
			if !m12Exists(t, e.cluster, "namespace", "", ns) {
				m12Absent(t, true, fmt.Sprintf("namespace %s does not exist in %s", ns, e.cluster))
			}
			return m12Do(t, e.cluster, e.probe, "", "delete", "--raw", "/api/v1/namespaces/"+ns+"/configmaps?dryRun=All")
		}})
	}
	return rows
}

func m12ClusterObjectRows(e *m12Env) []m12Row {
	if !e.rendered["platform-cluster-objects"] || e.role == admission.RoleOpen {
		return nil
	}
	denied := m12Denied("platform-cluster-objects")
	name := "m12-probe-" + e.suffix
	service := map[string]any{"namespace": "default", "name": "m12", "path": "/x"}
	create := func(obj map[string]any) func(t *testing.T) error {
		return func(t *testing.T) error { return dryRun(t, e.cluster, e.argo.user, obj, e.argo.groups...) }
	}
	webhook := func(kind string) map[string]any {
		return map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": kind, "metadata": map[string]any{"name": name},
			"webhooks": []any{map[string]any{"name": "m12.probe.poc.internal", "admissionReviewVersions": []any{"v1"}, "sideEffects": "None",
				"clientConfig": map[string]any{"service": service}}}}
	}
	crd := func(conversion map[string]any) map[string]any {
		spec := map[string]any{
			"group": "m12.poc.internal", "scope": "Namespaced",
			"names": map[string]any{"plural": "m12probes", "singular": "m12probe", "kind": "M12Probe"},
			"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object"}}}},
		}
		if conversion != nil {
			spec["conversion"] = conversion
		}
		return map[string]any{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": map[string]any{"name": "m12probes.m12.poc.internal"}, "spec": spec}
	}
	rows := []m12Row{
		{"cluster_object_clusterrolebinding_argocd", denied, create(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": name},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "m12", "namespace": "default"}}})},
		{"cluster_object_clusterrole_argocd", denied, create(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": name},
			"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": []any{"get"}}}})},
		{"cluster_object_validating_webhook_argocd", denied, create(webhook("ValidatingWebhookConfiguration"))},
		{"cluster_object_mutating_webhook_argocd", denied, create(webhook("MutatingWebhookConfiguration"))},
		{"cluster_object_crd_plain_argocd", m12Allowed(), create(crd(nil))},
		{"cluster_object_crd_conversion_webhook_argocd", denied, create(crd(map[string]any{"strategy": "Webhook", "webhook": map[string]any{
			"conversionReviewVersions": []any{"v1"}, "clientConfig": map[string]any{"service": map[string]any{"namespace": "default", "name": "m12", "path": "/x"}}}}))},
		{"cluster_object_pinned_clusterrolebinding_unchanged", m12Allowed(), func(t *testing.T) error {
			policy, ok := m12Get(t, e.cluster, "validatingadmissionpolicy", "", "platform-cluster-objects")
			if !ok {
				t.Fatal("the policy platform-cluster-objects is not in the cluster")
			}
			var pinned string
			spec, _ := policy["spec"].(map[string]any)
			vars, _ := spec["variables"].([]any)
			for _, v := range vars {
				m, _ := v.(map[string]any)
				if m["name"] == "listed" {
					if mm := regexp.MustCompile(`'ClusterRoleBinding/([^']+)'`).FindStringSubmatch(m12Str(m, "expression")); mm != nil {
						pinned = mm[1]
					}
				}
			}
			if pinned == "" {
				t.Skipf("the policy of %s lists no ClusterRoleBinding", e.cluster)
			}
			return m12Replace(t, e.cluster, e.argo, "clusterrolebinding", "", pinned, true, nil)
		}},
	}
	return rows
}

const m12ESOCertUser = "system:serviceaccount:external-secrets:external-secrets-cert-controller"

// m12WebhookConfigs are the webhook configurations that istiod maintains, with the kind of each.
var m12WebhookConfigs = []struct{ kind, name string }{
	{"mutatingwebhookconfiguration", "istio-sidecar-injector"},
	{"validatingwebhookconfiguration", "istio-validator-istio-system"},
	{"validatingwebhookconfiguration", "istiod-default-validator"},
}

// m12WebhookRows covers the writers of webhook configurations as server dry runs of a replace of the live object. Only the policy
// platform-cluster-objects matches a webhook configuration.
func m12WebhookRows(e *m12Env) []m12Row {
	denied := m12Denied("platform-cluster-objects")
	var rows []m12Row
	probe := m12As("system:serviceaccount:default:m12-probe")
	replace := func(a m12Actor, cfg struct{ kind, name string }, change func(w map[string]any)) func(t *testing.T) error {
		return func(t *testing.T) error {
			return m12Replace(t, e.cluster, a, cfg.kind, "", cfg.name, true, func(obj map[string]any) {
				webhooks, _ := obj["webhooks"].([]any)
				if len(webhooks) == 0 {
					t.Fatalf("%s %s of %s holds no webhook", cfg.kind, cfg.name, e.cluster)
				}
				before, err := json.Marshal(webhooks)
				if err != nil {
					t.Fatalf("marshal the webhooks of %s: %v", cfg.name, err)
				}
				for _, w := range webhooks {
					change(w.(map[string]any))
				}
				after, err := json.Marshal(webhooks)
				if err != nil {
					t.Fatalf("marshal the changed webhooks of %s: %v", cfg.name, err)
				}
				if bytes.Equal(before, after) {
					t.Fatalf("the probe leaves %s %s of %s unchanged, so it is a no-op update", cfg.kind, cfg.name, e.cluster)
				}
			})
		}
	}
	selector := func(field string) func(w map[string]any) {
		return func(w map[string]any) {
			sel, _ := w[field].(map[string]any)
			if sel == nil {
				sel = map[string]any{}
			}
			labels, _ := sel["matchLabels"].(map[string]any)
			if labels == nil {
				labels = map[string]any{}
			}
			labels["m12.poc.internal/probe"] = "x"
			sel["matchLabels"] = labels
			w[field] = sel
		}
	}
	caBundle := func(w map[string]any) {
		cc, _ := w["clientConfig"].(map[string]any)
		raw, _ := cc["caBundle"].(string)
		if raw == "" {
			return
		}
		pem, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return
		}
		cc["caBundle"] = base64.StdEncoding.EncodeToString(append(pem, '\n'))
	}
	for _, cfg := range m12WebhookConfigs {
		cfg := cfg
		id := cfg.name
		rows = append(rows,
			m12Row{"webhook_" + id + "_istiod_ca_bundle_only", m12Allowed(), replace(e.istiod, cfg, caBundle)},
			m12Row{"webhook_" + id + "_istiod_url", denied, replace(e.istiod, cfg, func(w map[string]any) {
				w["clientConfig"] = map[string]any{"url": "https://rogue.invalid/inject", "caBundle": w["clientConfig"].(map[string]any)["caBundle"]}
			})},
			m12Row{"webhook_" + id + "_istiod_namespace_selector", denied, replace(e.istiod, cfg, selector("namespaceSelector"))},
			m12Row{"webhook_" + id + "_istiod_object_selector", denied, replace(e.istiod, cfg, selector("objectSelector"))},
			m12Row{"webhook_" + id + "_istiod_service", denied, replace(e.istiod, cfg, func(w map[string]any) {
				w["clientConfig"].(map[string]any)["service"].(map[string]any)["name"] = "m12-rogue"
			})},
			m12Row{"webhook_" + id + "_probe_with_a_granted_role", denied, replace(probe, cfg, caBundle)},
			m12Row{"webhook_" + id + "_cert_controller", denied, replace(m12As(m12ESOCertUser), cfg, caBundle)},
			m12Row{"webhook_" + id + "_istiod_delete", denied, func(t *testing.T) error {
				if !m12Exists(t, e.cluster, cfg.kind, "", cfg.name) {
					m12Absent(t, true, fmt.Sprintf("%s %s does not exist in %s", cfg.kind, cfg.name, e.cluster))
				}
				return m12Do(t, e.cluster, e.istiod, "", "delete", cfg.kind, cfg.name, "--dry-run=server")
			}},
			m12Row{"webhook_" + id + "_harness", m12Allowed(), replace(e.harness, cfg, selector("namespaceSelector"))},
		)
	}
	rows = append(rows,
		m12Row{"webhook_create_by_probe", denied, func(t *testing.T) error {
			obj := map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration", "metadata": map[string]any{"name": "m12-probe-" + e.suffix},
				"webhooks": []any{map[string]any{"name": "m12.probe.poc.internal", "admissionReviewVersions": []any{"v1"}, "sideEffects": "None",
					"clientConfig": map[string]any{"service": map[string]any{"namespace": "default", "name": "m12", "path": "/x"}}}}}
			return dryRun(t, e.cluster, probe.user, obj, probe.groups...)
		}},
	)
	return rows
}

// m12PinnedTemplateRows covers the writers of the pod template of a privileged or identity workload, and the Deployments of istiod.
func m12PinnedTemplateRows(e *m12Env) []m12Row {
	denied := m12Denied("identity-pods", "exposure-limits")
	var rows []m12Row
	image := func(a m12Actor, kind, ns, name string) func(t *testing.T) error {
		return func(t *testing.T) error {
			return m12Replace(t, e.cluster, a, kind, ns, name, true, func(obj map[string]any) {
				spec, _ := obj["spec"].(map[string]any)
				tmpl, _ := spec["template"].(map[string]any)
				tspec, _ := tmpl["spec"].(map[string]any)
				cs, _ := tspec["containers"].([]any)
				if len(cs) == 0 {
					return
				}
				c := cs[0].(map[string]any)
				c["image"] = fmt.Sprint(c["image"]) + "-m12-" + e.suffix
			})
		}
	}
	for _, p := range e.roleRules.Privileged {
		if len(p.Workloads) == 0 || !m12MustRun(p) {
			continue
		}
		w := p.Workloads[0]
		key := p.Namespace + "_" + w.Name
		kind := m12Lower(w.Kind)
		rows = append(rows,
			m12Row{"pinned_template_istiod_" + key, denied, image(e.istiod, kind, p.Namespace, w.Name)},
			m12Row{"pinned_template_probe_" + key, denied, image(e.probe, kind, p.Namespace, w.Name)},
			m12Row{"pinned_template_harness_" + key, m12Allowed(), image(e.harness, kind, p.Namespace, w.Name)},
		)
	}
	for _, tw := range e.roleRules.TemplateWriters {
		rows = append(rows, m12Row{"identity_template_istiod_" + tw.Namespace + "_" + tw.Name, denied, image(e.istiod, m12Lower(tw.Kind), tw.Namespace, tw.Name)})
	}
	gateway := func(owners []any) func(t *testing.T) error {
		return func(t *testing.T) error {
			obj := m12Object("Deployment", "m12-gw-"+e.suffix, e.ns, m12PodSpec("", nil))
			if owners != nil {
				obj["metadata"].(map[string]any)["ownerReferences"] = owners
			}
			return dryRun(t, e.cluster, e.istiod.user, obj, e.istiod.groups...)
		}
	}
	owner := []any{map[string]any{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "m12-gw", "uid": "00000000-0000-0000-0000-000000000000"}}
	rows = append(rows,
		m12Row{"istiod_deployment_of_a_gateway", m12Allowed(), gateway(owner)},
		m12Row{"istiod_deployment_without_a_gateway", m12Denied("identity-pods"), gateway(nil)},
	)
	return rows
}

func m12CelldRows(e *m12Env) []m12Row {
	var rows []m12Row
	celld := m12As(m12CelldUser)
	for _, w := range e.roleRules.TemplateWriters {
		if w.User != m12CelldUser || w.Kind != "Deployment" {
			continue
		}
		key := w.Namespace + "_" + w.Name
		denied := m12Denied(m12PolicyCelld)
		need := func(t *testing.T) {
			if !m12Exists(t, e.cluster, "deployment", w.Namespace, w.Name) {
				t.Fatalf("Deployment %s/%s does not exist in %s", w.Namespace, w.Name, e.cluster)
			}
		}
		rows = append(rows,
			m12Row{"celld_restart_annotation_" + key, m12Allowed(), func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "deployment", w.Namespace, w.Name, m12Annotate(m12RestartKey, "m12-"+e.suffix))
			}},
			m12Row{"celld_restart_other_field_" + key, denied, func(t *testing.T) error {
				need(t)
				patch := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"terminationGracePeriodSeconds": 37}}}}
				return m12Patch(t, e.cluster, celld, "deployment", w.Namespace, w.Name, patch)
			}},
			m12Row{"celld_restart_other_annotation_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "deployment", w.Namespace, w.Name, m12Annotate("m12.poc.internal/probe", e.suffix))
			}},
			m12Row{"celld_meta_owner_references_deployment_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "deployment", w.Namespace, w.Name, m12OwnerPatch())
			}},
			m12Row{"celld_meta_finalizers_deployment_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "deployment", w.Namespace, w.Name, m12FinalizerPatch())
			}},
		)
	}
	for _, o := range e.roleRules.Writers.Objects {
		if o.Kind != "ConfigMap" || !slices.Contains(o.Users, m12CelldUser) {
			continue
		}
		key := o.Namespace + "_" + o.Name
		denied := m12Denied(m12PolicyCelld)
		need := func(t *testing.T) {
			if !m12Exists(t, e.cluster, "configmap", o.Namespace, o.Name) {
				t.Fatalf("ConfigMap %s/%s does not exist in %s", o.Namespace, o.Name, e.cluster)
			}
		}
		rows = append(rows,
			m12Row{"celld_bundle_crt_" + key, m12Allowed(), func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "configmap", o.Namespace, o.Name, map[string]any{"data": map[string]any{"bundle.crt": "m12-" + e.suffix}})
			}},
			m12Row{"celld_meta_configmap_key_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "configmap", o.Namespace, o.Name, map[string]any{"data": map[string]any{"m12-other": e.suffix}})
			}},
			m12Row{"celld_meta_owner_references_configmap_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "configmap", o.Namespace, o.Name, m12OwnerPatch())
			}},
			m12Row{"celld_meta_finalizers_configmap_" + key, denied, func(t *testing.T) error {
				need(t)
				return m12Patch(t, e.cluster, celld, "configmap", o.Namespace, o.Name, m12FinalizerPatch())
			}},
		)
	}
	return rows
}

func m12OwnerPatch() map[string]any {
	return map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "name": "m12-probe", "uid": "00000000-0000-0000-0000-000000000000"}}}}
}

func m12FinalizerPatch() map[string]any {
	return map[string]any{"metadata": map[string]any{"finalizers": []any{"m12.poc.internal/probe"}}}
}

func m12MiscRows(e *m12Env) []m12Row {
	return []m12Row{
		{"argocd_cannot_proxy_nodes", m12Allowed(), func(t *testing.T) error {
			out, err := kubectl(t, e.cluster, "", "auth", "can-i", "get", "nodes", "--subresource=proxy", "--as", m12ArgoUser)
			if strings.TrimSpace(out) != "no" {
				return fmt.Errorf("can-i get nodes --subresource=proxy as the Argo CD controller said %q (error: %v), want no", strings.TrimSpace(out), err)
			}
			return nil
		}},
	}
}

func m12PoliciesLive(t *testing.T, e *m12Env) {
	t.Helper()
	for name := range e.rendered {
		if !m12Exists(t, e.cluster, "validatingadmissionpolicy", "", name) {
			t.Errorf("the policy %s is not in %s", name, e.cluster)
			continue
		}
		binding, ok := m12Get(t, e.cluster, "validatingadmissionpolicybinding", "", name)
		if !ok {
			t.Errorf("the binding %s is not in %s", name, e.cluster)
			continue
		}
		spec, _ := binding["spec"].(map[string]any)
		if m12JSONString(spec["validationActions"]) != `["Deny"]` {
			t.Errorf("the binding %s has the actions %s, want [\"Deny\"]", name, m12JSONString(spec["validationActions"]))
		}
	}
}

func m12JSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// m12TypeChecking waits until the API server has checked each policy, then requires an empty typeChecking status.
func m12TypeChecking(t *testing.T, e *m12Env) {
	t.Helper()
	names := slices.Sorted(maps.Keys(e.rendered))
	if e.role == admission.RoleCell {
		names = append(names, m12PolicyCelld)
	}
	for _, name := range names {
		deadline := time.Now().Add(2 * time.Minute)
		for {
			policy, ok := m12Get(t, e.cluster, "validatingadmissionpolicy", "", name)
			if !ok {
				t.Errorf("the policy %s is not in %s", name, e.cluster)
				break
			}
			meta, _ := policy["metadata"].(map[string]any)
			status, _ := policy["status"].(map[string]any)
			checked := status != nil && status["observedGeneration"] == meta["generation"]
			if checked || time.Now().After(deadline) {
				tc, _ := status["typeChecking"].(map[string]any)
				if !checked {
					t.Errorf("the policy %s has no type check for generation %v", name, meta["generation"])
				} else if len(tc) != 0 {
					t.Errorf("typeChecking of %s is %s, want {}", name, m12JSONString(tc))
				}
				break
			}
			time.Sleep(3 * time.Second)
		}
	}
}
