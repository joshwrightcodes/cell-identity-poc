package render

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const datastoreImage = "postgres:18.7-alpine3.23@sha256:339a86bf416979bb4d3d2e30a1f9e096e7302564faff4151b804cf53463059d5"

var datastoreObjects = []string{"ConfigMap/spire-datastore-settings", "ExternalSecret/spire-datastore", "NetworkPolicy/spire-datastore",
	"NetworkPolicy/spire-server-datastore", "Password/spire-datastore", "Service/spire-datastore", "ServiceAccount/spire-datastore",
	"StatefulSet/spire-datastore"}

func datastoreRender(t *testing.T) (string, map[string]object) {
	t.Helper()
	r := renderCell(t, "dev-cp", "SPIRE_DATASTORE=postgres")
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	out := hydrated(r.stdout, "dev-cp")
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(out, -1); len(left) > 0 {
		t.Fatalf("render left tokens %v", left)
	}
	return out, docs(t, out)
}

func datastorePod(t *testing.T, objs map[string]object) (map[string]any, map[string]any) {
	t.Helper()
	sts := objs["StatefulSet/spire-datastore"]
	if sts == nil {
		t.Fatal("render has no StatefulSet/spire-datastore")
	}
	pod := get[map[string]any](t, sts, "spec", "template", "spec")
	return pod, named(t, get[[]any](t, pod, "containers"), "postgres")
}

func TestDatastoreRestricted(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	pod, c := datastorePod(t, objs)
	sc := get[map[string]any](t, pod, "securityContext")
	for k, want := range map[string]any{"runAsNonRoot": true, "runAsUser": float64(70), "runAsGroup": float64(70), "fsGroup": float64(70)} {
		if sc[k] != want {
			t.Errorf("pod securityContext %s = %v, want %v", k, sc[k], want)
		}
	}
	if got := get[string](t, sc, "seccompProfile", "type"); got != "RuntimeDefault" {
		t.Errorf("seccomp profile is %s", got)
	}
	csc := get[map[string]any](t, c, "securityContext")
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext is %v", csc)
	}
	if drop := get[[]any](t, csc, "capabilities", "drop"); len(drop) != 1 || drop[0] != "ALL" {
		t.Errorf("capabilities drop is %v", drop)
	}
	if _, add := lookup(csc, "capabilities", "add"); add {
		t.Error("the container adds capabilities")
	}
	if pod["automountServiceAccountToken"] != false {
		t.Error("the pod mounts a service account token")
	}
	if got := pod["serviceAccountName"]; got != "spire-datastore" {
		t.Errorf("serviceAccountName is %v, want spire-datastore", got)
	}
	for k, want := range map[string]string{"requests.cpu": "100m", "requests.memory": "128Mi", "limits.memory": "512Mi"} {
		parts := strings.SplitN(k, ".", 2)
		if got := get[string](t, c, "resources", parts[0], parts[1]); got != want {
			t.Errorf("resources %s = %s, want %s", k, got, want)
		}
	}
	mounts := map[string]string{}
	for _, m := range get[[]any](t, c, "volumeMounts") {
		mounts[m.(map[string]any)["name"].(string)] = m.(map[string]any)["mountPath"].(string)
	}
	for name, path := range map[string]string{"data": "/var/lib/postgresql", "socket": "/var/run/postgresql", "tmp": "/tmp"} {
		if mounts[name] != path {
			t.Errorf("volume %s mounts at %q, want %s", name, mounts[name], path)
		}
	}
	for _, v := range get[[]any](t, pod, "volumes") {
		vol := v.(map[string]any)
		if _, ok := vol["hostPath"]; ok {
			t.Errorf("volume %v is a hostPath", vol["name"])
		}
	}
	pvcs := get[[]any](t, objs["StatefulSet/spire-datastore"], "spec", "volumeClaimTemplates")
	if len(pvcs) != 1 || get[string](t, pvcs[0], "metadata", "name") != "data" || get[string](t, pvcs[0], "spec", "resources", "requests", "storage") != "1Gi" {
		t.Errorf("volumeClaimTemplates are %v", pvcs)
	}
	conf := get[string](t, objs["ConfigMap/spire-datastore-settings"], "data", "postgresql.conf")
	for _, want := range []string{"password_encryption = 'scram-sha-256'", "max_connections = 40", "shared_buffers = 32MB"} {
		if !strings.Contains(conf, want) {
			t.Errorf("postgresql.conf lacks %q:\n%s", want, conf)
		}
	}
	if sa := objs["ServiceAccount/spire-datastore"]; sa == nil || sa["automountServiceAccountToken"] != false {
		t.Errorf("ServiceAccount/spire-datastore is %v", sa)
	}
	for key, o := range objs {
		if (strings.HasPrefix(key, "Role/") || strings.HasPrefix(key, "ClusterRole")) && strings.Contains(strings.ToLower(key), "datastore") {
			t.Errorf("render holds RBAC %s for the datastore", key)
		}
		if strings.HasPrefix(key, "RoleBinding/") || strings.HasPrefix(key, "ClusterRoleBinding/") {
			for _, s := range get[[]any](t, o, "subjects") {
				if s.(map[string]any)["name"] == "spire-datastore" {
					t.Errorf("%s binds the datastore account", key)
				}
			}
		}
	}
}

func TestDatastorePinnedByDigest(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	pod, c := datastorePod(t, objs)
	if got := get[string](t, c, "image"); got != datastoreImage {
		t.Errorf("image is %s, want %s", got, datastoreImage)
	}
	if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(get[string](t, c, "image")) {
		t.Error("the image has no digest")
	}
	if _, init := lookup(pod, "initContainers"); init {
		t.Error("the datastore pod has init containers")
	}
	env := map[string]string{}
	for _, e := range get[[]any](t, c, "env") {
		m := e.(map[string]any)
		v, _ := m["value"].(string)
		env[m["name"].(string)] = v
	}
	if env["POSTGRES_USER"] != "spire" || env["POSTGRES_DB"] != "spire" || env["POSTGRES_PASSWORD_FILE"] != "/run/spire-datastore/password" {
		t.Errorf("environment is %v", env)
	}
	if _, plain := env["POSTGRES_PASSWORD"]; plain {
		t.Error("the container sets POSTGRES_PASSWORD")
	}
}

func TestDatastoreSyncWave(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	for _, key := range datastoreObjects {
		o := objs[key]
		if o == nil {
			t.Errorf("render has no %s", key)
			continue
		}
		if got := get[string](t, o, "metadata", "annotations", "argocd.argoproj.io/sync-wave"); got != "-1" {
			t.Errorf("%s has sync wave %q, want -1", key, got)
		}
	}
	for key, o := range objs {
		if slices.Contains(datastoreObjects, key) || strings.HasPrefix(key, "Namespace/") {
			continue
		}
		if w, ok := lookup(o, "metadata", "annotations", "argocd.argoproj.io/sync-wave"); ok && w == "-1" {
			t.Errorf("%s has sync wave -1, so it is not after the datastore", key)
		}
	}
	svc := objs["Service/spire-datastore"]
	if get[string](t, svc, "spec", "type") != "ClusterIP" {
		t.Errorf("Service type is %v", svc["spec"])
	}
	ports := get[[]any](t, svc, "spec", "ports")
	if len(ports) != 1 || get[float64](t, ports[0], "port") != 5432 {
		t.Errorf("Service ports are %v", ports)
	}
}

func npPorts(t *testing.T, rule any) []float64 {
	t.Helper()
	var out []float64
	for _, p := range get[[]any](t, rule, "ports") {
		out = append(out, get[float64](t, p, "port"))
	}
	return out
}

func matches(sel map[string]any, labels map[string]string) bool {
	ml, _ := sel["matchLabels"].(map[string]any)
	if _, expr := sel["matchExpressions"]; expr {
		return true
	}
	for k, v := range ml {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func TestDatastoreNetworkPolicy(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	dsLabels := map[string]string{"app.kubernetes.io/name": "spire-datastore"}
	srvLabels := map[string]string{"app.kubernetes.io/name": "spire-server"}

	np := objs["NetworkPolicy/spire-datastore"]
	if types := get[[]any](t, np, "spec", "policyTypes"); !slices.Equal(types, []any{"Ingress", "Egress"}) {
		t.Errorf("policyTypes are %v", types)
	}
	if _, egress := lookup(np, "spec", "egress"); egress {
		t.Error("the datastore policy has egress rules")
	}
	ingress := get[[]any](t, np, "spec", "ingress")
	if len(ingress) != 1 {
		t.Fatalf("ingress rules are %v", ingress)
	}
	from := get[[]any](t, ingress[0], "from")
	if len(from) != 1 {
		t.Fatalf("ingress peers are %v", from)
	}
	if _, ns := lookup(from[0], "namespaceSelector"); ns {
		t.Error("the ingress peer has a namespace selector")
	}
	if _, ip := lookup(from[0], "ipBlock"); ip {
		t.Error("the ingress peer is an ipBlock")
	}
	sel := get[map[string]any](t, from[0], "podSelector")
	if !matches(sel, srvLabels) || matches(sel, dsLabels) {
		t.Errorf("the ingress peer selector %v does not select only the server pods", sel)
	}
	if got := npPorts(t, ingress[0]); !slices.Equal(got, []float64{5432}) {
		t.Errorf("ingress ports are %v", got)
	}

	srv := objs["NetworkPolicy/spire-server-datastore"]
	if types := get[[]any](t, srv, "spec", "policyTypes"); !slices.Equal(types, []any{"Egress"}) {
		t.Errorf("server policyTypes are %v", types)
	}
	if !matches(get[map[string]any](t, srv, "spec", "podSelector"), srvLabels) || matches(get[map[string]any](t, srv, "spec", "podSelector"), dsLabels) {
		t.Error("spire-server-datastore does not select only the server pods")
	}
	egress := get[[]any](t, srv, "spec", "egress")
	if got := npPorts(t, egress[0]); !slices.Equal(got, []float64{5432}) {
		t.Errorf("server egress ports are %v", got)
	}
	to := get[[]any](t, egress[0], "to")
	if len(to) != 1 || !matches(get[map[string]any](t, to[0], "podSelector"), dsLabels) {
		t.Errorf("server egress peers are %v", to)
	}
}

// TestDatastoreSelectorsOnlyOwn checks that no selector of the render for the server pods reaches the datastore pod, and that
// only policy spire-datastore admits port 5432 into it.
func TestDatastoreSelectorsOnlyOwn(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	dsLabels := map[string]string{"app.kubernetes.io/name": "spire-datastore"}
	podLabels := get[map[string]any](t, objs["StatefulSet/spire-datastore"], "spec", "template", "metadata", "labels")
	if len(podLabels) != 1 || podLabels["app.kubernetes.io/name"] != "spire-datastore" {
		t.Errorf("datastore pod labels are %v", podLabels)
	}
	for key, o := range objs {
		switch {
		case strings.HasPrefix(key, "Service/"):
			sel, ok := lookup(o, "spec", "selector")
			if !ok {
				continue
			}
			m := map[string]any{"matchLabels": sel}
			if key != "Service/spire-datastore" && matches(m, dsLabels) {
				t.Errorf("%s selects the datastore pod", key)
			}
		case strings.HasPrefix(key, "NetworkPolicy/"):
			psel := get[map[string]any](t, o, "spec", "podSelector")
			applies := matches(psel, dsLabels)
			if applies && key != "NetworkPolicy/spire-datastore" && key != "NetworkPolicy/default-deny" {
				t.Errorf("%s applies to the datastore pod", key)
			}
			if key == "NetworkPolicy/default-deny" {
				if _, in := lookup(o, "spec", "ingress"); in {
					t.Error("default-deny has ingress rules")
				}
				if _, eg := lookup(o, "spec", "egress"); eg {
					t.Error("default-deny has egress rules")
				}
			}
			if key == "NetworkPolicy/spire-datastore" {
				continue
			}
			// No other policy opens 5432 to any pod, and no other ingress rule selects the datastore pod.
			for _, side := range []string{"ingress", "egress"} {
				rules, _ := lookup(o, "spec", side)
				list, _ := rules.([]any)
				for _, r := range list {
					for _, p := range func() []float64 {
						if _, ok := lookup(r, "ports"); !ok {
							return nil
						}
						return npPorts(t, r)
					}() {
						if p == 5432 && key != "NetworkPolicy/spire-server-datastore" {
							t.Errorf("%s opens port 5432", key)
						}
					}
				}
			}
		}
	}
}

func TestDatastorePasswordGenerated(t *testing.T) {
	t.Parallel()
	out, objs := datastoreRender(t)
	es := objs["ExternalSecret/spire-datastore"]
	if got := get[string](t, es, "spec", "refreshPolicy"); got != "CreatedOnce" {
		t.Errorf("refreshPolicy is %q, want CreatedOnce", got)
	}
	if got := get[string](t, es, "spec", "target", "creationPolicy"); got != "Orphan" {
		t.Errorf("creationPolicy is %q, want Orphan", got)
	}
	if got := get[string](t, es, "spec", "target", "name"); got != "spire-datastore" {
		t.Errorf("target is %q", got)
	}
	if _, ok := lookup(es, "spec", "refreshInterval"); ok {
		t.Error("the ExternalSecret sets refreshInterval")
	}
	gen := get[map[string]any](t, es, "spec", "dataFrom", 0, "sourceRef", "generatorRef")
	if gen["kind"] != "Password" || gen["name"] != "spire-datastore" {
		t.Errorf("generatorRef is %v", gen)
	}
	if _, store := lookup(es, "spec", "secretStoreRef"); store {
		t.Error("the ExternalSecret reads a secret store")
	}
	pw := objs["Password/spire-datastore"]
	if get[float64](t, pw, "spec", "length") != 32 || get[float64](t, pw, "spec", "symbols") != 0 {
		t.Errorf("Password spec is %v", pw["spec"])
	}
	for key, o := range objs {
		if key == "Password/spire-datastore" {
			continue
		}
		if strings.HasPrefix(key, "Secret/") {
			t.Errorf("render holds %s", key)
		}
		if _, ok := lookup(o, "data", "password"); ok {
			t.Errorf("%s holds a password value", key)
		}
	}
	if m := regexp.MustCompile(`(?mi)^\s*(- )?password:\s*\S+`).FindString(out); m != "" {
		t.Errorf("render holds a password value: %q", m)
	}
	if regexp.MustCompile(`(?i)POSTGRES_PASSWORD\b[^_]`).MatchString(out) {
		t.Error("render names POSTGRES_PASSWORD, which would carry the value")
	}
}

func TestNoDatastoreForSqlite(t *testing.T) {
	t.Parallel()
	for _, cluster := range []string{"management", "dev-cp"} {
		r := renderCell(t, cluster, "SPIRE_DATASTORE=sqlite3", "SPIRE_SERVER_REPLICAS=1")
		if r.err != nil {
			t.Fatalf("%s render failed: %v\n%s", cluster, r.err, r.stderr)
		}
		objs := docs(t, hydrated(r.stdout, cluster))
		for _, key := range datastoreObjects {
			if objs[key] != nil {
				t.Errorf("the %s render holds %s", cluster, key)
			}
		}
		if strings.Contains(r.stdout, "spire-datastore") {
			t.Errorf("the %s render names spire-datastore", cluster)
		}
	}
	r := renderCell(t, "management", "SPIRE_DATASTORE=mysql")
	if r.err == nil || !strings.Contains(r.stderr, "SPIRE_DATASTORE 'mysql'") {
		t.Errorf("a bad SPIRE_DATASTORE gives %v\n%s", r.err, r.stderr)
	}
}

// TestDatastoreSocketDirMounted ties unix_socket_directories to the mount path of the socket emptyDir, so the socket never lands
// on the read-only root. The path is the default of libpq in the image, because the entry point clears PGHOST before its psql
// calls at the first start.
func TestDatastoreSocketDirMounted(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	pod, c := datastorePod(t, objs)
	conf := get[string](t, objs["ConfigMap/spire-datastore-settings"], "data", "postgresql.conf")
	m := regexp.MustCompile(`(?m)^unix_socket_directories = '([^']*)'$`).FindStringSubmatch(conf)
	if m == nil {
		t.Fatalf("postgresql.conf sets no unix_socket_directories:\n%s", conf)
	}
	if m[1] != "/var/run/postgresql" {
		t.Errorf("unix_socket_directories is %q, want /var/run/postgresql, the libpq default of the image", m[1])
	}
	var mount string
	for _, v := range get[[]any](t, c, "volumeMounts") {
		if get[string](t, v, "name") == "socket" {
			mount = get[string](t, v, "mountPath")
		}
	}
	if mount != m[1] {
		t.Errorf("the socket volume mounts at %q, and unix_socket_directories is %q", mount, m[1])
	}
	if _, ok := lookup(named(t, get[[]any](t, pod, "volumes"), "socket"), "emptyDir"); !ok {
		t.Error("the socket volume is not an emptyDir")
	}
}

// TestDatastoreGraceAbovePreStop: the preStop hook stops PostgreSQL with the fast mode and a wait bound, and the grace period
// of the pod is above that bound, so the kubelet never kills a clean shutdown.
func TestDatastoreGraceAbovePreStop(t *testing.T) {
	t.Parallel()
	_, objs := datastoreRender(t)
	pod, c := datastorePod(t, objs)
	cmd := fmt.Sprint(get[[]any](t, c, "lifecycle", "preStop", "exec", "command"))
	m := regexp.MustCompile(`^\[pg_ctl stop .*-m fast -w -t ([0-9]+)\]$`).FindStringSubmatch(cmd)
	if m == nil {
		t.Fatalf("preStop is %s, want pg_ctl stop with -m fast -w -t <seconds>", cmd)
	}
	wait, _ := strconv.Atoi(m[1])
	grace, ok := lookup(pod, "terminationGracePeriodSeconds")
	if !ok || grace.(float64) <= float64(wait) {
		t.Errorf("terminationGracePeriodSeconds is %v, want above the pg_ctl wait of %d s", grace, wait)
	}
}
