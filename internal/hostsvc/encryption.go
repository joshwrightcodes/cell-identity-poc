package hostsvc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
)

// Paths and names of the encryption at rest of one node.
const (
	nodeManifests    = "/etc/kubernetes/manifests"
	apiManifestPath  = nodeManifests + "/kube-apiserver.yaml"
	pluginManifest   = nodeManifests + "/kms-plugin.yaml"
	pluginDir        = "/etc/kubernetes/kms"
	pluginConfigPath = pluginDir + "/plugin.json"
	encryptionDir    = "/etc/kubernetes/encryption"
	encryptionConfig = encryptionDir + "/config.yaml"
	pluginSocketDir  = "/var/run/kmsplugin"
	pluginSocket     = pluginSocketDir + "/kms.sock"
	pluginBinary     = "/ko-app/kms-plugin"
	nodeCAPath       = "/etc/kubernetes/pki/ca.crt"
	adminConf        = "/etc/kubernetes/admin.conf"
	canaryName       = "kms-canary"
	canaryNamespace  = "kube-system"

	// DefaultKmsdPort is the port of kmsd when KMSD_PORT is not set.
	DefaultKmsdPort = 17447
	// PluginImageVar is the line of build/images.env that names the plugin image.
	PluginImageVar = "IMAGE_KMS_PLUGIN"
)

// Defaults of the waits of the encryption steps.
const (
	defaultEncWait   = 3 * time.Minute
	defaultEncPoll   = 3 * time.Second
	defaultCanaryMax = 12 * time.Minute
	defaultCanaryGap = 15 * time.Second
	nodeShTimeout    = 2 * time.Minute
	nodeBulkTimeout  = 5 * time.Minute
)

var (
	pinHexRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	policyRE   = regexp.MustCompile(`ValidatingAdmissionPolicy '([A-Za-z0-9._-]+)'`)
	imageRefRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$`)
)

// ErrNoKEK means kmsd holds no KEK for the cluster, so the cluster cannot take encryption.
var ErrNoKEK = errors.New("kmsd has no KEK for the cluster")

// EncryptionStatus is what the node of a cluster reports about its encryption at rest. It holds counts and public ids only.
type EncryptionStatus struct {
	// KeyID is the active key_id that the plugin reports. It is empty when the plugin does not answer.
	KeyID string
	// Plain counts the Secrets that etcd holds with no encryption.
	Plain int
	// ByKeyID counts the Secrets under each key_id of the KMS provider.
	ByKeyID map[string]int
	// Plugin tells that the plugin answers Status on its socket.
	Plugin bool
}

// KMSState is the answer of kmsd about one cluster.
type KMSState struct {
	Active bool
	KeyID  string
	// TLSPin is the pin of the active TLS key of kmsd.
	TLSPin string
}

// KMSControl is the control socket of kmsd. It carries public data only.
type KMSControl interface {
	State(ctx context.Context, cluster string) (KMSState, error)
	Bind(ctx context.Context, cluster, caPEM string) error
}

// SocketKMS is the KMSControl on the unix socket of kmsd.
type SocketKMS struct{ Socket string }

// State asks kmsd for the state of the cluster and the pin of its TLS key.
func (k SocketKMS) State(ctx context.Context, cluster string) (KMSState, error) {
	resp, err := kms.Ctl(ctx, k.Socket, kms.CtlRequest{Cmd: "status", Clusters: []string{cluster}})
	if err != nil {
		return KMSState{}, err
	}
	if !resp.OK {
		return KMSState{}, fmt.Errorf("kmsd refused status: %s", resp.Error)
	}
	st := resp.Clusters[cluster]
	return KMSState{Active: st.State == kms.StateActive, KeyID: st.KeyID, TLSPin: resp.TLSPin}, nil
}

// Bind gives kmsd the CA certificate of the cluster.
func (k SocketKMS) Bind(ctx context.Context, cluster, caPEM string) error {
	resp, err := kms.Ctl(ctx, k.Socket, kms.CtlRequest{Cmd: "bind", Cluster: cluster, CA: caPEM})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("kmsd refused bind: %s", resp.Error)
	}
	return nil
}

// ImageFromEnvFile reads the reference of name (for example IMAGE_KMS_PLUGIN) from build/images.env.
func ImageFromEnvFile(file, name string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", fmt.Errorf("read %s: %w. Run: mise run images", file, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, name+"="); ok {
			if !imageRefRE.MatchString(v) {
				return "", fmt.Errorf("%s of %s is not an image by digest", name, file)
			}
			return v, nil
		}
	}
	return "", fmt.Errorf("%s has no %s. Run: mise run images", file, name)
}

// PluginManifest returns the static pod of the KMS plugin: host network, the kubelet pki directory read-only, the plugin
// directory read-only, and the socket directory.
func PluginManifest(image string) []byte {
	return []byte(`apiVersion: v1
kind: Pod
metadata:
  name: kms-plugin
  namespace: kube-system
  labels:
    component: kms-plugin
    tier: control-plane
spec:
  hostNetwork: true
  priorityClassName: system-node-critical
  terminationGracePeriodSeconds: 5
  containers:
  - name: kms-plugin
    image: ` + strconv.Quote(image) + `
    imagePullPolicy: IfNotPresent
    args:
    - serve
    - --config=` + pluginConfigPath + `
    - --socket=` + pluginSocket + `
    - --pki-dir=/var/lib/kubelet/pki
    env:
    - name: GOMEMLIMIT
      value: 20MiB
    resources:
      requests:
        cpu: 10m
        memory: 16Mi
      limits:
        memory: 32Mi
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
      seccompProfile:
        type: RuntimeDefault
    volumeMounts:
    - name: kubelet-pki
      mountPath: /var/lib/kubelet/pki
      readOnly: true
    - name: plugin-config
      mountPath: /etc/kubernetes/kms
      readOnly: true
    - name: plugin-socket
      mountPath: ` + pluginSocketDir + `
  volumes:
  - name: kubelet-pki
    hostPath:
      path: /var/lib/kubelet/pki
      type: Directory
  - name: plugin-config
    hostPath:
      path: /etc/kubernetes/kms
      type: Directory
  - name: plugin-socket
    hostPath:
      path: ` + pluginSocketDir + `
      type: DirectoryOrCreate
`)
}

// EncryptionConfig returns the EncryptionConfiguration of the API server: Secrets through the KMS provider, then identity, so the
// API server still reads a Secret that has no encryption yet. The file holds no key.
func EncryptionConfig() []byte {
	return []byte(`apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources:
  - secrets
  providers:
  - kms:
      apiVersion: v2
      name: poc-kms
      endpoint: unix://` + pluginSocket + `
      timeout: 3s
  - identity: {}
`)
}

type volumeSpec struct{ name, path, typ string }

// WithEncryption adds the two flags, the two mounts and the two volumes to the kube-apiserver manifest. A second call changes
// nothing, and every other flag, mount and volume stays.
func WithEncryption(manifest []byte) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(manifest, &doc); err != nil {
		return nil, fmt.Errorf("parse the kube-apiserver manifest: %w", err)
	}
	spec, _ := doc["spec"].(map[string]any)
	containers, _ := spec["containers"].([]any)
	var c map[string]any
	for _, e := range containers {
		if m, ok := e.(map[string]any); ok && m["name"] == "kube-apiserver" {
			c = m
		}
	}
	if c == nil {
		return nil, errors.New("the manifest has no container kube-apiserver")
	}
	cmd, _ := c["command"].([]any)
	for _, flag := range []string{
		"--encryption-provider-config=" + encryptionConfig,
		"--encryption-provider-config-automatic-reload=true",
	} {
		name := flag[:strings.Index(flag, "=")+1]
		cmd = upsert(cmd, func(v any) bool { s, _ := v.(string); return strings.HasPrefix(s, name) }, flag)
	}
	c["command"] = cmd
	mounts, _ := c["volumeMounts"].([]any)
	mounts = upsert(mounts, named("encryption-config"), map[string]any{"name": "encryption-config", "mountPath": encryptionDir, "readOnly": true})
	mounts = upsert(mounts, named("kms-plugin-socket"), map[string]any{"name": "kms-plugin-socket", "mountPath": pluginSocketDir})
	c["volumeMounts"] = mounts
	vols, _ := spec["volumes"].([]any)
	for _, v := range []volumeSpec{{"encryption-config", encryptionDir, "Directory"}, {"kms-plugin-socket", pluginSocketDir, "DirectoryOrCreate"}} {
		vols = upsert(vols, named(v.name), map[string]any{"name": v.name, "hostPath": map[string]any{"path": v.path, "type": v.typ}})
	}
	spec["volumes"] = vols
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("write the kube-apiserver manifest: %w", err)
	}
	return out, nil
}

func named(name string) func(any) bool {
	return func(v any) bool { m, _ := v.(map[string]any); return m["name"] == name }
}

// upsert replaces the first element that match selects, or appends the value.
func upsert(list []any, match func(any) bool, value any) []any {
	for i, e := range list {
		if match(e) {
			list[i] = value
			return list
		}
	}
	return append(list, value)
}

type pluginJSON struct {
	Cluster string   `json:"cluster"`
	Kmsd    string   `json:"kmsd"`
	Pins    []string `json:"pins"`
}

func (s *Service) kmsdAddr() string {
	if s.KmsdAddr != "" {
		return s.KmsdAddr
	}
	return "host.docker.internal:" + strconv.Itoa(DefaultKmsdPort)
}

func (s *Service) encWait() (wait, poll time.Duration) {
	wait, poll = s.EncWait, s.EncPoll
	if wait <= 0 {
		wait = defaultEncWait
	}
	if poll <= 0 {
		poll = defaultEncPoll
	}
	return
}

func nodeOf(cluster string) string { return cluster + "-control-plane" }

// brief shortens the output of a node command for an error: the first line, with no more than 300 bytes.
func brief(out []byte) string {
	s := strings.TrimSpace(string(out))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// nodeSh runs a script in the node. The scripts here hold no secret, and none of them prints one.
func (s *Service) nodeSh(ctx context.Context, node, script string) ([]byte, error) {
	return s.nodeShFor(ctx, node, script, nodeShTimeout)
}

// nodeShFor is nodeSh with its own time limit, so a hung kubectl or crictl cannot block a hook.
func (s *Service) nodeShFor(ctx context.Context, node, script string, limit time.Duration) ([]byte, error) {
	if s.NodeTimeout > 0 {
		limit = s.NodeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := s.Docker(ctx, "exec", node, "timeout", "-k", "5", nodeLimit(limit), "sh", "-c", script)
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, brief(out))
	}
	return out, nil
}

// nodeLimit is the limit in seconds of the script inside the node. It ends before the docker exec client gives up, so a script that
// timed out does not run on while the next try starts.
func nodeLimit(limit time.Duration) string {
	in := limit - 10*time.Second
	if in < limit/2 {
		in = limit / 2
	}
	return strconv.Itoa(max(1, int(in.Seconds())))
}

// readNodeFile reads a file of the node. A missing file gives os.ErrNotExist.
func (s *Service) readNodeFile(ctx context.Context, node, file string) ([]byte, error) {
	out, err := s.Docker(ctx, "exec", node, "cat", file)
	if err != nil {
		if strings.Contains(string(out), "No such file") {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("read %s on %s: %w: %s", file, node, err, brief(out))
	}
	return out, nil
}

// tempFor names the file that a write goes through before the move. It never lies in the manifests directory.
func tempFor(file string) string {
	dir, base := path.Split(file)
	if path.Clean(dir) == nodeManifests {
		dir = "/etc/kubernetes/"
	}
	return dir + "." + base + ".new"
}

// writeNodeFile writes data to a file of the node through a temporary file and a move, with the mode. The data is public.
func (s *Service) writeNodeFile(ctx context.Context, node, file, mode string, data []byte) error {
	tmp := tempFor(file)
	script := "set -e; umask 077; mkdir -p " + path.Dir(file) + "; printf '%s' '" + base64.StdEncoding.EncodeToString(data) +
		"' | base64 -d > " + tmp + "; chmod " + mode + " " + tmp + "; mv " + tmp + " " + file
	if _, err := s.nodeSh(ctx, node, script); err != nil {
		return fmt.Errorf("write %s on %s: %w", file, node, err)
	}
	return nil
}

// writeNodeFileIfChanged does nothing when the file holds the data already, so no static pod restarts for no reason.
func (s *Service) writeNodeFileIfChanged(ctx context.Context, node, file, mode string, data []byte) error {
	old, err := s.readNodeFile(ctx, node, file)
	if err == nil && bytes.Equal(old, data) {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writeNodeFile(ctx, node, file, mode, data)
}

const (
	kubectlNode = "kubectl --kubeconfig=" + adminConf
	pluginID    = `id=$(crictl ps --name '^kms-plugin$' --state running -q | head -n1); [ -n "$id" ] || { echo 'no running kms-plugin container'; exit 4; }; `
)

// etcdID finds the running etcd container of the static pod, so the scan needs no API server.
const etcdID = `eid=$(crictl ps --name '^etcd$' --state running -q | head -n1); [ -n "$eid" ] || { echo 'no running etcd container'; exit 4; }; `

func etcdctl(args string) string {
	return `crictl exec "$eid" etcdctl --endpoints=https://127.0.0.1:2379` +
		" --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/healthcheck-client.crt" +
		" --key=/etc/kubernetes/pki/etcd/healthcheck-client.key " + args
}

// scanScript counts the values under an etcd key or prefix inside the node. The values pass through a pipe in the node and
// never reach the host service.
func scanScript(getArgs string) string {
	return "set -u; set -o pipefail; " + pluginID + etcdID + etcdctl("get "+getArgs+" -w json") + " | crictl exec -i \"$id\" " + pluginBinary + " scan"
}

type scanOut struct {
	ByKeyID map[string]int `json:"by_key_id"`
	Plain   int            `json:"plain"`
	Other   int            `json:"other"`
}

func lastLine(out []byte) []byte {
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	return lines[len(lines)-1]
}

func (s *Service) scan(ctx context.Context, node, getArgs string) (scanOut, error) {
	out, err := s.nodeShFor(ctx, node, scanScript(getArgs), nodeBulkTimeout)
	if err != nil {
		return scanOut{}, fmt.Errorf("scan etcd of %s: %w", node, err)
	}
	var r scanOut
	if err := json.Unmarshal(lastLine(out), &r); err != nil {
		return scanOut{}, fmt.Errorf("scan etcd of %s: the answer is not JSON", node)
	}
	if r.ByKeyID == nil {
		r.ByKeyID = map[string]int{}
	}
	return r, nil
}

// probe asks the plugin on its socket for the key_id.
func (s *Service) probe(ctx context.Context, node string) (string, error) {
	out, err := s.nodeSh(ctx, node, pluginID+"crictl exec \"$id\" "+pluginBinary+" probe --socket "+pluginSocket)
	if err != nil {
		return "", err
	}
	var r struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(lastLine(out), &r); err != nil || r.KeyID == "" {
		return "", errors.New("the plugin answer holds no key_id")
	}
	return r.KeyID, nil
}

func (s *Service) poll(ctx context.Context, what string, wait, gap time.Duration, try func() error) error {
	deadline := time.Now().Add(wait)
	var last error
	for {
		if last = try(); last == nil {
			return nil
		}
		if !time.Now().Add(gap).Before(deadline) {
			return fmt.Errorf("%s did not succeed within %s: %w", what, wait, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(gap):
		}
	}
}

// Encryption runs mode init or status on the cluster. init turns encryption at rest on and rewrites every Secret. status reads
// the plugin and counts the Secrets under each key_id, and it changes nothing.
func (s *Service) Encryption(ctx context.Context, cluster, mode string) (EncryptionStatus, error) {
	if _, err := s.lookup(cluster); err != nil {
		return EncryptionStatus{}, err
	}
	switch mode {
	case "init":
		return s.initEncryption(ctx, cluster)
	case "status":
		return s.encryptionStatus(ctx, cluster)
	}
	return EncryptionStatus{}, fmt.Errorf("unknown encryption mode %q", mode)
}

func (s *Service) encryptionStatus(ctx context.Context, cluster string) (EncryptionStatus, error) {
	node := nodeOf(cluster)
	st := EncryptionStatus{ByKeyID: map[string]int{}}
	id, err := s.probe(ctx, node)
	if err != nil {
		return st, nil
	}
	st.KeyID, st.Plugin = id, true
	r, err := s.scan(ctx, node, "/registry/secrets/ --prefix")
	if err != nil {
		return st, err
	}
	st.Plain, st.ByKeyID = r.Plain, r.ByKeyID
	return st, nil
}

// needsEncryption tells that the host service turns encryption on for the cluster when it creates it.
func (s *Service) needsEncryption(c string) bool {
	if s.KMS == nil {
		return false
	}
	cl, ok := s.topo.Cluster(c)
	return ok && slices.Contains(cl.Components, "admission")
}

// kekState asks kmsd for the active KEK of the cluster. It refuses when kmsd holds none.
func (s *Service) kekState(ctx context.Context, cluster string) (KMSState, error) {
	state, err := s.KMS.State(ctx, cluster)
	if err != nil {
		return KMSState{}, fmt.Errorf("ask kmsd about %s: %w. Run: mise run kms:serve -- start", cluster, err)
	}
	if !state.Active || state.KeyID == "" {
		return KMSState{}, fmt.Errorf("%w: %s. Run: mise run kms:create-kek -- --cluster %s", ErrNoKEK, cluster, cluster)
	}
	return state, nil
}

// initInputs reads every input of init: the KEK state and the TLS pin of kmsd, and the plugin image. A missing input gives an error
// that names it and the command that provides it.
func (s *Service) initInputs(ctx context.Context, cluster string) (KMSState, string, error) {
	if s.KMS == nil || s.PluginImage == nil {
		return KMSState{}, "", errors.New("this host service has no connection to kmsd")
	}
	state, err := s.kekState(ctx, cluster)
	if err != nil {
		return KMSState{}, "", err
	}
	if !pinHexRE.MatchString(state.TLSPin) {
		return KMSState{}, "", errors.New("kmsd reports no TLS pin. Run: mise run kms:create-kek -- --all")
	}
	image, err := s.PluginImage()
	if err != nil {
		return KMSState{}, "", err
	}
	return state, image, nil
}

// requireInputs refuses a create of a cluster when init could not run, so no cluster is made that stays unencrypted.
func (s *Service) requireInputs(ctx context.Context, cluster string) error {
	_, _, err := s.initInputs(ctx, cluster)
	return err
}

// encryptionComplete tells that the node has the encryption flag, a plugin that answers, and no plain Secret.
func (s *Service) encryptionComplete(ctx context.Context, cluster string) bool {
	node := nodeOf(cluster)
	cur, err := s.readNodeFile(ctx, node, apiManifestPath)
	if err != nil || !strings.Contains(string(cur), "--encryption-provider-config="+encryptionConfig) {
		return false
	}
	st, err := s.encryptionStatus(ctx, cluster)
	return err == nil && st.Plugin && st.Plain == 0
}

// markEncryptionStarted writes the trace of init on the node: the directory of the plugin config. A create writes it right after the
// cluster exists, so a failure before init runs leaves a cluster that a rerun finishes.
func (s *Service) markEncryptionStarted(ctx context.Context, cluster string) error {
	if _, err := s.nodeSh(ctx, nodeOf(cluster), "mkdir -p "+pluginDir); err != nil {
		return fmt.Errorf("write the trace of init on %s: %w", nodeOf(cluster), err)
	}
	return nil
}

func (s *Service) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// finishEncryption runs init again on a cluster that exists, when init began (the trace is the directory of the plugin config)
// and its encryption is not complete. A cluster where init never began stays as it is, and the log names it.
func (s *Service) finishEncryption(ctx context.Context, cluster string) error {
	out, err := s.nodeSh(ctx, nodeOf(cluster), "[ -d "+pluginDir+" ] && echo started || echo not_started")
	if err != nil {
		return fmt.Errorf("read the trace of init on %s: %w", cluster, err)
	}
	if strings.TrimSpace(string(out)) != "started" {
		s.logger().Warn("encryption_not_started", "cluster", cluster)
		return nil
	}
	if s.encryptionComplete(ctx, cluster) {
		return nil
	}
	if _, err := s.initEncryption(ctx, cluster); err != nil {
		return fmt.Errorf("finish encryption at rest in %s: %w. After the fix, run: mise run kms:encrypt -- init --cluster %s", cluster, err, cluster)
	}
	return nil
}

func (s *Service) initEncryption(ctx context.Context, cluster string) (EncryptionStatus, error) {
	node := nodeOf(cluster)
	if s.KMS == nil || s.PluginImage == nil {
		return EncryptionStatus{}, errors.New("this host service has no connection to kmsd")
	}
	state, image, err := s.initInputs(ctx, cluster)
	if err != nil {
		return EncryptionStatus{}, err
	}
	if err := s.markEncryptionStarted(ctx, cluster); err != nil {
		return EncryptionStatus{}, err
	}
	ca, err := s.readNodeFile(ctx, node, nodeCAPath)
	if err != nil {
		return EncryptionStatus{}, fmt.Errorf("read the cluster CA of %s: %w", cluster, err)
	}
	if err := s.KMS.Bind(ctx, cluster, string(ca)); err != nil {
		return EncryptionStatus{}, fmt.Errorf("bind %s in kmsd: %w", cluster, err)
	}
	pins := []string{state.TLSPin}
	if cur, err := s.readNodeFile(ctx, node, pluginConfigPath); err == nil {
		var old pluginJSON
		if json.Unmarshal(cur, &old) == nil && old.Cluster == cluster && len(old.Pins) <= 2 && slices.Contains(old.Pins, state.TLSPin) {
			pins = old.Pins
		}
	}
	pj, _ := json.Marshal(pluginJSON{Cluster: cluster, Kmsd: s.kmsdAddr(), Pins: pins})
	if err := s.writeNodeFile(ctx, node, pluginConfigPath, "0644", append(pj, '\n')); err != nil {
		return EncryptionStatus{}, err
	}
	if err := s.writeNodeFileIfChanged(ctx, node, pluginManifest, "0600", PluginManifest(image)); err != nil {
		return EncryptionStatus{}, err
	}
	wait, gap := s.encWait()
	var pluginKey string
	if err := s.poll(ctx, "the KMS plugin of "+cluster, wait, gap, func() error {
		id, err := s.probe(ctx, node)
		pluginKey = id
		return err
	}); err != nil {
		return EncryptionStatus{}, err
	}
	if pluginKey != state.KeyID {
		return EncryptionStatus{}, fmt.Errorf("the plugin of %s reports key_id %s and kmsd holds %s", cluster, pluginKey, state.KeyID)
	}
	if err := s.writeNodeFileIfChanged(ctx, node, encryptionConfig, "0600", EncryptionConfig()); err != nil {
		return EncryptionStatus{}, err
	}
	cur, err := s.readNodeFile(ctx, node, apiManifestPath)
	if err != nil {
		return EncryptionStatus{}, err
	}
	edited, err := WithEncryption(cur)
	if err != nil {
		return EncryptionStatus{}, err
	}
	if !bytes.Equal(edited, cur) {
		if err := s.writeNodeFile(ctx, node, apiManifestPath, "0600", edited); err != nil {
			return EncryptionStatus{}, err
		}
	}
	if err := s.poll(ctx, "/healthz/kms-providers of "+cluster, wait, gap, func() error {
		out, err := s.nodeSh(ctx, node, kubectlNode+" get --raw /healthz/kms-providers")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(out)) != "ok" {
			return errors.New("the health check does not report ok")
		}
		return nil
	}); err != nil {
		return EncryptionStatus{}, err
	}
	if err := s.Rewrite(ctx, cluster); err != nil {
		return EncryptionStatus{}, err
	}
	r, err := s.scan(ctx, node, "/registry/secrets/ --prefix")
	if err != nil {
		return EncryptionStatus{}, err
	}
	st := EncryptionStatus{KeyID: pluginKey, Plain: r.Plain, ByKeyID: r.ByKeyID, Plugin: true}
	if r.Plain != 0 {
		return st, fmt.Errorf("%d Secrets of %s are still plain in etcd after the rewrite", r.Plain, cluster)
	}
	return st, nil
}

// rewriteScript rewrites each Secret with itself (K7). Each Secret passes through a shell variable and a pipe in the node.
// A refusal prints one line, REFUSED <namespace> <name>: <first line of the error>, and stops the script.
const rewriteScript = `set -u; set -o pipefail; K="` + kubectlNode + `"; n=0
fetch() {
  json=$($K get secret -n "$ns" "$name" -o json 2>/dev/null) && return 0
  err=$($K get secret -n "$ns" "$name" -o name 2>&1 >/dev/null | grep -v '^Warning: ')
  case "$err" in
    "Error from server (NotFound)"*) return 1 ;;
  esac
  return 2
}
$K get secrets -A --no-headers -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name | {
  while read -r ns name; do
    [ -n "$name" ] || continue
    fetch; rc=$?
    [ "$rc" -ne 1 ] || continue
    [ "$rc" -eq 0 ] || { echo "REFUSED $ns $name: get failed: $(echo "$err" | head -n1 | cut -c1-300)"; exit 3; }
    try=0
    while :; do
      err=$(printf '%s' "$json" | $K replace -f - 2>&1 >/dev/null) && break
      err=$(printf '%s\n' "$err" | grep -v '^Warning: ')
      case "$err" in
        "Error from server (Conflict)"*)
          try=$((try+1))
          [ "$try" -lt 3 ] || { echo "REFUSED $ns $name: $(echo "$err" | head -n1 | cut -c1-300)"; exit 3; }
          fetch; rc=$?
          [ "$rc" -ne 1 ] || break
          [ "$rc" -eq 0 ] || { echo "REFUSED $ns $name: get failed: $(echo "$err" | head -n1 | cut -c1-300)"; exit 3; } ;;
        "Error from server (NotFound)"*) break ;;
        *) echo "REFUSED $ns $name: $(echo "$err" | head -n1 | cut -c1-300)"; exit 3 ;;
      esac
    done
    n=$((n+1))
  done
  echo "REWRITTEN $n"
}`

// Rewrite rewrites every Secret of the cluster inside its node, so each one moves to the active KEK (K7). A Secret that an
// admission policy refuses stops the run, and the error names the Secret and the policy.
func (s *Service) Rewrite(ctx context.Context, cluster string) error {
	node := nodeOf(cluster)
	out, err := s.nodeShForRaw(ctx, node, rewriteScript, nodeBulkTimeout)
	text := string(out)
	for _, line := range strings.Split(text, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "REFUSED ")
		if !ok {
			continue
		}
		id, msg, _ := strings.Cut(rest, ": ")
		if len(msg) > 300 {
			msg = msg[:300]
		}
		policy := "unknown"
		if m := policyRE.FindStringSubmatch(msg); m != nil {
			policy = m[1]
		}
		return fmt.Errorf("the rewrite of Secret %s in %s was refused by the policy %s: %s", strings.Replace(id, " ", "/", 1), cluster, policy, msg)
	}
	if err != nil {
		return fmt.Errorf("rewrite the Secrets of %s: %w: %s", cluster, err, brief(out))
	}
	if !strings.Contains(text, "REWRITTEN ") {
		return fmt.Errorf("rewrite the Secrets of %s: the node did not report the rewrite", cluster)
	}
	return nil
}

// nodeShForRaw runs a script and returns the output with the raw error, so a caller can read a REFUSED line.
func (s *Service) nodeShForRaw(ctx context.Context, node, script string, limit time.Duration) ([]byte, error) {
	if s.NodeTimeout > 0 {
		limit = s.NodeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return s.Docker(ctx, "exec", node, "timeout", "-k", "5", nodeLimit(limit), "sh", "-c", script)
}

// CountKeyID returns the number of Secrets that etcd holds under the key_id.
func (s *Service) CountKeyID(ctx context.Context, cluster, keyID string) (int, error) {
	if !kms.ValidKeyID(keyID) {
		return 0, fmt.Errorf("%q is not a key_id", keyID)
	}
	if _, err := s.lookup(cluster); err != nil {
		return 0, err
	}
	r, err := s.scan(ctx, nodeOf(cluster), "/registry/secrets/ --prefix")
	if err != nil {
		return 0, err
	}
	if r.ByKeyID["unknown"] > 0 || r.Other > 0 {
		return 0, fmt.Errorf("etcd of %s holds %d values that the scan cannot place under a key_id, so no count is safe", cluster, r.ByKeyID["unknown"]+r.Other)
	}
	return r.ByKeyID[keyID], nil
}

// canaryScript writes the canary Secret. Its value is a time stamp, so it holds nothing secret.
const canaryScript = `set -e; set -o pipefail; ` + kubectlNode + ` -n ` + canaryNamespace + ` create secret generic ` + canaryName +
	` --from-literal=t="$(date +%s)" --dry-run=client -o yaml | ` + kubectlNode + ` apply -f - >/dev/null`

// Canary writes a canary Secret again and again until etcd holds it under keyID. It owns the wait of K5, because the API server
// keeps the last valid key for about three minutes after a KEK change: the limit is 3 minutes of coast, 1 minute of Status
// polling and 8 minutes of margin.
func (s *Service) Canary(ctx context.Context, cluster, keyID string) error {
	if !kms.ValidKeyID(keyID) {
		return fmt.Errorf("%q is not a key_id", keyID)
	}
	if _, err := s.lookup(cluster); err != nil {
		return err
	}
	node := nodeOf(cluster)
	wait, gap := s.CanaryWait, s.CanaryGap
	if wait <= 0 {
		wait = defaultCanaryMax
	}
	if gap <= 0 {
		gap = defaultCanaryGap
	}
	err := s.poll(ctx, "a canary Secret under "+keyID, wait, gap, func() error {
		if _, err := s.nodeSh(ctx, node, canaryScript); err != nil {
			return err
		}
		r, err := s.scan(ctx, node, "/registry/secrets/"+canaryNamespace+"/"+canaryName)
		if err != nil {
			return err
		}
		if r.ByKeyID[keyID] != 1 {
			return fmt.Errorf("etcd holds the canary under %v", keysOf(r.ByKeyID))
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, _ = s.nodeSh(ctx, node, kubectlNode+" -n "+canaryNamespace+" delete secret "+canaryName+" --ignore-not-found >/dev/null")
	return nil
}

func keysOf(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// WritePins makes plugin.json of every cluster node that has encryption hold exactly these pins. A cluster with no node or no
// plugin.json is skipped. The run goes on after a failure and returns every failure.
func (s *Service) WritePins(ctx context.Context, pins []string) error {
	if len(pins) == 0 || len(pins) > 2 {
		return errors.New("give one or two pins")
	}
	for _, p := range pins {
		if !pinHexRE.MatchString(p) {
			return errors.New("a pin is not a SHA-256 in lowercase hex")
		}
	}
	var errs []error
	for _, c := range s.topo.Clusters {
		node := nodeOf(c.Name)
		out, err := s.Docker(ctx, "container", "inspect", "-f", "{{.State.Running}}", node)
		if err != nil {
			if strings.Contains(string(out), "No such") {
				continue
			}
			errs = append(errs, fmt.Errorf("inspect %s: %w: %s", node, err, brief(out)))
			continue
		}
		if strings.TrimSpace(string(out)) != "true" {
			errs = append(errs, fmt.Errorf("the node %s exists and does not run, so its plugin keeps the old pins. Start it, then run: mise run kms:rotate-tls -- --all", node))
			continue
		}
		cur, err := s.readNodeFile(ctx, node, pluginConfigPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var pj pluginJSON
		if err := json.Unmarshal(cur, &pj); err != nil || pj.Cluster != c.Name {
			errs = append(errs, fmt.Errorf("plugin.json of %s is not valid", c.Name))
			continue
		}
		pj.Pins = slices.Clone(pins)
		b, _ := json.Marshal(pj)
		if err := s.writeNodeFile(ctx, node, pluginConfigPath, "0644", append(b, '\n')); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
