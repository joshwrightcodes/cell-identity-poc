package keyset

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const (
	// BundleKey is the key of a trust bundle ConfigMap that holds the PEM of the roots.
	BundleKey = "bundle.crt"
	// RestartAnnotation is the pod template annotation that restarts the owner of a bundle. It holds
	// the SHA-256 of the PEM of the new bundle.
	RestartAnnotation = "cell.poc.internal/trust-bundle-sha256"
	// FieldManager is the field manager of every write of the bundle writer.
	FieldManager = "celld"
)

// BundleTarget is one trust bundle ConfigMap and the Deployment that reads it at its start.
type BundleTarget struct {
	ConfigMap  types.NamespacedName
	Deployment string
}

// BundleWriter writes the held env-roots set into the trust bundle ConfigMaps of the cell and
// restarts the owner of each bundle that changed. It touches no object outside Targets.
type BundleWriter struct {
	Client  kubernetes.Interface
	Targets []BundleTarget
	// Log receives the lines trust_bundle_written, trust_bundle_restart and
	// trust_bundle_target_missing. Nil logs nothing.
	Log *slog.Logger

	mu sync.Mutex
	// restart holds the targets whose bundle changed and whose owner patch did not succeed yet.
	restart map[int]string
}

// PEM returns the PEM of roots, in the order of the set.
func PEM(roots []*x509.Certificate) []byte {
	var out []byte
	for _, r := range roots {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Raw})...)
	}
	return out
}

func (w *BundleWriter) log() *slog.Logger {
	if w.Log == nil {
		return slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return w.Log
}

// Write updates each target ConfigMap whose bundle.crt differs from the PEM of roots. The update names
// the resource version that the read returned. Then, in the order of Targets, it patches the restart
// annotation on the pod template of each changed owner. A target that does not exist is logged, and
// the other targets go on. It returns the number of ConfigMaps that it changed. An owner whose patch
// fails stays due, and the next call patches it again.
func (w *BundleWriter) Write(ctx context.Context, roots []*x509.Certificate) (changed int, err error) {
	if len(roots) == 0 {
		return 0, errors.New("trust bundle: no roots")
	}
	pemBytes := PEM(roots)
	sum := sha256.Sum256(pemBytes)
	digest := hex.EncodeToString(sum[:])

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.restart == nil {
		w.restart = map[int]string{}
	}
	var errs []error
	for i, t := range w.Targets {
		cms := w.Client.CoreV1().ConfigMaps(t.ConfigMap.Namespace)
		cm, gerr := cms.Get(ctx, t.ConfigMap.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(gerr) {
			w.log().LogAttrs(ctx, slog.LevelWarn, "trust_bundle_target_missing",
				slog.String("kind", "configmap"), slog.String("namespace", t.ConfigMap.Namespace), slog.String("name", t.ConfigMap.Name))
			delete(w.restart, i)
			continue
		}
		if gerr != nil {
			errs = append(errs, fmt.Errorf("get configmap %s: %w", t.ConfigMap, gerr))
			continue
		}
		if cm.Data[BundleKey] == string(pemBytes) {
			continue
		}
		next := cm.DeepCopy()
		if next.Data == nil {
			next.Data = map[string]string{}
		}
		next.Data[BundleKey] = string(pemBytes)
		if _, uerr := cms.Update(ctx, next, metav1.UpdateOptions{FieldManager: FieldManager}); uerr != nil {
			if apierrors.IsNotFound(uerr) {
				w.log().LogAttrs(ctx, slog.LevelWarn, "trust_bundle_target_missing",
					slog.String("kind", "configmap"), slog.String("namespace", t.ConfigMap.Namespace), slog.String("name", t.ConfigMap.Name))
				continue
			}
			errs = append(errs, fmt.Errorf("update configmap %s: %w", t.ConfigMap, uerr))
			continue
		}
		changed++
		w.restart[i] = digest
		w.log().LogAttrs(ctx, slog.LevelInfo, "trust_bundle_written",
			slog.String("namespace", t.ConfigMap.Namespace), slog.String("name", t.ConfigMap.Name), slog.String("sha256", digest))
	}
	for i, t := range w.Targets {
		d, due := w.restart[i]
		if !due {
			continue
		}
		patch, merr := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{
			"metadata": map[string]any{"annotations": map[string]string{RestartAnnotation: d}}}}})
		if merr != nil {
			errs = append(errs, merr)
			continue
		}
		_, perr := w.Client.AppsV1().Deployments(t.ConfigMap.Namespace).Patch(ctx, t.Deployment, types.StrategicMergePatchType, patch,
			metav1.PatchOptions{FieldManager: FieldManager})
		switch {
		case apierrors.IsNotFound(perr):
			w.log().LogAttrs(ctx, slog.LevelWarn, "trust_bundle_target_missing",
				slog.String("kind", "deployment"), slog.String("namespace", t.ConfigMap.Namespace), slog.String("name", t.Deployment))
			delete(w.restart, i)
		case perr != nil:
			errs = append(errs, fmt.Errorf("patch deployment %s/%s: %w", t.ConfigMap.Namespace, t.Deployment, perr))
		default:
			delete(w.restart, i)
			w.log().LogAttrs(ctx, slog.LevelInfo, "trust_bundle_restart",
				slog.String("namespace", t.ConfigMap.Namespace), slog.String("deployment", t.Deployment), slog.String("sha256", d))
		}
	}
	return changed, errors.Join(errs...)
}

// ParseTargets decodes the value of --trust-bundle-targets: <namespace>/<configmap>=<deployment>
// entries separated by commas. The Deployment lives in the namespace of its ConfigMap.
func ParseTargets(value string) ([]BundleTarget, error) {
	var out []BundleTarget
	seen := map[types.NamespacedName]bool{}
	for _, part := range strings.Split(value, ",") {
		cmPart, dep, ok := strings.Cut(part, "=")
		ns, name, ok2 := strings.Cut(cmPart, "/")
		if !ok || !ok2 || ns == "" || name == "" || dep == "" || strings.Contains(name, "/") || strings.Contains(dep, "/") || strings.Contains(dep, "=") {
			return nil, fmt.Errorf("target %q is not <namespace>/<configmap>=<deployment>", part)
		}
		nn := types.NamespacedName{Namespace: ns, Name: name}
		if seen[nn] {
			return nil, fmt.Errorf("target %s twice", nn)
		}
		seen[nn] = true
		out = append(out, BundleTarget{ConfigMap: nn, Deployment: dep})
	}
	if len(out) == 0 {
		return nil, errors.New("no target")
	}
	return out, nil
}
