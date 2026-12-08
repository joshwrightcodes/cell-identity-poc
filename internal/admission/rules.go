// Package admission holds the model of the admission policies of a cell: the rules file, the
// accounts that the identity policies guard, and the render of the policy objects.
package admission

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

//go:embed rules.json
var rulesJSON []byte

// RulesVersion is the version of the rules file that this package reads.
const RulesVersion = 1

// Role names of a cluster, as scripts/lib.sh bundle_role prints them.
const (
	RoleCell = "cell"
	RoleCP   = "cp"
	RoleOpen = "open"
)

// Rules is the rules file. Every list is sorted and holds no duplicate.
type Rules struct {
	Version     int             `json:"version"`
	Harness     Harness         `json:"harness"`
	Controllers Controllers     `json:"controllers"`
	Roles       map[string]Role `json:"roles"`
}

// Harness is the API user of the harness, the user of the kind admin kubeconfig.
type Harness struct {
	User  string `json:"user"`
	Group string `json:"group"`
}

// Controllers names the API users that write pods and pod templates for a workload.
type Controllers struct {
	MirrorGroup string               `json:"mirrorGroup"`
	Pods        []string             `json:"pods"`
	Templates   []TemplateController `json:"templates"`
}

// TemplateController is the user of the controller that creates objects of one kind, the kind that
// admission sees: ReplicaSet for a Deployment and Job for a CronJob.
type TemplateController struct {
	Kind string `json:"kind"`
	User string `json:"user"`
}

// Role holds the rules of one cluster role.
type Role struct {
	Privileged            []Privileged     `json:"privileged"`
	ConnectPrefixes       []ConnectPrefix  `json:"connectPrefixes"`
	ConnectHarnessOnly    []ConnectPrefix  `json:"connectHarnessOnly"`
	HarnessOnlyNamespaces []string         `json:"harnessOnlyNamespaces"`
	TemplateWriters       []TemplateWriter `json:"templateWriters,omitempty"`
	Exposure              Exposure         `json:"exposure"`
	Writers               Writers          `json:"writers"`
}

// Privileged is an account with a strong grant, and the workloads that may run as it.
type Privileged struct {
	Namespace string     `json:"namespace"`
	Account   string     `json:"account"`
	Workloads []Workload `json:"workloads"`
}

// Workload names a workload object.
type Workload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// ConnectPrefix is the name prefix of the pods of one workload.
type ConnectPrefix struct {
	Namespace string `json:"namespace"`
	Prefix    string `json:"prefix"`
}

// TemplateWriter is a user that may write the pod template of one workload.
type TemplateWriter struct {
	User      string `json:"user"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// Exposure lists what may use a node port, a host network, a host port or a host path.
type Exposure struct {
	Services    []ExposedService  `json:"services"`
	Workloads   []ExposedWorkload `json:"workloads"`
	PodCreators []PodCreator      `json:"podCreators"`
}

// ExposedService is a Service that may be a NodePort.
type ExposedService struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	NodePorts []int  `json:"nodePorts"`
}

// ExposedWorkload is a workload that may use host fields.
type ExposedWorkload struct {
	Namespace      string   `json:"namespace"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	ServiceAccount string   `json:"serviceAccount"`
	HostNetwork    bool     `json:"hostNetwork"`
	HostPaths      []string `json:"hostPaths"`
	HostPorts      []int    `json:"hostPorts,omitempty"`
	// PrivilegedContainers names the containers that may run privileged.
	PrivilegedContainers []string `json:"privilegedContainers,omitempty"`
	// CapabilityContainers lists the capabilities that a container may add beyond the baseline set.
	CapabilityContainers []CapabilityContainer `json:"capabilityContainers,omitempty"`
}

// CapabilityContainer names a container and the extra capabilities it may add, written in upper case
// without the CAP_ prefix. ALL is never allowed.
type CapabilityContainer struct {
	Container string   `json:"container"`
	Add       []string `json:"add"`
}

// PodCreator is a user that creates pods with host paths below a prefix.
type PodCreator struct {
	Namespace      string `json:"namespace"`
	User           string `json:"user"`
	HostPathPrefix string `json:"hostPathPrefix"`
}

// Writers lists who may write ConfigMaps and Secrets. The harness and the system writers named
// by the policy are always allowed and not listed.
type Writers struct {
	Namespaces map[string][]string `json:"namespaces"`
	Objects    []WriterObject      `json:"objects"`
}

// WriterObject is one ConfigMap or Secret and its writers.
type WriterObject struct {
	Namespace string   `json:"namespace"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Users     []string `json:"users"`
}

// Load reads the embedded rules file.
func Load() (Rules, error) { return parse(rulesJSON) }

func parse(raw []byte) (Rules, error) {
	var r Rules
	if err := refuseRepeatedKeys(raw); err != nil {
		return Rules{}, fmt.Errorf("rules file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Rules{}, fmt.Errorf("rules file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Rules{}, errors.New("rules file: data after the first JSON value")
	}
	if err := r.validate(); err != nil {
		return Rules{}, fmt.Errorf("rules file: %w", err)
	}
	return r, nil
}

// refuseRepeatedKeys walks the JSON tokens and fails on a key that an object repeats. The typed
// decode would keep the last value and drop the first.
func refuseRepeatedKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("key %q is repeated in %s", k, path)
				}
				seen[k] = true
				if err := walk(path + "." + k); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; dec.More(); i++ {
				if err := walk(fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return walk("$")
}

func (r Rules) validate() error {
	if r.Version != RulesVersion {
		return fmt.Errorf("version %d, want %d", r.Version, RulesVersion)
	}
	if r.Harness.User == "" || r.Harness.Group == "" {
		return errors.New("harness needs a user and a group")
	}
	if r.Controllers.MirrorGroup == "" {
		return errors.New("controllers.mirrorGroup is empty")
	}
	if err := strictlySorted("controllers.pods", r.Controllers.Pods, identity); err != nil {
		return err
	}
	if err := strictlySorted("controllers.templates", r.Controllers.Templates, func(t TemplateController) string { return t.Kind }); err != nil {
		return err
	}
	for _, name := range []string{RoleCell, RoleCP, RoleOpen} {
		role, ok := r.Roles[name]
		if !ok {
			return fmt.Errorf("role %q is missing", name)
		}
		if err := role.validate("roles." + name); err != nil {
			return err
		}
	}
	for name := range r.Roles {
		if name != RoleCell && name != RoleCP && name != RoleOpen {
			return fmt.Errorf("unknown role %q", name)
		}
	}
	return nil
}

func (x Role) validate(p string) error {
	checks := []error{
		strictlySorted(p+".privileged", x.Privileged, func(v Privileged) string { return v.Namespace + "/" + v.Account }),
		strictlySorted(p+".connectPrefixes", x.ConnectPrefixes, func(v ConnectPrefix) string { return v.Namespace + "/" + v.Prefix }),
		strictlySorted(p+".connectHarnessOnly", x.ConnectHarnessOnly, func(v ConnectPrefix) string { return v.Namespace + "/" + v.Prefix }),
		strictlySorted(p+".harnessOnlyNamespaces", x.HarnessOnlyNamespaces, identity),
		strictlySorted(p+".templateWriters", x.TemplateWriters, func(v TemplateWriter) string {
			return strings.Join([]string{v.Namespace, v.Kind, v.Name, v.User}, "/")
		}),
		strictlySorted(p+".exposure.services", x.Exposure.Services, func(v ExposedService) string { return v.Namespace + "/" + v.Name }),
		strictlySorted(p+".exposure.workloads", x.Exposure.Workloads, func(v ExposedWorkload) string {
			return strings.Join([]string{v.Namespace, v.Kind, v.Name}, "/")
		}),
		strictlySorted(p+".exposure.podCreators", x.Exposure.PodCreators, func(v PodCreator) string { return v.Namespace + "/" + v.User }),
		strictlySorted(p+".writers.objects", x.Writers.Objects, func(v WriterObject) string {
			return strings.Join([]string{v.Namespace, v.Kind, v.Name}, "/")
		}),
	}
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	for i, v := range x.Privileged {
		if err := strictlySorted(fmt.Sprintf("%s.privileged[%d].workloads", p, i), v.Workloads, func(w Workload) string { return w.Kind + "/" + w.Name }); err != nil {
			return err
		}
	}
	for i, v := range x.Exposure.Services {
		if err := strictlySorted(fmt.Sprintf("%s.exposure.services[%d].nodePorts", p, i), v.NodePorts, func(n int) string { return fmt.Sprintf("%08d", n) }); err != nil {
			return err
		}
	}
	for i, v := range x.Exposure.Workloads {
		if err := strictlySorted(fmt.Sprintf("%s.exposure.workloads[%d].hostPaths", p, i), v.HostPaths, identity); err != nil {
			return err
		}
		if err := strictlySorted(fmt.Sprintf("%s.exposure.workloads[%d].hostPorts", p, i), v.HostPorts, func(n int) string { return fmt.Sprintf("%08d", n) }); err != nil {
			return err
		}
	}
	for i, v := range x.Exposure.Workloads {
		if err := strictlySorted(fmt.Sprintf("%s.exposure.workloads[%d].privilegedContainers", p, i), v.PrivilegedContainers, identity); err != nil {
			return err
		}
	}
	for i, v := range x.Exposure.Workloads {
		what := fmt.Sprintf("%s.exposure.workloads[%d].capabilityContainers", p, i)
		if err := strictlySorted(what, v.CapabilityContainers, func(c CapabilityContainer) string { return c.Container }); err != nil {
			return err
		}
		for _, c := range v.CapabilityContainers {
			if err := strictlySorted(what+"."+c.Container, c.Add, identity); err != nil {
				return err
			}
			for _, a := range c.Add {
				if !capabilityName.MatchString(a) || a == "ALL" || strings.HasPrefix(a, "CAP_") {
					return fmt.Errorf("%s.%s: %q is not an allowed capability name", what, c.Container, a)
				}
			}
		}
	}
	for i, v := range x.Writers.Objects {
		if err := strictlySorted(fmt.Sprintf("%s.writers.objects[%d].users", p, i), v.Users, identity); err != nil {
			return err
		}
	}
	for _, ns := range x.HarnessOnlyNamespaces {
		if _, ok := x.Writers.Namespaces[ns]; !ok {
			return fmt.Errorf("%s.harnessOnlyNamespaces: %q has no entry in writers.namespaces", p, ns)
		}
	}
	for ns, users := range x.Writers.Namespaces {
		if err := strictlySorted(fmt.Sprintf("%s.writers.namespaces[%s]", p, ns), users, identity); err != nil {
			return err
		}
	}
	return nil
}

var capabilityName = regexp.MustCompile(`^[A-Z][A-Z_]*$`)

func identity(s string) string { return s }

// strictlySorted fails when the keys of items are not in increasing order, which also refuses a duplicate.
func strictlySorted[T any](what string, items []T, key func(T) string) error {
	keys := make([]string, len(items))
	for i, it := range items {
		keys[i] = key(it)
	}
	for i := 1; i < len(keys); i++ {
		switch {
		case keys[i] == keys[i-1]:
			return fmt.Errorf("%s: %q is listed twice", what, keys[i])
		case keys[i] < keys[i-1]:
			return fmt.Errorf("%s: %q is not in order", what, keys[i])
		}
	}
	return nil
}
