package bundle

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

//go:embed allow.json
var allowJSON []byte

// ObjectRef names one cluster object by kind and name.
type ObjectRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// ServiceRef names one Service.
type ServiceRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// RoleRef is the pinned role reference of a ClusterRoleBinding. The API group is always
// rbac.authorization.k8s.io.
type RoleRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// BindingSubject is one pinned subject of a ClusterRoleBinding.
type BindingSubject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// ClusterObject is one cluster object that a platform component may carry. A ClusterRoleBinding
// pins its RoleRef and Subjects exactly, and a webhook configuration may target only its Services.
type ClusterObject struct {
	Kind     string           `json:"kind"`
	Name     string           `json:"name"`
	RoleRef  *RoleRef         `json:"roleRef,omitempty"`
	Subjects []BindingSubject `json:"subjects,omitempty"`
	Services []ServiceRef     `json:"services,omitempty"`
	// ContentSHA256 pins the rules of a ClusterRole or the webhooks of a webhook configuration, as
	// ContentDigest computes it.
	ContentSHA256 string `json:"contentSHA256,omitempty"`
}

// RoleBindingRef allows one RoleBinding to name a ClusterRole.
type RoleBindingRef struct {
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	ClusterRole string `json:"clusterRole"`
}

// VerbException allows one rule of one ClusterRole that holds a refused verb. The rule must match
// the entry exactly: one API group, one resource and the same verbs.
type VerbException struct {
	Name     string   `json:"name"`
	APIGroup string   `json:"apiGroup"`
	Resource string   `json:"resource"`
	Verbs    []string `json:"verbs"`
	Reason   string   `json:"reason"`
}

// Class is what a component of that class may contain and where it may sync. A namespaced kind of
// "*" stands for every namespaced kind, and a kind with a group is written group/Kind.
// OwnServiceAccountsOnly lets a pod of the class run only as default or as a ServiceAccount that the
// same component declares in the namespace of the pod. NoReservedObjects refuses the objects that
// cluster controllers create in every namespace, which no Application tracks. NamespaceKinds limits a
// namespace of ObjectNamespaces to the kinds that it lists for that namespace, as group/Kind.
// ClusterObjects lists, by kind and name, the only ClusterRoles, ClusterRoleBindings, webhook
// configurations and admission policies of the class. ClusterRoleVerbsRefused names the verbs that no
// rule of a ClusterRole may hold, except for an exact entry of ClusterRoleVerbExceptions.
type Class struct {
	Project                   string              `json:"project"`
	ObjectNamespaces          []string            `json:"objectNamespaces"`
	DestinationNamespaces     []string            `json:"destinationNamespaces"`
	ClusterKinds              []string            `json:"clusterKinds"`
	NamespacedKinds           []string            `json:"namespacedKinds"`
	NamespaceKinds            map[string][]string `json:"namespaceKinds,omitempty"`
	ServiceClusterIPOnly      bool                `json:"serviceClusterIPOnly,omitempty"`
	NoSidecarOptOut           bool                `json:"noSidecarOptOut,omitempty"`
	OwnServiceAccountsOnly    bool                `json:"ownServiceAccountsOnly,omitempty"`
	NoReservedObjects         bool                `json:"noReservedObjects,omitempty"`
	ClusterObjects            []ClusterObject     `json:"clusterObjects,omitempty"`
	RoleBindingClusterRoles   []RoleBindingRef    `json:"roleBindingClusterRoles,omitempty"`
	ClusterRoleVerbsRefused   []string            `json:"clusterRoleVerbsRefused,omitempty"`
	ClusterRoleVerbExceptions []VerbException     `json:"clusterRoleVerbExceptions,omitempty"`
}

// PolicyRef names one namespaced object.
type PolicyRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Role maps the components of a cluster role to classes and names the harness objects that no
// bundle may touch.
type Role struct {
	Components            map[string]string `json:"components"`
	HarnessNamespaces     []string          `json:"harnessNamespaces"`
	HarnessClusterObjects []ObjectRef       `json:"harnessClusterObjects"`
	MeshGuarded           []string          `json:"meshGuarded"`
	AppComponents         []string          `json:"appComponents"`
	AppProjects           []string          `json:"appProjects"`
	PlanePolicies         []PolicyRef       `json:"planePolicies"`
}

// Policy is the allow-list data. The Rego policy reads it as data.allow. The role open is the
// cluster management. It lists no component, so it has no signed root: management keeps the harness
// publish, and CheckSet and ComposeRoot refuse every component for that role.
type Policy struct {
	Version int              `json:"version"`
	Classes map[string]Class `json:"classes"`
	Roles   map[string]Role  `json:"roles"`
	// LockedAppProjects gives, by name, the exact spec of an AppProject that the argocd component
	// carries as is, such as default. Any other spec for that name is refused.
	LockedAppProjects map[string]map[string]any `json:"lockedAppProjects"`
}

var (
	defaultOnce   sync.Once
	defaultPolicy Policy
	defaultErr    error
)

// DefaultPolicy returns the embedded allow.json. It panics if the embedded data is invalid, which
// a test catches.
func DefaultPolicy() Policy {
	defaultOnce.Do(func() { defaultPolicy, defaultErr = ParsePolicy(allowJSON) })
	if defaultErr != nil {
		panic("bundle: embedded allow.json: " + defaultErr.Error())
	}
	return defaultPolicy
}

// ParsePolicy decodes allow.json data strictly and checks that every component names a class.
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := record.DecodeStrict(data, &p); err != nil {
		return Policy{}, err
	}
	if p.Version != 1 {
		return Policy{}, fmt.Errorf("%w allow: version %d is not 1", record.ErrDecode, p.Version)
	}
	for role, r := range p.Roles {
		for comp, class := range r.Components {
			if _, ok := p.Classes[class]; !ok {
				return Policy{}, fmt.Errorf("%w allow: component %q of role %q names the unknown class %q", record.ErrDecode, comp, role, class)
			}
		}
		for _, h := range r.HarnessClusterObjects {
			if err := checkRef(h.Kind, h.Name); err != nil {
				return Policy{}, fmt.Errorf("%w allow: role %q harnessClusterObjects: %w", record.ErrDecode, role, err)
			}
			for comp, class := range r.Components {
				for _, o := range p.Classes[class].ClusterObjects {
					if o.Kind == h.Kind && o.Name == h.Name {
						return Policy{}, fmt.Errorf("%w allow: %s %q of component %q is also a harness cluster object of role %q", record.ErrDecode, h.Kind, h.Name, comp, role)
					}
				}
			}
		}
	}
	for name, c := range p.Classes {
		if err := checkClusterObjects(c); err != nil {
			return Policy{}, fmt.Errorf("%w allow: class %q: %w", record.ErrDecode, name, err)
		}
	}
	return p, nil
}

// checkRef refuses a kind that has no known API group and a name that Argo CD would read as a glob.
func checkRef(kind, name string) error {
	if _, ok := clusterGroups[kind]; !ok {
		return fmt.Errorf("kind %q is not a cluster object kind", kind)
	}
	if name == "" || strings.ContainsAny(name, `*?[\`) {
		return fmt.Errorf("%s name %q is empty or holds a glob character", kind, name)
	}
	return nil
}

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkClusterObjects(c Class) error {
	seen := map[ObjectRef]bool{}
	for _, o := range c.ClusterObjects {
		if err := checkRef(o.Kind, o.Name); err != nil {
			return err
		}
		ref := ObjectRef{Kind: o.Kind, Name: o.Name}
		if seen[ref] {
			return fmt.Errorf("%s %q is listed twice", o.Kind, o.Name)
		}
		seen[ref] = true
		binding := o.Kind == "ClusterRoleBinding"
		webhook := strings.HasSuffix(o.Kind, "WebhookConfiguration")
		if binding != (o.RoleRef != nil) || (!binding && len(o.Subjects) > 0) || (binding && len(o.Subjects) == 0) {
			return fmt.Errorf("%s %q: only a ClusterRoleBinding has, and always has, roleRef and subjects", o.Kind, o.Name)
		}
		if (o.Kind == "ClusterRole" || webhook) != (o.ContentSHA256 != "") {
			return fmt.Errorf("%s %q: only a ClusterRole or a webhook configuration has, and always has, contentSHA256", o.Kind, o.Name)
		}
		if o.ContentSHA256 != "" && !sha256RE.MatchString(o.ContentSHA256) {
			return fmt.Errorf("%s %q: contentSHA256 is not a lower case hex SHA-256", o.Kind, o.Name)
		}
		if !webhook && len(o.Services) > 0 {
			return fmt.Errorf("%s %q: only a webhook configuration has services", o.Kind, o.Name)
		}
	}
	var prev string
	for i, r := range c.RoleBindingClusterRoles {
		if r.Namespace == "" || r.ClusterRole == "" || strings.ContainsAny(r.Namespace+r.Name+r.ClusterRole, `*?[\`) || r.Name == "" {
			return fmt.Errorf("roleBindingClusterRoles entry %d is incomplete or holds a glob character", i)
		}
		key := r.Namespace + "/" + r.Name + "/" + r.ClusterRole
		if i > 0 && key <= prev {
			return fmt.Errorf("roleBindingClusterRoles entry %d is a duplicate or out of order", i)
		}
		prev = key
	}
	for _, e := range c.ClusterRoleVerbExceptions {
		if !seen[ObjectRef{Kind: "ClusterRole", Name: e.Name}] {
			return fmt.Errorf("verb exception names the unlisted ClusterRole %q", e.Name)
		}
		if e.APIGroup == "" && e.Resource == "" || len(e.Verbs) == 0 || e.Reason == "" {
			return fmt.Errorf("verb exception for %q needs a resource, verbs and a reason", e.Name)
		}
	}
	return nil
}

// AllowSHA256 returns the lowercase hex SHA-256 of the embedded allow.json.
func AllowSHA256() string {
	sum := sha256.Sum256(allowJSON)
	return hex.EncodeToString(sum[:])
}

// ClassOf returns the class of component in role. The role and the component name fix the class.
func (p Policy) ClassOf(role, component string) (Class, bool) {
	r, ok := p.Roles[role]
	if !ok {
		return Class{}, false
	}
	name, ok := r.Components[component]
	if !ok {
		return Class{}, false
	}
	c, ok := p.Classes[name]
	return c, ok
}
