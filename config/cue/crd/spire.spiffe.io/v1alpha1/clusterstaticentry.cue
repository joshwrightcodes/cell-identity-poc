package v1alpha1

#ClusterStaticEntry: {
	_embeddedResource

	// APIVersion defines the versioned schema of this representation of an object.
	// Servers should convert recognized schemas to the latest internal value, and
	// may reject unrecognized values.
	// More info:
	// https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources
	apiVersion?: string

	// Kind is a string value representing the REST resource this object represents.
	// Servers may infer this from the endpoint the client submits requests to.
	// Cannot be updated.
	// In CamelCase.
	// More info:
	// https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds
	kind?:     string
	metadata!: {}

	// ClusterStaticEntrySpec defines the desired state of ClusterStaticEntry
	spec!: {
		admin?: bool

		// Set which Controller Class will act on this object
		className?:     string
		dnsNames?:      [...string]
		downstream?:    bool
		federatesWith?: [...string]
		hint?:          string
		jwtSVIDTTL?:    string
		parentID!:      string
		selectors!:     [...string]
		spiffeID!:      string
		storeSVID?:     bool
		x509SVIDTTL?:   string
	}

	// ClusterStaticEntryStatus defines the observed state of ClusterStaticEntry
	status?: {
		// If the static entry was masked by another entry.
		masked!: bool

		// If the static entry rendered properly.
		rendered!: bool

		// If the static entry was successfully created/updated.
		set!: bool
	}

	_embeddedResource: {
		apiVersion!: string
		kind!:       string
		metadata?:   {...}
	}
	apiVersion: "spire.spiffe.io/v1alpha1"
	kind:       "ClusterStaticEntry"
	metadata!: {
		name!:      string
		namespace?: string
		labels?: [string]:      string
		annotations?: [string]: string
		...
	}
}
