package kms

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Request outcomes.
const (
	OutcomeOK         = "ok"
	OutcomeDenied     = "denied"
	OutcomeNoKEK      = "no_kek"
	OutcomeRetired    = "retired"
	OutcomeBadRequest = "bad_request"
	OutcomeError      = "error"
)

// Metrics holds the instruments of kmsd. A nil *Metrics records nothing.
type Metrics struct {
	requests metric.Int64Counter
}

// NewMetrics registers kmsd.requests (counter: cluster, op, outcome) and kmsd.keys (gauge: cluster, state active or retired).
// The gauge reads the ring when the SDK collects.
func NewMetrics(m metric.Meter, ring KeyRing) (*Metrics, error) {
	requests, err := m.Int64Counter("kmsd.requests", metric.WithDescription("KMS requests by cluster, operation and outcome"))
	if err != nil {
		return nil, err
	}
	_, err = m.Int64ObservableGauge("kmsd.keys", metric.WithDescription("Keys by cluster and state: active is 1 while the cluster has an active KEK, retired counts the keys retired since start"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			for cluster, n := range ring.Counts() {
				o.Observe(int64(n.Active), metric.WithAttributes(attribute.String("cluster", cluster), attribute.String("state", StateActive)))
				o.Observe(int64(n.Retired), metric.WithAttributes(attribute.String("cluster", cluster), attribute.String("state", StateRetired)))
			}
			return nil
		}))
	if err != nil {
		return nil, err
	}
	return &Metrics{requests: requests}, nil
}

// Request counts one request.
func (m *Metrics) Request(ctx context.Context, cluster, op, outcome string) {
	if m == nil {
		return
	}
	m.requests.Add(ctx, 1, metric.WithAttributes(attribute.String("cluster", cluster), attribute.String("op", op), attribute.String("outcome", outcome)))
}
