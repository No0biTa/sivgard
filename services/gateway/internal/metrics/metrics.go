package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Registry maintains bounded-cardinality Prometheus counters without request_id labels.
type Registry struct {
	mu              sync.Mutex
	requestsTotal   map[string]int64
	decisionsTotal  map[string]int64
	tokensTotal     map[string]int64
}

// NewRegistry initializes a thread-safe metrics registry.
func NewRegistry() *Registry {
	return &Registry{
		requestsTotal:  make(map[string]int64),
		decisionsTotal: make(map[string]int64),
		tokensTotal:    make(map[string]int64),
	}
}

// IncRequest increments gateway_requests_total for an endpoint and HTTP status code.
func (r *Registry) IncRequest(endpoint string, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("endpoint=%q,status=%q", endpoint, fmt.Sprintf("%d", status))
	r.requestsTotal[key]++
}

// IncDecision increments gateway_policy_decisions_total for ALLOW, MASK, or BLOCK.
func (r *Registry) IncDecision(decision string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("decision=%q", decision)
	r.decisionsTotal[key]++
}

// AddTokens records prompt and completion token counts.
func (r *Registry) AddTokens(promptTokens, completionTokens int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tokensTotal[`type="prompt"`] += int64(promptTokens)
	r.tokensTotal[`type="completion"`] += int64(completionTokens)
}

// Handler writes Prometheus text exposition format.
func (r *Registry) Handler(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP gateway_requests_total Total HTTP requests handled by gateway\n")
	b.WriteString("# TYPE gateway_requests_total counter\n")
	writeSorted(&b, "gateway_requests_total", r.requestsTotal)

	b.WriteString("# HELP gateway_policy_decisions_total Total OPA policy decisions\n")
	b.WriteString("# TYPE gateway_policy_decisions_total counter\n")
	writeSorted(&b, "gateway_policy_decisions_total", r.decisionsTotal)

	b.WriteString("# HELP gateway_tokens_total Total tokens processed by type\n")
	b.WriteString("# TYPE gateway_tokens_total counter\n")
	writeSorted(&b, "gateway_tokens_total", r.tokensTotal)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func writeSorted(b *strings.Builder, name string, m map[string]int64) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s} %d\n", name, k, m[k])
	}
}
