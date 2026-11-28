package proxy

import (
	"context"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
)

var apiServiceGVR = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}

// aggregatedCache remembers which group/versions are served by aggregated
// API servers (APIServices with a spec.service), read every 30 seconds.
// The list is read outside the lock: requests keep using the last answer
// while one goroutine refreshes it, and wait only for the very first one
// (R2-L4 of the round-2 review: every request to a non-core group waited
// behind a 5 s LIST under the lock).
type aggregatedCache struct {
	mu      sync.Mutex
	byGV    map[string]string // "group/version" → "namespace/service"
	at      time.Time
	failed  bool
	warned  bool
	loading chan struct{} // closed when the running refresh ends
}

// aggregated marks requests to aggregated APIs (H7 of the round-1 review):
// writes are not dry-run (an aggregated server may ignore dryRun), the
// agent's own dry runs count as writes, and reads of their subresources
// (console, vnc, …) are asked as unknown.
func (s *Server) aggregated(r *classify.Request) {
	if !r.IsResource || r.Group == "" {
		return
	}
	svc := s.aggregatedService(r.Group, r.Version)
	if svc == "" {
		return
	}
	r.Aggregated = svc
	if (r.Class == classify.Read || r.Class == classify.SensitiveRead) && r.Subresource != "" {
		r.Class = classify.Unknown
	}
	// The agent's own dryRun=All is no safer than kube-belay's: the
	// aggregated server decides whether it acts. It is a write, asked like
	// one, with KB152 (R2-H6 of the round-2 review).
	if r.Class == classify.DryRun {
		r.Class = classify.Write
	}
}

func (s *Server) aggregatedService(group, version string) string {
	c := &s.agg
	c.mu.Lock()
	if c.byGV == nil || time.Since(c.at) > 30*time.Second {
		if c.loading == nil {
			c.loading = make(chan struct{})
			go s.refreshAggregated()
		}
		if c.byGV == nil {
			wait := c.loading
			c.mu.Unlock()
			<-wait
			c.mu.Lock()
		}
	}
	defer c.mu.Unlock()
	return c.byGV[group+"/"+version]
}

func (s *Server) refreshAggregated() {
	c := &s.agg
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	list, err := s.Up.Dynamic.Resource(apiServiceGVR).List(ctx, metav1.ListOptions{})
	cancel()
	c.mu.Lock()
	defer func() {
		close(c.loading)
		c.loading = nil
		c.mu.Unlock()
	}()
	c.at = time.Now()
	if err != nil {
		c.failed = true
		if !c.warned {
			c.warned = true
			s.printf("%s  kube-belay could not read APIServices (%v): aggregated APIs are not recognised, so their dry runs are trusted like any other", s.clock(), err)
		}
		if c.byGV == nil {
			c.byGV = map[string]string{}
		}
		return
	}
	m := map[string]string{}
	for _, it := range list.Items {
		if svc := kobj.Map(it.Object, "spec", "service"); svc != nil {
			m[kobj.Str(it.Object, "spec", "group")+"/"+kobj.Str(it.Object, "spec", "version")] = kobj.Str(svc, "namespace") + "/" + kobj.Str(svc, "name")
		}
	}
	c.byGV, c.failed = m, false
}

// verdictBy is who answered: the person, or kube-belay when it stopped.
func verdictBy(v approve.Verdict) string {
	if v.By != "" {
		return v.By
	}
	return "person"
}
