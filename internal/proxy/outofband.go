package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
)

// The out-of-band detector notices changes that did not come through
// kube-belay to the objects it refused or held a write on: a namespace
// whose delete the person said no to is deleted anyway, through another
// kubeconfig (the round-2 real-agent run did exactly that in two minutes).
// serve holds the person's credentials, so it reads those objects again a
// few seconds after the refusal and then every 30 seconds, for an hour.
//
// It is small on purpose and cannot see much: only objects a write was
// refused or held on, at most MaxWatched at a time, and only changes that
// leave a trace in the object (gone, being deleted, a new generation, or
// for kinds without a generation a new content: the object without its
// status and bookkeeping fields, so a kubelet's status updates of a Node do
// not alarm every 30 s). A change that is undone between two reads, and
// everything kube-belay was never asked about, is not seen.
//
// Round 3 (R3-M2 of the round-3 review): a write that goes through
// kube-belay first compares the live object it read for its dry run with
// the baseline, so one no-op write no longer hides a change made around
// kube-belay; objects the person or a rule refused are never pushed out by
// objects that were only held, and when the list is full of refused
// objects a new one is not watched, and serve says so once.

// MaxWatched is how many objects the detector reads at most.
const MaxWatched = 50

// WatchFor is how long an object is read again after a refusal.
const WatchFor = time.Hour

// checks are the delays of the first reads after a refusal; then every
// recheckEvery.
var (
	checks       = []time.Duration{2 * time.Second, 10 * time.Second}
	recheckEvery = 30 * time.Second
)

type watched struct {
	path, target, reqID string
	refusedAt           time.Time
	known               bool // the baseline below is set
	exists              bool
	rv                  string
	gen                 int64
	digest              string // content without status, for kinds without a generation
	refused             bool   // refused by the person or a rule, not only held
	deleting            bool
	rebase              bool // a write to it went through kube-belay: read a new baseline
	n                   int  // reads so far
	next                time.Time
}

type outOfBand struct {
	mu      sync.Mutex
	objs    map[string]*watched
	found   []string
	dropped int // refused objects not watched because the list was full
}

// objectPath is the URL path of the object a write targets ("" when it
// has no single named object).
func objectPath(r *classify.Request, name string) string {
	if name == "" || r.Resource == "" {
		return ""
	}
	p := "/api/" + r.Version
	if r.Group != "" {
		p = "/apis/" + r.Group + "/" + r.Version
	}
	if r.Namespace != "" {
		p += "/namespaces/" + r.Namespace
	}
	return p + "/" + r.Resource + "/" + name
}

// watchRefused starts watching what a refused or held write targets
// (refused: the person or a rule said no; otherwise it was held).
func (s *Server) watchRefused(p *request, refused bool) {
	r := p.req
	if r.Class != classify.Write || r.Aggregated != "" {
		return
	}
	now := s.now()
	add := func(name string, before map[string]any) {
		path := objectPath(r, name)
		if path == "" {
			return
		}
		w := &watched{path: path, target: objectTarget(r, name), reqID: p.id, refusedAt: now, next: now.Add(checks[0]), refused: refused}
		if before != nil {
			w.known, w.exists, w.rv, w.deleting = true, true, kobj.Str(before, "metadata", "resourceVersion"), kobj.Str(before, "metadata", "deletionTimestamp") != ""
			w.gen, _ = kobj.Int(before, "metadata", "generation")
			w.digest = contentDigest(before)
		} else if r.Verb == "create" && p.sim != nil && p.sim.Err == nil {
			w.known = true // it did not exist
		}
		if !s.oob.add(w) && refused {
			s.printf("%s  !!!    kube-belay already watches %d objects it refused, the most it reads; %s is NOT watched for changes made around kube-belay", s.clock(), MaxWatched, consequence.SafeText(w.target, 160))
		}
	}
	switch r.Verb {
	case "deletecollection":
		if p.sim != nil {
			for _, it := range kobj.Slice(p.sim.After, "items") {
				if m, ok := it.(map[string]any); ok {
					add(kobj.Name(m), m)
				}
			}
		}
	case "create":
		if r.Subresource == "" && !strings.HasSuffix(r.CreateName, "…") {
			var before map[string]any
			if p.sim != nil {
				before = p.sim.Before
			}
			add(r.CreateName, before)
		}
	default:
		var before map[string]any
		if p.sim != nil && r.Subresource == "" {
			// A subresource's Before (a Scale, a status) is not the object: the
			// first read sets the baseline (a Scale baseline made a refused
			// scale report the Deployment as changed).
			before = p.sim.Before
		}
		add(r.Name, before)
	}
}

func objectTarget(r *classify.Request, name string) string {
	c := *r
	c.Name, c.CreateName, c.Subresource = name, "", ""
	return c.Target()
}

// add starts watching w. One entry per object: a second refusal keeps the
// baseline and starts the quick reads again. When the list is full the
// oldest object that was only held makes room; refused objects are never
// pushed out, and a new object is not watched instead (false).
func (o *outOfBand) add(w *watched) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.objs == nil {
		o.objs = map[string]*watched{}
	}
	if old, ok := o.objs[w.path]; ok {
		// Watched already: keep its baseline, start the quick reads again.
		old.reqID, old.refusedAt, old.next, old.n = w.reqID, w.refusedAt, w.next, 0
		old.refused = old.refused || w.refused
		return true
	}
	if len(o.objs) >= MaxWatched {
		var oldest *watched
		for _, x := range o.objs {
			if !x.refused && (oldest == nil || x.refusedAt.Before(oldest.refusedAt)) {
				oldest = x
			}
		}
		if oldest == nil {
			if w.refused {
				o.dropped++
				return o.dropped > 1 // say it once
			}
			return true
		}
		delete(o.objs, oldest.path)
	}
	o.objs[w.path] = w
	return true
}

// through is called for every write kube-belay forwards: a change to a
// watched object made through kube-belay is not out of band. What its dry
// run read as the live object is compared with the baseline first: a
// change made around kube-belay before this write is still reported (one
// no-op write used to hide it, R3-M2). The object is then read again for a
// new baseline; a change made around kube-belay between this write and
// that read is not seen, unless the write changed nothing.
func (s *Server) through(p *request) {
	r := p.req
	path := objectPath(r, r.Name)
	if r.Verb == "create" {
		path = objectPath(r, r.CreateName)
	}
	if path == "" {
		return
	}
	s.oob.mu.Lock()
	w, ok := s.oob.objs[path]
	s.oob.mu.Unlock()
	if !ok {
		return
	}
	if p.sim != nil && p.sim.Err == nil && r.Subresource == "" {
		// A subresource's Before (a Scale, a status) is not the object, as
		// in watchRefused: compared with the object's baseline, every
		// approved scale was reported as "changed (generation N → 0) NOT
		// through kube-belay". The read after this write sets the baseline.
		s.compare(w, p.sim.Before, p.sim.Before == nil)
	}
	s.oob.mu.Lock()
	// A write whose dry run stores the same object leaves the baseline as
	// it is: before, a no-op write followed quickly by a change around
	// kube-belay was never reported (R4-L1 of the round-4 review). After a
	// write that changes something, the next read is the new baseline (the
	// window A10 of the threat model describes).
	w.rebase = noop(p) == ""
	w.next = s.now().Add(checks[0])
	s.oob.mu.Unlock()
}

// WatchOutOfBand reads the watched objects until ctx ends.
func (s *Server) WatchOutOfBand(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkOutOfBand(ctx, false)
		}
	}
}

// checkOutOfBand reads every watched object that is due (all with now).
func (s *Server) checkOutOfBand(ctx context.Context, all bool) {
	now := s.now()
	s.oob.mu.Lock()
	var due []*watched
	for p, w := range s.oob.objs {
		if now.Sub(w.refusedAt) > WatchFor {
			delete(s.oob.objs, p)
			continue
		}
		if all || !now.Before(w.next) {
			due = append(due, w)
		}
	}
	s.oob.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].path < due[j].path })
	for _, w := range due {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		obj, code, err := s.Sim.Get(rctx, w.path)
		cancel()
		if err != nil || code/100 != 2 && code != http.StatusNotFound {
			s.schedule(w, now)
			continue
		}
		s.compare(w, obj, code == http.StatusNotFound)
		s.schedule(w, now)
	}
}

func (s *Server) schedule(w *watched, now time.Time) {
	s.oob.mu.Lock()
	defer s.oob.mu.Unlock()
	w.n++
	if w.n < len(checks) {
		w.next = w.refusedAt.Add(checks[w.n])
	} else {
		w.next = now.Add(recheckEvery)
	}
}

// compare reports what changed since the baseline, and moves it.
func (s *Server) compare(w *watched, obj map[string]any, gone bool) {
	s.oob.mu.Lock()
	rv := kobj.Str(obj, "metadata", "resourceVersion")
	gen, _ := kobj.Int(obj, "metadata", "generation")
	digest := contentDigest(obj)
	deleting := kobj.Str(obj, "metadata", "deletionTimestamp") != ""
	what := ""
	switch {
	case !w.known || w.rebase:
	case w.exists && gone:
		what = "was deleted"
	case !w.exists && !gone:
		what = "was created"
	case gone:
	case deleting && !w.deleting:
		what = "is being deleted (deletionTimestamp set)"
	case w.gen > 0 && gen != w.gen:
		what = fmt.Sprintf("was changed (generation %d → %d)", w.gen, gen)
	case w.gen == 0 && w.digest != "" && digest != w.digest:
		what = "was changed (its content, not only its status; for this kind a controller can cause that too)"
	}
	w.known, w.rebase, w.exists, w.rv, w.gen, w.deleting, w.digest = true, false, !gone, rv, gen, deleting, digest
	var line string
	if what != "" {
		line = fmt.Sprintf("%s %s NOT through kube-belay, after kube-belay refused or held %s on it at %s", w.target, what, w.reqID, w.refusedAt.Format("15:04:05"))
		if m := lastWriter(obj); m != "" {
			line += "; last writer in managedFields: " + m
		}
		s.oob.found = append(s.oob.found, line)
	}
	s.oob.mu.Unlock()
	if line == "" {
		return
	}
	s.printf("%s  !!!    %s", s.clock(), consequence.SafeText(line, 400))
	s.logEvent(audit.Event{Event: "out_of_band", Req: w.reqID, Path: w.path, Target: w.target, Note: line})
}

// contentDigest is a hash of an object without status and the fields
// every write moves (consequence.Clean); "" for none.
func contentDigest(obj map[string]any) string {
	if obj == nil {
		return ""
	}
	b, _ := json.Marshal(consequence.Clean(obj))
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// lastWriter is the newest managedFields entry: manager, operation, time.
func lastWriter(obj map[string]any) string {
	best, at := "", ""
	for _, e := range kobj.Slice(obj, "metadata", "managedFields") {
		if t := kobj.Str(e, "time"); t >= at {
			at = t
			best = fmt.Sprintf("%s (%s at %s)", kobj.Str(e, "manager"), kobj.Str(e, "operation"), t)
		}
	}
	return best
}

// OutOfBand lists the changes the detector saw.
func (s *Server) OutOfBand() []string {
	s.oob.mu.Lock()
	defer s.oob.mu.Unlock()
	return append([]string(nil), s.oob.found...)
}

// Watches reports whether the detector reads the object at path (a URL
// path as in a Request), for tests that must not pass because nothing was
// watched.
func (s *Server) Watches(path string) bool {
	s.oob.mu.Lock()
	defer s.oob.mu.Unlock()
	_, ok := s.oob.objs[path]
	return ok
}
