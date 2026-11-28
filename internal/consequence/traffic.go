package consequence

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// intOrPercent reads an IntOrString such as a PodDisruptionBudget's
// maxUnavailable: 0, "0", "00%", "0100%".
func intOrPercent(v any) (n int, percent, ok bool) {
	switch x := v.(type) {
	case float64:
		return int(x), false, true
	case string:
		s, pct := strings.CutSuffix(strings.TrimSpace(x), "%")
		i, err := strconv.Atoi(s)
		if err != nil {
			return 0, false, false
		}
		return i, pct, true
	}
	return 0, false, false
}

// ReservedService says why a new Service of this name is not an ordinary
// Service ("" when it is). A Service named kubernetes in a namespace gives
// every new pod there KUBERNETES_SERVICE_HOST and _PORT of that Service
// instead of the API server's (the kubelet's service links: the
// namespace's own Service wins); in-cluster clients then connect where it
// points (R4-M3 of the round-4 review).
func ReservedService(ns, name string) string {
	switch {
	case name == "kubernetes" && ns != "default":
		return "named kubernetes: every new pod in " + safeText(ns, 63) + " gets KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT of this Service instead of the API server's, so in-cluster clients there connect to wherever it points"
	case name == "kube-dns" && ns != "kube-system":
		return "named kube-dns like the cluster's DNS Service: pods in " + safeText(ns, 63) + " get KUBE_DNS_SERVICE_HOST of this Service"
	}
	return ""
}

// endpoints is KB119 for EndpointSlices and Endpoints: they set where a
// Service's traffic goes. kube-proxy merges every EndpointSlice labelled
// kubernetes.io/service-name=<svc> into that Service (the managed-by label
// is not required), and for a Service without a selector an Endpoints
// object of the same name does the same (R4-M2 of the round-4 review: a
// slice sending part of Service web's traffic to 203.0.113.7 had "no known
// risk"). High when an address does not name a Pod, or the object is not
// the controller's; warn otherwise. An EndpointSlice without the label
// belongs to no Service and has no finding.
func (c *checker) endpoints(before, after map[string]any, kind string) {
	if before != nil && !changed(before, after, "endpoints") && !changed(before, after, "subsets") &&
		!changed(before, after, "metadata", "labels") && !changed(before, after, "ports") {
		return
	}
	var svc string
	var addrs, notPods []string
	note := func(addr string, ref any) {
		addrs = append(addrs, addr)
		if kobj.Str(ref, "kind") != "Pod" {
			notPods = append(notPods, addr)
		}
	}
	controller := false
	for _, ref := range kobj.Slice(after, "metadata", "ownerReferences") {
		if c, _ := kobj.Get(ref, "controller").(bool); c {
			controller = true
		}
	}
	switch kind {
	case "EndpointSlice":
		svc = kobj.Str(after, "metadata", "labels", "kubernetes.io/service-name")
		if svc == "" {
			return
		}
		if kobj.Str(after, "metadata", "labels", "endpointslice.kubernetes.io/managed-by") != "endpointslice-controller.k8s.io" {
			controller = false
		}
		for _, e := range kobj.Slice(after, "endpoints") {
			for _, a := range stringsOf(kobj.Slice(e, "addresses")) {
				note(a, kobj.Get(e, "targetRef"))
			}
		}
	case "Endpoints":
		svc = kobj.Name(after)
		for _, sub := range kobj.Slice(after, "subsets") {
			for _, f := range []string{"addresses", "notReadyAddresses"} {
				for _, a := range kobj.Slice(sub, f) {
					note(kobj.Str(a, "ip"), kobj.Get(a, "targetRef"))
				}
			}
		}
	}
	sort.Strings(addrs)
	verb := "creates"
	if before != nil {
		verb = "changes"
	}
	what := fmt.Sprintf("%s %s %s: traffic to Service %s goes to %s", verb, kind, safeText(kobj.Name(after), 120), safeText(svc, 63), safeText(orNone(strings.Join(addrs, ", ")), 300))
	switch {
	case len(notPods) > 0:
		c.addSev("KB119", High, nil, "%s; %s not a pod (no Pod targetRef): an address outside the cluster's pods can receive that traffic", what, safeText(strings.Join(notPods, ", "), 200))
	case !controller:
		c.addSev("KB119", High, nil, "%s; written by hand, not by the controller that keeps a Service's endpoints (the pod references in it are whatever the writer put there)", what)
	default:
		c.addSev("KB119", Warn, nil, "%s", what)
	}
}

// gateway is KB119 for Gateway API objects: a Gateway listens for traffic
// from outside, a route attaches to a (possibly shared) Gateway and sends
// the traffic it matches to its backends. kube-belay does not judge the
// Gateway's own rules; it says what attaches where.
func (c *checker) gateway(before, after map[string]any, kind string) {
	if before != nil && !changed(before, after, "spec") {
		return
	}
	verb := "creates"
	if before != nil {
		verb = "changes"
	}
	name := safeText(kobj.Name(after), 120)
	if kind == "Gateway" {
		var ls []string
		for _, l := range kobj.Slice(after, "spec", "listeners") {
			h := kobj.Str(l, "hostname")
			if h == "" {
				h = "*"
			}
			ls = append(ls, fmt.Sprintf("%s %s:%s", kobj.Str(l, "protocol"), h, kobj.Str(l, "port")))
		}
		c.add("KB119", "%s Gateway %s: it receives traffic from outside the cluster on %s (class %s)", verb, name, safeText(orNone(strings.Join(ls, ", ")), 300), safeText(kobj.Str(after, "spec", "gatewayClassName"), 63))
		return
	}
	var parents, backends []string
	for _, p := range kobj.Slice(after, "spec", "parentRefs") {
		n := kobj.Str(p, "name")
		if ns := kobj.Str(p, "namespace"); ns != "" {
			n = ns + "/" + n
		}
		parents = append(parents, n)
	}
	for _, r := range kobj.Slice(after, "spec", "rules") {
		for _, b := range kobj.Slice(r, "backendRefs") {
			n := kobj.Str(b, "name")
			if ns := kobj.Str(b, "namespace"); ns != "" {
				n = ns + "/" + n
			}
			backends = append(backends, n)
		}
	}
	hosts := stringsOf(kobj.Slice(after, "spec", "hostnames"))
	if len(hosts) == 0 {
		hosts = []string{"*"}
	}
	c.add("KB119", "%s %s %s: traffic that Gateway(s) %s receive for hosts %s goes to %s", verb, kind, name, safeText(orNone(strings.Join(parents, ", ")), 200),
		safeText(strings.Join(hosts, ", "), 200), safeText(orNone(strings.Join(backends, ", ")), 200))
}

// hpaMetrics says what an autoscaler scales on, in short.
func hpaMetrics(o map[string]any) string {
	var out []string
	for _, m := range kobj.Slice(o, "spec", "metrics") {
		t := kobj.Str(m, "type")
		src := kobj.Map(m, strings.ToLower(t[:min(1, len(t))])+t[min(1, len(t)):])
		name := kobj.Str(src, "name")
		if name == "" {
			name = kobj.Str(src, "metric", "name")
		}
		tgt := kobj.Map(src, "target")
		val := ""
		switch kobj.Str(tgt, "type") {
		case "Utilization":
			val = fmt.Sprint(kobj.Get(tgt, "averageUtilization")) + "%"
		case "AverageValue":
			val = fmt.Sprint(kobj.Get(tgt, "averageValue")) + " average"
		case "Value":
			val = fmt.Sprint(kobj.Get(tgt, "value"))
		}
		out = append(out, strings.TrimSpace(t+" "+name+" "+val))
	}
	if len(out) == 0 {
		return "the default (CPU 80%)"
	}
	return strings.Join(out, ", ")
}
