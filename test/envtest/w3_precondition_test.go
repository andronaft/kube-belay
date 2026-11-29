package envtest

// Wave 3, review round 3 of quiet mode: a write that passes quietly is
// forwarded with metadata.resourceVersion set to the one kube-belay read.
// These tests prove on a real API server that a patch body carrying a
// resourceVersion is a precondition: a 409 when the object changed.

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestW3PreconditionIsEnforced(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-precond")
	e.setup(t, strings.ReplaceAll(strings.Split(w3Day, "---\n")[0], "NS", ns), "apply", "-f", "-")
	ctx := context.Background()
	deps := e.adminCS.AppsV1().Deployments(ns)
	rv := func() string {
		d, err := deps.Get(ctx, "web", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return d.ResourceVersion
	}
	for _, c := range []struct {
		name string
		pt   types.PatchType
		sub  []string
		body func(rv string) string
	}{
		{"merge patch", types.MergePatchType, nil, func(rv string) string {
			return `{"metadata":{"resourceVersion":"` + rv + `","annotations":{"example.com/a":"` + rv + `"}}}`
		}},
		{"strategic merge patch", types.StrategicMergePatchType, nil, func(rv string) string {
			return `{"metadata":{"resourceVersion":"` + rv + `"},"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.` + rv[len(rv)-1:] + `"}]}}}}`
		}},
		{"merge patch on /scale", types.MergePatchType, []string{"scale"}, func(rv string) string {
			return `{"metadata":{"resourceVersion":"` + rv + `"},"spec":{"replicas":3}}`
		}},
	} {
		cur := rv()
		for _, dry := range [][]string{{"All"}, nil} {
			if _, err := deps.Patch(ctx, "web", c.pt, []byte(c.body(cur)), metav1.PatchOptions{DryRun: dry}, c.sub...); err != nil {
				t.Errorf("%s with the current resourceVersion (dry run %v): %v", c.name, dry, err)
			}
		}
		stale := cur // the real write above moved it on
		if c.sub != nil {
			// /scale 3 again changes nothing: move the object on another way.
			deps.Patch(ctx, "web", types.MergePatchType, []byte(`{"metadata":{"annotations":{"example.com/bump":"`+stale+`"}}}`), metav1.PatchOptions{})
		}
		for _, dry := range [][]string{{"All"}, nil} {
			_, err := deps.Patch(ctx, "web", c.pt, []byte(c.body(stale)), metav1.PatchOptions{DryRun: dry}, c.sub...)
			if !apierrors.IsConflict(err) {
				t.Errorf("%s with a stale resourceVersion (dry run %v): want 409, got %v", c.name, dry, err)
			}
		}
	}
}
