package blast

import (
	"context"
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

func TestPodsUsing(t *testing.T) {
	pod := func(name, phase, spec string) map[string]any {
		var m map[string]any
		if err := yaml.Unmarshal([]byte("apiVersion: v1\nkind: Pod\nmetadata: {name: "+name+", namespace: shop}\nspec: {"+spec+"}\nstatus: {phase: "+phase+"}\n"), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	c := factsRig(
		pod("env", "Running", "serviceAccountName: bot, containers: [{name: a, env: [{name: X, valueFrom: {configMapKeyRef: {name: app, key: x}}}, {name: Y, valueFrom: {secretKeyRef: {name: app, key: y}}}, {name: Z, value: app}]}]"),
		pod("from", "Running", "initContainers: [{name: i, envFrom: [{configMapRef: {name: app}}]}], imagePullSecrets: [{name: pull}]"),
		// Two references from one pod are one pod.
		pod("vol", "Pending", "volumes: [{name: v, configMap: {name: app}}, {name: s, secret: {secretName: app}}, {name: p, projected: {sources: [{configMap: {name: app}}, {secret: {name: extra}}]}}]"),
		pod("drivers", "Running", "volumes: [{name: a, csi: {nodePublishSecretRef: {name: csi}}}, {name: b, cephfs: {secretRef: {name: ceph}}}]"),
		pod("opt", "Running", "volumes: [{name: v, configMap: {name: app, optional: true}}]"),
		pod("done", "Succeeded", "serviceAccountName: bot, volumes: [{name: v, configMap: {name: app}}]"),
	)
	for _, tc := range []struct {
		resource, name string
		want           int
	}{
		{"configmaps", "app", 3}, {"secrets", "app", 2}, {"secrets", "extra", 1}, {"secrets", "pull", 0}, {"secrets", "csi", 1}, {"secrets", "ceph", 1},
		{"serviceaccounts", "bot", 1}, {"configmaps", "other", 0}, {"services", "app", 0},
	} {
		u := c.PodsUsing(context.Background(), "shop", tc.resource, []string{tc.name})
		if !u.Known || u.Pods[tc.name] != tc.want {
			t.Errorf("%s/%s: %+v, want %d", tc.resource, tc.name, u, tc.want)
		}
	}
	if u := c.PodsUsing(context.Background(), "shop", "secrets", []string{"pull", "app"}); u.Pull["pull"] != 1 || u.Pull["app"] != 0 {
		t.Errorf("pull secrets: %+v", u)
	}

	// The list is refused: a minimum, not "nobody uses it".
	c.Dynamic.(*dynamicfake.FakeDynamicClient).PrependReactor("list", "pods", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	if u := c.PodsUsing(context.Background(), "shop", "secrets", []string{"app"}); u.Known || len(u.Pods) != 0 {
		t.Errorf("refused list: %+v", u)
	}
}

func TestNodesLeaving(t *testing.T) {
	node := func(name string, labels map[string]any) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": name, "labels": labels}}
	}
	c := factsRig(node("a", map[string]any{"os": "linux", "gpu": "1"}), node("b", map[string]any{"os": "linux"}), node("w", map[string]any{"os": "windows"}))
	for _, tc := range []struct {
		old, cur map[string]string
		want     int
	}{
		{nil, map[string]string{"os": "linux"}, 1},
		{map[string]string{"os": "linux"}, map[string]string{"os": "linux", "gpu": "1"}, 1},
		{map[string]string{"os": "linux"}, map[string]string{"no": "node"}, 2},
		{map[string]string{"gpu": "1"}, map[string]string{"os": "linux"}, 0},
	} {
		if l := c.NodesLeaving(context.Background(), tc.old, tc.cur); !l.Known || l.Nodes != tc.want {
			t.Errorf("%v → %v: %+v, want %d", tc.old, tc.cur, l, tc.want)
		}
	}
}
