package blast

import (
	"context"
	"testing"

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
		pod("opt", "Running", "volumes: [{name: v, configMap: {name: app, optional: true}}]"),
		pod("done", "Succeeded", "serviceAccountName: bot, volumes: [{name: v, configMap: {name: app}}]"),
	)
	for _, tc := range []struct {
		resource, name string
		want           int
	}{
		{"configmaps", "app", 3}, {"secrets", "app", 2}, {"secrets", "extra", 1}, {"secrets", "pull", 1},
		{"serviceaccounts", "bot", 1}, {"configmaps", "other", 0}, {"services", "app", 0},
	} {
		u := c.PodsUsing(context.Background(), "shop", tc.resource, []string{tc.name})
		if !u.Known || u.Pods[tc.name] != tc.want {
			t.Errorf("%s/%s: %+v, want %d", tc.resource, tc.name, u, tc.want)
		}
	}
}
