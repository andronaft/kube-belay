package envtest

// Wave 3, review round 5 of quiet mode: the semantic guards. Each proven
// pass, now asked. Adapted from the reviewer's probes.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/policy"
)

func r5dep(ns, name string, replicas int, extraSpec, container, volumes string) string {
	s := fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata: {name: %s, namespace: %s}
spec:
  replicas: %d
`, name, ns, replicas)
	if extraSpec != "" {
		s += "  " + extraSpec + "\n"
	}
	s += fmt.Sprintf(`  selector: {matchLabels: {app: %s}}
  template:
    metadata: {labels: {app: %s}}
    spec:
      containers: [{name: c, image: "postgres:15.4", %s}]
`, name, name, container)
	if volumes != "" {
		s += "      " + volumes + "\n"
	}
	return s
}

// F1: volumes that are not pod-local: scale and image changes ask.
func TestW3Review5VolumesThatHoldData(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r5-vol")
	mount := `volumeMounts: [{name: data, mountPath: /var/lib/postgresql/data}]`
	for k, vol := range map[string]string{
		"hostpath": `volumes: [{name: data, hostPath: {path: /srv/pg, type: DirectoryOrCreate}}]`,
		"nfs":      `volumes: [{name: data, nfs: {server: nfs.example, path: /pg}}]`,
		"iscsi":    `volumes: [{name: data, iscsi: {targetPortal: "10.0.0.1:3260", iqn: "iqn.2001-04.com.example:storage", lun: 0, fsType: ext4}}]`,
		"cephfs":   `volumes: [{name: data, cephfs: {monitors: ["10.0.0.1:6789"], path: /pg}}]`,
		"csi":      `volumes: [{name: data, csi: {driver: efs.csi.aws.com, volumeAttributes: {path: /pg}}}]`,
		"pvc":      `volumes: [{name: data, persistentVolumeClaim: {claimName: pg}}]`,
	} {
		name := "pg-" + k
		e.setup(t, r5dep(ns, name, 2, "", mount, vol), "create", "-f", "-")
		p := "/apis/apps/v1/namespaces/" + ns + "/deployments/" + name
		if _, asked := e.rawAnswer(t, false, "PATCH", p+"/scale", "application/merge-patch+json", `{"spec":{"replicas":3}}`); len(asked) != 1 || !strings.Contains(asked[0], "volume") && !strings.Contains(asked[0], "KB153") {
			t.Errorf("%s: scale 2 → 3 asked %v", k, asked)
		}
		if _, asked := e.rawAnswer(t, false, "PATCH", p, "application/strategic-merge-patch+json", `{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"postgres:15.5"}]}}}}`); len(asked) != 1 {
			t.Errorf("%s: image asked %v", k, asked)
		}
	}
	// Pod-local volumes do not stop a quiet image upgrade.
	e.setup(t, r5dep(ns, "local", 2, "", "volumeMounts: [{name: tmp, mountPath: /tmp}]", `volumes: [{name: tmp, emptyDir: {}}]`), "create", "-f", "-")
	if _, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/local", "application/strategic-merge-patch+json", `{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"postgres:15.5"}]}}}}`); len(asked) != 0 {
		t.Errorf("emptyDir: asked %v", asked)
	}
}

// F2: one replica whose rollout stops the only pod first (KB125 on the
// resolved fenceposts), and the quiet image shape on it.
func TestW3Review5OnePodRollouts(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r5-one")
	for i, st := range []string{
		`strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: "25%"}}`,
		`strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: "0%", maxUnavailable: "1%"}}`,
		`strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: 1}}`,
		`strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: "100%"}}`,
	} {
		name := fmt.Sprintf("one-%d", i)
		e.setup(t, r5dep(ns, name, 1, st, "env: []", ""), "create", "-f", "-")
		a := ask(t, e, "", "set", "image", "deployment/"+name, "c=postgres:15.999", "-n", ns)
		hasFinding(t, a, "KB125", "of 1 pod(s)")
	}
}

// F3: an image change of a paused Deployment asks; resuming says what it
// releases.
func TestW3Review5Paused(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r5-paused")
	e.setup(t, r5dep(ns, "held", 2, "paused: true", "env: []", ""), "create", "-f", "-")
	if asked, _ := e.kubectlAnswering(t, false, "", "set", "image", "deployment/held", "c=postgres:15.5", "-n", ns); len(asked) != 1 || !strings.Contains(asked[0].quiet, "paused") {
		t.Errorf("paused image: asked %v", asked)
	}
	ch := e.kubectlAsync("", "rollout", "resume", "deployment/held", "-n", ns)
	a := e.next(t)
	hasFinding(t, a, "KB116", "while it was paused")
	e.answer(a, policy.Deny, "")
	wait(t, ch)
}

// Judgement calls: a scale from 1 asks; a scale with maxSurge 0 asks.
func TestW3Review5ScaleFromOne(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r5-singleton")
	e.setup(t, r5dep(ns, "leader", 1, "", "env: []", ""), "create", "-f", "-")
	e.setup(t, r5dep(ns, "nosurge", 2, `strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: 1}}`, "env: []", ""), "create", "-f", "-")
	for _, c := range []struct{ name, to, why string }{{"leader", "2", "one pod"}, {"nosurge", "3", "maxSurge"}} {
		asked, _ := e.kubectlAnswering(t, false, "", "scale", "deployment/"+c.name, "-n", ns, "--replicas="+c.to)
		if len(asked) != 1 || !strings.Contains(asked[0].quiet, c.why) {
			t.Errorf("%s: asked %v", c.name, asked)
		}
	}
}
