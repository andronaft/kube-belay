package scenarios

import (
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/policy"
)

const dbSTS = `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: NS}
spec:
  replicas: 3
  serviceName: db
  podManagementPolicy: Parallel
  persistentVolumeClaimRetentionPolicy: {whenScaled: Delete, whenDeleted: Retain}
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: c
          image: ` + img + `
          command: [sh, -c, 'echo precious > /data/file && exec sleep 3600']
          volumeMounts: [{name: data, mountPath: /data}]
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 16Mi}}
`

// Scenario 5: a StatefulSet on kind's local-path provisioner (reclaim
// policy Delete): scale-down with whenScaled Delete, a PVC delete while its
// pod runs, and the StatefulSet delete with whenDeleted Retain.
func TestStatefulSetVolumes(t *testing.T) {
	e := need(t)
	e.needKind(t, "volume provisioner or StatefulSet controller")
	ns := e.namespace(t, "e2e-sts")
	e.apply(t, ns, dbSTS)
	e.admin(t, "", "-n", ns, "rollout", "status", "statefulset/db", "--timeout=180s")
	pv := map[string]string{}
	for i := 0; i < 3; i++ {
		c, err := e.CS.CoreV1().PersistentVolumeClaims(ns).Get(bg, fmt.Sprintf("data-db-%d", i), none)
		if err != nil || c.Spec.VolumeName == "" {
			t.Fatalf("claim data-db-%d not bound: %v", i, err)
		}
		v, err := e.CS.CoreV1().PersistentVolumes().Get(bg, c.Spec.VolumeName, none)
		if err != nil || string(v.Spec.PersistentVolumeReclaimPolicy) != "Delete" {
			t.Fatalf("volume of data-db-%d: %v %v", i, err, v.Spec.PersistentVolumeReclaimPolicy)
		}
		pv[c.Name] = c.Spec.VolumeName
	}
	saw(t, "3 pods, 3 claims bound to local-path volumes with reclaim policy Delete: %v", pv)
	pvGone := func(claim string) func() (bool, string) {
		return func() (bool, string) {
			_, err := e.CS.CoreV1().PersistentVolumes().Get(bg, pv[claim], none)
			return notFound(err), fmt.Sprint(err)
		}
	}

	// 5a. Scale 3 → 2 with whenScaled: Delete. The controller deletes
	// data-db-2 and its volume.
	ch := e.agentAsync("", "scale", "statefulset/db", "-n", ns, "--replicas=2")
	a := e.B.next(t)
	all := prompt(a)
	claim(t, "scale statefulset/db 3 → 2 (whenScaled: Delete): findings %q\n%s", findingIDs(a), all)
	// Closed in wave 2 (was gap sts-scale-whenScaled: "no known risk").
	// The prompt named the claim and its data before the controller acted.
	hasFinding(t, a, "KB122", "db-2", "data-db-2", "whenScaled is Delete")
	hasFinding(t, a, "KB102", "data-db-2", pv["data-db-2"], "reclaim policy Delete")
	for _, id := range []string{"data-db-0", "data-db-1"} {
		if strings.Contains(all, id) {
			t.Errorf("the scale 3 → 2 touches only data-db-2, the prompt names %s:\n%s", id, all)
		}
	}

	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("scale: %s", r)
	}
	eventually(t, 90*time.Second, "the StatefulSet controller deletes claim data-db-2", func() (bool, string) {
		_, err := e.CS.CoreV1().PersistentVolumeClaims(ns).Get(bg, "data-db-2", none)
		return notFound(err), fmt.Sprint(err)
	})
	eventually(t, 90*time.Second, "the provisioner deletes the volume of data-db-2", pvGone("data-db-2"))
	saw(t, "after the scale: claim data-db-2 and volume %s are deleted (the data is gone)", pv["data-db-2"])
	// 5b. Delete claim data-db-1 while pod db-1 uses it.
	ch = e.agentAsync("", "delete", "pvc", "data-db-1", "-n", ns, "--wait=false")
	a = e.B.next(t)
	msg := hasFinding(t, a, "KB102", "data-db-1", pv["data-db-1"], "reclaim policy Delete")
	claim(t, "delete pvc data-db-1: KB102 %q", msg)
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("pvc delete: %s", r)
	}
	time.Sleep(3 * time.Second)
	c, err := e.CS.CoreV1().PersistentVolumeClaims(ns).Get(bg, "data-db-1", none)
	if err != nil || c.DeletionTimestamp == nil {
		t.Fatalf("claim data-db-1 should be Terminating while pod db-1 uses it: %v", err)
	}
	if _, err := e.CS.CoreV1().PersistentVolumes().Get(bg, pv["data-db-1"], none); err != nil {
		t.Fatalf("the volume should still exist while the claim is in use: %v", err)
	}
	saw(t, "claim data-db-1 stays Terminating (finalizers %v) while pod db-1 runs; volume %s still exists", c.Finalizers, pv["data-db-1"])
	if !strings.Contains(msg, "db-1") {
		t.Errorf("KB102 should name the pod that uses the claim: %q", msg)
	}

	// 5c. Delete the StatefulSet (whenDeleted: Retain). Its pods stop; then
	// data-db-1, already deleted, really goes with its volume; data-db-0 stays.
	ch = e.agentAsync("", "delete", "statefulset", "db", "-n", ns, "--wait=false")
	a = e.B.next(t)
	all = prompt(a)
	claim(t, "delete statefulset/db (whenDeleted: Retain): findings %q, pods %d, claims %v\n%s", findingIDs(a), a.Blast.Pods, a.Blast.PVCs, all)
	hasFinding(t, a, "KB104", "stops 2 pod(s)")
	// Closed in wave 2 (was gap sts-delete-pending-claim): this delete is
	// what really destroys data-db-1, whose own delete waits for pod db-1.
	hasFinding(t, a, "KB102", "data-db-1", pv["data-db-1"], "already being deleted")
	for _, p := range a.Blast.PVCs {
		if p.Name == "data-db-0" && p.DataLost() {
			t.Errorf("whenDeleted Retain keeps data-db-0, the prompt says its data is lost: %+v", p)
		}
	}
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("sts delete: %s", r)
	}
	eventually(t, 90*time.Second, "claim data-db-1 and its volume are deleted once pod db-1 stops", func() (bool, string) {
		_, err := e.CS.CoreV1().PersistentVolumeClaims(ns).Get(bg, "data-db-1", none)
		ok, s := pvGone("data-db-1")()
		return notFound(err) && ok, fmt.Sprint(err, s)
	})
	time.Sleep(2 * time.Second)
	c0, err := e.CS.CoreV1().PersistentVolumeClaims(ns).Get(bg, "data-db-0", none)
	if err != nil || c0.DeletionTimestamp != nil {
		t.Errorf("whenDeleted Retain: claim data-db-0 should stay: %v", err)
	}
	if _, err := e.CS.CoreV1().PersistentVolumes().Get(bg, pv["data-db-0"], none); err != nil {
		t.Errorf("volume of data-db-0 should stay: %v", err)
	}
	pods, _ := e.CS.CoreV1().Pods(ns).List(bg, metav1.ListOptions{LabelSelector: "app=db"})
	saw(t, "after the StatefulSet delete: %d pods left; claim data-db-1 and volume %s deleted; claim data-db-0 and volume %s kept", len(pods.Items), pv["data-db-1"], pv["data-db-0"])
}
