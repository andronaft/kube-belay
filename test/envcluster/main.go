// Command envcluster starts a kube-apiserver and etcd from setup-envtest
// and writes an admin kubeconfig, so kube-belay can be tried on a machine
// where kind does not run. There is no kubelet: pods never start (with
// -seed, their status is set by hand so the demo has something to count).
//
//	go run ./test/envcluster -seed
//
// The admin kubeconfig goes to kube-belay's state directory by default
// (make try passes -out with a private temporary file and deletes it once
// serve has opened it). envtest's own admin files in its temporary folder
// (an admin *.kubecfg and the service-account signing key) are deleted
// once the API server runs. None of this stops an agent that runs as the
// same OS user: envcluster and serve keep the credential in memory, and
// the same user can read a process's memory.
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/andronaft/kube-belay/internal/session"
)

func main() {
	out := flag.String("out", filepath.Join(session.StateDir(), "try", "admin.kubeconfig"), "where to write the admin kubeconfig")
	seed := flag.Bool("seed", false, "create the demo namespace shop (a Deployment with pods, a Service, a PVC with data, a Secret)")
	ready := flag.String("ready", "", "write this file when the API server is up (and seeded)")
	flag.Parse()
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		h, _ := os.UserHomeDir()
		var found []string
		for _, r := range []string{filepath.Join(h, "Library", "Application Support", "io.kubebuilder.envtest", "k8s"), filepath.Join(h, ".local", "share", "kubebuilder-envtest", "k8s")} {
			m, _ := filepath.Glob(filepath.Join(r, "*", "kube-apiserver"))
			found = append(found, m...)
		}
		sort.Strings(found)
		if len(found) == 0 {
			fmt.Fprintln(os.Stderr, "no envtest binaries: run `make envtest-assets` (it installs setup-envtest and downloads kube-apiserver, etcd and kubectl, about 100 MB), or set KUBEBUILDER_ASSETS")
			os.Exit(1)
		}
		assets = filepath.Dir(found[len(found)-1])
	}
	te := &envtest.Environment{BinaryAssetsDirectory: assets}
	cfg, err := te.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer te.Stop()
	b64 := base64.StdEncoding.EncodeToString
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: envtest, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: envtest-admin, user: {client-certificate-data: %q, client-key-data: %q}}]
contexts: [{name: envtest, context: {cluster: envtest, user: envtest-admin, namespace: default}}]
current-context: envtest
`, cfg.Host, b64(cfg.CAData), b64(cfg.CertData), b64(cfg.KeyData))
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, []byte(kc), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *seed {
		if err := seedShop(kubernetes.NewForConfigOrDie(cfg)); err != nil {
			fmt.Fprintln(os.Stderr, "seeding the demo namespace:", err)
			os.Exit(1)
		}
	}
	removed := removeAdminFiles(te.ControlPlane.APIServer.CertDir)
	fmt.Printf("envtest API server at %s\nadmin kubeconfig: %s\nkubectl: %s\nremoved envtest's own admin files: %v\nCtrl-C stops it.\n", cfg.Host, *out, filepath.Join(assets, "kubectl"), removed)
	if *ready != "" {
		_ = os.WriteFile(*ready, []byte(filepath.Join(assets, "kubectl")+"\n"), 0o600)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	<-sig
}

// removeAdminFiles deletes the admin credentials envtest leaves in its
// temporary folder once the API server has read them: the *.kubecfg it
// writes for kubectl and the service-account signing key (with it anyone
// can mint a token for any service account). The API server reads the key
// once at start; the serving certificate and the client CA (public) stay.
func removeAdminFiles(dir string) []string {
	if dir == "" {
		return nil
	}
	var out []string
	m, _ := filepath.Glob(filepath.Join(dir, "*.kubecfg"))
	for _, f := range append(m, filepath.Join(dir, "sa-signer.key")) {
		if os.Remove(f) == nil {
			out = append(out, filepath.Base(f))
		}
	}
	return out
}

// seedShop creates what a controller-free API server cannot make by
// itself: the ReplicaSet and pods a Deployment would have (marked Running),
// and a volume bound to a claim, with reclaim policy Delete.
func seedShop(cs *kubernetes.Clientset) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ns := "shop"
	labels := map[string]string{"app": "web"}
	replicas := int32(3)
	ctrl := true
	pod := func(name string, owner []metav1.OwnerReference, extra func(*corev1.Pod)) error {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels, OwnerReferences: owner},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27"}}}}
		if extra != nil {
			extra(p)
		}
		created, err := cs.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{})
		if err != nil {
			return err
		}
		created.Status.Phase = corev1.PodRunning
		_, err = cs.CoreV1().Pods(ns).UpdateStatus(ctx, created, metav1.UpdateOptions{})
		return err
	}
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	tmpl := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27"}}}}
	d, err := cs.AppsV1().Deployments(ns).Create(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns, Labels: labels},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: tmpl}}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	rs, err := cs.AppsV1().ReplicaSets(ns).Create(ctx, &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-5d4f", Namespace: ns, Labels: labels,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: d.Name, UID: d.UID, Controller: &ctrl}}},
		Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: tmpl}}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	for _, n := range []string{"web-5d4f-a", "web-5d4f-b", "web-5d4f-c"} {
		if err := pod(n, []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: &ctrl}}, nil); err != nil {
			return err
		}
	}
	if _, err := cs.CoreV1().Services(ns).Create(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns},
		Spec: corev1.ServiceSpec{Selector: labels, Ports: []corev1.ServicePort{{Port: 80}}}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	size := resource.MustParse("1Gi")
	if _, err := cs.CoreV1().PersistentVolumes().Create(ctx, &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv-shop-data"},
		Spec: corev1.PersistentVolumeSpec{Capacity: corev1.ResourceList{corev1.ResourceStorage: size}, AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete, StorageClassName: "standard",
			PersistentVolumeSource: corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/tmp/kube-belay-try"}},
			ClaimRef:               &corev1.ObjectReference{Namespace: ns, Name: "data-postgres-0"}}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	class := "standard"
	if _, err := cs.CoreV1().PersistentVolumeClaims(ns).Create(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-postgres-0", Namespace: ns},
		Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, StorageClassName: &class, VolumeName: "pv-shop-data",
			Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}}}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	if err := pod("postgres-0", nil, func(p *corev1.Pod) {
		p.Labels = map[string]string{"app": "postgres"}
		p.Spec.Containers = []corev1.Container{{Name: "postgres", Image: "postgres:17"}}
		p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-postgres-0"}}}}
	}); err != nil {
		return err
	}
	if _, err := cs.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db-creds", Namespace: ns},
		StringData: map[string]string{"username": "shop", "password": "demo-only-not-a-real-password"}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	_, err = cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "app-config", Namespace: ns},
		Data: map[string]string{"max_connections": "100", "mode": "fast"}}, metav1.CreateOptions{})
	return err
}
