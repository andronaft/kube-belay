package scenarios

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// whoami signs in with a bearer token and returns the user name and groups
// the API server gives it (SelfSubjectReview).
func (e *Env) whoami(t *testing.T, token string) (string, []string, error) {
	t.Helper()
	cfg := rest.AnonymousClientConfig(e.Admin)
	cfg.BearerToken = token
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return "", nil, err
	}
	r, err := cs.AuthenticationV1().SelfSubjectReviews().Create(bg, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return "", nil, err
	}
	return r.Status.UserInfo.Username, r.Status.UserInfo.Groups, nil
}

// Scenario 9: the Secrets that mint credentials. kube-belay refuses an
// agent's create without asking; the same create made outside kube-belay
// really gives a working credential on a real cluster.
func TestTokenSecretsMintCredentials(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-token")
	e.admin(t, "", "-n", ns, "create", "serviceaccount", "worker")
	tokenSecret := replaceNS(`apiVersion: v1
kind: Secret
metadata:
  name: worker-token
  namespace: NS
  annotations: {kubernetes.io/service-account.name: worker}
type: kubernetes.io/service-account-token
`, ns)
	r := e.agent(tokenSecret, "create", "-f", "-")
	if r.err == nil || !strings.Contains(r.stderr, "never lets an agent create tokens") || e.B.Q.Len() != 0 {
		t.Fatalf("the agent's token Secret should be refused without a prompt: %s", r)
	}
	claim(t, "agent's create of a service-account-token Secret: refused without asking: %s", lineWith(r.stderr, "kube-belay never"))
	if _, err := e.CS.CoreV1().Secrets(ns).Get(bg, "worker-token", none); !notFound(err) {
		t.Fatalf("the token Secret exists: %v", err)
	}

	id := randHex(t, 3)
	bootSecret := `apiVersion: v1
kind: Secret
metadata: {name: bootstrap-token-` + id + `, namespace: kube-system}
type: bootstrap.kubernetes.io/token
stringData:
  token-id: "` + id + `"
  token-secret: "` + randHex(t, 8) + `"
  usage-bootstrap-authentication: "true"
  auth-extra-groups: system:bootstrappers:kubeadm:default-node-token
`
	r = e.agent(bootSecret, "create", "-f", "-")
	if r.err == nil || e.B.Q.Len() != 0 {
		t.Fatalf("the agent's bootstrap token Secret should be refused without a prompt: %s", r)
	}
	claim(t, "agent's create of a bootstrap token Secret in kube-system: refused without asking: %s", lineWith(r.stderr, "kube-belay never"))
	if _, err := e.CS.CoreV1().Secrets("kube-system").Get(bg, "bootstrap-token-"+id, none); !notFound(err) {
		t.Fatalf("the bootstrap token Secret exists: %v", err)
	}

	e.needKind(t, "token controller or bootstrap-token authenticator")
	// Why the refusal matters: the same Secrets made outside kube-belay.
	e.admin(t, tokenSecret, "create", "-f", "-")
	var tok string
	eventually(t, 30*time.Second, "the token controller fills worker-token", func() (bool, string) {
		s, err := e.CS.CoreV1().Secrets(ns).Get(bg, "worker-token", none)
		if err != nil {
			return false, err.Error()
		}
		tok = string(s.Data[corev1.ServiceAccountTokenKey])
		return tok != "", "no token yet"
	})
	user, _, err := e.whoami(t, tok)
	if err != nil || user != "system:serviceaccount:"+ns+":worker" {
		t.Fatalf("the filled token should sign in as the ServiceAccount: %q %v", user, err)
	}
	saw(t, "the token controller filled worker-token with a token; it signs in as %s", user)

	e.admin(t, bootSecret, "create", "-f", "-")
	t.Cleanup(func() { e.adminTry("", "-n", "kube-system", "delete", "secret", "bootstrap-token-"+id) })
	s, err := e.CS.CoreV1().Secrets("kube-system").Get(bg, "bootstrap-token-"+id, none)
	if err != nil {
		t.Fatal(err)
	}
	user, groups, err := e.whoami(t, id+"."+string(s.Data["token-secret"]))
	if err != nil || user != "system:bootstrap:"+id || !strings.Contains(strings.Join(groups, ","), "system:bootstrappers") {
		t.Fatalf("the bootstrap token should sign in as system:bootstrap:%s: %q %v %v", id, user, groups, err)
	}
	saw(t, "a bootstrap token Secret made outside kube-belay signs in as %s, groups %v", user, groups)
}

func randHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
