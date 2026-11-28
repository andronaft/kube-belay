package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/message"
)

// Secret values reach the agent only through a read a person approved
// (class sensitive-read, asked by default). Every other answer on core
// secrets, whatever the class (the agent's own dry runs, no-op writes,
// approved writes, patches, server-side apply, impersonated requests) is
// passed on with the values removed: the API server answers a write with
// the whole stored object, and a write the person approved is not a yes to
// hand the values to the agent (R2-C1 of the round-2 review).
//
// The answer is asked for as JSON and checked: data and stringData keep
// their keys with empty values (valid base64, so every client still
// decodes it), annotation values are emptied (kubectl's
// last-applied-configuration holds every value of a Secret applied with
// client-side apply) except a few that name a service account or a Helm
// release. managedFields carry key names, never values, and are kept. An
// answer kube-belay cannot read (not JSON, an unknown kind) is withheld.

// hidesSecretValues reports whether the answer to r must lose its Secret
// values.
func hidesSecretValues(r *classify.Request) bool {
	return r.GroupResource() == "secrets" && r.Class != classify.SensitiveRead
}

// RedactedMark is the annotation kube-belay adds to every Secret whose
// values it removed from an answer, so the agent (and anyone reading its
// output) can see that this is not the stored object. A write that carries
// it back is refused (see redactedRoundTrip): sent as it is, it would erase
// the stored values (R3-H1 of the round-3 review).
const RedactedMark = "kube-belay.dev/values-removed"

// redactedMarkValue says what the annotation means, in the object itself.
const redactedMarkValue = "values removed by kube-belay"

// keptAnnotations name things, not secrets.
var keptAnnotations = map[string]bool{
	"kubernetes.io/service-account.name": true, "kubernetes.io/service-account.uid": true,
	"meta.helm.sh/release-name": true, "meta.helm.sh/release-namespace": true,
}

// MaxSecretAnswer is the largest answer on Secrets kube-belay checks.
const MaxSecretAnswer = 64 << 20

// errWithheld is returned from the response hook when an answer could hold
// Secret values kube-belay cannot remove.
type errWithheld struct{ why string }

func (e *errWithheld) Error() string { return e.why }

// redactSecretAnswer is the ReverseProxy response hook for secretSafe.
func redactSecretAnswer(resp *http.Response) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSecretAnswer+1))
	resp.Body.Close()
	if err != nil {
		return &errWithheld{"reading the answer: " + err.Error()}
	}
	if len(body) > MaxSecretAnswer {
		return &errWithheld{"the answer is larger than " + strconv.Itoa(MaxSecretAnswer) + " bytes"}
	}
	if len(body) > 0 {
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != "application/json" {
			return &errWithheld{fmt.Sprintf("the answer is %q, not JSON", resp.Header.Get("Content-Type"))}
		}
		var v map[string]any
		if err := json.Unmarshal(body, &v); err != nil {
			return &errWithheld{"the answer is not a JSON object"}
		}
		n, err := hideSecretValues(v)
		if err != nil {
			return err
		}
		if n > 0 {
			if body, err = json.Marshal(v); err != nil {
				return &errWithheld{err.Error()}
			}
			resp.Header.Add("Warning", warningValue(message.SecretValuesRemoved()))
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	return nil
}

// hideSecretValues empties the values in a Secret, a list of them, a Table
// or a Status (n is how many values it emptied). Any other kind is an
// error: kube-belay does not pass on what it cannot check.
func hideSecretValues(v map[string]any) (n int, err error) {
	switch kobj.Kind(v) {
	case "Secret", "PartialObjectMetadata":
		return hideOne(v), nil
	case "SecretList", "PartialObjectMetadataList":
		for _, it := range kobj.Slice(v, "items") {
			m, ok := it.(map[string]any)
			if !ok {
				return 0, &errWithheld{"a list item is not an object"}
			}
			n += hideOne(m)
		}
		return n, nil
	case "Table":
		for _, row := range kobj.Slice(v, "rows") {
			if o, ok := kobj.Get(row, "object").(map[string]any); ok {
				n += hideOne(o)
			}
		}
		return n, nil
	case "Status":
		return 0, nil
	}
	return 0, &errWithheld{fmt.Sprintf("an answer of kind %q", kobj.Kind(v))}
}

func hideOne(o map[string]any) int {
	n := 0
	for _, f := range []string{"data", "stringData"} {
		m, ok := o[f].(map[string]any)
		if !ok {
			if o[f] != nil {
				delete(o, f)
				n++
			}
			continue
		}
		for k, val := range m {
			if val != "" {
				m[k] = ""
				n++
			}
		}
	}
	if an := kobj.Map(o, "metadata", "annotations"); an != nil {
		for k, val := range an {
			if !keptAnnotations[k] && k != RedactedMark && val != "" {
				an[k] = ""
				n++
			}
		}
	}
	if n > 0 {
		md, ok := o["metadata"].(map[string]any)
		if !ok {
			md = map[string]any{}
			o["metadata"] = md
		}
		an, ok := md["annotations"].(map[string]any)
		if !ok {
			an = map[string]any{}
			md["annotations"] = an
		}
		an[RedactedMark] = redactedMarkValue
	}
	return n
}

// redactedRoundTrip reports whether a write to a Secret stores (or, when
// it could not be dry-run, sends) kube-belay's own redaction mark: the
// Secret as kube-belay showed it to the agent, values emptied, written
// back. No legitimate change needs the mark, so this cannot block real
// work; a patch that touches only the fields it means to change goes
// through as usual.
func redactedRoundTrip(p *request) bool {
	r := p.req
	if r.GroupResource() != "secrets" || r.Class != classify.Write || r.Verb != "create" && r.Verb != "update" && r.Verb != "patch" {
		return false
	}
	if p.sim != nil && p.sim.After != nil && p.sim.Err == nil {
		_, marked := kobj.Map(p.sim.After, "metadata", "annotations")[RedactedMark]
		return marked
	}
	return bytes.Contains(r.Body, []byte(RedactedMark))
}

// withheld answers when the hook refused an answer.
func withheld(w http.ResponseWriter, err error) bool {
	var e *errWithheld
	if !errors.As(err, &e) {
		return false
	}
	writeStatus(w, http.StatusBadGateway, "SecretAnswerWithheld", message.SecretAnswerWithheld(e.why), nil)
	return true
}

// tokenSecret reports whether a write makes a Secret that is a cluster
// credential:
//
//   - one the token controller fills with a service account's token: type
//     kubernetes.io/service-account-token, or the service-account
//     annotation added (R3-M3 of the round-3 review);
//   - a bootstrap token: any write of a Secret in kube-system of type
//     bootstrap.kubernetes.io/token or named bootstrap-token-<id>. The
//     agent chooses the token, and with bootstrap-token authentication on
//     (kubeadm's default) it signs in as system:bootstrappers with it; on
//     kubeadm the auto-approved node certificate request then gives it a
//     node identity (R4-M1 of the round-4 review).
//
// Other Secret types (Opaque, tls, dockerconfigjson, basic-auth, ssh-auth)
// hold what the writer already knows; nothing in the cluster mints a
// credential from them. When the write could not be dry-run, the body
// decides.
func tokenSecret(p *request) bool {
	r := p.req
	if r.GroupResource() != "secrets" || r.Verb != "create" && r.Verb != "update" && r.Verb != "patch" {
		return false
	}
	const typ, ann = "kubernetes.io/service-account-token", "kubernetes.io/service-account.name"
	const boot, bootPrefix = "bootstrap.kubernetes.io/token", "bootstrap-token-"
	sim := p.sim
	if r.Namespace == "kube-system" {
		name := r.Name
		if name == "" && sim != nil {
			name = kobj.Name(sim.After)
		}
		if strings.HasPrefix(name, bootPrefix) || bytes.Contains(r.Body, []byte(boot)) || bytes.Contains(r.Body, []byte(bootPrefix)) ||
			sim != nil && (kobj.Str(sim.After, "type") == boot || kobj.Str(sim.Before, "type") == boot) {
			return true
		}
	}
	if sim == nil || sim.Err != nil || sim.After == nil {
		return bytes.Contains(r.Body, []byte(typ)) || bytes.Contains(r.Body, []byte(ann))
	}
	sa := kobj.Str(sim.After, "metadata", "annotations", ann)
	if kobj.Str(sim.After, "type") != typ && sa == "" {
		return false
	}
	return sim.Before == nil || kobj.Str(sim.Before, "type") != kobj.Str(sim.After, "type") ||
		kobj.Str(sim.Before, "metadata", "annotations", ann) != sa
}
