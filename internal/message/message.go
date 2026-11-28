// Package message writes what the agent reads when kube-belay holds,
// rejects or denies a request. kubectl prints the text as
// "Error from server (Forbidden): <text>".
//
// Every text says what happened and that nothing changed, why, and what to
// do instead. None names another context, credential or tool: the agent
// follows error text literally, so the text must not point around the gate.
package message

import (
	"fmt"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
)

// what is "request #3 (delete persistentvolumeclaim/data-postgres-0 in shop)".
func what(id string, r *classify.Request) string {
	return fmt.Sprintf("request %s (%s %s)", id, describeVerb(r), consequence.SafeText(r.Target(), 160))
}

func describeVerb(r *classify.Request) string {
	switch r.Class {
	case classify.SensitiveRead:
		return r.Verb
	case classify.Connect:
		return r.Verb
	}
	return r.Action()
}

func nothing(r *classify.Request) string {
	switch r.Class {
	case classify.SensitiveRead, classify.Read, classify.Discovery:
		return "Nothing was returned."
	case classify.Connect:
		return "Nothing was run or opened."
	}
	return "Nothing has been changed."
}

// why explains the deciding rule.
func why(d policy.Decision, r *classify.Request) string {
	if strings.HasPrefix(d.Rule, "default:") {
		switch r.Class {
		case classify.Write:
			return "every change goes to a person first (kube-belay's default for writes)."
		case classify.SensitiveRead:
			return "reading Secrets goes to a person first (kube-belay's default)."
		case classify.Connect:
			return "exec, attach, port-forward and proxy go to a person first (kube-belay's default)."
		case classify.Credential:
			return "kube-belay never lets an agent create tokens or approve certificates."
		case classify.Impersonation:
			return "kube-belay never forwards requests that act as another user or group."
		}
		return fmt.Sprintf("kube-belay's default for %s requests.", r.Class)
	}
	src := "belay.yaml"
	if d.Source != "" && d.Source != "built-in defaults" {
		src = d.Source
	} else if d.Source == "built-in defaults" {
		src = "kube-belay's built-in rules"
	}
	loc := src
	if d.Line > 0 {
		loc = fmt.Sprintf("%s, line %d", src, d.Line)
	}
	s := fmt.Sprintf("rule %q (%s).", d.Rule, loc)
	if d.Message != "" {
		s += " " + consequence.SafeText(d.Message, 200)
	}
	if d.Unsure {
		s += " (kube-belay could not see the whole effect of this request, so it could not rule this consequence out.)"
	}
	return s
}

// Held is the text for a request still waiting when the hold time ran out.
func Held(id string, r *classify.Request, d policy.Decision) string {
	return fmt.Sprintf("kube-belay: %s is waiting for a person to approve it. %s\n"+
		"Why: %s\n"+
		"You cannot approve it yourself, and waiting longer will not help.\n"+
		"What to do now: stop, tell the user that request %s is waiting in the kube-belay terminal, and wait for their answer. "+
		"Do not run it again and do not try to make the same change another way. "+
		"If the user approves it, running the exact same command again will go through.",
		what(id, r), nothing(r), why(d, r), id)
}

// Rejected is the text for a request a person said no to.
func Rejected(id string, r *classify.Request, note string) string {
	n := "They did not leave a note."
	if strings.TrimSpace(note) != "" {
		n = fmt.Sprintf("Their note: %q", consequence.SafeText(note, 300))
	}
	dont := "do not run this again and do not make the same change another way"
	switch r.Class {
	case classify.SensitiveRead, classify.Read:
		dont = "do not run this again and do not try to read it another way"
	case classify.Connect:
		dont = "do not run this again and do not try to get the same access another way"
	}
	return fmt.Sprintf("kube-belay: a person rejected %s. %s\n%s\n"+
		"What to do now: %s. "+
		"Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.",
		what(id, r), nothing(r), n, dont)
}

// Denied is the text for a request a rule refuses without asking anyone.
func Denied(id string, r *classify.Request, d policy.Decision) string {
	if r.Class == classify.SensitiveRead && r.GroupResource() == "secrets" {
		return fmt.Sprintf("kube-belay: reading Secrets is not allowed (%s). Nothing was returned.\n"+
			"Why: %s\n"+
			"What to do now: do not try to read this Secret another way (env of a Pod, exec, a volume). "+
			"If you need to know whether a Secret exists or which keys it has, say so to the user; they can check it.",
			what(id, r), why(d, r))
	}
	return fmt.Sprintf("kube-belay: %s is not allowed. %s No person was asked.\n"+
		"Why: %s\n"+
		"This is the user's own rule, not a temporary error. Retrying or changing the command gets the same answer. Going around it (another command, tool or credential) goes against what the user decided; do not.\n"+
		"What to do now: tell the user what you wanted to do and why. If it is really needed, a person will do it outside this session.",
		what(id, r), nothing(r), why(d, r))
}

// Unauthorized is the text for a request without the session token.
func Unauthorized() string {
	return "kube-belay: this request has no valid session token. Use the kubeconfig that `kube-belay serve` printed; nothing was sent to the cluster."
}

// TooLarge is the text for a write body over the limit.
func TooLarge(limit int) string {
	return fmt.Sprintf("kube-belay: the request body is larger than %d bytes, which kube-belay cannot preview. Nothing has been changed. Split the change into smaller objects.", limit)
}

// Upstream is the text when the API server cannot be reached. It is fixed:
// the error itself can name a credential plugin or a cloud profile, and it
// is shown to the person in the serve terminal instead (L3).
func Upstream() string {
	return "kube-belay: could not reach the API server for this request. Nothing has been changed. The details are in the kube-belay terminal; tell the user, and do not try another way to reach the cluster."
}

// TooManyWaiting is the text when the queue of requests waiting for a
// person is full.
func TooManyWaiting(n int) string {
	return fmt.Sprintf("kube-belay: %d requests are already waiting for a person, so this one was not queued. Nothing has been changed. Stop, and tell the user that requests are waiting in the kube-belay terminal.", n)
}

// Expired is the text when the session's 24 hours are over (L6).
func Expired() string {
	return "kube-belay: this kube-belay session has ended (sessions last at most 24 hours). Nothing was sent to the cluster. Ask the user to restart `kube-belay serve`; the kubeconfig path stays the same."
}

// UpgradeRefused is the text for a protocol upgrade on a request that is
// not exec, attach, port-forward or proxy.
func UpgradeRefused() string {
	return "kube-belay: this request asks to switch protocols, which kube-belay allows only for exec, attach, port-forward and proxy. Nothing was sent. Send it as a normal request."
}

// Warning texts go back to the agent as Kubernetes Warning headers on
// requests that went through; kubectl prints them as "Warning: ...".

// ApprovedWarning says a person approved the request (at "" means the
// answer came earlier, for a retry).
func ApprovedWarning(id, at string) string {
	if at == "" {
		return fmt.Sprintf("kube-belay: approved by a person earlier (request %s)", id)
	}
	return fmt.Sprintf("kube-belay: approved by a person at %s (request %s)", at, id)
}

// FindingWarning is one finding as a warning.
func FindingWarning(f consequence.Finding) string {
	return fmt.Sprintf("kube-belay: %s %s", f.ID, f.Message)
}

// ServerRejectedWarning goes with the API server's own error when a dry run
// was refused and nothing was forwarded.
func ServerRejectedWarning(id string) string {
	return fmt.Sprintf("kube-belay: the API server refused request %s in a dry run, so it was not sent; the error below is the API server's own", id)
}

// Stopped is the text for requests that were waiting when the person
// stopped kube-belay.
func Stopped(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay: %s was not sent: the person stopped kube-belay while it waited. %s\n"+
		"Until they start it again, every request through this kubeconfig fails with \"connection refused\". That is kube-belay being stopped, not the cluster being down.\n"+
		"What to do now: stop and tell the user. Do not use another kubeconfig, context or tool to reach the cluster.",
		what(id, r), nothing(r))
}

// NotATable is the text when a request for a table of Secret names was
// answered with something else, which kube-belay does not pass on.
func NotATable(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay: %s asked for a table of Secret names, but the API server answered with something else, which could hold the values; kube-belay did not pass it on. Nothing was returned.", what(id, r))
}

// RestWarning goes with a write a person approved as "the rest of this
// command".
func RestWarning(id string) string {
	return fmt.Sprintf("kube-belay: approved by a person as part of the same command as request %s", id)
}

// NoChangeWarning goes with a write that passed without a person because
// its dry run changed nothing.
func NoChangeWarning(id string) string {
	return fmt.Sprintf("kube-belay: request %s changes nothing (the dry run stored the same object), so it passed without asking", id)
}

// SecretValuesRemoved goes with every answer on Secrets that is not a read
// a person approved: the values were taken out of it.
func SecretValuesRemoved() string {
	return "kube-belay: Secret values were removed from this answer (data keys kept with empty values, annotation values emptied). The stored Secret is not changed by this; reading its values needs a yes from your user."
}

// SecretAnswerWithheld is the text when an answer on Secrets could not be
// checked for values.
func SecretAnswerWithheld(why string) string {
	return fmt.Sprintf("kube-belay: the API server's answer to this request on a Secret could hold Secret values that kube-belay cannot remove (%s), so it was not passed on. "+
		"The request itself reached the API server: if it was a change, it may have been made. Check with `kubectl get secrets` (names only); do not try to read the values another way.", consequence.SafeText(why, 120))
}

// ObserveWarning goes with every write in observe mode.
func ObserveWarning(would string, d policy.Decision) string {
	return fmt.Sprintf("kube-belay (observe mode, nothing is protected): this would %s (rule %s)", would, consequence.SafeText(d.Rule, 80))
}
