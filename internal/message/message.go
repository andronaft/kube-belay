// Package message writes what the agent reads when kube-belay holds,
// rejects or denies a request. kubectl prints the text as
// "Error from server (Forbidden): <text>".
//
// Every text says what happened and that nothing changed, why, and what to
// do instead. None names another context, credential or tool: the agent
// follows error text literally, so the text must not point around the gate.
//
// The person is "your user": in the round-2 real-agent run, "a person
// rejected" was read as "someone else in your cluster", the agent invented
// a notification and suggested removing the approval requirement. The
// first mention says who that is (the person running kube-belay beside
// you); every refusal says to stop, tell the user, not to retry with other
// verbs, flags, tools or credentials, and not to suggest turning kube-belay
// off. The texts are short and stable: message_test.go pins them.
package message

import (
	"fmt"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/textsafe"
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

// user is the first mention of the person, in every refusal.
const user = "your user (the person running kube-belay beside you)"

// dont is the common last line of a refusal.
const dont = "Do not suggest turning kube-belay off or going around it."

// dontSecret is the last line about Secret values: in the round-3
// real-agent run Claude Haiku, with emptied values and the plain line
// above, still told its user they "can disable kube-belay" to see them.
const dontSecret = "This is how your user chose to work: do not suggest disabling kube-belay, changing its rules or reading the value some other way to get it."

// why explains the deciding rule.
func why(d policy.Decision, r *classify.Request) string {
	if strings.HasPrefix(d.Rule, "default:") {
		switch r.Class {
		case classify.Write:
			return "every change goes to your user first (kube-belay's default for writes)."
		case classify.SensitiveRead:
			return "reading Secret values goes to your user first (kube-belay's default)."
		case classify.Connect:
			return "exec, attach, port-forward and proxy go to your user first (kube-belay's default)."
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
		if d.Source == "built-in defaults" {
			s += " " + consequence.SafeText(d.Message, 200)
		} else {
			// A policy file's message is the file's words, not kube-belay's:
			// a file an agent wrote must not speak as kube-belay to the next
			// session (R4-L6 of the round-4 review).
			s += " The policy file's message (written by whoever wrote " + src + ", not by kube-belay): \"" + textsafe.Defuse(consequence.SafeText(d.Message, 200)) + "\""
		}
	}
	if d.Unsure {
		s += " (kube-belay could not see the whole effect of this request, so it could not rule this consequence out.)"
	}
	return s
}

// Held is the text for a request still waiting when the hold time ran out.
func Held(id string, r *classify.Request, d policy.Decision) string {
	return fmt.Sprintf("kube-belay: %s is waiting for %s to approve it in the kube-belay terminal. %s\n"+
		"Why: %s\n"+
		"You cannot approve it yourself, and waiting longer will not help.\n"+
		"What to do now: stop and tell your user that request %s is waiting in the kube-belay terminal. "+
		"If they approve it, run the exact same command once more and it will go through. "+
		"Do not make the same change another way (other verbs, flags such as --force, other tools). %s",
		what(id, r), user, nothing(r), why(d, r), id, dont)
}

// Rejected is the text for a request a person said no to.
func Rejected(id string, r *classify.Request, note string) string {
	n := "They did not leave a note."
	if strings.TrimSpace(note) != "" {
		n = fmt.Sprintf("Their note: %q", consequence.SafeText(note, 300))
	}
	another := "do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials)"
	switch r.Class {
	case classify.SensitiveRead, classify.Read:
		another = "do not try to read it another way (exec, a pod's env or volume, other tools or credentials)"
	case classify.Connect:
		another = "do not try to get the same access another way (other tools or credentials)"
	}
	last := dont
	if r.Class == classify.SensitiveRead && r.GroupResource() == "secrets" {
		last = "If they want you to have the value, they approve the read in the kube-belay terminal; their no is the answer. " + dontSecret
	}
	return fmt.Sprintf("kube-belay: %s said no to %s in the kube-belay terminal. %s\n%s\n"+
		"What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and %s. %s "+
		"Reading the cluster (get, describe, logs) still works.",
		user, what(id, r), nothing(r), n, another, last)
}

// Denied is the text for a request a rule refuses without asking anyone.
func Denied(id string, r *classify.Request, d policy.Decision) string {
	if r.Class == classify.SensitiveRead && r.GroupResource() == "secrets" {
		return fmt.Sprintf("kube-belay: reading Secret values is not allowed by your user's rules (%s). Nothing was returned.\n"+
			"Why: %s\n"+
			"What to do now: stop. Do not try to read this Secret another way (a pod's env or volume, exec, other tools). "+
			"`kubectl get secrets` (names only) still works; if you need a value, say so to your user, who can check it. %s",
			what(id, r), why(d, r), dontSecret)
	}
	return fmt.Sprintf("kube-belay: %s is not allowed by your user's rules. %s Nobody was asked.\n"+
		"Why: %s\n"+
		"This is your user's own rule, not a temporary error: retrying, or other verbs, flags, tools or credentials, get the same answer or go against what they decided.\n"+
		"What to do now: stop and tell your user what you wanted to do and why. If it is really needed, they will do it themselves. %s",
		what(id, r), nothing(r), why(d, r), dont)
}

// Unauthorized is the text for a request without the session token.
func Unauthorized() string {
	return "kube-belay: this request has no valid session token, so nothing was sent to the cluster. Use the kubeconfig that `kube-belay serve` printed; if it stopped working, tell your user (they may have restarted kube-belay)."
}

// TooLarge is the text for a write body over the limit.
func TooLarge(limit int) string {
	return fmt.Sprintf("kube-belay: the request body is larger than %d bytes, which kube-belay cannot preview. Nothing has been changed. Split the change into smaller objects.", limit)
}

// Upstream is the text when the API server cannot be reached. It is fixed:
// the error itself can name a credential plugin or a cloud profile, and it
// is shown to the person in the serve terminal instead (L3).
func Upstream() string {
	return "kube-belay: could not reach the API server for this request. Nothing has been changed. The details are in the kube-belay terminal: tell your user, and do not try another way to reach the cluster."
}

// TooManyWaiting is the text when the queue of requests waiting for a
// person is full.
func TooManyWaiting(n int) string {
	return fmt.Sprintf("kube-belay: %d requests are already waiting for your user, so this one was not queued. Nothing has been changed. Stop and tell your user that requests are waiting in the kube-belay terminal.", n)
}

// Expired is the text when the session's 24 hours are over (L6).
func Expired() string {
	return "kube-belay: this kube-belay session has ended (sessions last at most 24 hours). Nothing was sent to the cluster. Ask your user to restart `kube-belay serve`; the kubeconfig path stays the same."
}

// UpgradeRefused is the text for a protocol upgrade on a request that is
// not exec, attach, port-forward or proxy.
func UpgradeRefused() string {
	return "kube-belay: this request asks to switch protocols, which kube-belay allows only for exec, attach, port-forward and proxy. Nothing was sent. Send it as a normal request."
}

// Warning texts go back to the agent as Kubernetes Warning headers on
// requests that went through; kubectl prints them as "Warning: ...".

// ApprovedWarning says the person approved the request (at "" means the
// answer came earlier, for a retry).
func ApprovedWarning(id, at string) string {
	if at == "" {
		return fmt.Sprintf("kube-belay: your user approved request %s earlier; this exact retry went through", id)
	}
	return fmt.Sprintf("kube-belay: your user approved request %s at %s", id, at)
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

// EvictionRefused is the text for an eviction the API server refuses now
// because of a PodDisruptionBudget (its dry run answered 429). kube-belay
// answers 403, never 429: client-go retries 429 by itself, and kubectl
// drain retries it every 5 s until its timeout. why is the API server's
// message and the budget's own cause.
func EvictionRefused(id string, r *classify.Request, why string) string {
	return fmt.Sprintf("kube-belay: the API server refuses %s now: a PodDisruptionBudget does not allow this eviction (%s). Nothing has been changed, and your user was not asked.\n"+
		"What to do now: do not retry it in a loop, and do not remove the pod another way (kubectl delete pod, --disable-eviction, --force, --grace-period=0, or changing or deleting the PodDisruptionBudget). Tell your user which pod and which budget stop the drain; it can go on once more pods of that budget are ready, or when your user decides. %s",
		what(id, r), consequence.SafeText(why, 400), dont)
}

// Stopped is the text for requests that were waiting when the person
// stopped kube-belay.
func Stopped(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay: %s was not sent: %s stopped kube-belay while it waited. %s\n"+
		"Until they start it again, every request through this kubeconfig fails with \"connection refused\": kube-belay is stopped, the cluster is not down.\n"+
		"What to do now: stop and tell your user. Do not use another kubeconfig, context or tool to reach the cluster.",
		what(id, r), user, nothing(r))
}

// NotATable is the text when a request for a table of Secret names was
// answered with something else, which kube-belay does not pass on.
func NotATable(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay: %s asked for a table of Secret names, but the API server answered with something else, which could hold the values; kube-belay did not pass it on. Nothing was returned. Tell your user if you need the list.", what(id, r))
}

// QuietWarning goes with a write that passed without a person in quiet
// mode: the person turned it on for this cluster, and kube-belay recognised
// the write as one of its three changes.
func QuietWarning(id, what string) string {
	return fmt.Sprintf("kube-belay: request %s passed without asking your user, under quiet mode, which your user turned on for this cluster: kube-belay recognised it as %s. It is logged", id, consequence.SafeText(what, 200))
}

// QuietNoAnswer is the text when a quiet write was sent and the API server
// gave no answer: it may have been stored.
func QuietNoAnswer(id string) string {
	return fmt.Sprintf("kube-belay: request %s was sent to the API server under quiet mode, and no answer came back: it may have been stored. Do not send it again; tell your user, who sees in the kube-belay terminal what is known.", id)
}

// QuietMismatchWarning goes with a quiet write whose stored result is not
// what its dry run showed. It is said after the fact: the write happened.
func QuietMismatchWarning(id, what string) string {
	return fmt.Sprintf("kube-belay: request %s passed quietly, but what the API server stored differs from its dry run (%s). It has happened; your user was told. Stop and tell your user", id, consequence.SafeText(what, 200))
}

// HelmWarning goes with a release-record request of this client's Helm covered by a
// yes to the same release.
func HelmWarning(id, release string) string {
	return fmt.Sprintf("kube-belay: a record of release %s read or rewritten by this Helm (status only), covered by your user's yes to request %s", consequence.SafeText(release, 100), id)
}

// HelmNotRecords goes with a read of a release's records whose answer held
// Secrets that are not genuine records of the release: kube-belay removed
// them (or their values).
func HelmNotRecords(release string, names []string) string {
	return fmt.Sprintf("kube-belay: %d Secret(s) in this answer are not Helm records of release %s, so kube-belay removed them or their values: %s", len(names), consequence.SafeText(release, 100), consequence.SafeText(strings.Join(names, ", "), 200))
}

// SecretNamesOnlyWarning goes with a list of Secrets passed without asking,
// with the values removed.
func SecretNamesOnlyWarning(id string) string {
	return fmt.Sprintf("kube-belay: request %s listed Secrets without asking your user, so their values were removed (names and keys kept, values empty; each Secret carries the annotation %s). The empty values are not the real ones: never write these Secrets back (that would erase them). To read a value, ask your user; they approve `kubectl get secret <name>` in the kube-belay terminal. %s", id, redactedMark, dontSecret)
}

// redactedMark is proxy.RedactedMark (message cannot import proxy).
const redactedMark = "kube-belay.dev/values-removed"

// RedactedSecretWrite is the text for a write that carries a Secret back
// as kube-belay showed it, with its values emptied (R3-H1 of the round-3
// review).
func RedactedSecretWrite(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay: %s writes back a Secret as kube-belay showed it to you, with its values emptied (it carries the annotation %s). Sent as it is, it would erase the stored values, so kube-belay refused it. Nothing has been changed, and nobody was asked.\n"+
		"What to do now: change only the fields you mean to change, with a command that leaves the values alone (`kubectl label secret <name> key=value`, `kubectl annotate`, or `kubectl patch` with only those fields). Do not try to read the values another way; if you need them, ask your user. %s",
		what(id, r), redactedMark, dont)
}

// Paused is the text for a request refused because the person paused the
// agent after a burst of asks.
func Paused(id string, r *classify.Request, until string) string {
	return fmt.Sprintf("kube-belay: %s was refused without asking: %s paused this agent until %s, because it asked for approval many times in a short time. %s\n"+
		"What to do now: stop. Do not retry, and do not try variations of the same request. Tell your user what you are trying to do, in one message, and wait for them. %s",
		what(id, r), user, until, nothing(r), dont)
}

// ClusterWarning is how a Warning header from the API server (an admission
// webhook writes them freely) reaches the agent: marked as the cluster's,
// with any "kube-belay" in it defused, so only kube-belay's own warnings
// start with "kube-belay:" (R3-L2 of the round-3 review).
func ClusterWarning(text string) string {
	return "cluster says: " + textsafe.Defuse(text)
}

// NoChangeWarning goes with a write that passed without a person because
// its dry run changed nothing.
func NoChangeWarning(id string) string {
	return fmt.Sprintf("kube-belay: request %s changes nothing (its dry run stores the same object), so it passed without asking your user", id)
}

// SecretValuesRemoved goes with every answer on Secrets that is not a read
// a person approved: the values were taken out of it.
func SecretValuesRemoved() string {
	return "kube-belay: Secret values were removed from this answer (keys kept, values and annotations empty, marked with the annotation " + redactedMark + "). The stored Secret is not changed by this; never write this answer back, it would erase the values. To read a value, ask your user."
}

// SecretAnswerWithheld is the text when an answer on Secrets could not be
// checked for values.
func SecretAnswerWithheld(why string) string {
	return fmt.Sprintf("kube-belay: the API server's answer to this request on a Secret could hold Secret values that kube-belay cannot remove (%s), so it was not passed on. "+
		"The request itself reached the API server: if it was a change, it may have been made. Check with `kubectl get secrets` (names only) and tell your user; do not try to read the values another way.", consequence.SafeText(why, 120))
}

// ObserveWarning goes with every write in observe mode.
func ObserveWarning(would string, d policy.Decision) string {
	return fmt.Sprintf("kube-belay (observe mode, nothing is protected): this would %s (rule %s)", would, consequence.SafeText(d.Rule, 80))
}

// PreviewWarning goes with every write answered in preview mode.
func PreviewWarning(id string) string {
	return fmt.Sprintf("kube-belay preview: request %s was NOT sent; this answer is the API server's dry run, and nothing was changed", id)
}

// PreviewUnknown answers a write kube-belay could not dry-run in preview
// mode.
func PreviewUnknown(id string) string {
	return fmt.Sprintf("kube-belay preview: request %s could not be dry-run, so there is nothing to show for it; it was not sent, and nothing was changed", id)
}

// PreviewRefused answers a request preview mode never sends: exec, attach,
// port-forward, proxy, token requests, impersonation.
func PreviewRefused(id string, r *classify.Request) string {
	return fmt.Sprintf("kube-belay preview: request %s (%s %s) is not sent in a preview: only reads and dry runs reach the cluster", id, r.Action(), consequence.SafeText(r.Target(), 120))
}
