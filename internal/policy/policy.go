// Package policy loads belay.yaml and decides allow, ask or deny for a
// request. Decoding is strict (unknown keys are errors), and among all
// matching rules the strictest action wins: deny > ask > allow.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
)

// Action is what happens to a request.
type Action string

const (
	Allow Action = "allow"
	Ask   Action = "ask"
	Deny  Action = "deny"
)

func (a Action) rank() int {
	switch a {
	case Allow:
		return 1
	case Ask:
		return 2
	case Deny:
		return 3
	}
	return 0
}

// APIVersion of the policy file.
const APIVersion = "kube-belay.dev/v1alpha1"

// Policy is a parsed belay.yaml.
type Policy struct {
	APIVersion   string       `yaml:"apiVersion"`
	Kind         string       `yaml:"kind"`
	Defaults     Defaults     `yaml:"defaults"`
	HoldTimeout  Duration     `yaml:"holdTimeout"`
	BlastBudget  Duration     `yaml:"blastBudget"`
	Consequences Consequences `yaml:"consequences"`
	Rules        []Rule       `yaml:"rules"`

	// Source is the file it came from ("built-in defaults" without one).
	Source string `yaml:"-"`
	// SHA256 is the hash of the file bytes (of the built-in text without one).
	SHA256 string `yaml:"-"`
}

// Defaults are the actions per class when no rule matches.
type Defaults struct {
	Discovery     Action `yaml:"discovery"`
	Read          Action `yaml:"read"`
	SensitiveRead Action `yaml:"sensitiveRead"`
	Review        Action `yaml:"review"`
	DryRun        Action `yaml:"dryRun"`
	Write         Action `yaml:"write"`
	Connect       Action `yaml:"connect"`
	Credential    Action `yaml:"credential"`
	Impersonation Action `yaml:"impersonation"`
	Unknown       Action `yaml:"unknown"`
}

// Consequences tunes the built-in rules.
type Consequences struct {
	Disable    []string       `yaml:"disable"`
	Thresholds map[string]int `yaml:"thresholds"`
}

// Rule is one entry of rules:.
type Rule struct {
	Name    string `yaml:"name"`
	Match   Match  `yaml:"match"`
	When    *When  `yaml:"when"`
	Action  Action `yaml:"action"`
	Message string `yaml:"message"`

	Line int `yaml:"-"` // line in the file, 0 for built-in rules
}

// Match selects requests. Keys are ANDed, items of a list are ORed, `*`
// is a wildcard.
type Match struct {
	Contexts   []string `yaml:"contexts"`
	Clusters   []string `yaml:"clusters"`
	Namespaces []string `yaml:"namespaces"`
	Resources  []string `yaml:"resources"`
	Verbs      []string `yaml:"verbs"`
	Classes    []string `yaml:"classes"`
	Names      []string `yaml:"names"`
	UserAgents []string `yaml:"userAgents"`
}

// When selects by consequence. It needs a simulation, so a rule with when
// only ever matches writes that were simulated.
type When struct {
	SeverityAtLeast string   `yaml:"severityAtLeast"`
	Findings        []string `yaml:"findings"`
	Deletes         *Count   `yaml:"deletes"`
	Pods            *Count   `yaml:"pods"`
}

// Count is a threshold.
type Count struct {
	MoreThan int `yaml:"moreThan"`
}

// Duration is a time.Duration written as "100s" in YAML.
type Duration struct{ time.Duration }

// UnmarshalYAML parses "100s", "2m".
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration like 100s", n.Line, s)
	}
	d.Duration = v
	return nil
}

// Target is where the request goes.
type Target struct {
	Context string // kubeconfig context name
	Cluster string // API server URL
}

// Decision is the outcome of Decide.
type Decision struct {
	Action  Action `json:"action"`
	Rule    string `json:"rule"`              // rule name, or "default:<class>"
	Message string `json:"message,omitempty"` // the rule's message for the agent
	Line    int    `json:"line,omitempty"`
	Source  string `json:"-"`
	// Unsure is set when the deciding rule's `when` matched only because
	// kube-belay could not rule the consequence out (KB109, KB152).
	Unsure bool `json:"unsure,omitempty"`
}

// Facts are the consequence inputs a `when` clause can test.
type Facts struct {
	Simulated bool
	Findings  []consequence.Finding
	Blast     *blast.Blast
}

// refusedClasses are the classes the built-in defaults refuse. A rule
// that asks or allows can lower them only when it names the class in
// `classes:`: a rule for a namespace or a context does not turn a refused
// token request into a question (R3-L1 of the round-3 review: `{match:
// {namespaces: [dev]}, action: ask}` made token requests in dev an ask, and
// the banner said nothing). LetsThrough lists every rule that does.
func refusedClass(c classify.Class) bool {
	return c == classify.Credential || c == classify.Impersonation
}

// namesClass reports whether a rule names class c itself (not `*`).
func (m Match) namesClass(c classify.Class) bool { return contains(m.Classes, string(c)) }

// Decide applies the policy.
func (p *Policy) Decide(t Target, r *classify.Request, f Facts) Decision {
	var best *Decision
	for i := range p.Rules {
		rule := &p.Rules[i]
		if !rule.Match.matches(t, r) || !rule.Match.namesMatch(r, rule.Action) {
			continue
		}
		if rule.Action != Deny && refusedClass(r.Class) && p.Defaults.For(r.Class) == Deny && !rule.Match.namesClass(r.Class) {
			continue
		}
		ok, unsure := rule.When.matches(f)
		if !ok {
			continue
		}
		if best == nil || rule.Action.rank() > best.Action.rank() || rule.Action == best.Action && best.Unsure && !unsure {
			best = &Decision{Action: rule.Action, Rule: rule.Name, Message: rule.Message, Line: rule.Line, Source: p.Source, Unsure: unsure}
		}
	}
	if best != nil {
		return *best
	}
	return Decision{Action: p.Defaults.For(r.Class), Rule: "default:" + string(r.Class), Source: p.Source}
}

// For returns the default action of a class.
func (d Defaults) For(c classify.Class) Action {
	switch c {
	case classify.Discovery:
		return d.Discovery
	case classify.Read:
		return d.Read
	case classify.SensitiveRead:
		return d.SensitiveRead
	case classify.Review:
		return d.Review
	case classify.DryRun:
		return d.DryRun
	case classify.Write:
		return d.Write
	case classify.Connect:
		return d.Connect
	case classify.Credential:
		return d.Credential
	case classify.Impersonation:
		return d.Impersonation
	}
	return d.Unknown
}

func (m Match) matches(t Target, r *classify.Request) bool {
	ns := r.Namespace
	if r.Resource == "namespaces" && r.Group == "" && r.Name != "" {
		ns = r.Name // a Namespace object counts as being "in" itself
	} else if r.Resource == "namespaces" && r.Group == "" && r.CreateName != "" {
		ns = r.CreateName
	}
	res := []string{r.Resource, r.GroupResource()}
	if r.Subresource != "" {
		res = append(res, r.Resource+"/"+r.Subresource, r.GroupResource()+"/"+r.Subresource)
	}
	return anyMatch(m.Contexts, t.Context) && anyMatch(m.Clusters, t.Cluster) && anyMatch(m.Namespaces, ns) &&
		anyMatch(m.Resources, res...) && anyMatch(m.Verbs, r.Verb) && anyMatch(m.Classes, string(r.Class)) &&
		anyMatch(m.UserAgents, r.UserAgent)
}

// namesMatch tests `names`. A deletecollection has no name in its URL: it
// is matched against every object its dry run would delete (R2-H5 of the
// round-2 review: a field selector deleted an object a `names` deny rule
// protects). A deny or ask rule matches when any of them matches, or when
// kube-belay could not list them; an allow rule only when all of them do.
func (m Match) namesMatch(r *classify.Request, action Action) bool {
	if len(m.Names) == 0 {
		return true
	}
	if r.Verb != "deletecollection" {
		return anyMatch(m.Names, r.Name, r.CreateName)
	}
	if r.Targets == nil {
		return action != Allow
	}
	for _, n := range r.Targets {
		if anyMatch(m.Names, n) != (action == Allow) {
			return action != Allow
		}
	}
	return action == Allow && len(r.Targets) > 0
}

// anyMatch reports whether one of the patterns matches one of the values; an
// empty pattern list matches everything.
func anyMatch(patterns []string, values ...string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		for _, v := range values {
			if Glob(p, v) {
				return true
			}
		}
	}
	return false
}

// matches tests the consequence clauses. A finding that stands for rules
// kube-belay could not rule out (KB109, KB152: Finding.Possible) counts as
// each of those rules, at their catalogue severity: a rule that denies
// data loss still applies when data loss could not be ruled out (H3 and H4
// of the round-1 review). unsure reports that the match needed one.
func (w *When) matches(f Facts) (ok, unsure bool) {
	if w == nil {
		return true, false
	}
	if !f.Simulated {
		return false, false
	}
	possible := map[string]bool{}
	var possibleSev consequence.Severity
	for _, fd := range f.Findings {
		for _, id := range fd.Possible {
			possible[id] = true
			if r, ok := consequence.Lookup(id); ok && r.Severity.Rank() > possibleSev.Rank() {
				possibleSev = r.Severity
			}
		}
	}
	if w.SeverityAtLeast != "" {
		need := consequence.Severity(w.SeverityAtLeast).Rank()
		switch {
		case consequence.MaxSeverity(f.Findings).Rank() >= need:
		case possibleSev.Rank() >= need:
			unsure = true
		default:
			return false, false
		}
	}
	if len(w.Findings) > 0 {
		hit, maybe := false, false
		for _, id := range w.Findings {
			for _, fd := range f.Findings {
				if fd.ID == id {
					hit = true
				}
			}
			if possible[id] {
				maybe = true
			}
		}
		switch {
		case hit:
		case maybe:
			unsure = true
		default:
			return false, false
		}
	}
	// Counts: a blast radius that is incomplete may be bigger than it says,
	// and a delete that could not be simulated has no count at all.
	countUnknown := possible["KB106"] || f.Blast != nil && f.Blast.Incomplete
	if w.Deletes != nil && (f.Blast == nil || f.Blast.Total <= w.Deletes.MoreThan) {
		if !countUnknown {
			return false, false
		}
		unsure = true
	}
	if w.Pods != nil && (f.Blast == nil || f.Blast.Pods <= w.Pods.MoreThan) {
		if !countUnknown && !possible["KB104"] {
			return false, false
		}
		unsure = true
	}
	return true, unsure
}

// Glob matches s against a pattern where * stands for any text.
func Glob(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		j := strings.Index(s, parts[i])
		if j < 0 {
			return false
		}
		s = s[j+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// ---- loading -----------------------------------------------------------------

// BuiltIn is the policy used when no file is found. It is also the example
// that `kube-belay policy check --print-default` shows.
const BuiltIn = `apiVersion: kube-belay.dev/v1alpha1
kind: Policy
# Built-in defaults: reads pass, Secret reads and every write wait for a
# person, credentials and impersonation are refused.
defaults:
  discovery: allow
  read: allow
  sensitiveRead: ask
  review: allow
  dryRun: allow
  write: ask
  connect: ask
  credential: deny
  impersonation: deny
  unknown: ask
holdTimeout: 100s
blastBudget: 2s
rules:
  # These matter once a rule allows writes: a critical consequence or a
  # big delete still asks.
  - name: critical-findings-ask
    when: {severityAtLeast: critical}
    action: ask
  - name: big-deletes-ask
    when: {deletes: {moreThan: 50}}
    action: ask
`

// Default returns the built-in policy.
func Default() *Policy {
	p, err := Parse([]byte(BuiltIn), "built-in defaults")
	if err != nil {
		panic(err)
	}
	for i := range p.Rules {
		p.Rules[i].Line = 0
	}
	return p
}

// Find returns the policy file to use: the flag, else
// $XDG_CONFIG_HOME/kube-belay/belay.yaml (~/.config/...). "" means the
// built-in defaults.
//
// ./belay.yaml is not read unless the flag names it: the folder serve is
// started in is usually the agent's working folder, where the agent can
// write a policy that lets everything through (R2-H3 of the round-2
// review). LocalIgnored tells serve to say so.
func Find(flag string) (string, error) {
	if flag == BuiltInName || flag == QuietName {
		return "", nil
	}
	if flag != "" {
		if _, err := os.Stat(flag); err != nil {
			return "", fmt.Errorf("policy file: %w", err)
		}
		return flag, nil
	}
	if p := UserFile(); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", nil
}

// UserFile is $XDG_CONFIG_HOME/kube-belay/belay.yaml ("" without a home).
func UserFile() string {
	if dir := configDir(); dir != "" {
		return filepath.Join(dir, "kube-belay", "belay.yaml")
	}
	return ""
}

// LocalIgnored reports whether ./belay.yaml exists but Find(flag) does not
// use it.
func LocalIgnored(flag string) bool {
	if flag != "" {
		return false
	}
	_, err := os.Stat("belay.yaml")
	return err == nil
}

func configDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return d
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".config")
	}
	return ""
}

// Load reads a policy file ("" means the built-in defaults).
func Load(path string) (*Policy, error) {
	if path == "" {
		return Default(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, path)
}

// Parse decodes and validates a policy. Missing defaults and timeouts are
// filled from the built-in defaults, so a short file stays safe.
func Parse(b []byte, source string) (*Policy, error) {
	p := &Policy{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: the file is empty", source)
		}
		return nil, fmt.Errorf("%s: %s", source, friendlyYAMLError(err.Error()))
	}
	// Second pass for rule line numbers.
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err == nil && len(doc.Content) > 0 {
		root := doc.Content[0]
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "rules" {
				for j, item := range root.Content[i+1].Content {
					if j < len(p.Rules) {
						p.Rules[j].Line = item.Line
					}
				}
			}
		}
	}
	sum := sha256.Sum256(b)
	p.SHA256 = hex.EncodeToString(sum[:])
	p.Source = source
	if err := p.fill(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) fill() error {
	if p.APIVersion != "" && p.APIVersion != APIVersion {
		return fmt.Errorf("apiVersion %q is not supported (use %s)", p.APIVersion, APIVersion)
	}
	if p.Kind != "" && p.Kind != "Policy" {
		return fmt.Errorf("kind %q is not supported (use Policy)", p.Kind)
	}
	d := &p.Defaults
	builtin := Defaults{Allow, Allow, Ask, Allow, Allow, Ask, Ask, Deny, Deny, Ask}
	pairs := []struct {
		name string
		v    *Action
		def  Action
	}{
		{"discovery", &d.Discovery, builtin.Discovery}, {"read", &d.Read, builtin.Read},
		{"sensitiveRead", &d.SensitiveRead, builtin.SensitiveRead}, {"review", &d.Review, builtin.Review},
		{"dryRun", &d.DryRun, builtin.DryRun}, {"write", &d.Write, builtin.Write}, {"connect", &d.Connect, builtin.Connect},
		{"credential", &d.Credential, builtin.Credential}, {"impersonation", &d.Impersonation, builtin.Impersonation},
		{"unknown", &d.Unknown, builtin.Unknown},
	}
	for _, x := range pairs {
		if *x.v == "" {
			*x.v = x.def
		} else if x.v.rank() == 0 {
			return fmt.Errorf("defaults.%s: %q is not one of allow, ask, deny", x.name, *x.v)
		}
	}
	if p.HoldTimeout.Duration == 0 {
		p.HoldTimeout.Duration = 100 * time.Second
	}
	if p.BlastBudget.Duration == 0 {
		p.BlastBudget.Duration = 2 * time.Second
	}
	for _, id := range p.Consequences.Disable {
		if _, ok := consequence.Lookup(id); !ok {
			return fmt.Errorf("consequences.disable: unknown rule %q", id)
		}
	}
	for id := range p.Consequences.Thresholds {
		if id != "KB106" && id != "KB114" {
			return fmt.Errorf("consequences.thresholds: %q has no threshold (only KB106 and KB114 do)", id)
		}
	}
	names := map[string]bool{}
	for i := range p.Rules {
		if err := p.Rules[i].validate(); err != nil {
			return fmt.Errorf("rules[%d] (line %d): %w", i, p.Rules[i].Line, err)
		}
		if names[p.Rules[i].Name] {
			return fmt.Errorf("rules[%d] (line %d): the name %q is used twice", i, p.Rules[i].Line, p.Rules[i].Name)
		}
		names[p.Rules[i].Name] = true
	}
	return nil
}

// Verbs a rule may name.
var Verbs = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection",
	"exec", "attach", "portforward", "proxy", "ephemeralcontainers"}

func (r *Rule) validate() error {
	if r.Name == "" {
		return errors.New("name is required")
	}
	if r.Action.rank() == 0 {
		return fmt.Errorf("action %q is not one of allow, ask, deny", r.Action)
	}
	for _, v := range r.Match.Verbs {
		if !strings.Contains(v, "*") && !contains(Verbs, v) {
			return fmt.Errorf("verb %q is unknown (known: %s)", v, strings.Join(Verbs, ", "))
		}
	}
	for _, c := range r.Match.Classes {
		ok := strings.Contains(c, "*")
		for _, k := range classify.Classes {
			ok = ok || string(k) == c
		}
		if !ok {
			return fmt.Errorf("class %q is unknown", c)
		}
	}
	if w := r.When; w != nil {
		if w.SeverityAtLeast != "" && consequence.Severity(w.SeverityAtLeast).Rank() == 0 {
			return fmt.Errorf("when.severityAtLeast %q is not one of info, warn, high, critical", w.SeverityAtLeast)
		}
		for _, id := range w.Findings {
			if _, ok := consequence.Lookup(id); !ok {
				return fmt.Errorf("when.findings: unknown rule %q", id)
			}
		}
		if w.SeverityAtLeast == "" && len(w.Findings) == 0 && w.Deletes == nil && w.Pods == nil {
			return errors.New("when is empty")
		}
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Warnings are legal but probably unintended settings, for `policy check`.
func (p *Policy) Warnings() []string {
	var out []string
	for i := range p.Rules {
		out = append(out, p.Rules[i].matchWarnings()...)
	}
	for _, r := range p.Rules {
		if r.When != nil && len(r.Match.Classes) > 0 && !contains(r.Match.Classes, "write") && !contains(r.Match.Classes, "*") {
			out = append(out, fmt.Sprintf("rule %q (line %d): `when` needs a simulated write, but its classes exclude write, so it never matches", r.Name, r.Line))
		}
		if r.Action == Allow && r.When == nil && len(r.Match.Contexts) == 0 && len(r.Match.Clusters) == 0 && (contains(r.Match.Classes, "write") || len(r.Match.Classes) == 0 && len(r.Match.Verbs) == 0) {
			out = append(out, fmt.Sprintf("rule %q (line %d): allows writes in every context", r.Name, r.Line))
		}
	}
	if p.Defaults.Write == Allow {
		out = append(out, "defaults.write is allow: writes that no rule catches go through without a person")
	}
	if p.Defaults.Credential == Allow || p.Defaults.Impersonation == Allow {
		out = append(out, "credential or impersonation requests are allowed: an agent can mint tokens or act as someone else")
	}
	sort.Strings(out)
	return out
}
