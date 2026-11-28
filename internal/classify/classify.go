// Package classify turns an HTTP request sent to the Kubernetes API into a
// Request: what it touches, which verb it is, and which class it falls in.
//
// The URL scheme follows the API server's own layout
// (/api/v1/..., /apis/<group>/<version>/...). The parser is written for
// kube-belay; it does not import k8s.io/apiserver.
package classify

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/deleteopts"
)

// Class is the kind of request, which decides how kube-belay treats it.
type Class string

const (
	Discovery     Class = "discovery"      // non-resource reads: /api, /apis, /openapi, /version, health
	Read          Class = "read"           // get, list, watch
	SensitiveRead Class = "sensitive-read" // get, list, watch of Secrets
	Review        Class = "review"         // access reviews that persist nothing (kubectl auth can-i)
	DryRun        Class = "dry-run"        // a write the agent itself sent with dryRun=All
	Write         Class = "write"          // create, update, patch, delete, deletecollection
	Connect       Class = "connect"        // exec, attach, portforward, proxy, ephemeral containers
	Credential    Class = "credential"     // mints or approves credentials
	Impersonation Class = "impersonation"  // any Impersonate-* header
	Unknown       Class = "unknown"        // anything else
)

// Classes lists every class, in the order the policy documents them.
var Classes = []Class{Discovery, Read, SensitiveRead, Review, DryRun, Write, Connect, Credential, Impersonation, Unknown}

// Request is a classified API request.
type Request struct {
	Method      string
	Path        string
	RawQuery    string
	ContentType string
	UserAgent   string

	IsResource  bool
	Verb        string // get, list, watch, create, update, patch, delete, deletecollection, connect verbs
	Group       string
	Version     string
	Namespace   string
	Resource    string
	Subresource string
	Name        string
	// CreateName is the name of the object a create makes (from the API
	// server's dry-run answer; set by the proxy), so prompts, logs and
	// `names:` rules can name it.
	CreateName string
	// Creates is set by the proxy when the dry run of an update or patch
	// makes a new object (a server-side apply of an object that does not
	// exist yet), so it is named a create.
	Creates bool
	// Targets are the names of the objects a deletecollection would delete
	// (from the API server's dry-run answer; set by the proxy). nil means
	// unknown; an empty, non-nil list means none.
	Targets []string

	// DryRun is set when the API server will treat the request as a dry
	// run: for DELETE the body decides when there is one (see deleteopts),
	// otherwise the dryRun query parameter.
	DryRun bool
	// Upgrade is set when the request asks to switch protocols
	// (WebSocket or SPDY).
	Upgrade bool
	// Aggregated names the aggregated API server (an APIService backed by a
	// Service) that serves the request's group and version; "" for the
	// API server's own APIs. Set by the proxy, which reads APIServices.
	Aggregated    string
	Watch         bool
	ExecCommand   []string
	Ports         []string
	Impersonation []string

	Body []byte
	// BodySHA256 is the hex sha256 of Body (also of an empty body).
	BodySHA256 string

	Class Class
}

// GroupResource is "resource" for the core group and "group/resource" otherwise.
func (r *Request) GroupResource() string {
	if r.Group == "" {
		return r.Resource
	}
	return r.Group + "/" + r.Resource
}

// Target is a short human form: "deployment/web in shop", "namespace shop".
func (r *Request) Target() string {
	name := r.Name
	if name == "" {
		name = r.CreateName
	}
	if r.Resource == "namespaces" && name != "" && r.Subresource == "" {
		return "namespace " + name
	}
	s := r.Resource
	if name != "" {
		s = Singular(r.Resource) + "/" + name
	}
	if r.Subresource != "" {
		s += " (" + r.Subresource + ")"
	}
	if r.Namespace != "" {
		s += " in " + r.Namespace
	}
	return s
}

// Action is the verb in plain words, as the agent's command would say it.
func (r *Request) Action() string {
	switch r.Verb {
	case "create":
		if r.IsEviction() {
			return "evict"
		}
		return "create"
	case "update":
		if r.Creates {
			return "create (replace)"
		}
		return "replace"
	case "patch":
		if r.Subresource == "scale" {
			return "scale"
		}
		if r.Creates {
			if strings.HasPrefix(r.ContentType, "application/apply-patch") {
				return "create (server-side apply)"
			}
			return "create (patch)"
		}
		return "patch"
	case "deletecollection":
		return "delete all"
	}
	return r.Verb
}

// IsEviction reports whether the request is an eviction of a pod (a POST
// to pods/<name>/eviction, what `kubectl drain` sends): the API server
// deletes the pod when its PodDisruptionBudgets allow it.
func (r *Request) IsEviction() bool {
	return r.Verb == "create" && r.Group == "" && r.Resource == "pods" && r.Subresource == "eviction" && r.Name != "" && r.Namespace != ""
}

// Singular turns a plural resource name into the usual singular.
func Singular(resource string) string {
	switch {
	case resource == "":
		return ""
	case resource == "endpoints":
		return "endpoints"
	case strings.HasSuffix(resource, "sses"), strings.HasSuffix(resource, "xes"):
		return strings.TrimSuffix(resource, "es")
	case strings.HasSuffix(resource, "ies"):
		return strings.TrimSuffix(resource, "ies") + "y"
	case strings.HasSuffix(resource, "s"):
		return strings.TrimSuffix(resource, "s")
	}
	return resource
}

var connectSubresources = map[string]string{
	"exec": "exec", "attach": "attach", "portforward": "portforward", "proxy": "proxy",
	"ephemeralcontainers": "ephemeralcontainers",
}

// Classify parses the request. body is the buffered request body for writes
// (nil for reads).
func Classify(r *http.Request, body []byte) *Request {
	q := r.URL.Query()
	sum := sha256.Sum256(body)
	req := &Request{
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
		UserAgent:   r.Header.Get("User-Agent"),
		Body:        body,
		BodySHA256:  hex.EncodeToString(sum[:]),
	}
	req.DryRun = deleteopts.ServerDryRun(r.Method, q, body)
	req.Upgrade = IsUpgrade(r.Header)
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "impersonate-") {
			req.Impersonation = append(req.Impersonation, k)
		}
	}
	sort.Strings(req.Impersonation)
	parsePath(req, q)
	req.Class = classOf(req)
	return req
}

func parsePath(req *Request, q url.Values) {
	parts := splitPath(req.Path)
	if len(parts) == 0 {
		req.Verb = nonResourceVerb(req.Method)
		return
	}
	var rest []string
	switch {
	case parts[0] == "api" && len(parts) >= 2:
		req.Version = parts[1]
		rest = parts[2:]
	case parts[0] == "apis" && len(parts) >= 3:
		req.Group, req.Version = parts[1], parts[2]
		rest = parts[3:]
	default:
		req.Verb = nonResourceVerb(req.Method)
		return
	}
	if len(rest) == 0 {
		req.Verb = nonResourceVerb(req.Method)
		return
	}
	// Deprecated /watch/ prefix.
	if rest[0] == "watch" {
		req.Watch = true
		rest = rest[1:]
	}
	// namespaces/<ns>/<resource>/... except the namespace object itself.
	nsSub := len(rest) == 3 && rest[0] == "namespaces" && (rest[2] == "status" || rest[2] == "finalize")
	if len(rest) >= 3 && rest[0] == "namespaces" && !nsSub {
		req.Namespace = rest[1]
		rest = rest[2:]
	} else if len(rest) >= 2 && rest[0] == "namespaces" {
		req.Name = rest[1] // the Namespace object, or its status/finalize
		req.Resource = "namespaces"
		if nsSub {
			req.Subresource = rest[2]
		}
		rest = rest[2:]
		req.IsResource = true
		setVerb(req, q)
		return
	}
	if len(rest) == 0 {
		req.Verb = nonResourceVerb(req.Method)
		return
	}
	req.IsResource = true
	req.Resource = rest[0]
	if len(rest) >= 2 {
		req.Name = rest[1]
	}
	if len(rest) >= 3 {
		req.Subresource = rest[2]
	}
	if req.Resource == "namespaces" && len(rest) >= 3 {
		// /api/v1/namespaces/<name>/status or /finalize
		req.Namespace = ""
	}
	setVerb(req, q)
}

func setVerb(req *Request, q url.Values) {
	if queryBool(q["watch"]) {
		req.Watch = true
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		switch {
		case req.Watch:
			req.Verb = "watch"
		case req.Name == "":
			req.Verb = "list"
		default:
			req.Verb = "get"
		}
	case http.MethodPost:
		req.Verb = "create"
	case http.MethodPut:
		req.Verb = "update"
	case http.MethodPatch:
		req.Verb = "patch"
	case http.MethodDelete:
		if req.Name == "" {
			req.Verb = "deletecollection"
		} else {
			req.Verb = "delete"
		}
	default:
		req.Verb = strings.ToLower(req.Method)
	}
	if c, ok := connectSubresources[req.Subresource]; ok && req.Resource != "" {
		// pods/ephemeralcontainers is a write (PATCH) as powerful as exec.
		req.Verb = c
		if c == "exec" || c == "attach" {
			req.ExecCommand = q["command"]
		}
		if c == "portforward" {
			req.Ports = q["ports"]
		}
	}
	// services/<name>:<port>/proxy and nodes/<name>/proxy/... both end up here.
}

// queryBool reads a boolean query parameter the way the API server does
// (Convert_Slice_string_To_bool in apimachinery): only the first value
// counts, and anything but "0" and "false" (any case) is true, the empty
// string included. kube-belay
// used to accept only true and 1, so watch=yes was classed as a list
// (R2-L2 of the round-2 review).
func queryBool(v []string) bool {
	if len(v) == 0 {
		return false
	}
	switch {
	case v[0] == "0", strings.EqualFold(v[0], "false"):
		return false
	}
	return true
}

func nonResourceVerb(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "get"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		return "delete"
	}
	return strings.ToLower(method)
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

var reviews = map[string]bool{
	"authorization.k8s.io/selfsubjectaccessreviews":  true,
	"authorization.k8s.io/selfsubjectrulesreviews":   true,
	"authorization.k8s.io/subjectaccessreviews":      true,
	"authorization.k8s.io/localsubjectaccessreviews": true,
	"authentication.k8s.io/selfsubjectreviews":       true,
}

// IsUpgrade reports whether the headers ask to switch protocols.
func IsUpgrade(h http.Header) bool {
	return strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade") && h.Get("Upgrade") != ""
}

func classOf(r *Request) Class {
	if len(r.Impersonation) > 0 {
		return Impersonation
	}
	if r.Upgrade {
		// Only exec, attach, port-forward and proxy switch protocols. An
		// upgrade anywhere else (a console or VNC subresource of an
		// aggregated API, a write that would stream its body) is not
		// something kube-belay can read, so it is asked as unknown.
		if _, ok := connectSubresources[r.Subresource]; !ok || !r.IsResource {
			if r.IsResource && r.Subresource == "" && (r.Verb == "list" || r.Verb == "watch") {
				// A WebSocket watch of a collection is still a read.
				if r.GroupResource() == "secrets" {
					return SensitiveRead
				}
				return Read
			}
			return Unknown
		}
	}
	if !r.IsResource {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return Discovery
		}
		return Unknown
	}
	gr := r.GroupResource()
	switch {
	case gr == "serviceaccounts" && r.Subresource == "token" && r.Verb == "create",
		gr == "certificates.k8s.io/certificatesigningrequests" && (r.Verb == "create" || r.Subresource == "approval"),
		gr == "authentication.k8s.io/tokenreviews":
		return Credential
	case reviews[gr] && r.Verb == "create":
		return Review
	}
	if _, ok := connectSubresources[r.Subresource]; ok {
		return Connect
	}
	switch r.Verb {
	case "get", "list", "watch":
		if gr == "secrets" {
			return SensitiveRead
		}
		return Read
	case "create", "update", "patch", "delete", "deletecollection":
		if r.DryRun {
			return DryRun
		}
		return Write
	}
	return Unknown
}

// Fingerprint identifies "the same request again": method, path, query
// without dryRun, and the body. A late approval is stored under it.
func (r *Request) Fingerprint(context string) string {
	q, _ := url.ParseQuery(r.RawQuery)
	q.Del("dryRun")
	method := r.Method
	if r.Class == Connect && (method == http.MethodGet || method == http.MethodPost) {
		// exec and port-forward go as GET over WebSocket and as POST over
		// SPDY; kubectl retries one with the other on the same URL.
		method = "CONNECT"
	}
	h := sha256.New()
	for _, s := range []string{context, method, r.Path, q.Encode(), r.BodySHA256} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
