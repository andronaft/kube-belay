package consequence

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// The context of a quiet scale up or image upgrade: the Deployment around
// the diff. Since review round 6 it is checked against a closed allowlist,
// key by key, not against a list of what to refuse: a key kube-belay does
// not list (or one a newer API adds) asks. The lists are in docs/quiet.md
// with a reason each.

// allowedValue checks one value; "" when allowed, else why not.
type allowedValue func(v any) string

func anyValue(any) string { return "" }

func onlyFalse(v any) string {
	if v == nil || v == false {
		return ""
	}
	return "is set"
}

func oneOf(vals ...string) allowedValue {
	return func(v any) string {
		s, _ := v.(string)
		for _, x := range vals {
			if s == x {
				return ""
			}
		}
		return fmt.Sprintf("is %v", v)
	}
}

func onlyNull(v any) string {
	if v == nil {
		return ""
	}
	return "is set"
}

// object checks a map whose keys must all be in allowed.
func object(allowed map[string]allowedValue) allowedValue {
	return func(v any) string {
		if v == nil {
			return ""
		}
		m, ok := v.(map[string]any)
		if !ok {
			return "is not an object"
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			check, ok := allowed[k]
			if !ok {
				return k + " is not on quiet mode's list"
			}
			if why := check(m[k]); why != "" {
				return k + " " + why
			}
		}
		return ""
	}
}

// eachOf checks every entry of a list.
func eachOf(entry allowedValue) allowedValue {
	return func(v any) string {
		if v == nil {
			return ""
		}
		l, ok := v.([]any)
		if !ok {
			return "is not a list"
		}
		for i, e := range l {
			if why := entry(e); why != "" {
				return fmt.Sprintf("[%d] %s", i, why)
			}
		}
		return ""
	}
}

// noControlPlane refuses node selection or tolerations that reach the
// control-plane nodes, and a toleration of every taint.
func noControlPlane(inner allowedValue) allowedValue {
	return func(v any) string {
		if why := inner(v); why != "" {
			return why
		}
		b, _ := json.Marshal(v)
		s := string(b)
		for _, w := range []string{"node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"} {
			if strings.Contains(s, w) {
				return "reaches the control-plane nodes (" + w + ")"
			}
		}
		return ""
	}
}

func tolerations(v any) string {
	if v == nil {
		return ""
	}
	l, ok := v.([]any)
	if !ok {
		return "is not a list"
	}
	for i, e := range l {
		if kobj.Str(e, "key") == "" && kobj.Str(e, "operator") == "Exists" {
			return fmt.Sprintf("[%d] tolerates every taint", i)
		}
	}
	return ""
}

func both(a, b allowedValue) allowedValue {
	return func(v any) string {
		if why := a(v); why != "" {
			return why
		}
		return b(v)
	}
}

var seccompRuntimeDefault = object(map[string]allowedValue{"type": oneOf("RuntimeDefault")})

var podSecurityContext = object(map[string]allowedValue{
	"runAsNonRoot": anyValue, "runAsUser": anyValue, "runAsGroup": anyValue, "fsGroup": anyValue,
	"supplementalGroups": anyValue, "fsGroupChangePolicy": anyValue, "seccompProfile": seccompRuntimeDefault,
})

var containerSecurityContext = object(map[string]allowedValue{
	"allowPrivilegeEscalation": onlyFalse, "privileged": onlyFalse, "readOnlyRootFilesystem": anyValue, "runAsNonRoot": anyValue,
	"seLinuxOptions": object(map[string]allowedValue{}), // only empty: hardened charts write {}
	"runAsUser":      anyValue, "runAsGroup": anyValue, "seccompProfile": seccompRuntimeDefault,
	"capabilities": object(map[string]allowedValue{"drop": anyValue}),
})

var containerPort = object(map[string]allowedValue{
	"name": anyValue, "containerPort": anyValue, "protocol": anyValue,
	"hostPort": func(v any) string {
		if n, ok := v.(float64); v == nil || ok && n == 0 {
			return ""
		}
		return "is set"
	},
})

var volumeMount = object(map[string]allowedValue{
	"name": anyValue, "mountPath": anyValue, "readOnly": anyValue, "subPath": anyValue, "subPathExpr": anyValue,
	"mountPropagation": oneOf("None"),
})

var resources = object(map[string]allowedValue{"limits": anyValue, "requests": anyValue})

func container(init bool) allowedValue {
	keys := map[string]allowedValue{
		"name": anyValue, "image": anyValue, "command": anyValue, "args": anyValue, "env": anyValue, "envFrom": anyValue,
		"ports": eachOf(containerPort), "resources": resources, "volumeMounts": eachOf(volumeMount),
		"livenessProbe": anyValue, "readinessProbe": anyValue, "startupProbe": anyValue, "lifecycle": anyValue,
		"imagePullPolicy": anyValue, "workingDir": anyValue, "stdin": onlyFalse, "stdinOnce": onlyFalse, "tty": onlyFalse,
		"terminationMessagePath": anyValue, "terminationMessagePolicy": anyValue, "securityContext": containerSecurityContext,
	}
	if init {
		keys["restartPolicy"] = oneOf("Always") // a sidecar
	}
	return object(keys)
}

var podSpec = object(map[string]allowedValue{
	"containers": eachOf(container(false)), "initContainers": eachOf(container(true)),
	"volumes":                       func(any) string { return "" }, // checked by nonLocalVolume
	"restartPolicy":                 oneOf("Always"),
	"terminationGracePeriodSeconds": anyValue,
	"dnsPolicy":                     oneOf("ClusterFirst", "Default"),
	"serviceAccountName":            anyValue, "serviceAccount": anyValue, "automountServiceAccountToken": anyValue,
	"securityContext":           podSecurityContext,
	"imagePullSecrets":          anyValue,
	"affinity":                  noControlPlane(anyValue),
	"nodeSelector":              noControlPlane(anyValue),
	"tolerations":               noControlPlane(tolerations),
	"topologySpreadConstraints": anyValue,
	"schedulerName":             oneOf("default-scheduler"),
	"enableServiceLinks":        anyValue,
	"hostname":                  anyValue, "subdomain": anyValue,
	"readinessGates": anyValue,
})

var deploymentSpec = object(map[string]allowedValue{
	"replicas": anyValue, "selector": anyValue, "minReadySeconds": anyValue, "revisionHistoryLimit": anyValue,
	"progressDeadlineSeconds": anyValue, "paused": onlyFalse,
	"strategy": object(map[string]allowedValue{
		"type":          oneOf("RollingUpdate"),
		"rollingUpdate": object(map[string]allowedValue{"maxSurge": anyValue, "maxUnavailable": anyValue}),
	}),
	"template": object(map[string]allowedValue{
		"metadata": object(map[string]allowedValue{"labels": anyValue, "annotations": anyValue, "creationTimestamp": onlyNull}),
		"spec":     podSpec,
	}),
})

// QuietTemplate says why a Deployment's spec is not one around which a
// quiet scale up or image upgrade may pass ("" when it is): every key of
// its spec and pod template must be on the allowlist with an allowed value,
// every volume pod-local, and KB141's pod risks none.
func QuietTemplate(d map[string]any) string {
	if d == nil {
		return "the Deployment could not be read"
	}
	if why := deploymentSpec(kobj.Get(d, "spec")); why != "" {
		return "the Deployment's spec." + why
	}
	if v := nonLocalVolume(d); v != "" {
		return "the Deployment's pods mount a " + v + " volume"
	}
	if r := PodRisks(kobj.Map(d, "spec", "template", "spec")); len(r) > 0 {
		return "the Deployment's pods reach their node: " + strings.Join(r, ", ")
	}
	return ""
}

// RolloutSettled says why the ReplicaSets a Deployment controls show a
// rollout that is not settled ("" when it is): more than one with pods,
// or the one with pods on a template other than the Deployment's. A scale
// up or a new template then also reaches the old ReplicaSets (the
// controller scales them proportionally: review round 6). rss are the
// ReplicaSets the Deployment owns; read false when they could not be
// listed in full.
func RolloutSettled(d map[string]any, rss []map[string]any, read bool) string {
	if !read {
		return "kube-belay could not list the Deployment's ReplicaSets"
	}
	var active []map[string]any
	for _, rs := range rss {
		if n, ok := kobj.Int(rs, "spec", "replicas"); ok && n > 0 {
			active = append(active, rs)
		}
	}
	switch {
	case len(active) > 1:
		return fmt.Sprintf("a rollout is in progress: %d ReplicaSets have pods", len(active))
	case len(active) == 1:
		rt := copyAny(kobj.Get(active[0], "spec", "template"))
		if l := kobj.Map(rt, "metadata", "labels"); l != nil {
			delete(l, "pod-template-hash")
		}
		var paths []qpath
		qdiff(rt, copyAny(kobj.Get(d, "spec", "template")), nil, &paths)
		if len(paths) > 0 {
			return "the running ReplicaSet's pods are not on the Deployment's current template (" + describePaths(paths) + ")"
		}
	}
	return ""
}

func copyAny(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}
