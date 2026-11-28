// Package kobj reads fields from Kubernetes objects decoded as
// map[string]any (unstructured JSON).
package kobj

import (
	"fmt"
	"strconv"
)

// Get walks the path and returns the value, or nil.
func Get(obj any, path ...string) any {
	cur := obj
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

// Str returns the string at path, or "" (numbers and bools are formatted).
func Str(obj any, path ...string) string {
	switch v := Get(obj, path...).(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(v, 10)
	case bool:
		return strconv.FormatBool(v)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// Map returns the map at path, or nil.
func Map(obj any, path ...string) map[string]any {
	m, _ := Get(obj, path...).(map[string]any)
	return m
}

// Slice returns the list at path, or nil.
func Slice(obj any, path ...string) []any {
	s, _ := Get(obj, path...).([]any)
	return s
}

// Int returns the number at path and whether it was set.
func Int(obj any, path ...string) (int64, bool) {
	switch v := Get(obj, path...).(type) {
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

// StringMap returns a map[string]string at path (non-strings are skipped).
func StringMap(obj any, path ...string) map[string]string {
	m := Map(obj, path...)
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// Kind, Name, Namespace, UID are metadata shortcuts.
func Kind(obj any) string      { return Str(obj, "kind") }
func Name(obj any) string      { return Str(obj, "metadata", "name") }
func Namespace(obj any) string { return Str(obj, "metadata", "namespace") }
func UID(obj any) string       { return Str(obj, "metadata", "uid") }

// Matches reports whether labels satisfy a simple equality selector. An
// empty selector matches nothing (a Service without a selector has no
// automatic endpoints).
func Matches(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
