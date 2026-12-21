package blast

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

func rbacRig(objs ...map[string]any) (*Calculator, *dynamicfake.FakeDynamicClient) {
	kinds := map[schema.GroupVersionResource]string{
		rbacGVR("clusterrolebindings"): "ClusterRoleBindingList", rbacGVR("rolebindings"): "RoleBindingList",
		rbacGVR("clusterroles"): "ClusterRoleList", rbacGVR("roles"): "RoleList",
	}
	var ro []runtime.Object
	for _, o := range objs {
		ro = append(ro, u(o))
	}
	f := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, ro...)
	return &Calculator{Dynamic: f, Budget: time.Second}, f
}

func rbacObj(kind, ns, name string) map[string]any {
	m := map[string]any{"name": name}
	if ns != "" {
		m["namespace"] = ns
	}
	return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": m}
}

func binding(ns, name, roleKind, role string, subject map[string]any) map[string]any {
	kind := "ClusterRoleBinding"
	if ns != "" {
		kind = "RoleBinding"
	}
	b := rbacObj(kind, ns, name)
	b["roleRef"] = map[string]any{"kind": roleKind, "name": role}
	b["subjects"] = []any{subject}
	return b
}

func TestAccountPower(t *testing.T) {
	sa := func(ns, n string) map[string]any {
		return map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": n}
	}
	group := func(n string) map[string]any { return map[string]any{"kind": "Group", "name": n} }
	objs := []map[string]any{
		rbacObj("ClusterRole", "", "root"), rbacObj("ClusterRole", "", "everyone"), rbacObj("ClusterRole", "", "nsgroup"),
		rbacObj("ClusterRole", "", "asuser"), rbacObj("Role", "shop", "local"), rbacObj("Role", "other", "far"),
		binding("", "b1", "ClusterRole", "root", sa("shop", "ops")),
		binding("", "b1-again", "ClusterRole", "root", sa("shop", "ops")),
		binding("", "b2", "ClusterRole", "everyone", group("system:serviceaccounts")),
		binding("", "b3", "ClusterRole", "nsgroup", group("system:serviceaccounts:shop")),
		binding("", "b4", "ClusterRole", "asuser", map[string]any{"kind": "User", "name": "system:serviceaccount:shop:ops"}),
		binding("", "gone", "ClusterRole", "no-such-role", sa("shop", "ops")),
		binding("", "x1", "ClusterRole", "root", sa("other", "ops")),
		binding("", "x2", "ClusterRole", "root", group("system:serviceaccounts:other")),
		binding("shop", "r1", "Role", "local", sa("shop", "ops")),
		binding("other", "r2", "Role", "far", sa("shop", "ops")),
	}
	c, _ := rbacRig(objs...)
	p := c.AccountPower(context.Background(), "shop", "ops")
	got := map[string]bool{}
	for _, g := range p.Grants {
		if g.Role == nil {
			t.Errorf("role of %+v was not read", g)
		}
		got[g.Namespace+"/"+g.RoleName] = true
	}
	for _, w := range []string{"/root", "/everyone", "/nsgroup", "/asuser", "shop/local", "other/far"} {
		if !got[w] {
			t.Errorf("%s is missing: %v", w, got)
		}
	}
	if len(p.Grants) != 6 || p.Unknown != "" {
		t.Fatalf("%+v", p)
	}
	if p = c.AccountPower(context.Background(), "third", "ops"); len(p.Grants) != 1 {
		t.Fatalf("an account of another namespace holds only what everyone does: %+v", p)
	}

	// Refused: the bindings of all namespaces, then of any kind, then a role.
	c, f := rbacRig(objs...)
	f.PrependReactor("list", "rolebindings", func(a clienttesting.Action) (bool, runtime.Object, error) {
		return a.GetNamespace() == "", nil, errors.New("forbidden")
	})
	p = c.AccountPower(context.Background(), "shop", "ops")
	if p.Unknown == "" || len(p.Grants) != 5 {
		t.Fatalf("falls back to the namespace and says so: %+v", p)
	}
	f.PrependReactor("list", "*", func(clienttesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("forbidden") })
	if p = c.AccountPower(context.Background(), "shop", "ops"); p.Unknown == "" || len(p.Grants) != 0 {
		t.Fatalf("nothing readable: %+v", p)
	}
	c, f = rbacRig(objs...)
	f.PrependReactor("get", "*", func(clienttesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("forbidden") })
	if p = c.AccountPower(context.Background(), "shop", "ops"); len(p.Grants) != 7 || p.Grants[0].Role != nil {
		t.Fatalf("a role that cannot be read stays, without rules: %+v", p)
	}
}

// From the review before v0.4.0: a list of every namespace that is cut
// after a page, and a slow list, must not hide the account's own namespace.
func TestAccountPowerPartialLists(t *testing.T) {
	sa := map[string]any{"kind": "ServiceAccount", "namespace": "shop", "name": "ops"}
	objs := []map[string]any{rbacObj("ClusterRole", "", "edit"), binding("shop", "mine", "ClusterRole", "edit", sa)}
	c, f := rbacRig(objs...)
	f.PrependReactor("list", "rolebindings", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() != "" {
			return false, nil, nil
		}
		if a.(clienttesting.ListActionImpl).ListOptions.Continue != "" {
			return true, nil, errors.New("page 2 fails")
		}
		l := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*u(binding("other", "x", "ClusterRole", "edit", map[string]any{"kind": "User", "name": "x"}))}}
		l.SetContinue("more")
		return true, l, nil
	})
	if p := c.AccountPower(context.Background(), "shop", "ops"); len(p.Grants) != 1 || p.Grants[0].Role == nil || p.Unknown == "" {
		t.Fatalf("a failed second page: %+v", p)
	}

	// The account itself can say that its pods get no token.
	off := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "off", "namespace": "shop"}, "automountServiceAccountToken": false}
	on := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "on", "namespace": "shop"}}
	c, _ = rbacRig(off, on)
	ctx := context.Background()
	if !c.GivesNoToken(ctx, "shop", "off") || c.GivesNoToken(ctx, "shop", "on") || c.GivesNoToken(ctx, "shop", "missing") {
		t.Fatal("GivesNoToken")
	}
}
