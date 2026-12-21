package blast

import (
	"context"
	"fmt"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/kobj"
)

func rbacGVR(resource string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: resource}
}

// MaxRoles is how many different roles of one service account are read.
const MaxRoles = 40

// AccountPower is what RBAC binds to a service account.
type AccountPower struct {
	Namespace string  `json:"ns"`
	Name      string  `json:"name"`
	Grants    []Grant `json:"grants,omitempty"`
	// Unknown says what could not be read ("" when everything was): the
	// account may hold more than Grants.
	Unknown string `json:"unknown,omitempty"`
}

// Grant is one role an account holds.
type Grant struct {
	Namespace string         `json:"ns,omitempty"` // "" is the whole cluster
	RoleKind  string         `json:"roleKind"`
	RoleName  string         `json:"roleName"`
	Role      map[string]any `json:"-"` // nil when it could not be read
}

// AccountPower reads the roles bound to service account ns/name: by name,
// as a user, or through the groups every service account is in; in the
// whole cluster and in any namespace. A binding whose role does not exist
// grants nothing and is left out.
func (c *Calculator) AccountPower(ctx context.Context, ns, name string) *AccountPower {
	p := &AccountPower{Namespace: ns, Name: name}
	unknown := func(format string, args ...any) {
		if p.Unknown == "" {
			p.Unknown = fmt.Sprintf(format, args...)
		}
	}
	// Side by side, so that a slow or refused list does not take the others
	// with it. The account's own namespace is listed on its own as well: a
	// cut or refused list of every namespace must not hide what is there.
	lists := []struct {
		resource, ns, missing string
		items                 []map[string]any
		ok                    bool
	}{
		{resource: "clusterrolebindings", missing: "could not list every ClusterRoleBinding"},
		{resource: "rolebindings", missing: "could not list the RoleBindings of every namespace"},
		{resource: "rolebindings", ns: ns, missing: "could not list the RoleBindings of " + ns},
	}
	lctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	var wg sync.WaitGroup
	for i := range lists {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l := &lists[i]
			l.items, l.ok = (&walker{c: c, b: &Blast{}, ctx: lctx}).list(rbacGVR(l.resource), l.ns)
		}()
	}
	wg.Wait()
	var bindings []map[string]any
	for i, l := range lists {
		bindings = append(bindings, l.items...)
		if !l.ok && (i != 2 || !lists[1].ok) {
			unknown("%s", l.missing)
		}
	}
	rctx, cancelRoles := context.WithTimeout(ctx, c.budget())
	defer cancelRoles()

	type read struct {
		role map[string]any
		gone bool
	}
	roles, granted := map[string]read{}, map[string]bool{}
	for _, b := range bindings {
		if !binds(b, ns, name) {
			continue
		}
		g := Grant{Namespace: kobj.Namespace(b), RoleKind: kobj.Str(b, "roleRef", "kind"), RoleName: kobj.Str(b, "roleRef", "name")}
		k := g.RoleKind + "/" + g.RoleName
		if g.RoleKind == "Role" {
			k += "/" + g.Namespace
		}
		r, seen := roles[k]
		if !seen && len(roles) < MaxRoles {
			var err error
			r.role, err = c.role(rctx, g)
			r.gone = apierrors.IsNotFound(err)
			roles[k] = r
		}
		if r.gone || granted[k+"@"+g.Namespace] {
			continue
		}
		granted[k+"@"+g.Namespace] = true
		g.Role = r.role
		p.Grants = append(p.Grants, g)
	}
	return p
}

// GivesNoToken reports whether service account ns/name says that its pods
// get no token (automountServiceAccountToken false). A pod spec that sets
// the field itself wins over it. An account that cannot be read may give one.
func (c *Calculator) GivesNoToken(ctx context.Context, ns, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	o, err := c.Dynamic.Resource(schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	return err == nil && kobj.Get(o.Object, "automountServiceAccountToken") == false
}

func (c *Calculator) role(ctx context.Context, g Grant) (map[string]any, error) {
	if g.RoleKind == "Role" {
		o, err := c.Dynamic.Resource(rbacGVR("roles")).Namespace(g.Namespace).Get(ctx, g.RoleName, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return o.Object, nil
	}
	o, err := c.Dynamic.Resource(rbacGVR("clusterroles")).Get(ctx, g.RoleName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return o.Object, nil
}

// binds reports whether a binding has service account ns/name among its
// subjects.
func binds(binding map[string]any, ns, name string) bool {
	for _, s := range kobj.Slice(binding, "subjects") {
		n := kobj.Str(s, "name")
		switch kobj.Str(s, "kind") {
		case "ServiceAccount":
			if n == name && kobj.Str(s, "namespace") == ns {
				return true
			}
		case "User":
			if n == "system:serviceaccount:"+ns+":"+name {
				return true
			}
		case "Group":
			if n == "system:serviceaccounts" || n == "system:serviceaccounts:"+ns || n == "system:authenticated" {
				return true
			}
		}
	}
	return false
}
