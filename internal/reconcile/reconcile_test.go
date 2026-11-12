package reconcile

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/torob/vault-access-operator/internal/config"
	"github.com/torob/vault-access-operator/internal/vault"
)

// reconcileFake is deliberately small, but keeps the identity state written by
// Reconcile.  This lets these tests assert both role payloads and the source of
// human/workload authorization without making HTTP calls to Vault.
type reconcileFake struct {
	mounts      map[string]vault.Mount
	authMounts  map[string]vault.AuthMount
	authConfigs map[string]map[string]any
	authRoles   map[string][]string
	roles       map[string]vault.Role
	tunes       map[string]vault.Tune
	policies    map[string]vault.Policy
	entities    map[string]vault.Entity
	aliases     []vault.Alias

	roleWrites   map[string]map[string]any
	policyWrites map[string]string
	nextEntity   int
}

func newReconcileFake() *reconcileFake {
	return &reconcileFake{
		mounts: map[string]vault.Mount{
			"secrets/core": {Path: "secrets/core", Type: "kv", Options: map[string]any{"version": "2"}},
		},
		authMounts: map[string]vault.AuthMount{
			"oidc":       {Path: "oidc", Type: "oidc", Accessor: "auth_oidc_123"},
			"kubernetes": {Path: "kubernetes", Type: "kubernetes", Accessor: "auth_kubernetes_123"},
		},
		authConfigs: map[string]map[string]any{
			"oidc": {
				"oidc_discovery_url":  "https://zitadel.example.test",
				"oidc_client_id":      "client-id",
				"default_role":        config.ManagedOIDCRole,
				"oidc_response_mode":  "query",
				"oidc_response_types": []string{"code"},
			},
			"kubernetes": {
				"kubernetes_host": "https://10.0.0.1:443",
			},
		},
		authRoles: map[string][]string{
			"oidc":       {config.ManagedOIDCRole},
			"kubernetes": {"worker"},
		},
		roles: map[string]vault.Role{},
		tunes: map[string]vault.Tune{"oidc": {
			ListingVisibility: "unauth", DefaultLeaseTTL: 5 * time.Minute,
			MaxLeaseTTL: 5 * time.Minute, TokenType: "service",
		}},
		policies:     map[string]vault.Policy{},
		entities:     map[string]vault.Entity{},
		roleWrites:   map[string]map[string]any{},
		policyWrites: map[string]string{},
	}
}

func (f *reconcileFake) ListMounts(context.Context) (map[string]vault.Mount, error) {
	return f.mounts, nil
}
func (f *reconcileFake) GetMount(_ context.Context, path string) (vault.Mount, error) {
	m, ok := f.mounts[path]
	if !ok {
		return vault.Mount{}, vault.ErrNotFound
	}
	return m, nil
}
func (f *reconcileFake) ListAuthMounts(context.Context) (map[string]vault.AuthMount, error) {
	return f.authMounts, nil
}
func (f *reconcileFake) GetAuthMount(_ context.Context, path string) (vault.AuthMount, error) {
	m, ok := f.authMounts[path]
	if !ok {
		return vault.AuthMount{}, vault.ErrNotFound
	}
	return m, nil
}
func (f *reconcileFake) GetAuthConfig(_ context.Context, path string) (map[string]any, error) {
	c, ok := f.authConfigs[path]
	if !ok {
		return nil, vault.ErrNotFound
	}
	return c, nil
}
func (f *reconcileFake) GetAuthTune(_ context.Context, path string) (vault.Tune, error) {
	t, ok := f.tunes[path]
	if !ok {
		return vault.Tune{}, vault.ErrNotFound
	}
	return t, nil
}
func (f *reconcileFake) ListAuthRoles(_ context.Context, path string) ([]string, error) {
	return append([]string(nil), f.authRoles[path]...), nil
}
func (f *reconcileFake) GetAuthRole(_ context.Context, path, role string) (vault.Role, error) {
	r, ok := f.roles[path+"/"+role]
	if !ok {
		// The fake only needs to prove that preflight can read the inventory.
		return vault.Role{Name: role, Data: map[string]any{}}, nil
	}
	return r, nil
}
func (f *reconcileFake) ListPolicies(context.Context) ([]string, error) {
	out := make([]string, 0, len(f.policies))
	for n := range f.policies {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}
func (f *reconcileFake) GetPolicy(_ context.Context, name string) (vault.Policy, error) {
	p, ok := f.policies[name]
	if !ok {
		return vault.Policy{}, vault.ErrNotFound
	}
	return p, nil
}
func (f *reconcileFake) ListEntities(context.Context) ([]vault.Entity, error) {
	out := make([]vault.Entity, 0, len(f.entities))
	for _, e := range f.entities {
		out = append(out, e)
	}
	return out, nil
}
func (f *reconcileFake) GetEntity(_ context.Context, id string) (vault.Entity, error) {
	e, ok := f.entities[id]
	if !ok {
		return vault.Entity{}, vault.ErrNotFound
	}
	return e, nil
}
func (f *reconcileFake) ListAliases(context.Context) ([]vault.Alias, error) {
	return append([]vault.Alias(nil), f.aliases...), nil
}
func (f *reconcileFake) GetAlias(_ context.Context, id string) (vault.Alias, error) {
	for _, a := range f.aliases {
		if a.ID == id {
			return a, nil
		}
	}
	return vault.Alias{}, vault.ErrNotFound
}

func (f *reconcileFake) WritePolicy(_ context.Context, name, rules string) error {
	f.policyWrites[name] = rules
	f.policies[name] = vault.Policy{Name: name, Rules: rules}
	return nil
}
func (f *reconcileFake) DeletePolicy(_ context.Context, name string) error {
	delete(f.policies, name)
	return nil
}
func (f *reconcileFake) WriteAuthRole(_ context.Context, mount, role string, data map[string]any) error {
	f.roleWrites[mount+"/"+role] = data
	f.roles[mount+"/"+role] = vault.Role{Name: role, Data: data}
	return nil
}
func (f *reconcileFake) DeleteAuthRole(_ context.Context, mount, role string) error {
	delete(f.roles, mount+"/"+role)
	return nil
}
func (f *reconcileFake) WriteAuthTune(_ context.Context, mount string, fields map[string]any) error {
	return nil
}
func (f *reconcileFake) WriteAuthConfig(_ context.Context, mount string, fields map[string]any) error {
	f.authConfigs[mount] = fields
	return nil
}
func (f *reconcileFake) CreateEntity(_ context.Context, name string, policies []string) (vault.Entity, error) {
	f.nextEntity++
	e := vault.Entity{ID: fmt.Sprintf("entity-%d", f.nextEntity), Name: name, Policies: append([]string(nil), policies...)}
	f.entities[e.ID] = e
	return e, nil
}
func (f *reconcileFake) UpdateEntity(_ context.Context, id string, fields map[string]any) error {
	e, ok := f.entities[id]
	if !ok {
		return vault.ErrNotFound
	}
	if name, ok := fields["name"].(string); ok {
		e.Name = name
	}
	if policies, ok := fields["policies"].([]string); ok {
		e.Policies = append([]string(nil), policies...)
	}
	f.entities[id] = e
	return nil
}
func (f *reconcileFake) DeleteEntity(_ context.Context, id string) error {
	delete(f.entities, id)
	return nil
}
func (f *reconcileFake) CreateAlias(_ context.Context, name, accessor, entityID string) (vault.Alias, error) {
	a := vault.Alias{ID: "alias-" + entityID, Name: name, MountAccessor: accessor, CanonicalID: entityID}
	f.aliases = append(f.aliases, a)
	return a, nil
}
func (f *reconcileFake) DeleteAlias(_ context.Context, id string) error {
	for i, a := range f.aliases {
		if a.ID == id {
			f.aliases = append(f.aliases[:i], f.aliases[i+1:]...)
			return nil
		}
	}
	return vault.ErrNotFound
}

func testDocument() *config.Document {
	return &config.Document{
		Vault:          config.Vault{Address: "https://vault.example.test:8443"},
		SecretBackends: []config.SecretBackend{{MountPath: "secrets/core"}},
		OIDC: config.OIDC{
			MountPath:            "oidc",
			IdentityClaim:        "email",
			RequireVerifiedEmail: true,
			TokenTTL:             5 * time.Minute,
			BaselineAccess: []config.AccessRule{
				{Backend: "secrets/core", Paths: []string{"*"}, Permissions: []string{"list"}},
			},
			Users: []config.User{
				{Email: "alice@example.test", Access: []config.AccessRule{
					{Backend: "secrets/core", Paths: []string{"app/password"}, Permissions: []string{"read"}},
				}},
			},
		},
		KubernetesAuth: []config.KubernetesAuthMount{{
			MountPath: "kubernetes",
			Roles: []config.KubernetesRole{{
				Name:           "worker",
				ServiceAccount: config.ServiceAccount{Name: "worker", Namespace: "apps"},
				Audience:       config.DefaultAudience,
				TokenTTL:       time.Hour,
				Access: []config.AccessRule{{
					Backend: "secrets/core", Paths: []string{"app/password"}, Permissions: []string{"read"},
				}},
			}},
		}},
	}
}

func runReconcileTest(t *testing.T) (*reconcileFake, *config.Document) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	f := newReconcileFake()
	d := testDocument()
	if err := config.Validate(d); err != nil {
		t.Fatalf("test document is invalid: %v", err)
	}
	if _, err := Reconcile(context.Background(), f, d, ""); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	return f, d
}

func boolField(t *testing.T, data map[string]any, key string) bool {
	t.Helper()
	v, ok := data[key].(bool)
	if !ok {
		t.Fatalf("role field %q has type %T, want bool", key, data[key])
	}
	return v
}

func assertEmptyPolicies(t *testing.T, data map[string]any) {
	t.Helper()
	switch v := data["token_policies"].(type) {
	case []string:
		if len(v) != 0 {
			t.Fatalf("token_policies = %v, want empty", v)
		}
	case []any:
		if len(v) != 0 {
			t.Fatalf("token_policies = %v, want empty", v)
		}
	default:
		t.Fatalf("token_policies has type %T, want empty string slice", data["token_policies"])
	}
}

func TestOIDCAndKubernetesRolesControlDefaultPolicy(t *testing.T) {
	f, _ := runReconcileTest(t)
	oidc, ok := f.roleWrites["oidc/"+config.ManagedOIDCRole]
	if !ok {
		t.Fatal("OIDC role was not reconciled")
	}
	if got := boolField(t, oidc, "token_no_default_policy"); got {
		t.Fatal("OIDC role token_no_default_policy = true, want false")
	}
	assertEmptyPolicies(t, oidc)

	kube, ok := f.roleWrites["kubernetes/worker"]
	if !ok {
		t.Fatal("Kubernetes role was not reconciled")
	}
	if got := boolField(t, kube, "token_no_default_policy"); got {
		t.Fatal("Kubernetes role token_no_default_policy = true, want false")
	}
	assertEmptyPolicies(t, kube)
}

func TestHumanAuthorizationComesFromIdentityPolicies(t *testing.T) {
	f, d := runReconcileTest(t)
	_, userEntityName := config.UserNames(d.OIDC.MountPath, d.OIDC.Users[0].Email)
	var human *vault.Entity
	for _, e := range f.entities {
		if e.Name == userEntityName {
			copy := e
			human = &copy
			break
		}
	}
	if human == nil {
		t.Fatalf("managed human entity %q was not created", userEntityName)
	}
	baseline := config.BaselinePolicyName()
	userPolicy, _ := config.UserNames(d.OIDC.MountPath, d.OIDC.Users[0].Email)
	if !contains(human.Policies, baseline) || !contains(human.Policies, userPolicy) {
		t.Fatalf("human entity policies = %v, want %q and %q", human.Policies, baseline, userPolicy)
	}
	if f.policyWrites[baseline] == "" || f.policyWrites[userPolicy] == "" {
		t.Fatalf(
			"identity policies were not compiled and written: baseline=%q user=%q",
			f.policyWrites[baseline], f.policyWrites[userPolicy],
		)
	}

	workloadName := config.WorkloadEntityName(config.WorkloadHash("kubernetes", "apps", "worker"))
	var workload *vault.Entity
	for _, e := range f.entities {
		if e.Name == workloadName {
			copy := e
			workload = &copy
			break
		}
	}
	if workload == nil {
		t.Fatalf("managed workload entity %q was not created", workloadName)
	}
	workloadPolicy := config.WorkloadPolicyName(config.RoleHash("kubernetes", "worker"))
	if len(workload.Policies) != 1 || workload.Policies[0] != workloadPolicy {
		t.Fatalf("workload entity policies = %v, want [%q]", workload.Policies, workloadPolicy)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// restrictedPolicyReader models the bootstrap ACL: it lists every policy but
// allows a read only on a vao-* policy. A read of any other name is an error.
type restrictedPolicyReader struct {
	*reconcileFake
	reads []string
}

func (r *restrictedPolicyReader) GetPolicy(ctx context.Context, name string) (vault.Policy, error) {
	r.reads = append(r.reads, name)
	if !vault.IsVAOName(name) {
		return vault.Policy{}, fmt.Errorf("permission denied reading policy %q", name)
	}
	return r.reconcileFake.GetPolicy(ctx, name)
}

func TestPreflightReadsOnlyVAOPolicies(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	f := newReconcileFake()
	f.policies["default"] = vault.Policy{Name: "default"}
	f.policies["root"] = vault.Policy{Name: "root"}
	f.policies["admin-vault-access-operator"] = vault.Policy{Name: "admin-vault-access-operator"}
	f.policies["vao-user-stale"] = vault.Policy{Name: "vao-user-stale"}
	c := &restrictedPolicyReader{reconcileFake: f}
	d := testDocument()
	if err := config.Validate(d); err != nil {
		t.Fatalf("test document is invalid: %v", err)
	}
	if _, err := Reconcile(context.Background(), c, d, ""); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	for _, name := range c.reads {
		if !vault.IsVAOName(name) {
			t.Errorf("GetPolicy was called for non-VAO policy %q", name)
		}
	}
	if !contains(c.reads, "vao-user-stale") {
		t.Errorf("GetPolicy reads = %v, want the vao-user-stale read", c.reads)
	}
	// Unmanaged policies stay untouched, and the stale managed policy goes.
	for _, name := range []string{"default", "root", "admin-vault-access-operator"} {
		if _, ok := f.policies[name]; !ok {
			t.Errorf("unmanaged policy %q was deleted", name)
		}
	}
	if _, ok := f.policies["vao-user-stale"]; ok {
		t.Error("stale vao-user-stale policy was not deleted")
	}
}

func TestCallbackComesFromAddressNotAPIAddress(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	f := newReconcileFake()
	d := testDocument()
	d.Vault.APIAddress = "http://vault-active.vault.svc:8200"
	if err := config.Validate(d); err != nil {
		t.Fatalf("test document is invalid: %v", err)
	}
	if _, err := Reconcile(context.Background(), f, d, ""); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	role, ok := f.roleWrites["oidc/"+config.ManagedOIDCRole]
	if !ok {
		t.Fatal("OIDC role was not reconciled")
	}
	want := "https://vault.example.test:8443/ui/vault/auth/oidc/oidc/callback"
	uris, _ := role["allowed_redirect_uris"].([]string)
	if len(uris) != 1 || uris[0] != want {
		t.Fatalf("allowed_redirect_uris = %v, want [%s]", role["allowed_redirect_uris"], want)
	}
}
