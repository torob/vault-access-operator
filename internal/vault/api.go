package vault

// This file is the production adapter.  It deliberately exposes only the
// control-plane endpoints needed by the reconciler; callers cannot use it to
// read secret data or mutate a secret engine.

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	api "github.com/hashicorp/vault/api"
)

type APIClient struct {
	client               *api.Client
	allowedAuthMounts    map[string]bool
	kubernetesAuthMounts map[string]bool
	bootstrapAuthMounts  map[string]bool
	allowedAccessors     map[string]bool
	aliasAccessors       map[string]string
}

// NewAPIClient constructs a Vault client from an exact HTTPS origin.  The
// token is optional so callers can authenticate through Kubernetes first.
func NewAPIClient(address, token string) (*APIClient, error) {
	u, err := url.Parse(address)
	if err != nil || invalidOrigin(address, u) {
		return nil, fmt.Errorf("invalid Vault address %q", address)
	}
	cfg := api.DefaultConfig()
	cfg.Address = address
	c, err := api.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create Vault client: %w", err)
	}
	if token != "" {
		c.SetToken(token)
	}
	return &APIClient{client: c, allowedAuthMounts: map[string]bool{}, kubernetesAuthMounts: map[string]bool{}, bootstrapAuthMounts: map[string]bool{}, allowedAccessors: map[string]bool{}, aliasAccessors: map[string]string{}}, nil
}

// NewClient is a concise compatibility alias for NewAPIClient.
func NewClient(address, token string) (*APIClient, error) { return NewAPIClient(address, token) }

func invalidOrigin(raw string, u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "%") {
		return true
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	if strings.Contains(u.Host, "[") && !strings.Contains(u.Host, "]") {
		return true
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return true
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return true
			}
		}
	}
	return false
}

// NewAPIClientFromClient wraps an already configured official client. It is
// useful for callers that need custom TLS transports or an httptest server;
// production code normally uses NewAPIClient.
func NewAPIClientFromClient(c *api.Client) (*APIClient, error) {
	if c == nil {
		return nil, fmt.Errorf("nil Vault client")
	}
	return &APIClient{client: c, allowedAuthMounts: map[string]bool{}, kubernetesAuthMounts: map[string]bool{}, bootstrapAuthMounts: map[string]bool{}, allowedAccessors: map[string]bool{}, aliasAccessors: map[string]string{}}, nil
}

func (c *APIClient) SetToken(token string) { c.client.SetToken(token) }

// SetAuthScopes must be called after offline validation and before writes. It
// is also useful for tests to verify that an attempted out-of-scope mutation is
// rejected locally.
func (c *APIClient) SetAuthScopes(oidc string, kubernetes []string) {
	c.allowedAuthMounts = map[string]bool{}
	c.kubernetesAuthMounts = map[string]bool{}
	c.bootstrapAuthMounts = map[string]bool{}
	if oidc != "" {
		c.allowedAuthMounts[oidc] = true
	}
	for _, p := range kubernetes {
		c.allowedAuthMounts[p] = true
		c.kubernetesAuthMounts[p] = true
	}
}

func (c *APIClient) SetAllowedAccessors(accessors []string) {
	c.allowedAccessors = map[string]bool{}
	for _, accessor := range accessors {
		if accessor != "" {
			c.allowedAccessors[accessor] = true
		}
	}
}

// AllowBootstrapMount permits login through the administrator-owned bootstrap
// mount while keeping configuration and role writes restricted to the scopes
// supplied to SetAuthScopes.
func (c *APIClient) AllowBootstrapMount(path string) {
	if path != "" {
		c.allowedAuthMounts[path] = true
		c.bootstrapAuthMounts[path] = true
	}
}

func (c *APIClient) login(ctx context.Context, path string, data map[string]interface{}) (map[string]interface{}, error) {
	secret, err := c.client.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		return nil, err
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, fmt.Errorf("Vault login returned no token")
	}
	return map[string]interface{}{"client_token": secret.Auth.ClientToken, "lease_duration": secret.Auth.LeaseDuration}, nil
}

// KubernetesLogin authenticates with a freshly read projected token. It does
// not accept a static reviewer token or call a secret endpoint.
func (c *APIClient) KubernetesLogin(ctx context.Context, mount, role, jwt string) (string, time.Duration, error) {
	if !c.allowedAuthMounts[mount] {
		return "", 0, fmt.Errorf("auth mount %q is outside configured scope", mount)
	}
	if role == "" || jwt == "" {
		return "", 0, fmt.Errorf("role and JWT are required")
	}
	secret, err := c.client.Logical().WriteWithContext(ctx, "auth/"+mount+"/login", map[string]interface{}{"role": role, "jwt": jwt})
	if err != nil {
		return "", 0, err
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", 0, fmt.Errorf("Vault login returned no token")
	}
	c.client.SetToken(secret.Auth.ClientToken)
	return secret.Auth.ClientToken, time.Duration(secret.Auth.LeaseDuration) * time.Second, nil
}

func (c *APIClient) read(ctx context.Context, path string) (map[string]interface{}, error) {
	s, err := c.client.Logical().ReadWithContext(ctx, path)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, ErrNotFound
	}
	return s.Data, nil
}

func (c *APIClient) list(ctx context.Context, path string) ([]string, error) {
	s, err := c.client.Logical().ListWithContext(ctx, path)
	if err != nil {
		return nil, err
	}
	if s == nil || s.Data == nil {
		return []string{}, nil
	}
	var out []string
	for _, key := range []string{"keys", "key_info"} {
		if xs, ok := s.Data[key].([]interface{}); ok {
			for _, x := range xs {
				if v, ok := x.(string); ok {
					out = append(out, v)
				}
			}
		}
		if xs, ok := s.Data[key].([]string); ok {
			out = append(out, xs...)
		}
	}
	sort.Strings(out)
	return unique(out), nil
}

func unique(in []string) []string {
	out := in[:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func (c *APIClient) ListMounts(ctx context.Context) (map[string]Mount, error) {
	d, err := c.read(ctx, "sys/mounts")
	if err != nil {
		return nil, err
	}
	out := map[string]Mount{}
	for raw, value := range d {
		path := strings.TrimSuffix(raw, "/")
		m := Mount{Path: path}
		if x, ok := value.(map[string]interface{}); ok {
			m.Type, _ = x["type"].(string)
			m.Accessor, _ = x["accessor"].(string)
			m.Description, _ = x["description"].(string)
			if o, ok := x["options"].(map[string]interface{}); ok {
				m.Options = o
			}
			if o, ok := x["options"].(map[string]string); ok {
				m.Options = map[string]interface{}{}
				for k, v := range o {
					m.Options[k] = v
				}
			}
		}
		out[path] = m
	}
	return out, nil
}

func (c *APIClient) GetMount(ctx context.Context, path string) (Mount, error) {
	ms, err := c.ListMounts(ctx)
	if err != nil {
		return Mount{}, err
	}
	m, ok := ms[strings.TrimSuffix(path, "/")]
	if !ok {
		return Mount{}, ErrNotFound
	}
	return m, nil
}

func (c *APIClient) ListAuthMounts(ctx context.Context) (map[string]AuthMount, error) {
	d, err := c.read(ctx, "sys/auth")
	if err != nil {
		return nil, err
	}
	out := map[string]AuthMount{}
	for raw, value := range d {
		path := strings.TrimSuffix(raw, "/")
		a := AuthMount{Path: path}
		if x, ok := value.(map[string]interface{}); ok {
			a.Type, _ = x["type"].(string)
			a.Accessor, _ = x["accessor"].(string)
		}
		out[path] = a
	}
	for path, mount := range out {
		if c.allowedAuthMounts[path] && !c.bootstrapAuthMounts[path] && mount.Accessor != "" {
			c.allowedAccessors[mount.Accessor] = true
		}
	}
	return out, nil
}
func (c *APIClient) GetAuthMount(ctx context.Context, path string) (AuthMount, error) {
	ms, err := c.ListAuthMounts(ctx)
	if err != nil {
		return AuthMount{}, err
	}
	m, ok := ms[strings.TrimSuffix(path, "/")]
	if !ok {
		return AuthMount{}, ErrNotFound
	}
	if cfg, e := c.GetAuthConfig(ctx, path); e == nil {
		m.Config = cfg
	}
	if t, e := c.GetAuthTune(ctx, path); e == nil {
		m.Tune = t
	}
	return m, nil
}
func (c *APIClient) GetAuthConfig(ctx context.Context, path string) (map[string]interface{}, error) {
	d, err := c.read(ctx, "auth/"+path+"/config")
	if err != nil {
		return nil, err
	}
	// Vault normally redacts this field, but never retain or expose it if an
	// alternate Vault implementation returns it.
	delete(d, "oidc_client_secret")
	delete(d, "client_secret")
	if v, ok := d["token_reviewer_jwt"].(string); ok {
		d["token_reviewer_jwt_present"] = v != ""
		delete(d, "token_reviewer_jwt")
	}
	if v, ok := d["kubernetes_ca_cert"].(string); ok {
		d["kubernetes_ca_cert_present"] = v != ""
		delete(d, "kubernetes_ca_cert")
	}
	return d, nil
}
func parseDuration(v interface{}) time.Duration {
	switch x := v.(type) {
	case int:
		return time.Duration(x) * time.Second
	case int64:
		return time.Duration(x) * time.Second
	case float64:
		return time.Duration(x) * time.Second
	case string:
		d, _ := time.ParseDuration(x)
		return d
	}
	return 0
}
func (c *APIClient) GetAuthTune(ctx context.Context, path string) (Tune, error) {
	d, err := c.read(ctx, "sys/auth/"+path+"/tune")
	if err != nil {
		return Tune{}, err
	}
	t := Tune{Fields: d}
	t.ListingVisibility, _ = d["listing_visibility"].(string)
	t.DefaultLeaseTTL = parseDuration(d["default_lease_ttl"])
	t.MaxLeaseTTL = parseDuration(d["max_lease_ttl"])
	t.TokenType, _ = d["token_type"].(string)
	return t, nil
}
func (c *APIClient) ListAuthRoles(ctx context.Context, path string) ([]string, error) {
	return c.list(ctx, "auth/"+path+"/role")
}
func (c *APIClient) GetAuthRole(ctx context.Context, path, role string) (Role, error) {
	d, e := c.read(ctx, "auth/"+path+"/role/"+role)
	if e != nil {
		return Role{}, e
	}
	return Role{Name: role, Data: d}, nil
}
func (c *APIClient) ListPolicies(ctx context.Context) ([]string, error) {
	return c.list(ctx, "sys/policies/acl")
}
func (c *APIClient) GetPolicy(ctx context.Context, name string) (Policy, error) {
	d, e := c.read(ctx, "sys/policies/acl/"+name)
	if e != nil {
		return Policy{}, e
	}
	r, _ := d["policy"].(string)
	if r == "" {
		r, _ = d["rules"].(string)
	}
	return Policy{Name: name, Rules: r}, nil
}

func asStrings(v interface{}) []string {
	var out []string
	switch x := v.(type) {
	case []interface{}:
		for _, i := range x {
			if s, ok := i.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, x...)
	}
	return out
}
func entityFrom(id string, d map[string]interface{}) Entity {
	e := Entity{ID: id, Metadata: map[string]string{}, Extra: d}
	e.Name, _ = d["name"].(string)
	e.Policies = asStrings(d["policies"])
	if md, ok := d["metadata"].(map[string]interface{}); ok {
		for k, v := range md {
			if s, ok := v.(string); ok {
				e.Metadata[k] = s
			}
		}
	}
	e.GroupIDs = asStrings(d["group_ids"])
	if rawAliases, ok := d["aliases"].([]interface{}); ok {
		for _, raw := range rawAliases {
			if a, ok := raw.(map[string]interface{}); ok {
				alias := Alias{}
				alias.ID, _ = a["id"].(string)
				alias.Name, _ = a["name"].(string)
				alias.MountAccessor, _ = a["mount_accessor"].(string)
				alias.CanonicalID, _ = a["canonical_id"].(string)
				e.Aliases = append(e.Aliases, alias)
			}
		}
	}
	return e
}
func (c *APIClient) ListEntities(ctx context.Context) ([]Entity, error) {
	ids, e := c.list(ctx, "identity/entity/id")
	if e != nil {
		return nil, e
	}
	out := make([]Entity, 0, len(ids))
	for _, id := range ids {
		x, e := c.GetEntity(ctx, id)
		if e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, nil
}
func (c *APIClient) GetEntity(ctx context.Context, id string) (Entity, error) {
	d, e := c.read(ctx, "identity/entity/id/"+id)
	if e != nil {
		return Entity{}, e
	}
	return entityFrom(id, d), nil
}
func (c *APIClient) ListAliases(ctx context.Context) ([]Alias, error) {
	ids, e := c.list(ctx, "identity/entity-alias/id")
	if e != nil {
		return nil, e
	}
	out := make([]Alias, 0, len(ids))
	for _, id := range ids {
		x, e := c.GetAlias(ctx, id)
		if e != nil {
			return nil, e
		}
		out = append(out, x)
		c.aliasAccessors[x.ID] = x.MountAccessor
	}
	return out, nil
}
func (c *APIClient) GetAlias(ctx context.Context, id string) (Alias, error) {
	d, e := c.read(ctx, "identity/entity-alias/id/"+id)
	if e != nil {
		return Alias{}, e
	}
	a := Alias{ID: id, Metadata: map[string]string{}}
	a.Name, _ = d["name"].(string)
	a.MountAccessor, _ = d["mount_accessor"].(string)
	a.CanonicalID, _ = d["canonical_id"].(string)
	if md, ok := d["metadata"].(map[string]interface{}); ok {
		for k, v := range md {
			if s, ok := v.(string); ok {
				a.Metadata[k] = s
			}
		}
	}
	return a, nil
}

func (c *APIClient) authAllowed(path string) error {
	if err := ValidateManagedMountPath(path); err != nil {
		return err
	}
	if !c.allowedAuthMounts[path] {
		return fmt.Errorf("auth mount %q is outside configured scope", path)
	}
	return nil
}

func (c *APIClient) mutationAuthAllowed(path string) error {
	if err := c.authAllowed(path); err != nil {
		return err
	}
	if c.bootstrapAuthMounts[path] {
		return fmt.Errorf("bootstrap auth mount %q is administrator-owned", path)
	}
	return nil
}

// EnableAuthMount enables a configured Kubernetes auth method. It is exposed
// as an optional capability so fake clients do not need to implement mutation
// of the Vault auth registry. OIDC mounts are intentionally never enabled by
// this adapter.
func (c *APIClient) EnableAuthMount(ctx context.Context, mount string) error {
	if e := c.mutationAuthAllowed(mount); e != nil {
		return e
	}
	if !c.kubernetesAuthMounts[mount] {
		return fmt.Errorf("only configured Kubernetes auth mounts may be enabled")
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "sys/auth/"+mount, map[string]interface{}{"type": "kubernetes"})
	return e
}
func roleNameOK(role string) bool {
	if role == "" || strings.Contains(role, "/") || role == "." || role == ".." {
		return false
	}
	for _, r := range role {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
func (c *APIClient) WritePolicy(ctx context.Context, name, rules string) error {
	if e := ValidateManagedPolicyName(name); e != nil {
		return e
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "sys/policies/acl/"+name, map[string]interface{}{"policy": rules})
	return e
}
func (c *APIClient) DeletePolicy(ctx context.Context, name string) error {
	if e := ValidateManagedPolicyName(name); e != nil {
		return e
	}
	_, e := c.client.Logical().DeleteWithContext(ctx, "sys/policies/acl/"+name)
	return e
}
func (c *APIClient) WriteAuthRole(ctx context.Context, mount, role string, data map[string]interface{}) error {
	if e := c.mutationAuthAllowed(mount); e != nil {
		return e
	}
	if !roleNameOK(role) {
		return fmt.Errorf("invalid role name")
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "auth/"+mount+"/role/"+role, data)
	return e
}
func (c *APIClient) DeleteAuthRole(ctx context.Context, mount, role string) error {
	if e := c.mutationAuthAllowed(mount); e != nil {
		return e
	}
	if !roleNameOK(role) {
		return fmt.Errorf("invalid role name")
	}
	_, e := c.client.Logical().DeleteWithContext(ctx, "auth/"+mount+"/role/"+role)
	return e
}
func (c *APIClient) WriteAuthTune(ctx context.Context, mount string, fields map[string]interface{}) error {
	if e := c.mutationAuthAllowed(mount); e != nil {
		return e
	}
	for k := range fields {
		if k != "listing_visibility" && k != "default_lease_ttl" && k != "max_lease_ttl" && k != "token_type" {
			return fmt.Errorf("tune field %q is not managed", k)
		}
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "sys/auth/"+mount+"/tune", fields)
	return e
}
func (c *APIClient) WriteAuthConfig(ctx context.Context, mount string, fields map[string]interface{}) error {
	if e := c.mutationAuthAllowed(mount); e != nil {
		return e
	}
	if !c.kubernetesAuthMounts[mount] {
		return fmt.Errorf("OIDC Configuration is administrator-owned")
	}
	for k := range fields {
		if k != "kubernetes_host" && k != "disable_local_ca_jwt" && k != "token_reviewer_jwt" && k != "kubernetes_ca_cert" {
			return fmt.Errorf("unsupported Kubernetes config field %q", k)
		}
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "auth/"+mount+"/config", fields)
	return e
}
func (c *APIClient) CreateEntity(ctx context.Context, name string, policies []string) (Entity, error) {
	if !IsVAOName(name) {
		return Entity{}, fmt.Errorf("entity name outside vao namespace")
	}
	d := map[string]interface{}{"name": name, "policies": SortedUnique(policies)}
	s, e := c.client.Logical().WriteWithContext(ctx, "identity/entity", d)
	if e != nil {
		return Entity{}, e
	}
	if s == nil {
		return Entity{}, fmt.Errorf("Vault returned no entity")
	}
	id, _ := s.Data["id"].(string)
	if id == "" {
		id, _ = s.Data["entity_id"].(string)
	}
	return Entity{ID: id, Name: name, Policies: SortedUnique(policies)}, nil
}
func (c *APIClient) UpdateEntity(ctx context.Context, id string, fields map[string]interface{}) error {
	if id == "" {
		return fmt.Errorf("entity id is empty")
	}
	_, e := c.client.Logical().WriteWithContext(ctx, "identity/entity/id/"+id, fields)
	return e
}
func (c *APIClient) DeleteEntity(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("entity id is empty")
	}
	_, e := c.client.Logical().DeleteWithContext(ctx, "identity/entity/id/"+id)
	return e
}
func (c *APIClient) CreateAlias(ctx context.Context, name, accessor, entityID string) (Alias, error) {
	if name == "" || accessor == "" || entityID == "" {
		return Alias{}, fmt.Errorf("alias name, accessor, and canonical ID are required")
	}
	if len(c.allowedAccessors) > 0 && !c.allowedAccessors[accessor] {
		return Alias{}, fmt.Errorf("alias accessor %q is outside configured auth scopes", accessor)
	}
	s, e := c.client.Logical().WriteWithContext(ctx, "identity/entity-alias", map[string]interface{}{"name": name, "mount_accessor": accessor, "canonical_id": entityID})
	if e != nil {
		return Alias{}, e
	}
	if s == nil {
		return Alias{}, fmt.Errorf("Vault returned no alias")
	}
	id, _ := s.Data["id"].(string)
	return Alias{ID: id, Name: name, MountAccessor: accessor, CanonicalID: entityID}, nil
}
func (c *APIClient) DeleteAlias(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("alias id is empty")
	}
	if len(c.allowedAccessors) > 0 && c.aliasAccessors[id] != "" && !c.allowedAccessors[c.aliasAccessors[id]] {
		return fmt.Errorf("alias %q is outside configured auth scopes", id)
	}
	_, e := c.client.Logical().DeleteWithContext(ctx, "identity/entity-alias/id/"+id)
	return e
}

// Keep strconv referenced for older Vault responses that encode TTLs as
// numeric strings; parseDuration is intentionally permissive for reads only.
var _ = strconv.IntSize
