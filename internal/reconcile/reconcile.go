// Package reconcile turns a validated config document into Vault operations.
// It is intentionally stateless: every run starts with a full read of the
// configured mounts, policies and identity objects and derives all writes from
// that snapshot.
package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/torob/vault-access-operator/internal/config"
	"github.com/torob/vault-access-operator/internal/kube"
	"github.com/torob/vault-access-operator/internal/policy"
	"github.com/torob/vault-access-operator/internal/vault"
)

type LiveState struct {
	Mounts       map[string]vault.Mount
	AuthMounts   map[string]vault.AuthMount
	AuthRoles    map[string][]string
	OIDCTune     vault.Tune
	Policies     map[string]vault.Policy
	Entities     map[string]vault.Entity
	Aliases      []vault.Alias
	Bootstrap    string
	OIDCAccessor string
}

type Action struct{ Kind, Object string }

type Report struct {
	Preflight *LiveState
	Actions   []Action
	Errors    []error
}

func (r *Report) add(kind, object string) {
	r.Actions = append(r.Actions, Action{Kind: kind, Object: object})
}

func (r *Report) Err() error {
	if len(r.Errors) == 0 {
		return nil
	}
	return errors.Join(r.Errors...)
}

// Preflight completes all feasible reads before any mutation. The bootstrap
// mount is deployment configuration, and is checked when supplied.
func Preflight(ctx context.Context, c vault.Client, d *config.Document, bootstrapMount string) (*LiveState, error) {
	if c == nil {
		return nil, fmt.Errorf("nil Vault client")
	}
	if d == nil {
		return nil, fmt.Errorf("nil desired configuration")
	}
	var validationErr error
	if bootstrapMount != "" {
		validationErr = config.ValidateWithBootstrap(d, bootstrapMount)
	} else {
		validationErr = config.Validate(d)
	}
	if err := validationErr; err != nil {
		return nil, fmt.Errorf("offline validation: %w", err)
	}
	s := &LiveState{
		Bootstrap:  strings.Trim(bootstrapMount, "/"),
		Mounts:     map[string]vault.Mount{},
		AuthMounts: map[string]vault.AuthMount{},
		AuthRoles:  map[string][]string{},
		Policies:   map[string]vault.Policy{},
		Entities:   map[string]vault.Entity{},
	}
	if s.Bootstrap != "" {
		for _, p := range append([]string{d.OIDC.MountPath}, kubernetesPaths(d)...) {
			if segmentPrefix(s.Bootstrap, p) {
				return nil, fmt.Errorf("bootstrap auth mount %q conflicts with configured mount %q", s.Bootstrap, p)
			}
		}
	}
	mounts, err := c.ListMounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("read secret mounts: %w", err)
	}
	s.Mounts = mounts
	for _, b := range d.SecretBackends {
		m, ok := mounts[b.MountPath]
		if !ok {
			return nil, fmt.Errorf("secret backend %q does not exist", b.MountPath)
		}
		if strings.ToLower(m.Type) != "kv" || !isKV2(m.Options) {
			return nil, fmt.Errorf("secret backend %q is not KV-v2", b.MountPath)
		}
	}
	auths, err := c.ListAuthMounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("read auth mounts: %w", err)
	}
	s.AuthMounts = auths
	if s.Bootstrap != "" {
		bm, ok := auths[s.Bootstrap]
		if !ok {
			return nil, fmt.Errorf("bootstrap auth mount %q does not exist", s.Bootstrap)
		}
		if !strings.EqualFold(bm.Type, "kubernetes") {
			return nil, fmt.Errorf("bootstrap auth mount %q is %s, want kubernetes", s.Bootstrap, bm.Type)
		}
	}
	om, ok := auths[d.OIDC.MountPath]
	if !ok {
		return nil, fmt.Errorf("OIDC auth mount %q does not exist", d.OIDC.MountPath)
	}
	if !strings.EqualFold(om.Type, "oidc") {
		return nil, fmt.Errorf("auth mount %q is %s, want oidc", d.OIDC.MountPath, om.Type)
	}
	s.OIDCAccessor = om.Accessor
	cfg, err := c.GetAuthConfig(ctx, d.OIDC.MountPath)
	if err != nil {
		return nil, fmt.Errorf("read OIDC configuration: %w", err)
	}
	// Never retain administrator client secrets, even if a nonstandard Vault
	// adapter returns a field that the official API redacts.
	delete(cfg, "oidc_client_secret")
	delete(cfg, "client_secret")
	if err := validateOIDCConfig(cfg); err != nil {
		return nil, err
	}
	if roles, e := c.ListAuthRoles(ctx, d.OIDC.MountPath); e != nil {
		return nil, fmt.Errorf("read OIDC roles: %w", e)
	} else {
		s.AuthRoles[d.OIDC.MountPath] = roles
		for _, role := range roles {
			if _, e := c.GetAuthRole(ctx, d.OIDC.MountPath, strings.TrimSuffix(role, "/")); e != nil {
				return nil, fmt.Errorf("read OIDC role %s: %w", role, e)
			}
		}
	}
	for _, m := range d.KubernetesAuth {
		am, ok := auths[m.MountPath]
		if !ok {
			if _, canEnable := c.(interface {
				EnableAuthMount(context.Context, string) error
			}); !canEnable {
				return nil, fmt.Errorf(
					"kubernetes auth mount %q does not exist and client cannot enable it",
					m.MountPath,
				)
			}
			// Enabling is deferred until Reconcile's apply phase. The rest of
			// preflight still completes all reads that are possible.
			s.AuthMounts[m.MountPath] = vault.AuthMount{Path: m.MountPath, Type: "kubernetes"}
			continue
		}
		if !strings.EqualFold(am.Type, "kubernetes") {
			return nil, fmt.Errorf("auth mount %q is %s, want kubernetes", m.MountPath, am.Type)
		}
		kcfg, e := c.GetAuthConfig(ctx, m.MountPath)
		if e != nil && !errors.Is(e, vault.ErrNotFound) {
			return nil, fmt.Errorf("read Kubernetes auth config %q: %w", m.MountPath, e)
		}
		if e == nil {
			auths[m.MountPath] = withAuthConfig(auths[m.MountPath], safeKubeConfig(kcfg))
		}
		roles, e := c.ListAuthRoles(ctx, m.MountPath)
		if e != nil {
			return nil, fmt.Errorf("read Kubernetes roles %q: %w", m.MountPath, e)
		}
		s.AuthRoles[m.MountPath] = roles
		for _, role := range roles {
			if _, e := c.GetAuthRole(ctx, m.MountPath, strings.TrimSuffix(role, "/")); e != nil {
				return nil, fmt.Errorf("read Kubernetes role %s/%s: %w", m.MountPath, role, e)
			}
		}
	}
	if tune, err := c.GetAuthTune(ctx, d.OIDC.MountPath); err != nil {
		return nil, fmt.Errorf("read OIDC tune: %w", err)
	} else {
		s.OIDCTune = tune
	}
	pols, err := c.ListPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("list ACL policies: %w", err)
	}
	for _, n := range pols {
		// The bootstrap ACL allows reads only on vao-* policies (spec 11.2),
		// and VAO acts only on those. List returns every name, so skip others.
		if !vault.IsVAOName(n) {
			continue
		}
		p, e := c.GetPolicy(ctx, n)
		if e != nil {
			return nil, fmt.Errorf("read ACL policy %q: %w", n, e)
		}
		s.Policies[n] = p
	}
	ents, err := c.ListEntities(ctx)
	if err != nil {
		return nil, fmt.Errorf("list identity entities: %w", err)
	}
	for _, e := range ents {
		s.Entities[e.ID] = e
	}
	als, err := c.ListAliases(ctx)
	if err != nil {
		return nil, fmt.Errorf("list identity aliases: %w", err)
	}
	s.Aliases = als
	if err := checkCollisions(d, s); err != nil {
		return nil, err
	}
	return s, nil
}

func kubernetesPaths(d *config.Document) []string {
	out := make([]string, 0, len(d.KubernetesAuth))
	for _, m := range d.KubernetesAuth {
		out = append(out, m.MountPath)
	}
	return out
}
func segmentPrefix(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func withAuthConfig(m vault.AuthMount, cfg map[string]any) vault.AuthMount { m.Config = cfg; return m }

func safeKubeConfig(cfg map[string]any) map[string]any {
	out := map[string]any{"kubernetes_host": fmt.Sprint(cfg["kubernetes_host"])}
	if v, ok := cfg["token_reviewer_jwt_present"].(bool); ok {
		out["token_reviewer_jwt_present"] = v
	}
	if v, ok := cfg["kubernetes_ca_cert_present"].(bool); ok {
		out["kubernetes_ca_cert_present"] = v
	}
	if v, ok := cfg["token_reviewer_jwt"].(string); ok {
		out["token_reviewer_jwt_present"] = v != ""
	}
	if v, ok := cfg["kubernetes_ca_cert"].(string); ok {
		out["kubernetes_ca_cert_present"] = v != ""
	}
	if v, ok := cfg["disable_local_ca_jwt"].(bool); ok {
		out["disable_local_ca_jwt"] = v
	}
	return out
}

func tuneDrift(t vault.Tune, desired time.Duration) bool {
	return t.ListingVisibility != "unauth" ||
		t.DefaultLeaseTTL != desired || t.MaxLeaseTTL != desired ||
		t.TokenType != "service"
}
func needsKubeConfigUpdate(cfg map[string]any, host string) bool {
	if cfg == nil || fmt.Sprint(cfg["kubernetes_host"]) != host {
		return true
	}
	if v, ok := cfg["token_reviewer_jwt_present"].(bool); ok && v {
		return true
	}
	if v, ok := cfg["kubernetes_ca_cert_present"].(bool); ok && v {
		return true
	}
	if v, ok := cfg["disable_local_ca_jwt"].(bool); ok && v {
		return true
	}
	return false
}

func isKV2(opts map[string]any) bool {
	if opts == nil {
		return false
	}
	v, ok := opts["version"]
	if !ok {
		return false
	}
	return fmt.Sprint(v) == "2"
}

func validateOIDCConfig(c map[string]any) error {
	issuer, ok := c["oidc_discovery_url"].(string)
	if !ok || issuer == "" {
		return fmt.Errorf("OIDC configuration has no discovery URL")
	}
	u, e := url.Parse(issuer)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("OIDC discovery URL must be an absolute HTTPS URL without credentials/query/fragment")
	}
	for _, r := range issuer {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("OIDC discovery URL contains whitespace or control characters")
		}
	}
	if strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/.well-known/openid-configuration") {
		return fmt.Errorf("OIDC discovery URL must not include the /.well-known/openid-configuration suffix")
	}
	if id, ok := c["oidc_client_id"].(string); !ok || strings.TrimSpace(id) == "" {
		return fmt.Errorf("OIDC configuration has no client ID")
	}
	if got := fmt.Sprint(c["default_role"]); got != config.ManagedOIDCRole {
		return fmt.Errorf("OIDC default_role is %q, want %s", got, config.ManagedOIDCRole)
	}
	if got := fmt.Sprint(c["oidc_response_mode"]); got != "query" {
		return fmt.Errorf("OIDC response mode is %q, want query", got)
	}
	if !hasCodeResponse(c["oidc_response_types"]) {
		return fmt.Errorf("OIDC response types must contain only code")
	}
	return nil
}
func hasCodeResponse(v any) bool {
	var a []string
	switch x := v.(type) {
	case []string:
		a = x
	case []any:
		for _, v := range x {
			if s, ok := v.(string); ok {
				a = append(a, s)
			}
		}
	case string:
		a = []string{x}
	default:
		return false
	}
	return len(a) == 1 && a[0] == "code"
}

func checkCollisions(d *config.Document, s *LiveState) error {
	policyNames := map[string]string{config.BaselinePolicyName(): "baseline policy"}
	entityNames := map[string]string{}
	claim := func(set map[string]string, n, what string) error {
		if old, ok := set[n]; ok {
			return fmt.Errorf("deterministic name collision %q (%s and %s)", n, old, what)
		}
		set[n] = what
		return nil
	}
	for _, u := range d.OIDC.Users {
		p, e := config.UserNames(d.OIDC.MountPath, u.Email)
		if err := claim(policyNames, p, "user policy"); err != nil {
			return err
		}
		if err := claim(entityNames, e, "human entity"); err != nil {
			return err
		}
	}
	for _, m := range d.KubernetesAuth {
		for _, r := range m.Roles {
			policyName := config.WorkloadPolicyName(config.RoleHash(m.MountPath, r.Name))
			if err := claim(policyNames, policyName, "workload policy"); err != nil {
				return err
			}
			entityName := config.WorkloadEntityName(config.WorkloadHash(
				m.MountPath, r.ServiceAccount.Namespace, r.ServiceAccount.Name,
			))
			if err := claim(entityNames, entityName, "workload entity"); err != nil {
				return err
			}
		}
	}
	allowedIDs := map[string]map[string]struct{}{}
	for _, a := range s.Aliases {
		if a.MountAccessor == s.OIDCAccessor {
			for _, u := range d.OIDC.Users {
				if a.Name == u.Email {
					_, n := config.UserNames(d.OIDC.MountPath, u.Email)
					if allowedIDs[n] == nil {
						allowedIDs[n] = map[string]struct{}{}
					}
					allowedIDs[n][a.CanonicalID] = struct{}{}
				}
			}
		}
	}
	for _, m := range d.KubernetesAuth {
		acc := s.AuthMounts[m.MountPath].Accessor
		for _, r := range m.Roles {
			n := config.WorkloadEntityName(config.WorkloadHash(m.MountPath, r.ServiceAccount.Namespace, r.ServiceAccount.Name))
			alias := r.ServiceAccount.Namespace + "/" + r.ServiceAccount.Name
			for _, a := range s.Aliases {
				if a.MountAccessor == acc && a.Name == alias {
					if allowedIDs[n] == nil {
						allowedIDs[n] = map[string]struct{}{}
					}
					allowedIDs[n][a.CanonicalID] = struct{}{}
				}
			}
		}
	}
	for _, e := range s.Entities {
		if _, ok := entityNames[e.Name]; !ok {
			continue
		}
		// The vao-* namespace is authoritative for this Vault instance. An
		// entity left by an uncertain prior creation is adopted by name so the
		// next run can finish the alias write without creating a duplicate.
		if strings.HasPrefix(e.Name, "vao-") {
			continue
		}
		if ids := allowedIDs[e.Name]; len(ids) > 0 {
			if _, ok := ids[e.ID]; ok {
				continue
			}
		}
		return fmt.Errorf("deterministic identity name %q collides with entity %s", e.Name, e.ID)
	}
	return nil
}

// Reconcile performs a preflight and then applies changes in dependency order.
// If preflight fails, no write is attempted. Partial writes are reported in
// Report.Errors and are not rolled back.
func Reconcile(ctx context.Context, c vault.Client, d *config.Document, bootstrapMount string) (Report, error) {
	r := Report{}
	live, err := Preflight(ctx, c, d, bootstrapMount)
	if err != nil {
		return r, err
	}
	r.Preflight = live
	var kubeHost string
	if len(d.KubernetesAuth) > 0 {
		var hostErr error
		kubeHost, hostErr = kube.InClusterAPIHost(os.Getenv)
		if hostErr != nil {
			return r, fmt.Errorf("derive in-cluster Kubernetes API host: %w", hostErr)
		}
	}
	baseRules := toPolicyRules(d.OIDC.BaselineAccess)
	baseJSON, err := policy.CompileJSON(baseRules)
	if err != nil {
		return r, err
	}
	compiledPolicies := map[string]string{config.BaselinePolicyName(): string(baseJSON)}
	desiredPolicies := map[string]struct{}{config.BaselinePolicyName(): {}}
	for _, u := range d.OIDC.Users {
		pn, _ := config.UserNames(d.OIDC.MountPath, u.Email)
		desiredPolicies[pn] = struct{}{}
		_, uj, e := policy.CompileAdditive(baseRules, toPolicyRules(u.Access))
		if e != nil {
			return r, e
		}
		jb, e := uj.JSON()
		if e != nil {
			return r, e
		}
		compiledPolicies[pn] = string(jb)
	}
	for _, m := range d.KubernetesAuth {
		for _, role := range m.Roles {
			pn := config.WorkloadPolicyName(config.RoleHash(m.MountPath, role.Name))
			desiredPolicies[pn] = struct{}{}
			jb, e := policy.CompileJSON(toPolicyRules(role.Access))
			if e != nil {
				return r, e
			}
			compiledPolicies[pn] = string(jb)
		}
	}
	callback, cbErr := config.DeriveCallbackURL(d.Vault.Address, d.OIDC.MountPath)
	if cbErr != nil {
		return r, cbErr
	}
	// Production adapters require an explicit scope before accepting auth
	// mutations. Fakes need not implement this optional guard.
	if scoped, ok := c.(interface{ SetAuthScopes(string, []string) }); ok {
		paths := make([]string, 0, len(d.KubernetesAuth))
		for _, m := range d.KubernetesAuth {
			paths = append(paths, m.MountPath)
		}
		scoped.SetAuthScopes(d.OIDC.MountPath, paths)
	}
	// A configured Kubernetes mount may be created by VAO. This is the only
	// auth registry mutation permitted; OIDC is administrator-created.
	for _, m := range d.KubernetesAuth {
		if live.AuthMounts[m.MountPath].Accessor != "" {
			continue
		}
		enabler, ok := c.(interface {
			EnableAuthMount(context.Context, string) error
		})
		if !ok {
			return r, fmt.Errorf("kubernetes auth mount %q requires an enabling client", m.MountPath)
		}
		if err := enabler.EnableAuthMount(ctx, m.MountPath); err != nil {
			return r, fmt.Errorf("enable Kubernetes auth mount %q: %w", m.MountPath, err)
		}
		if auths, err := c.ListAuthMounts(ctx); err == nil {
			live.AuthMounts = auths
			if live.AuthMounts[m.MountPath].Accessor == "" {
				return r, fmt.Errorf("enabled Kubernetes auth mount %q has no accessor", m.MountPath)
			}
		} else {
			return r, fmt.Errorf("reread auth mounts after enabling %q: %w", m.MountPath, err)
		}
	}
	if scoped, ok := c.(interface{ SetAllowedAccessors([]string) }); ok {
		accessors := []string{live.OIDCAccessor}
		for _, m := range d.KubernetesAuth {
			if a := live.AuthMounts[m.MountPath].Accessor; a != "" {
				accessors = append(accessors, a)
			}
		}
		scoped.SetAllowedAccessors(accessors)
	}
	desiredAliases := map[string]struct{}{}
	for _, u := range d.OIDC.Users {
		desiredAliases[live.OIDCAccessor+"\x00"+u.Email] = struct{}{}
	}
	for _, m := range d.KubernetesAuth {
		acc := live.AuthMounts[m.MountPath].Accessor
		for _, role := range m.Roles {
			desiredAliases[acc+"\x00"+role.ServiceAccount.Namespace+"/"+role.ServiceAccount.Name] = struct{}{}
		}
	}
	removedAliasIDs := map[string]string{}
	for _, a := range live.Aliases {
		if _, keep := desiredAliases[a.MountAccessor+"\x00"+a.Name]; keep || !isCurrentAccessor(a, live, d) {
			continue
		}
		if e := c.DeleteAlias(ctx, a.ID); e != nil {
			r.Errors = append(r.Errors, fmt.Errorf("remove alias %s: %w", a.ID, e))
			continue
		}
		removedAliasIDs[a.ID] = a.CanonicalID
		r.add("delete-alias", a.ID)
	}
	if len(r.Errors) > 0 {
		return r, r.Err()
	}
	// Policies are created before identity attachments.
	for _, m := range d.KubernetesAuth {
		// VAO uses Vault's local CA/JWT mode. Clear administrator supplied
		// reviewer credentials on every run; the Kubernetes API host is supplied
		// by the in-cluster bootstrap code and is deliberately not inferred here.
		if needsKubeConfigUpdate(live.AuthMounts[m.MountPath].Config, kubeHost) {
			if e := c.WriteAuthConfig(ctx, m.MountPath, map[string]any{
				"kubernetes_host":      kubeHost,
				"token_reviewer_jwt":   "",
				"kubernetes_ca_cert":   "",
				"disable_local_ca_jwt": false,
			}); e != nil {
				r.Errors = append(r.Errors, fmt.Errorf("configure Kubernetes auth %s: %w", m.MountPath, e))
			} else {
				r.add("configure-auth", m.MountPath)
			}
		}
	}
	// All policy compilation is complete before the first write. An unsafe
	// overlap therefore cannot leave a partially updated Vault policy set.
	for _, name := range sortedPolicyNames(compiledPolicies) {
		if e := c.WritePolicy(ctx, name, compiledPolicies[name]); e != nil {
			r.Errors = append(r.Errors, fmt.Errorf("write policy %s: %w", name, e))
		} else {
			r.add("write-policy", name)
		}
	}
	// Reconcile auth roles and the four VAO-owned OIDC tune fields.
	ttl := int(d.OIDC.TokenTTL / time.Second)
	oidcRole := map[string]any{
		"role_type":               "oidc",
		"user_claim":              d.OIDC.IdentityClaim,
		"oidc_scopes":             []string{"email"},
		"bound_claims":            map[string]any{"email_verified": true},
		"allowed_redirect_uris":   []string{callback},
		"token_policies":          []string{},
		"token_no_default_policy": false,
		"token_ttl":               ttl,
		"token_max_ttl":           ttl,
		"token_explicit_max_ttl":  ttl,
	}
	if e := c.WriteAuthRole(ctx, d.OIDC.MountPath, config.ManagedOIDCRole, oidcRole); e != nil {
		r.Errors = append(r.Errors, fmt.Errorf("write OIDC role: %w", e))
	} else {
		r.add("write-role", d.OIDC.MountPath+"/"+config.ManagedOIDCRole)
	}
	// The OIDC mount cap is fixed by the specification at five minutes. The
	// configured role TTL may be shorter, but must never loosen the mount cap.
	if tuneDrift(live.OIDCTune, config.OIDCMaxTTL) {
		if e := c.WriteAuthTune(ctx, d.OIDC.MountPath, map[string]any{
			"listing_visibility": "unauth",
			"default_lease_ttl":  "5m",
			"max_lease_ttl":      "5m",
			"token_type":         "service",
		}); e != nil {
			r.Errors = append(r.Errors, fmt.Errorf("tune OIDC mount: %w", e))
		} else {
			r.add("tune-auth", d.OIDC.MountPath)
		}
	}
	for _, m := range d.KubernetesAuth {
		for _, role := range m.Roles {
			sec := int(role.TokenTTL / time.Second)
			rd := map[string]any{
				"bound_service_account_names":      []string{role.ServiceAccount.Name},
				"bound_service_account_namespaces": []string{role.ServiceAccount.Namespace},
				"audience":                         role.Audience,
				"alias_name_source":                "serviceaccount_name",
				"token_policies":                   []string{},
				"token_no_default_policy":          false,
				"token_ttl":                        sec,
				"token_max_ttl":                    sec,
				"token_explicit_max_ttl":           sec,
			}
			if e := c.WriteAuthRole(ctx, m.MountPath, role.Name, rd); e != nil {
				r.Errors = append(r.Errors, fmt.Errorf("write Kubernetes role %s/%s: %w", m.MountPath, role.Name, e))
			} else {
				r.add("write-role", m.MountPath+"/"+role.Name)
			}
		}
	}
	// OIDC's role inventory and each configured Kubernetes mount are VAO's
	// managed scopes. Remove stale roles only after desired role writes succeed.
	desiredOIDCRoles := map[string]struct{}{config.ManagedOIDCRole: {}}
	for _, role := range live.AuthRoles[d.OIDC.MountPath] {
		if _, keep := desiredOIDCRoles[role]; !keep {
			if e := c.DeleteAuthRole(ctx, d.OIDC.MountPath, strings.TrimSuffix(role, "/")); e != nil {
				r.Errors = append(r.Errors, fmt.Errorf("delete stale OIDC role %s: %w", role, e))
			} else {
				r.add("delete-role", d.OIDC.MountPath+"/"+role)
			}
		}
	}
	for _, m := range d.KubernetesAuth {
		keep := map[string]struct{}{}
		for _, role := range m.Roles {
			keep[role.Name] = struct{}{}
		}
		for _, role := range live.AuthRoles[m.MountPath] {
			if _, ok := keep[strings.TrimSuffix(role, "/")]; !ok {
				if e := c.DeleteAuthRole(ctx, m.MountPath, strings.TrimSuffix(role, "/")); e != nil {
					r.Errors = append(r.Errors, fmt.Errorf("delete stale Kubernetes role %s/%s: %w", m.MountPath, role, e))
				} else {
					r.add("delete-role", m.MountPath+"/"+role)
				}
			}
		}
	}
	// Identities and aliases are last. The update contains only managed policy
	// fields, preserving metadata, groups and policies outside vao-*.
	for _, u := range d.OIDC.Users {
		p, e := config.UserNames(d.OIDC.MountPath, u.Email)
		policies := []string{config.BaselinePolicyName(), p}
		if er := reconcileIdentity(
			ctx, c, live, d.OIDC.MountPath, live.OIDCAccessor,
			u.Email, e, policies, true, &r,
		); er != nil {
			r.Errors = append(r.Errors, er)
		}
	}
	for _, m := range d.KubernetesAuth {
		for _, role := range m.Roles {
			acc := live.AuthMounts[m.MountPath].Accessor
			en := config.WorkloadEntityName(config.WorkloadHash(
				m.MountPath, role.ServiceAccount.Namespace, role.ServiceAccount.Name,
			))
			pn := config.WorkloadPolicyName(config.RoleHash(m.MountPath, role.Name))
			aliasName := role.ServiceAccount.Namespace + "/" + role.ServiceAccount.Name
			if er := reconcileIdentity(
				ctx, c, live, m.MountPath, acc, aliasName, en,
				[]string{pn}, false, &r,
			); er != nil {
				r.Errors = append(r.Errors, er)
			}
		}
	}
	// If an earlier alias deletion had an uncertain result, the alias may be
	// absent already and therefore provide no transient ID on this run. The
	// reserved entity name and the current desired alias set let us rediscover
	// the same candidate statelessly; fresh live checks below still gate delete.
	for id, entity := range live.Entities {
		if !strings.HasPrefix(entity.Name, "vao-human-") && !strings.HasPrefix(entity.Name, "vao-k8s-") {
			continue
		}
		desired := false
		for _, alias := range live.Aliases {
			if alias.CanonicalID != id {
				continue
			}
			if _, ok := desiredAliases[alias.MountAccessor+"\x00"+alias.Name]; ok {
				desired = true
				break
			}
		}
		if !desired {
			removedAliasIDs["entity:"+id] = id
		}
	}
	// Detach obsolete managed policies everywhere before deleting their policy
	// objects. Unmanaged policies (including non-vao names) are preserved.
	baselineNeeded := map[string]bool{}
	blockedPolicyDeletes := map[string]bool{}
	for _, a := range live.Aliases {
		if a.MountAccessor == live.OIDCAccessor {
			for _, u := range d.OIDC.Users {
				if a.Name == u.Email {
					baselineNeeded[a.CanonicalID] = true
				}
			}
		}
	}
	for id, e := range live.Entities {
		kept := make([]string, 0, len(e.Policies))
		changed := false
		for _, p := range e.Policies {
			if strings.HasPrefix(p, "vao-") {
				_, wanted := desiredPolicies[p]
				if p == config.BaselinePolicyName() && !baselineNeeded[id] {
					wanted = false
				}
				if !wanted {
					changed = true
					continue
				}
			}
			kept = append(kept, p)
		}
		if changed {
			if er := c.UpdateEntity(ctx, id, map[string]any{"policies": vault.SortedUnique(kept)}); er != nil {
				r.Errors = append(r.Errors, fmt.Errorf("detach obsolete policies from %s: %w", id, er))
				for _, p := range e.Policies {
					if strings.HasPrefix(p, "vao-") {
						if _, wanted := desiredPolicies[p]; !wanted || (p == config.BaselinePolicyName() && !baselineNeeded[id]) {
							blockedPolicyDeletes[p] = true
						}
					}
				}
			} else {
				r.add("detach-policies", id)
			}
		}
	}
	// Delete an entity only when fresh live inspection proves that it has no
	// remaining aliases, unmanaged policies, metadata or groups. Vault deletes
	// aliases with the entity, so this check is intentionally strict.
	deletedEntities := map[string]struct{}{}
	for _, entityID := range removedAliasIDs {
		if _, seen := deletedEntities[entityID]; seen {
			continue
		}
		deletedEntities[entityID] = struct{}{}
		e, getErr := c.GetEntity(ctx, entityID)
		if getErr != nil {
			r.Errors = append(r.Errors, fmt.Errorf("re-read entity %s before deletion: %w", entityID, getErr))
			continue
		}
		if len(e.Aliases) != 0 || len(e.Metadata) != 0 || len(e.GroupIDs) != 0 {
			continue
		}
		if ids, ok := e.Extra["inherited_group_ids"]; ok && nonemptyList(ids) {
			continue
		}
		if ids, ok := e.Extra["merged_entity_ids"]; ok && nonemptyList(ids) {
			continue
		}
		unmanagedExtra := false
		for key, value := range e.Extra {
			switch key {
			case "id", "name", "policies", "metadata", "aliases", "group_ids",
				"direct_group_ids", "inherited_group_ids", "merged_entity_ids",
				"creation_time", "last_update_time", "namespace_id", "bucket_key_hash",
				"disabled":
				continue
			default:
				if value != nil {
					unmanagedExtra = true
				}
			}
		}
		if unmanagedExtra {
			continue
		}
		unmanaged := false
		for _, p := range e.Policies {
			if !strings.HasPrefix(p, "vao-") {
				unmanaged = true
				break
			}
		}
		if unmanaged {
			continue
		}
		if er := c.DeleteEntity(ctx, entityID); er != nil {
			r.Errors = append(r.Errors, fmt.Errorf("delete empty entity %s: %w", entityID, er))
		} else {
			r.add("delete-entity", entityID)
		}
	}
	for n := range live.Policies {
		if !strings.HasPrefix(n, "vao-") {
			continue
		}
		if _, ok := desiredPolicies[n]; ok {
			continue
		}
		if blockedPolicyDeletes[n] {
			continue
		}
		if e := c.DeletePolicy(ctx, n); e != nil {
			r.Errors = append(r.Errors, fmt.Errorf("delete policy %s: %w", n, e))
		} else {
			r.add("delete-policy", n)
		}
	}
	return r, r.Err()
}

func reconcileIdentity(
	ctx context.Context, c vault.Client, s *LiveState, mount, accessor,
	aliasName, entityName string, pols []string, human bool, r *Report,
) error {
	var al *vault.Alias
	for i := range s.Aliases {
		if s.Aliases[i].Name == aliasName && s.Aliases[i].MountAccessor == accessor {
			al = &s.Aliases[i]
			break
		}
	}
	var e vault.Entity
	var err error
	if al == nil {
		if existing := entityByName(s, entityName); existing != nil {
			e = *existing
			if _, err = c.CreateAlias(ctx, aliasName, accessor, e.ID); err != nil {
				return fmt.Errorf("create alias %s: %w", aliasName, err)
			}
			r.add("create-alias", aliasName)
			merged := mergePolicies(e.Policies, pols)
			if !equalStrings(merged, e.Policies) {
				if err = c.UpdateEntity(ctx, e.ID, map[string]any{"policies": merged}); err != nil {
					return fmt.Errorf("attach policies %s: %w", e.ID, err)
				}
				r.add("attach-policies", e.ID)
			}
			return nil
		}
		e, err = c.CreateEntity(ctx, entityName, pols)
		if err != nil {
			return fmt.Errorf("create entity %s: %w", entityName, err)
		}
		r.add("create-entity", entityName)
		_, err = c.CreateAlias(ctx, aliasName, accessor, e.ID)
		if err != nil {
			return fmt.Errorf("create alias %s: %w", aliasName, err)
		}
		r.add("create-alias", aliasName)
		return nil
	}
	e, err = c.GetEntity(ctx, al.CanonicalID)
	if err != nil {
		return fmt.Errorf("read entity %s: %w", al.CanonicalID, err)
	}
	if e.Name != entityName {
		if existing := entityByName(s, entityName); existing != nil && existing.ID != e.ID {
			return fmt.Errorf("entity name collision %s", entityName)
		}
		if err = c.UpdateEntity(ctx, e.ID, map[string]any{"name": entityName}); err != nil {
			return fmt.Errorf("rename entity %s: %w", e.ID, err)
		}
		r.add("rename-entity", entityName)
	}
	merged := mergePolicies(e.Policies, pols)
	if !equalStrings(merged, e.Policies) {
		if err = c.UpdateEntity(ctx, e.ID, map[string]any{"policies": merged}); err != nil {
			return fmt.Errorf("attach policies %s: %w", e.ID, err)
		}
		r.add("attach-policies", e.ID)
	}
	_ = human
	_ = mount
	return nil
}
func entityByName(s *LiveState, n string) *vault.Entity {
	for id := range s.Entities {
		e := s.Entities[id]
		if e.Name == n {
			return &e
		}
	}
	return nil
}
func mergePolicies(old, want []string) []string {
	set := map[string]struct{}{}
	for _, p := range old {
		set[p] = struct{}{}
	}
	for _, p := range want {
		set[p] = struct{}{}
	}
	o := make([]string, 0, len(set))
	for p := range set {
		o = append(o, p)
	}
	sort.Strings(o)
	return o
}
func equalStrings(a, b []string) bool {
	a = append([]string(nil), a...)
	b = append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func isCurrentAccessor(a vault.Alias, s *LiveState, d *config.Document) bool {
	if a.MountAccessor == s.OIDCAccessor {
		return true
	}
	for _, m := range d.KubernetesAuth {
		if s.AuthMounts[m.MountPath].Accessor == a.MountAccessor {
			return true
		}
	}
	return false
}

func toPolicyRules(in []config.AccessRule) []policy.AccessRule {
	o := make([]policy.AccessRule, len(in))
	for i, r := range in {
		o[i] = policy.AccessRule{
			Backend: r.Backend, Paths: append([]string(nil), r.Paths...),
			Permissions: append([]string(nil), r.Permissions...),
		}
	}
	return o
}

func sortedPolicyNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func nonemptyList(v any) bool {
	switch x := v.(type) {
	case []any:
		return len(x) > 0
	case []string:
		return len(x) > 0
	default:
		return v != nil && fmt.Sprint(v) != ""
	}
}

// MarshalReport is useful for command line diagnostics and deliberately does
// not include live secret values (none are read by this package).
func MarshalReport(r Report) ([]byte, error) { return json.Marshal(r) }
