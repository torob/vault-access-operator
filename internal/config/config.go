// Package config contains the offline, side-effect-free parser and validator
// for the Vault Access Operator desired-state document.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/torob/vault-access-operator/internal/policy"
	"go.yaml.in/yaml/v4"
)

const (
	ManagedOIDCRole = "managed-human-users"
	DefaultAudience = "vault"
	OIDCMaxTTL      = 5 * time.Minute
)

// Config is the complete Git-managed desired state. Document is provided as
// a descriptive alias for callers that use the specification's terminology.
type Config struct {
	Vault          Vault                 `yaml:"vault" json:"vault"`
	SecretBackends []SecretBackend       `yaml:"secretBackends" json:"secretBackends"`
	OIDC           OIDC                  `yaml:"oidc" json:"oidc"`
	KubernetesAuth []KubernetesAuthMount `yaml:"kubernetesAuth" json:"kubernetesAuth"`
}

type Document = Config

type Vault struct {
	// Address is the external Vault UI origin. It derives the OIDC callback.
	Address string `yaml:"address" json:"address"`
	// APIAddress is an optional origin for Vault API calls made by VAO. When
	// it is empty, VAO uses Address. It never changes the OIDC callback.
	APIAddress string `yaml:"apiAddress,omitempty" json:"apiAddress,omitempty"`
}

// EffectiveAPIAddress returns the origin that VAO uses for Vault API calls.
func (v Vault) EffectiveAPIAddress() string {
	if v.APIAddress != "" {
		return v.APIAddress
	}
	return v.Address
}

type VaultConfig = Vault

type SecretBackend struct {
	MountPath string `yaml:"mountPath" json:"mountPath"`
}

type Backend = SecretBackend
type SecretBackendConfig = SecretBackend

type OIDC struct {
	MountPath            string        `yaml:"mountPath" json:"mountPath"`
	IdentityClaim        string        `yaml:"identityClaim" json:"identityClaim"`
	RequireVerifiedEmail bool          `yaml:"requireVerifiedEmail" json:"requireVerifiedEmail"`
	TokenTTL             time.Duration `yaml:"tokenTTL" json:"tokenTTL"`
	BaselineAccess       []AccessRule  `yaml:"baselineAccess" json:"baselineAccess"`
	Users                []User        `yaml:"users" json:"users"`
}

type OIDCConfig = OIDC

type User struct {
	Email  string       `yaml:"email" json:"email"`
	Access []AccessRule `yaml:"access" json:"access"`
}

type OIDCUser = User

type AccessRule struct {
	Backend     string   `yaml:"backend" json:"backend"`
	Paths       []string `yaml:"paths" json:"paths"`
	Permissions []string `yaml:"permissions" json:"permissions"`
}

type KubernetesAuthMount struct {
	MountPath string           `yaml:"mountPath" json:"mountPath"`
	Roles     []KubernetesRole `yaml:"roles" json:"roles"`
}

// KubernetesAuth is kept as an alias for users that prefer the shorter name.
type KubernetesAuth = KubernetesAuthMount

type KubernetesRole struct {
	Name           string         `yaml:"name" json:"name"`
	ServiceAccount ServiceAccount `yaml:"serviceAccount" json:"serviceAccount"`
	Audience       string         `yaml:"audience" json:"audience"`
	TokenTTL       time.Duration  `yaml:"tokenTTL" json:"tokenTTL"`
	Access         []AccessRule   `yaml:"access" json:"access"`
}

type KubernetesRoleConfig = KubernetesRole

type ServiceAccount struct {
	Name      string `yaml:"name" json:"name"`
	Namespace string `yaml:"namespace" json:"namespace"`
}

var literalSegmentRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var roleNameRE = literalSegmentRE
var permissionSet = map[string]struct{}{
	"list": {}, "create": {}, "read": {}, "read-structure": {},
	"update": {}, "patch": {}, "delete-latest": {}, "delete-versions": {},
	"undelete-versions": {}, "destroy-versions": {}, "destroy-all": {},
}

// Permission is an alias so callers can share the vocabulary with the policy
// compiler while AccessRule remains easy to unmarshal from YAML.
type Permission = string

const (
	PermissionList             = "list"
	PermissionCreate           = "create"
	PermissionRead             = "read"
	PermissionReadStructure    = "read-structure"
	PermissionUpdate           = "update"
	PermissionPatch            = "patch"
	PermissionDeleteLatest     = "delete-latest"
	PermissionDeleteVersions   = "delete-versions"
	PermissionUndeleteVersions = "undelete-versions"
	PermissionDestroyVersions  = "destroy-versions"
	PermissionDestroyAll       = "destroy-all"
)

// raw* types deliberately keep durations as strings. go-yaml does not parse
// duration strings into time.Duration (an integer alias) by itself.
type rawConfig struct {
	Vault          rawVault                 `yaml:"vault"`
	SecretBackends []rawSecretBackend       `yaml:"secretBackends"`
	OIDC           rawOIDC                  `yaml:"oidc"`
	KubernetesAuth []rawKubernetesAuthMount `yaml:"kubernetesAuth"`
}
type rawVault struct {
	Address    string `yaml:"address"`
	APIAddress string `yaml:"apiAddress"`
}
type rawSecretBackend struct {
	MountPath string `yaml:"mountPath"`
}
type rawOIDC struct {
	MountPath            string          `yaml:"mountPath"`
	IdentityClaim        string          `yaml:"identityClaim"`
	RequireVerifiedEmail bool            `yaml:"requireVerifiedEmail"`
	TokenTTL             string          `yaml:"tokenTTL"`
	BaselineAccess       []rawAccessRule `yaml:"baselineAccess"`
	Users                []rawUser       `yaml:"users"`
}
type rawUser struct {
	Email  string          `yaml:"email"`
	Access []rawAccessRule `yaml:"access"`
}
type rawAccessRule struct {
	Backend     string   `yaml:"backend"`
	Paths       []string `yaml:"paths"`
	Permissions []string `yaml:"permissions"`
}
type rawKubernetesAuthMount struct {
	MountPath string              `yaml:"mountPath"`
	Roles     []rawKubernetesRole `yaml:"roles"`
}
type rawKubernetesRole struct {
	Name           string            `yaml:"name"`
	ServiceAccount rawServiceAccount `yaml:"serviceAccount"`
	Audience       *string           `yaml:"audience"`
	TokenTTL       string            `yaml:"tokenTTL"`
	Access         []rawAccessRule   `yaml:"access"`
}
type rawServiceAccount struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

// ParseAndValidate parses one YAML document and validates every offline rule.
// It never contacts Vault, Kubernetes, or a network service.
func ParseAndValidate(data []byte) (*Config, error) {
	node, err := parseDocumentNode(data)
	if err != nil {
		return nil, err
	}
	if err := validateNodeShape(node); err != nil {
		return nil, err
	}
	if err := validateRequiredFields(node); err != nil {
		return nil, err
	}
	var raw rawConfig
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	// Ensure the decoder did not silently accept a second YAML document.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("configuration must contain exactly one YAML document")
		}
		return nil, fmt.Errorf("decode trailing YAML document: %w", err)
	}
	c, err := convertRaw(raw)
	if err != nil {
		return nil, err
	}
	if err := Validate(c); err != nil {
		return nil, err
	}
	return c, nil
}

// Parse is a compatibility alias for ParseAndValidate.
func Parse(data []byte) (*Config, error) { return ParseAndValidate(data) }

func ParseAndValidateReader(r io.Reader) (*Config, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	return ParseAndValidate(b)
}

func ParseAndValidateFile(path string) (*Config, error) {
	b, err := osReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read configuration %q: %w", path, err)
	}
	return ParseAndValidate(b)
}

// osReadFile is a variable to make file parsing easy to isolate in callers'
// tests without coupling the parser to a filesystem operation.
var osReadFile = func(path string) ([]byte, error) { return os.ReadFile(path) }

func convertRaw(r rawConfig) (*Config, error) {
	c := &Config{Vault: Vault{Address: r.Vault.Address, APIAddress: r.Vault.APIAddress}}
	for _, b := range r.SecretBackends {
		c.SecretBackends = append(c.SecretBackends, SecretBackend(b))
	}
	c.OIDC = OIDC{
		MountPath:            r.OIDC.MountPath,
		IdentityClaim:        r.OIDC.IdentityClaim,
		RequireVerifiedEmail: r.OIDC.RequireVerifiedEmail,
	}
	if r.OIDC.TokenTTL == "" {
		return nil, fieldError("oidc.tokenTTL", "is required")
	}
	var err error
	if c.OIDC.TokenTTL, err = parseWholeSecondDuration(r.OIDC.TokenTTL, "oidc.tokenTTL"); err != nil {
		return nil, err
	}
	for _, a := range r.OIDC.BaselineAccess {
		c.OIDC.BaselineAccess = append(c.OIDC.BaselineAccess, convertRule(a))
	}
	for _, u := range r.OIDC.Users {
		cu := User{Email: u.Email}
		for _, a := range u.Access {
			cu.Access = append(cu.Access, convertRule(a))
		}
		c.OIDC.Users = append(c.OIDC.Users, cu)
	}
	for i, m := range r.KubernetesAuth {
		cm := KubernetesAuthMount{MountPath: m.MountPath}
		for j, role := range m.Roles {
			cr := KubernetesRole{
				Name: role.Name,
				ServiceAccount: ServiceAccount{
					Name: role.ServiceAccount.Name, Namespace: role.ServiceAccount.Namespace,
				},
			}
			if role.Audience == nil {
				cr.Audience = DefaultAudience
			} else {
				if *role.Audience == "" {
					return nil, fieldError(
						fmt.Sprintf("kubernetesAuth[%d].roles[%d].audience", i, j),
						"must be nonempty; omit the field to use %q", DefaultAudience,
					)
				}
				cr.Audience = *role.Audience
			}
			if role.TokenTTL == "" {
				return nil, fieldError(fmt.Sprintf("kubernetesAuth[%d].roles[%d].tokenTTL", i, j), "is required")
			}
			field := fmt.Sprintf("kubernetesAuth[%d].roles[%d].tokenTTL", i, j)
			if cr.TokenTTL, err = parseWholeSecondDuration(role.TokenTTL, field); err != nil {
				return nil, err
			}
			for _, a := range role.Access {
				cr.Access = append(cr.Access, convertRule(a))
			}
			cm.Roles = append(cm.Roles, cr)
		}
		c.KubernetesAuth = append(c.KubernetesAuth, cm)
	}
	return c, nil
}

func convertRule(r rawAccessRule) AccessRule {
	return AccessRule{
		Backend: r.Backend, Paths: append([]string(nil), r.Paths...),
		Permissions: append([]string(nil), r.Permissions...),
	}
}

func parseWholeSecondDuration(s, field string) (time.Duration, error) {
	if s == "" {
		return 0, fieldError(field, "must be a duration string")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fieldError(field, "invalid duration %q", s)
	}
	if d <= 0 {
		return 0, fieldError(field, "must be positive")
	}
	if d%time.Second != 0 {
		return 0, fieldError(field, "must use whole seconds")
	}
	return d, nil
}

// ParseDuration validates and parses a positive, whole-second duration. It is
// useful to callers that construct Config values outside YAML parsing.
func ParseDuration(value string) (time.Duration, error) {
	return parseWholeSecondDuration(value, "duration")
}

// ValidateAudience applies the Kubernetes role audience contract.
func ValidateAudience(audience string) error {
	if audience == "" || hasBadText(audience) || strings.TrimSpace(audience) != audience {
		return fmt.Errorf("audience must be nonempty without surrounding whitespace or control characters")
	}
	return nil
}

func fieldError(field, format string, args ...any) error {
	return fmt.Errorf("%s: %s", field, fmt.Sprintf(format, args...))
}

func parseDocumentNode(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var n yaml.Node
	if err := dec.Decode(&n); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	if n.Kind == 0 {
		return nil, fmt.Errorf("configuration is empty")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("configuration must contain exactly one YAML document")
		}
		return nil, fmt.Errorf("parse trailing YAML: %w", err)
	}
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = *n.Content[0]
	}
	return &n, nil
}

func validateNodeShape(n *yaml.Node) error {
	seen := map[*yaml.Node]bool{}
	var walk func(*yaml.Node, string) error
	walk = func(x *yaml.Node, path string) error {
		if x == nil {
			return nil
		}
		if seen[x] {
			return fmt.Errorf("%s: YAML aliases are not supported", path)
		}
		seen[x] = true
		if x.Kind == yaml.AliasNode {
			return fmt.Errorf("%s: YAML aliases are not supported", path)
		}
		if x.Tag != "" && !strings.HasPrefix(x.Tag, "!!") {
			return fmt.Errorf("%s: custom YAML tags are not supported", path)
		}
		if x.Tag == "!!null" {
			return fieldError(path, "explicit null is not allowed")
		}
		switch x.Kind {
		case yaml.MappingNode:
			keys := map[string]struct{}{}
			for i := 0; i+1 < len(x.Content); i += 2 {
				k, v := x.Content[i], x.Content[i+1]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
					return fmt.Errorf("%s: mapping keys must be strings", path)
				}
				if _, ok := keys[k.Value]; ok {
					return fmt.Errorf("%s.%s: duplicate YAML key", path, k.Value)
				}
				keys[k.Value] = struct{}{}
				if err := walk(v, joinPath(path, k.Value)); err != nil {
					return err
				}
			}
		case yaml.SequenceNode:
			for i, v := range x.Content {
				if err := walk(v, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(n, "configuration")
}

// validateRequiredFields runs on YAML nodes so an omitted field can be
// distinguished from an explicitly empty collection. Scalar requirements are
// also checked later by Validate, but keeping the structural check here gives
// callers a precise field diagnostic and prevents future zero values from
// accidentally making a new field optional.
func validateRequiredFields(root *yaml.Node) error {
	if root == nil || root.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration: top-level document must be a mapping")
	}
	require := func(m *yaml.Node, path string, keys ...string) error {
		for _, key := range keys {
			if mappingValue(m, key) == nil {
				return fieldError(path+"."+key, "is required")
			}
		}
		return nil
	}
	if err := require(root, "configuration", "vault", "secretBackends", "oidc", "kubernetesAuth"); err != nil {
		return err
	}
	vaultNode := mappingValue(root, "vault")
	if vaultNode.Kind != yaml.MappingNode {
		return fieldError("vault", "must be a mapping")
	}
	if err := require(vaultNode, "vault", "address"); err != nil {
		return err
	}
	// An omitted apiAddress means "use address". An explicit empty value is
	// ambiguous, so it is an error.
	if n := mappingValue(vaultNode, "apiAddress"); n != nil && n.Kind == yaml.ScalarNode && n.Value == "" {
		return fieldError("vault.apiAddress", "must not be empty; omit the field to use vault.address")
	}
	backends := mappingValue(root, "secretBackends")
	if backends.Kind != yaml.SequenceNode {
		return fieldError("secretBackends", "must be a sequence")
	}
	for i, item := range backends.Content {
		if item.Kind != yaml.MappingNode {
			return fieldError(fmt.Sprintf("secretBackends[%d]", i), "must be a mapping")
		}
		if err := require(item, fmt.Sprintf("secretBackends[%d]", i), "mountPath"); err != nil {
			return err
		}
	}
	oidc := mappingValue(root, "oidc")
	if oidc.Kind != yaml.MappingNode {
		return fieldError("oidc", "must be a mapping")
	}
	if err := require(
		oidc, "oidc", "mountPath", "identityClaim", "requireVerifiedEmail",
		"tokenTTL", "baselineAccess", "users",
	); err != nil {
		return err
	}
	if err := validateAccessSequence(mappingValue(oidc, "baselineAccess"), "oidc.baselineAccess", require); err != nil {
		return err
	}
	users := mappingValue(oidc, "users")
	if users.Kind != yaml.SequenceNode {
		return fieldError("oidc.users", "must be a sequence")
	}
	for i, item := range users.Content {
		path := fmt.Sprintf("oidc.users[%d]", i)
		if item.Kind != yaml.MappingNode {
			return fieldError(path, "must be a mapping")
		}
		if err := require(item, path, "email", "access"); err != nil {
			return err
		}
		if err := validateAccessSequence(mappingValue(item, "access"), path+".access", require); err != nil {
			return err
		}
	}
	if km := mappingValue(root, "kubernetesAuth"); km != nil {
		if km.Kind != yaml.SequenceNode {
			return fieldError("kubernetesAuth", "must be a sequence")
		}
		for i, item := range km.Content {
			path := fmt.Sprintf("kubernetesAuth[%d]", i)
			if item.Kind != yaml.MappingNode {
				return fieldError(path, "must be a mapping")
			}
			if err := require(item, path, "mountPath", "roles"); err != nil {
				return err
			}
			roles := mappingValue(item, "roles")
			if roles.Kind != yaml.SequenceNode {
				return fieldError(path+".roles", "must be a sequence")
			}
			for j, role := range roles.Content {
				rp := fmt.Sprintf("%s.roles[%d]", path, j)
				if role.Kind != yaml.MappingNode {
					return fieldError(rp, "must be a mapping")
				}
				if err := require(role, rp, "name", "serviceAccount", "tokenTTL", "access"); err != nil {
					return err
				}
				sa := mappingValue(role, "serviceAccount")
				if sa.Kind != yaml.MappingNode {
					return fieldError(rp+".serviceAccount", "must be a mapping")
				}
				if err := require(sa, rp+".serviceAccount", "name", "namespace"); err != nil {
					return err
				}
				if err := validateAccessSequence(mappingValue(role, "access"), rp+".access", require); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func validateAccessSequence(seq *yaml.Node, path string, require func(*yaml.Node, string, ...string) error) error {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return fieldError(path, "must be a sequence")
	}
	for i, item := range seq.Content {
		p := fmt.Sprintf("%s[%d]", path, i)
		if item.Kind != yaml.MappingNode {
			return fieldError(p, "must be a mapping")
		}
		if err := require(item, p, "backend", "paths", "permissions"); err != nil {
			return err
		}
	}
	return nil
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

// Validate checks a previously decoded configuration. ParseAndValidate should
// normally be preferred because it also rejects explicit YAML nulls and unknown
// fields. It mutates only omitted audience values, resolving them to vault.
func Validate(c *Config) error {
	if c == nil {
		return fmt.Errorf("configuration is nil")
	}
	if err := ValidateVaultAddress(c.Vault.Address); err != nil {
		return fieldError("vault.address", "%v", err)
	}
	if c.Vault.APIAddress != "" {
		if err := ValidateVaultAPIAddress(c.Vault.APIAddress); err != nil {
			return fieldError("vault.apiAddress", "%v", err)
		}
	}
	backendSet := map[string]struct{}{}
	backendPaths := make([]string, 0, len(c.SecretBackends))
	for i, b := range c.SecretBackends {
		if err := validateLiteralPath(b.MountPath, fmt.Sprintf("secretBackends[%d].mountPath", i)); err != nil {
			return err
		}
		if _, ok := backendSet[b.MountPath]; ok {
			return fieldError(fmt.Sprintf("secretBackends[%d].mountPath", i), "duplicates %q", b.MountPath)
		}
		backendSet[b.MountPath] = struct{}{}
		backendPaths = append(backendPaths, b.MountPath)
	}
	if err := validatePrefixConflicts(backendPaths, "secretBackends.mountPath"); err != nil {
		return err
	}
	if err := validateLiteralPath(c.OIDC.MountPath, "oidc.mountPath"); err != nil {
		return err
	}
	if c.OIDC.IdentityClaim != "email" {
		return fieldError("oidc.identityClaim", "must be exactly email")
	}
	if !c.OIDC.RequireVerifiedEmail {
		return fieldError("oidc.requireVerifiedEmail", "must be true")
	}
	if c.OIDC.TokenTTL <= 0 || c.OIDC.TokenTTL%time.Second != 0 || c.OIDC.TokenTTL > OIDCMaxTTL {
		return fieldError("oidc.tokenTTL", "must be a positive whole-second duration no greater than 5m")
	}
	authPaths := []string{c.OIDC.MountPath}
	authSet := map[string]struct{}{c.OIDC.MountPath: {}}
	for i := range c.KubernetesAuth {
		m := c.KubernetesAuth[i]
		if err := validateLiteralPath(m.MountPath, fmt.Sprintf("kubernetesAuth[%d].mountPath", i)); err != nil {
			return err
		}
		if _, ok := authSet[m.MountPath]; ok {
			return fieldError(fmt.Sprintf("kubernetesAuth[%d].mountPath", i), "duplicates another auth mount")
		}
		authSet[m.MountPath] = struct{}{}
		authPaths = append(authPaths, m.MountPath)
		if err := validateRoles(&c.KubernetesAuth[i], i, backendSet); err != nil {
			return err
		}
	}
	if err := validatePrefixConflicts(authPaths, "auth mount paths"); err != nil {
		return err
	}
	if err := validateAccessRules(c.OIDC.BaselineAccess, "oidc.baselineAccess", backendSet); err != nil {
		return err
	}
	seenEmails := map[string]struct{}{}
	for i, u := range c.OIDC.Users {
		if err := validateEmail(u.Email, fmt.Sprintf("oidc.users[%d].email", i)); err != nil {
			return err
		}
		key := strings.ToLower(u.Email)
		if _, ok := seenEmails[key]; ok {
			return fieldError(fmt.Sprintf("oidc.users[%d].email", i), "duplicates an email case-insensitively")
		}
		seenEmails[key] = struct{}{}
		if err := validateAccessRules(u.Access, fmt.Sprintf("oidc.users[%d].access", i), backendSet); err != nil {
			return err
		}
	}
	// Compile every ACL scope while still offline. Besides checking the same
	// grammar as the policy package, this catches Vault path-specific overlaps
	// that cannot preserve the additive permission contract safely.
	baseRules := toPolicyRules(c.OIDC.BaselineAccess)
	if _, err := policy.CompileRules(baseRules); err != nil {
		return fmt.Errorf("oidc.baselineAccess: %w", err)
	}
	for i, u := range c.OIDC.Users {
		if _, _, err := policy.CompileAdditive(baseRules, toPolicyRules(u.Access)); err != nil {
			return fmt.Errorf("oidc.users[%d].access: %w", i, err)
		}
	}
	for i, m := range c.KubernetesAuth {
		for j, r := range m.Roles {
			if _, err := policy.CompileRules(toPolicyRules(r.Access)); err != nil {
				return fmt.Errorf("kubernetesAuth[%d].roles[%d].access: %w", i, j, err)
			}
		}
	}
	if err := validateNameCollisions(c); err != nil {
		return err
	}
	return nil
}

func toPolicyRules(in []AccessRule) []policy.AccessRule {
	out := make([]policy.AccessRule, len(in))
	for i, r := range in {
		out[i] = policy.AccessRule{
			Backend: r.Backend, Paths: append([]string(nil), r.Paths...),
			Permissions: append([]string(nil), r.Permissions...),
		}
	}
	return out
}

// ValidateConfig is a descriptive alias for Validate.
func ValidateConfig(c *Config) error { return Validate(c) }

// ValidateWithBootstrap adds the deployment-only bootstrap path check.
func ValidateWithBootstrap(c *Config, bootstrapMountPath string) error {
	if err := Validate(c); err != nil {
		return err
	}
	if err := validateLiteralPath(bootstrapMountPath, "bootstrap-auth-mount"); err != nil {
		return err
	}
	paths := []string{bootstrapMountPath, c.OIDC.MountPath}
	for _, m := range c.KubernetesAuth {
		paths = append(paths, m.MountPath)
	}
	for _, p := range paths[1:] {
		if p == bootstrapMountPath || isPathPrefix(bootstrapMountPath, p) || isPathPrefix(p, bootstrapMountPath) {
			return fmt.Errorf("bootstrap-auth-mount conflicts with auth mount %q", p)
		}
	}
	return nil
}

func validateRoles(m *KubernetesAuthMount, mi int, backends map[string]struct{}) error {
	seen := map[string]struct{}{}
	for ri := range m.Roles {
		r := m.Roles[ri]
		base := fmt.Sprintf("kubernetesAuth[%d].roles[%d]", mi, ri)
		if err := validateRoleName(r.Name, base+".name"); err != nil {
			return err
		}
		if _, ok := seen[r.Name]; ok {
			return fieldError(base+".name", "duplicates another role in this auth mount")
		}
		seen[r.Name] = struct{}{}
		serviceAccountNameInvalid := r.ServiceAccount.Name == "" ||
			strings.ContainsAny(r.ServiceAccount.Name, "/\\") ||
			hasBadText(r.ServiceAccount.Name) ||
			strings.TrimSpace(r.ServiceAccount.Name) != r.ServiceAccount.Name
		if serviceAccountNameInvalid {
			return fieldError(base+".serviceAccount.name", "must be nonempty and contain no whitespace or control characters")
		}
		namespaceInvalid := r.ServiceAccount.Namespace == "" ||
			strings.ContainsAny(r.ServiceAccount.Namespace, "/\\") ||
			hasBadText(r.ServiceAccount.Namespace) ||
			strings.TrimSpace(r.ServiceAccount.Namespace) != r.ServiceAccount.Namespace
		if namespaceInvalid {
			return fieldError(
				base+".serviceAccount.namespace",
				"must be nonempty and contain no whitespace or control characters",
			)
		}
		if r.Audience == "" {
			r.Audience = DefaultAudience
			m.Roles[ri].Audience = DefaultAudience
		} else if err := ValidateAudience(r.Audience); err != nil {
			return fieldError(base+".audience", "%v", err)
		}
		if r.TokenTTL <= 0 || r.TokenTTL%time.Second != 0 {
			return fieldError(base+".tokenTTL", "must be a positive whole-second duration")
		}
		if err := validateAccessRules(r.Access, base+".access", backends); err != nil {
			return err
		}
	}
	return nil
}

func validateAccessRules(rules []AccessRule, prefix string, backends map[string]struct{}) error {
	for i, r := range rules {
		base := fmt.Sprintf("%s[%d]", prefix, i)
		if _, ok := backends[r.Backend]; !ok {
			return fieldError(base+".backend", "must exactly match a configured secret backend")
		}
		if len(r.Paths) == 0 {
			return fieldError(base+".paths", "must contain at least one path")
		}
		if len(r.Permissions) == 0 {
			return fieldError(base+".permissions", "must contain at least one permission")
		}
		seenP := map[string]struct{}{}
		for j, p := range r.Paths {
			if _, ok := seenP[p]; ok {
				return fieldError(fmt.Sprintf("%s.paths[%d]", base, j), "duplicates path %q", p)
			}
			seenP[p] = struct{}{}
			if err := validateAccessPath(p, fmt.Sprintf("%s.paths[%d]", base, j)); err != nil {
				return err
			}
		}
		seenC := map[string]struct{}{}
		for j, p := range r.Permissions {
			if _, ok := permissionSet[p]; !ok {
				return fieldError(fmt.Sprintf("%s.permissions[%d]", base, j), "unsupported permission %q", p)
			}
			if _, ok := seenC[p]; ok {
				return fieldError(fmt.Sprintf("%s.permissions[%d]", base, j), "duplicates permission %q", p)
			}
			seenC[p] = struct{}{}
		}
	}
	return nil
}

func validateLiteralPath(p, field string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fieldError(field, "must be a nonempty relative path without leading or trailing slash")
	}
	if hasBadText(p) || strings.ContainsAny(p, "%{}\"'") {
		return fieldError(field, "contains unsupported whitespace, control, template, quote, or percent syntax")
	}
	parts := strings.Split(p, "/")
	for _, s := range parts {
		if s == "" || s == "." || s == ".." || !literalSegmentRE.MatchString(s) {
			return fieldError(field, "contains invalid segment %q", s)
		}
	}
	return nil
}

// ValidateMountPath validates an auth or secret mount path independently of a
// complete document.
func ValidateMountPath(path string) error { return validateLiteralPath(path, "mountPath") }

// ValidateRoleName validates the single-segment Kubernetes role name grammar.
func ValidateRoleName(name string) error { return validateRoleName(name, "roleName") }

// ValidateAccessPath validates one logical AccessRule path, including its
// supported Vault wildcard forms.
func ValidateAccessPath(path string) error { return validateAccessPath(path, "path") }

func validateRoleName(n, field string) error {
	if n == "" || n == "." || n == ".." || strings.Contains(n, "/") || !roleNameRE.MatchString(n) {
		return fieldError(field, "must be one literal path segment")
	}
	return nil
}
func validateAccessPath(p, field string) error {
	if p == "*" {
		return nil
	}
	if p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fieldError(field, "must be a nonempty relative path")
	}
	if hasBadText(p) || strings.ContainsAny(p, "%{}\"'") {
		return fieldError(field, "contains unsupported syntax")
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if s == "*" {
			if i != len(parts)-1 {
				return fieldError(field, "* is only allowed as the final segment")
			}
			continue
		}
		if s == "+" {
			continue
		}
		if strings.ContainsAny(s, "*+") {
			return fieldError(field, "wildcards must occupy a complete segment")
		}
		if s == "" || s == "." || s == ".." || !literalSegmentRE.MatchString(s) {
			return fieldError(field, "contains invalid segment %q", s)
		}
	}
	return nil
}
func hasBadText(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validatePrefixConflicts(paths []string, what string) error {
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			if isPathPrefix(paths[i], paths[j]) || isPathPrefix(paths[j], paths[i]) {
				return fmt.Errorf("%s %q and %q have a duplicate or segment-prefix conflict", what, paths[i], paths[j])
			}
		}
	}
	return nil
}
func isPathPrefix(a, b string) bool {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	if len(as) > len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

func validateEmail(email, field string) error {
	if email == "" || hasBadText(email) || strings.TrimSpace(email) != email {
		return fieldError(field, "must be a nonempty email without whitespace")
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || !strings.Contains(email, "@") {
		return fieldError(field, "must be a valid email address")
	}
	return nil
}

func validateNameCollisions(c *Config) error {
	// ACL policies and Identity entities are separate Vault namespaces. A
	// workload policy and workload entity may therefore intentionally share a
	// vao-k8s-* name.
	policies := map[string]string{BaselinePolicyName(): "baseline policy"}
	entities := map[string]string{}
	for _, u := range c.OIDC.Users {
		h := MountEmailHash(c.OIDC.MountPath, u.Email)
		pn, en := UserPolicyName(h), HumanEntityName(h)
		if old, ok := policies[pn]; ok {
			return fmt.Errorf("deterministic user policy name %q collides with %s", pn, old)
		}
		policies[pn] = "user policy"
		if old, ok := entities[en]; ok {
			return fmt.Errorf("deterministic human entity name %q collides with %s", en, old)
		}
		entities[en] = "human entity"
	}
	for _, m := range c.KubernetesAuth {
		for _, r := range m.Roles {
			pn := WorkloadPolicyName(RoleHash(m.MountPath, r.Name))
			if old, ok := policies[pn]; ok {
				return fmt.Errorf("deterministic workload policy name %q collides with %s", pn, old)
			}
			policies[pn] = "workload policy"
			en := WorkloadEntityName(WorkloadHash(m.MountPath, r.ServiceAccount.Namespace, r.ServiceAccount.Name))
			if old, ok := entities[en]; ok {
				return fmt.Errorf("deterministic workload entity name %q collides with %s", en, old)
			}
			entities[en] = "workload entity"
		}
	}
	return nil
}

// ValidateVaultAddress checks vault.address. It accepts only an HTTPS origin.
func ValidateVaultAddress(address string) error { return validateOrigin(address, false) }

// ValidateVaultAPIAddress checks vault.apiAddress. It applies the rules of
// ValidateVaultAddress. It also accepts http for a Kubernetes Service host.
func ValidateVaultAPIAddress(address string) error { return validateOrigin(address, true) }

func validateOrigin(address string, allowServiceHTTP bool) error {
	if address == "" || hasBadText(address) || strings.ContainsAny(address, "%?#") {
		return fmt.Errorf("must be an absolute HTTPS origin without whitespace or percent encoding")
	}
	scheme := ""
	if colon := strings.IndexByte(address, ':'); colon >= 0 {
		scheme = address[:colon]
	}
	switch {
	case scheme == "https":
	case scheme == "http" && allowServiceHTTP:
	case allowServiceHTTP:
		return fmt.Errorf("scheme must be exactly lowercase https, or http for a Kubernetes Service host")
	default:
		return fmt.Errorf("scheme must be exactly lowercase https")
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != scheme || u.Opaque != "" || u.User != nil ||
		u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" ||
		u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("must be an absolute %s origin with no userinfo, path, query, or fragment",
			strings.ToUpper(scheme))
	}
	if scheme == "http" && !IsServiceHost(u.Hostname()) {
		return fmt.Errorf(
			"http is allowed only for a Kubernetes Service host (<name>.<namespace>.svc[.<cluster domain>])",
		)
	}
	h := u.Host
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return fmt.Errorf("IPv6 address must be bracketed")
		}
		ip := h[1:end]
		if net.ParseIP(ip) == nil || !strings.Contains(ip, ":") {
			return fmt.Errorf("invalid bracketed IPv6 host")
		}
		if end+1 < len(h) {
			if h[end+1] != ':' {
				return fmt.Errorf("invalid port")
			}
			if err := validatePort(h[end+2:]); err != nil {
				return err
			}
		}
	} else {
		if strings.Count(h, ":") > 1 {
			return fmt.Errorf("IPv6 address must be bracketed")
		}
		host := h
		if k := strings.LastIndexByte(h, ':'); k >= 0 {
			host = h[:k]
			if err := validatePort(h[k+1:]); err != nil {
				return err
			}
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() == nil {
				return fmt.Errorf("IPv6 address must be bracketed")
			}
			return nil
		}
		if !validDNSHost(host) {
			return fmt.Errorf("invalid DNS host")
		}
	}
	return nil
}

// IsServiceHost reports whether host is a Kubernetes Service DNS name of the
// form <name>.<namespace>.svc or <name>.<namespace>.svc.<cluster domain>.
// Every label must be a lowercase DNS-1123 label. An IP address, a trailing
// dot, and a name with fewer labels are not Service hosts.
func IsServiceHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 3 || labels[2] != "svc" {
		return false
	}
	for i, l := range labels {
		if i == 2 {
			continue
		}
		if !isDNS1123Label(l) {
			return false
		}
	}
	return true
}

func isDNS1123Label(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, r := range l {
		isLower, isDigit := r >= 'a' && r <= 'z', r >= '0' && r <= '9'
		if !isLower && !isDigit && r != '-' {
			return false
		}
	}
	return true
}

func validatePort(p string) error {
	if p == "" {
		return fmt.Errorf("port must be nonempty")
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return fmt.Errorf("port must contain only decimal digits")
		}
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}
func validDNSHost(h string) bool {
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !isDNSLabelRune(r) {
				return false
			}
		}
	}
	return true
}

func isDNSLabelRune(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
		(r >= '0' && r <= '9') || r == '-'
}

func hash20(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:20]
}
func MountEmailHash(mountPath, email string) string       { return hash20(mountPath, email) }
func DeriveMountEmailHash(mountPath, email string) string { return MountEmailHash(mountPath, email) }
func WorkloadHash(mountPath, namespace, serviceAccount string) string {
	return hash20(mountPath, namespace+"/"+serviceAccount)
}
func DeriveWorkloadHash(mountPath, namespace, serviceAccount string) string {
	return WorkloadHash(mountPath, namespace, serviceAccount)
}
func RoleHash(mountPath, roleName string) string       { return hash20(mountPath, roleName) }
func DeriveRoleHash(mountPath, roleName string) string { return RoleHash(mountPath, roleName) }
func BaselinePolicyName() string                       { return "vao-oidc-baseline" }
func UserPolicyName(hash string) string                { return "vao-user-" + hash }
func HumanEntityName(hash string) string               { return "vao-human-" + hash }
func WorkloadPolicyName(hash string) string            { return "vao-k8s-" + hash }
func WorkloadEntityName(hash string) string            { return "vao-k8s-" + hash }
func UserNames(mountPath, email string) (policy, entity string) {
	h := MountEmailHash(mountPath, email)
	return UserPolicyName(h), HumanEntityName(h)
}

// WorkloadNames returns the policy and entity names for a workload. The
// preferred form is WorkloadNames(mountPath, roleName, namespace,
// serviceAccount); the three-argument form is retained for callers that use
// the service-account name as the role name.
func WorkloadNames(mountPath string, values ...string) (policy, entity string) {
	var roleName, namespace, serviceAccount string
	switch len(values) {
	case 2:
		namespace, serviceAccount = values[0], values[1]
		roleName = serviceAccount
	case 3:
		roleName, namespace, serviceAccount = values[0], values[1], values[2]
	default:
		return "", ""
	}
	return WorkloadPolicyName(RoleHash(mountPath, roleName)),
		WorkloadEntityName(WorkloadHash(mountPath, namespace, serviceAccount))
}

func WorkloadNamesForRole(mountPath, roleName, namespace, serviceAccount string) (policy, entity string) {
	return WorkloadNames(mountPath, roleName, namespace, serviceAccount)
}

func DeriveCallbackURL(vaultAddress, mountPath string) (string, error) {
	if err := ValidateVaultAddress(vaultAddress); err != nil {
		return "", err
	}
	if err := validateLiteralPath(mountPath, "oidc.mountPath"); err != nil {
		return "", err
	}
	return vaultAddress + "/ui/vault/auth/" + mountPath + "/oidc/callback", nil
}

func CallbackURL(c *Config) (string, error) {
	if c == nil {
		return "", fmt.Errorf("configuration is nil")
	}
	return DeriveCallbackURL(c.Vault.Address, c.OIDC.MountPath)
}

func EffectiveAudience(role KubernetesRole) string {
	if role.Audience == "" {
		return DefaultAudience
	}
	return role.Audience
}
