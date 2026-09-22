// Package vault contains the small portion of the Vault API used by the
// operator.  Keeping the interface here (instead of passing logical.Client
// through the reconciler) makes reconciliation straightforward to unit test
// and documents the API boundaries: no endpoint below a secret engine is
// exposed by this package.
package vault

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var ErrNotFound = errors.New("vault object not found")

type Mount struct {
	Path        string
	Type        string
	Accessor    string
	Description string
	Options     map[string]any
}

type Tune struct {
	ListingVisibility string
	DefaultLeaseTTL   time.Duration
	MaxLeaseTTL       time.Duration
	TokenType         string
	// Unknown fields are intentionally retained by adapters and are never
	// modified by the reconciler.
	Fields map[string]any
}

type AuthMount struct {
	Path     string
	Type     string
	Accessor string
	Config   map[string]any
	Tune     Tune
}

type Role struct {
	Name string
	Data map[string]any
}

type Policy struct {
	Name string
	// Rules is Vault policy JSON/HCL as returned by sys/policies/acl/:name.
	Rules string
}

type Alias struct {
	ID            string
	Name          string
	MountAccessor string
	CanonicalID   string
	Metadata      map[string]string
}

type Entity struct {
	ID       string
	Name     string
	Policies []string
	Metadata map[string]string
	GroupIDs []string
	Aliases  []Alias
	// Extra captures fields that are not managed by VAO, allowing fakes and
	// adapters to preserve them when an entity is updated.
	Extra map[string]any
}

// Reader is deliberately limited to read-only Vault state.  In particular,
// it has no method for reading secret data or metadata.
type Reader interface {
	ListMounts(ctx context.Context) (map[string]Mount, error)
	GetMount(ctx context.Context, path string) (Mount, error)
	ListAuthMounts(ctx context.Context) (map[string]AuthMount, error)
	GetAuthMount(ctx context.Context, path string) (AuthMount, error)
	GetAuthConfig(ctx context.Context, path string) (map[string]any, error)
	GetAuthTune(ctx context.Context, path string) (Tune, error)
	ListAuthRoles(ctx context.Context, path string) ([]string, error)
	GetAuthRole(ctx context.Context, path, role string) (Role, error)
	ListPolicies(ctx context.Context) ([]string, error)
	GetPolicy(ctx context.Context, name string) (Policy, error)
	ListEntities(ctx context.Context) ([]Entity, error)
	GetEntity(ctx context.Context, id string) (Entity, error)
	ListAliases(ctx context.Context) ([]Alias, error)
	GetAlias(ctx context.Context, id string) (Alias, error)
}

// Writer contains only VAO-scoped mutations.  Implementations must reject
// callers that attempt to pass arbitrary paths or non-vao object names.
type Writer interface {
	WritePolicy(ctx context.Context, name, rules string) error
	DeletePolicy(ctx context.Context, name string) error
	WriteAuthRole(ctx context.Context, mount, role string, data map[string]any) error
	DeleteAuthRole(ctx context.Context, mount, role string) error
	WriteAuthTune(ctx context.Context, mount string, fields map[string]any) error
	WriteAuthConfig(ctx context.Context, mount string, fields map[string]any) error
	CreateEntity(ctx context.Context, name string, policies []string) (Entity, error)
	UpdateEntity(ctx context.Context, id string, fields map[string]any) error
	DeleteEntity(ctx context.Context, id string) error
	CreateAlias(ctx context.Context, name, accessor, entityID string) (Alias, error)
	DeleteAlias(ctx context.Context, id string) error
}

type Client interface {
	Reader
	Writer
}

func IsVAOName(name string) bool { return strings.HasPrefix(name, "vao-") }

func IsVAOPolicy(name string) bool { return IsVAOName(name) }

func CopyStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func SortedUnique(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	for _, v := range in {
		if v != "" {
			seen[v] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func ValidateManagedPolicyName(name string) error {
	if !IsVAOPolicy(name) {
		return fmt.Errorf("refusing policy outside vao- namespace: %q", name)
	}
	if name == "vao-" || strings.Contains(name, "/") || name == "." || name == ".." {
		return fmt.Errorf("invalid managed policy name %q", name)
	}
	for _, r := range name {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return fmt.Errorf("invalid managed policy name %q", name)
		}
	}
	return nil
}

func ValidateManagedMountPath(path string) error {
	if path == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return fmt.Errorf("invalid auth mount path %q", path)
	}
	for _, s := range strings.Split(path, "/") {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("invalid auth mount path %q", path)
		}
		for _, r := range s {
			if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return fmt.Errorf("invalid auth mount path %q", path)
			}
		}
	}
	return nil
}
