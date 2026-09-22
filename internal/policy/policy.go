// Package policy compiles VAO's small logical permission language into
// deterministic Vault ACL policy documents. It deliberately has no Vault or
// Kubernetes dependencies, so it can be used by offline validation.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Permission is an item in the public AccessRule permission vocabulary. It is
// an alias of string so configuration packages can use []string without a
// conversion when constructing AccessRule values.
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

// Short aliases are kept for callers that prefer constants named like the
// schema values.
const (
	List             = PermissionList
	Create           = PermissionCreate
	Read             = PermissionRead
	ReadStructure    = PermissionReadStructure
	Update           = PermissionUpdate
	Patch            = PermissionPatch
	DeleteLatest     = PermissionDeleteLatest
	DeleteVersions   = PermissionDeleteVersions
	UndeleteVersions = PermissionUndeleteVersions
	DestroyVersions  = PermissionDestroyVersions
	DestroyAll       = PermissionDestroyAll
)

var supportedPermissions = map[string]struct{}{
	PermissionList: {}, PermissionCreate: {}, PermissionRead: {},
	PermissionReadStructure: {}, PermissionUpdate: {}, PermissionPatch: {},
	PermissionDeleteLatest: {}, PermissionDeleteVersions: {},
	PermissionUndeleteVersions: {}, PermissionDestroyVersions: {},
	PermissionDestroyAll: {},
}

// AccessRule is the logical rule used by the public configuration. Every path
// in Paths receives every permission in Permissions.
type AccessRule struct {
	Backend     string       `json:"backend" yaml:"backend"`
	Paths       []string     `json:"paths" yaml:"paths"`
	Permissions []Permission `json:"permissions" yaml:"permissions"`
}

// LogicalAccessRule and Access are descriptive aliases for AccessRule.
type LogicalAccessRule = AccessRule
type Access = AccessRule

// ACLRule is one Vault policy path and its capabilities. Policy JSON wraps
// these rules beneath the top-level "path" object required by Vault.
type ACLRule struct {
	Capabilities []string `json:"capabilities"`
}

// Rule is an alias retained for concise use in callers.
type Rule = ACLRule
type CapabilityRule = ACLRule

// Policy is a compiled policy document. Keys are complete Vault ACL paths.
// It is a map to make path inspection convenient in tests and reconcilers.
type Policy map[string]ACLRule

// ACLPolicy is an alias for Policy. CompiledPolicy provides a named wrapper
// for APIs that prefer an object with a Rules field.
type ACLPolicy = Policy
type CompiledPolicy struct {
	Rules Policy `json:"-"`
}

// Errors returned by this package are ordinary wrapped errors; callers should
// use errors.Is with these sentinels when they need to distinguish malformed
// rules from unsafe additive overlaps.
var (
	ErrInvalidRule   = errors.New("invalid access rule")
	ErrUnsafeOverlap = errors.New("unsafe overlapping policy paths")
)

// ValidatePath checks the logical path grammar from the specification.
func ValidatePath(path string) error {
	return validateLogicalPath(path)
}

// ValidateBackend checks a complete, literal secret mount path. Backend
// equality to a configured mount is checked by config validation; this helper
// only checks the literal path grammar.
func ValidateBackend(backend string) error {
	if err := validateBackend(backend); err != nil {
		return err
	}
	return nil
}

// ExpandRule expands one logical rule into Vault ACL paths. The returned map
// is independent from the input and has sorted capability slices.
func ExpandRule(rule AccessRule) (Policy, error) {
	if err := validateRule(rule); err != nil {
		return nil, err
	}
	out := make(Policy)
	for _, logical := range rule.Paths {
		for _, permission := range rule.Permissions {
			for path, capability := range expansion(rule.Backend, logical, permission) {
				addCapability(out, path, capability)
			}
		}
	}
	sortPolicy(out)
	return out, nil
}

// Expand is a compatibility spelling for ExpandRule.
func Expand(rule AccessRule) (Policy, error)           { return ExpandRule(rule) }
func ExpandAccessRule(rule AccessRule) (Policy, error) { return ExpandRule(rule) }

// CompileRules compiles rules into a deterministic ACL document. Overlapping
// paths in one policy are adjusted for Vault's most-specific path selection so
// grants remain additive wherever the patterns have a safe subset relation.
func CompileRules(rules []AccessRule) (Policy, error) {
	raw, err := compileRaw(rules)
	if err != nil {
		return nil, err
	}
	if err := makeAdditive(raw, raw); err != nil {
		return nil, err
	}
	sortPolicy(raw)
	return raw, nil
}

// Compile and CompilePolicy are aliases for CompileRules.
func Compile(rules []AccessRule) (Policy, error)       { return CompileRules(rules) }
func CompilePolicy(rules []AccessRule) (Policy, error) { return CompileRules(rules) }

// CompileAdditive compiles baseline and user rules separately. The first
// result is the shared baseline policy. The second is the per-user policy; it
// includes inherited baseline capabilities on paths where Vault would
// otherwise select a more-specific rule from the other policy. This lets the
// two policies be attached independently while preserving the logical union.
func CompileAdditive(baseline, user []AccessRule) (baselinePolicy, userPolicy Policy, err error) {
	baselinePolicy, err = compileRaw(baseline)
	if err != nil {
		return nil, nil, err
	}
	userPolicy, err = compileRaw(user)
	if err != nil {
		return nil, nil, err
	}
	// Resolve overlaps within each policy first. The baseline policy is shared;
	// user-specific capabilities are added only to the user policy below.
	if err = makeAdditive(baselinePolicy, baselinePolicy); err != nil {
		return nil, nil, err
	}
	if err = makeAdditive(userPolicy, userPolicy); err != nil {
		return nil, nil, err
	}
	if err = makeCrossPolicyAdditive(baselinePolicy, userPolicy); err != nil {
		return nil, nil, err
	}
	sortPolicy(baselinePolicy)
	sortPolicy(userPolicy)
	return baselinePolicy, userPolicy, nil
}

// CompileUserPolicy is a descriptive alias for CompileAdditive's user result.
func CompileUserPolicy(baseline, user []AccessRule) (Policy, error) {
	_, userPolicy, err := CompileAdditive(baseline, user)
	return userPolicy, err
}

// CompileJSON compiles rules and returns deterministic JSON suitable for
// Vault's policy write API.
func CompileJSON(rules []AccessRule) ([]byte, error) {
	p, err := CompileRules(rules)
	if err != nil {
		return nil, err
	}
	return MarshalJSON(p)
}

// CompileAdditiveJSON returns deterministic JSON documents for the baseline
// and user policies.
func CompileAdditiveJSON(baseline, user []AccessRule) (baselineJSON, userJSON []byte, err error) {
	b, u, err := CompileAdditive(baseline, user)
	if err != nil {
		return nil, nil, err
	}
	baselineJSON, err = MarshalJSON(b)
	if err != nil {
		return nil, nil, err
	}
	userJSON, err = MarshalJSON(u)
	if err != nil {
		return nil, nil, err
	}
	return baselineJSON, userJSON, nil
}

// MarshalJSON serializes a policy using encoding/json. Go sorts string map
// keys during encoding; capability slices are sorted before serialization.
func MarshalJSON(p Policy) ([]byte, error) {
	clone := clonePolicy(p)
	sortPolicy(clone)
	// Vault's JSON policy grammar places ACL path rules beneath a top-level
	// "path" object. Convert to an unnamed map type so this helper does not
	// call Policy's MarshalJSON method recursively.
	type plainPolicy map[string]ACLRule
	return json.Marshal(struct {
		Path plainPolicy `json:"path"`
	}{Path: plainPolicy(clone)})
}

// MarshalRulesJSON returns the inner path map without Vault's top-level
// document wrapper. It is useful when embedding rules in a larger payload.
func MarshalRulesJSON(p Policy) ([]byte, error) {
	clone := clonePolicy(p)
	sortPolicy(clone)
	type plainPolicy map[string]ACLRule
	return json.Marshal(plainPolicy(clone))
}

// JSON is a method form of MarshalJSON.
func (p Policy) JSON() ([]byte, error)        { return MarshalJSON(p) }
func (p Policy) MarshalJSON() ([]byte, error) { return MarshalJSON(p) }

// ToJSON is retained for callers that use explicit serialization wording.
func ToJSON(p Policy) ([]byte, error)        { return MarshalJSON(p) }
func Serialize(p Policy) ([]byte, error)     { return MarshalJSON(p) }
func SerializeJSON(p Policy) ([]byte, error) { return MarshalJSON(p) }

// ValidateRules validates every rule without compiling it. It is useful for
// callers that want diagnostics before allocating a policy document.
func ValidateRules(rules []AccessRule) error {
	for i, rule := range rules {
		if err := validateRule(rule); err != nil {
			return fmt.Errorf("access[%d]: %w", i, err)
		}
	}
	return nil
}

func validateRule(rule AccessRule) error {
	if err := validateBackend(rule.Backend); err != nil {
		return fmt.Errorf("%w: backend %q: %v", ErrInvalidRule, rule.Backend, err)
	}
	if len(rule.Paths) == 0 {
		return fmt.Errorf("%w: backend %q has no paths", ErrInvalidRule, rule.Backend)
	}
	if len(rule.Permissions) == 0 {
		return fmt.Errorf("%w: backend %q has no permissions", ErrInvalidRule, rule.Backend)
	}
	paths := make(map[string]struct{}, len(rule.Paths))
	for _, path := range rule.Paths {
		if _, ok := paths[path]; ok {
			return fmt.Errorf("%w: duplicate path %q", ErrInvalidRule, path)
		}
		paths[path] = struct{}{}
		if err := validateLogicalPath(path); err != nil {
			return fmt.Errorf("%w: path %q: %v", ErrInvalidRule, path, err)
		}
	}
	permissions := make(map[string]struct{}, len(rule.Permissions))
	for _, permission := range rule.Permissions {
		if _, ok := supportedPermissions[permission]; !ok {
			return fmt.Errorf("%w: unsupported permission %q", ErrInvalidRule, permission)
		}
		if _, ok := permissions[permission]; ok {
			return fmt.Errorf("%w: duplicate permission %q", ErrInvalidRule, permission)
		}
		permissions[permission] = struct{}{}
	}
	return nil
}

func validateBackend(backend string) error {
	if backend == "" {
		return errors.New("backend is required")
	}
	if strings.HasPrefix(backend, "/") || strings.HasSuffix(backend, "/") {
		return errors.New("backend must not start or end with /")
	}
	if strings.ContainsAny(backend, "*+{}\"'%") {
		return errors.New("backend must be literal")
	}
	if strings.IndexFunc(backend, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return errors.New("backend contains whitespace or control character")
	}
	for _, segment := range strings.Split(backend, "/") {
		if segment == "" || segment == "." || segment == ".." || !isLiteralSegment(segment) {
			return fmt.Errorf("invalid backend segment %q", segment)
		}
	}
	return nil
}

func validateLogicalPath(path string) error {
	if path == "" {
		return errors.New("path is required")
	}
	if strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return errors.New("path must not start or end with /")
	}
	if strings.IndexFunc(path, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return errors.New("path contains whitespace or control character")
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("invalid path segment %q", segment)
		}
		if strings.ContainsAny(segment, "{}\"'%") {
			return fmt.Errorf("path segment %q contains unsupported character", segment)
		}
		if segment == "*" {
			if len(segments) == 1 || i == len(segments)-1 {
				continue
			}
			return errors.New("* is allowed only as the final segment")
		}
		if segment == "+" {
			continue
		}
		if strings.ContainsAny(segment, "*+") {
			return fmt.Errorf("partial wildcard segment %q", segment)
		}
		if !isLiteralSegment(segment) {
			return fmt.Errorf("invalid path segment %q", segment)
		}
	}
	return nil
}

func isLiteralSegment(segment string) bool {
	for _, r := range segment {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return segment != ""
}

func expansion(backend, logical, permission string) map[string]string {
	metadata := joinPath(backend, "metadata", logical)
	data := joinPath(backend, "data", logical)
	out := make(map[string]string, 2)
	switch permission {
	case PermissionList:
		if logical == "*" {
			out[joinPath(backend, "metadata")] = "list"
			out[joinPath(backend, "metadata", "*")] = "list"
		} else if strings.HasSuffix(logical, "/*") {
			base := strings.TrimSuffix(logical, "/*")
			out[joinPath(backend, "metadata", base)] = "list"
			out[metadata] = "list"
		} else {
			out[metadata] = "list"
		}
	case PermissionCreate:
		out[data] = "create"
	case PermissionRead:
		out[data] = "read"
		out[metadata] = "read"
	case PermissionReadStructure:
		out[joinPath(backend, "subkeys", logical)] = "read"
	case PermissionUpdate:
		out[data] = "update"
	case PermissionPatch:
		out[data] = "patch"
	case PermissionDeleteLatest:
		out[data] = "delete"
	case PermissionDeleteVersions:
		out[joinPath(backend, "delete", logical)] = "update"
	case PermissionUndeleteVersions:
		out[joinPath(backend, "undelete", logical)] = "update"
	case PermissionDestroyVersions:
		out[joinPath(backend, "destroy", logical)] = "update"
	case PermissionDestroyAll:
		out[metadata] = "delete"
	}
	return out
}

func joinPath(parts ...string) string {
	var nonempty []string
	for _, part := range parts {
		if part != "" {
			nonempty = append(nonempty, strings.Trim(part, "/"))
		}
	}
	return strings.Join(nonempty, "/")
}

func compileRaw(rules []AccessRule) (Policy, error) {
	out := make(Policy)
	for i, rule := range rules {
		if err := validateRule(rule); err != nil {
			return nil, fmt.Errorf("access[%d]: %w", i, err)
		}
		for _, logical := range rule.Paths {
			for _, permission := range rule.Permissions {
				for path, capability := range expansion(rule.Backend, logical, permission) {
					addCapability(out, path, capability)
				}
			}
		}
	}
	return out, nil
}

func addCapability(policy Policy, path, capability string) {
	rule := policy[path]
	for _, c := range rule.Capabilities {
		if c == capability {
			return
		}
	}
	rule.Capabilities = append(rule.Capabilities, capability)
	policy[path] = rule
}

func sortPolicy(policy Policy) {
	for path, rule := range policy {
		sort.Strings(rule.Capabilities)
		policy[path] = rule
	}
}

func clonePolicy(policy Policy) Policy {
	clone := make(Policy, len(policy))
	for path, rule := range policy {
		clone[path] = ACLRule{Capabilities: append([]string(nil), rule.Capabilities...)}
	}
	return clone
}

// makeAdditive mutates target by propagating capabilities among paths in the
// same policy. source is kept separate in the signature to make the cross
// policy operation below explicit and to avoid accidental map aliasing.
func makeAdditive(target, source Policy) error {
	paths := sortedPolicyPaths(source)
	for i, left := range paths {
		for j := i + 1; j < len(paths); j++ {
			right := paths[j]
			if left == right {
				continue
			}
			relation, overlap := compareACLPaths(left, right)
			if !overlap {
				continue
			}
			if err := mergeAtHigherPriority(target, source, left, right, relation); err != nil {
				return err
			}
		}
	}
	return nil
}

// makeCrossPolicyAdditive keeps the baseline document shared while adding
// inherited capabilities to the user document. Vault picks one highest
// priority path across all attached policies, so the union has to be present
// at that path. A lower-priority grant can only be copied safely when the
// selected path is a language subset of the lower path; copying it to a
// broader path would grant access outside the requested rule.
func makeCrossPolicyAdditive(baseline, user Policy) error {
	baselinePaths := sortedPolicyPaths(baseline)
	userPaths := sortedPolicyPaths(user)
	for _, bp := range baselinePaths {
		for _, up := range userPaths {
			relation, overlap := compareACLPaths(bp, up)
			if !overlap {
				continue
			}
			priority := comparePriority(bp, up)
			switch {
			case relation == relationEqual:
				for _, cap := range baseline[bp].Capabilities {
					addCapability(user, up, cap)
				}
			case priority < 0:
				// User path wins. Baseline's capabilities are inherited at
				// the selected user path only when this is a safe narrowing.
				if relation != relationRightSubset {
					return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, bp, up)
				}
				for _, cap := range baseline[bp].Capabilities {
					addCapability(user, up, cap)
				}
			case priority > 0:
				// Baseline path wins. User capabilities would otherwise be
				// dropped, so copy them to baseline's selected path in the
				// user policy, but only where that path is narrower.
				if relation != relationLeftSubset {
					if !containsAll(user[bp].Capabilities, user[up].Capabilities) {
						return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, bp, up)
					}
					continue
				}
				for _, cap := range user[up].Capabilities {
					addCapability(user, bp, cap)
				}
			default:
				return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, bp, up)
			}
		}
	}
	return nil
}

// mergeAtHigherPriority propagates grants within one policy using Vault's
// path-priority ordering. relation says whether left/right is a language
// subset, while priority identifies the path Vault actually selects.
func mergeAtHigherPriority(target, source Policy, left, right string, relation pathRelation) error {
	if relation == relationEqual {
		for _, cap := range source[right].Capabilities {
			addCapability(target, left, cap)
		}
		return nil
	}
	priority := comparePriority(left, right)
	switch {
	case priority > 0:
		if relation != relationLeftSubset {
			if !containsAll(target[left].Capabilities, source[right].Capabilities) {
				return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, left, right)
			}
			return nil
		}
		for _, cap := range source[right].Capabilities {
			addCapability(target, left, cap)
		}
	case priority < 0:
		if relation != relationRightSubset {
			if !containsAll(target[right].Capabilities, source[left].Capabilities) {
				return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, left, right)
			}
			return nil
		}
		for _, cap := range source[left].Capabilities {
			addCapability(target, right, cap)
		}
	default:
		return fmt.Errorf("%w: %q and %q", ErrUnsafeOverlap, left, right)
	}
	return nil
}

func containsAll(have, want []string) bool {
	for _, required := range want {
		found := false
		for _, got := range have {
			if required == got {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

type pathRelation uint8

const (
	relationDisjoint pathRelation = iota
	relationEqual
	relationLeftSubset
	relationRightSubset
	relationIncomparable
)

// comparePriority returns which overlapping ACL path Vault selects. A positive
// result means a has higher priority; a negative result means b does. The
// ordering follows Vault's documented path matching rules.
func comparePriority(a, b string) int {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	firstWildcard := func(parts []string) int {
		for i, segment := range parts {
			if segment == "+" || segment == "*" {
				return i
			}
		}
		return len(parts)
	}
	ai, bi := firstWildcard(as), firstWildcard(bs)
	if ai != bi {
		if ai > bi {
			return 1
		}
		return -1
	}
	aStar := len(as) > 0 && as[len(as)-1] == "*"
	bStar := len(bs) > 0 && bs[len(bs)-1] == "*"
	if aStar != bStar {
		if !aStar {
			return 1
		}
		return -1
	}
	aPlus, bPlus := 0, 0
	for _, segment := range as {
		if segment == "+" {
			aPlus++
		}
	}
	for _, segment := range bs {
		if segment == "+" {
			bPlus++
		}
	}
	if aPlus != bPlus {
		if aPlus < bPlus {
			return 1
		}
		return -1
	}
	if len(as) != len(bs) {
		if len(as) > len(bs) {
			return 1
		}
		return -1
	}
	if a == b {
		return 0
	}
	if a > b {
		return 1
	}
	return -1
}

func sortedPolicyPaths(policy Policy) []string {
	paths := make([]string, 0, len(policy))
	for path := range policy {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// compareACLPaths compares the languages represented by ACL paths. VAO ACL
// paths always use literal segments, '+' one-segment wildcards, and an
// optional final '*' suffix wildcard. A suffix '*' requires at least one
// segment; base paths are emitted separately for subtree list grants.
func compareACLPaths(a, b string) (pathRelation, bool) {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	if len(as) == 0 || len(bs) == 0 {
		return relationDisjoint, false
	}
	// Different endpoint prefixes (mount/data, mount/metadata, etc.) cannot
	// overlap. A backend mount can itself contain slashes, so comparison is
	// segment based and relies on the same fixed endpoint component.
	if len(as) < 2 || len(bs) < 2 || as[0] != bs[0] {
		return relationDisjoint, false
	}
	// ACL paths generated by one mount are compared by all segments. A
	// literal mismatch before a wildcard proves disjointness.
	aSubB, aBSub, aOverlap := patternSubset(as, bs), patternSubset(bs, as), patternsOverlap(as, bs)
	if !aOverlap {
		return relationDisjoint, false
	}
	switch {
	case aSubB && aBSub:
		return relationEqual, true
	case aSubB:
		return relationLeftSubset, true
	case aBSub:
		return relationRightSubset, true
	default:
		return relationIncomparable, true
	}
}

func isStar(seg string) bool { return seg == "*" }
func isPlus(seg string) bool { return seg == "+" }

// patternSubset reports whether every path accepted by a is accepted by b.
func patternSubset(a, b []string) bool {
	// A final star consumes one or more segments. Compare fixed prefixes first.
	aStar, bStar := len(a) > 0 && isStar(a[len(a)-1]), len(b) > 0 && isStar(b[len(b)-1])
	aFixed, bFixed := len(a), len(b)
	if aStar {
		aFixed--
	}
	if bStar {
		bFixed--
	}
	if !bStar {
		if aStar || len(a) != len(b) {
			return false
		}
	}
	if bStar && aStar {
		if aFixed < bFixed {
			return false
		}
	}
	if bStar && !aStar {
		if len(a) <= bFixed {
			return false // b's suffix star requires at least one segment
		}
	}
	if !bStar && aStar {
		return false
	}
	for i := 0; i < bFixed; i++ {
		if i >= len(a) {
			return false
		}
		if !segmentSubset(a[i], b[i]) {
			return false
		}
	}
	if !aStar && !bStar && len(a) != len(b) {
		return false
	}
	return true
}

func segmentSubset(a, b string) bool {
	if b == "*" {
		return false // handled as a final suffix above
	}
	if b == "+" {
		return a != "*"
	}
	return a == b
}

func patternsOverlap(a, b []string) bool {
	aStar, bStar := len(a) > 0 && isStar(a[len(a)-1]), len(b) > 0 && isStar(b[len(b)-1])
	aFixed, bFixed := len(a), len(b)
	if aStar {
		aFixed--
	}
	if bStar {
		bFixed--
	}
	minFixed := aFixed
	if bFixed < minFixed {
		minFixed = bFixed
	}
	for i := 0; i < minFixed; i++ {
		if !segmentsOverlap(a[i], b[i]) {
			return false
		}
	}
	if aStar && bStar {
		// Both suffix globs can consume any remainder after their fixed
		// prefixes. Prefix compatibility was checked above.
		return true
	}
	if aStar {
		// The fixed pattern must have at least one segment for a's suffix
		// glob to consume. Equal fixed-prefix lengths describe the base
		// path itself and are intentionally disjoint from P/*.
		return bFixed > aFixed
	}
	if bStar {
		return aFixed > bFixed
	}
	return aFixed == bFixed
}

func segmentsOverlap(a, b string) bool {
	if a == "+" || b == "+" {
		return true
	}
	return a == b
}
