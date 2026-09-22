package policy

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestExpandAllPermissions(t *testing.T) {
	rule := AccessRule{Backend: "secrets/core", Paths: []string{"a/+/b"}, Permissions: []string{
		List, Create, Read, ReadStructure, Update, Patch, DeleteLatest,
		DeleteVersions, UndeleteVersions, DestroyVersions, DestroyAll,
	}}
	got, err := ExpandRule(rule)
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{
		"secrets/core/data/a/+/b":     {Capabilities: []string{"create", "delete", "patch", "read", "update"}},
		"secrets/core/delete/a/+/b":   {Capabilities: []string{"update"}},
		"secrets/core/destroy/a/+/b":  {Capabilities: []string{"update"}},
		"secrets/core/metadata/a/+/b": {Capabilities: []string{"delete", "list", "read"}},
		"secrets/core/subkeys/a/+/b":  {Capabilities: []string{"read"}},
		"secrets/core/undelete/a/+/b": {Capabilities: []string{"update"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestListExpansion(t *testing.T) {
	got, err := CompileRules([]AccessRule{{
		Backend: "kv", Paths: []string{"*", "core/*", "x"}, Permissions: []string{"list"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{
		"kv/metadata":        {Capabilities: []string{"list"}},
		"kv/metadata/*":      {Capabilities: []string{"list"}},
		"kv/metadata/core":   {Capabilities: []string{"list"}},
		"kv/metadata/core/*": {Capabilities: []string{"list"}},
		"kv/metadata/x":      {Capabilities: []string{"list"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestAdditiveExactInheritsBaselineList(t *testing.T) {
	b, u, err := CompileAdditive(
		[]AccessRule{{Backend: "kv", Paths: []string{"*"}, Permissions: []string{"list"}}},
		[]AccessRule{{Backend: "kv", Paths: []string{"core/x"}, Permissions: []string{"read"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b["kv/metadata"].Capabilities, []string{"list"}) ||
		!reflect.DeepEqual(b["kv/metadata/*"].Capabilities, []string{"list"}) {
		t.Fatalf("baseline %#v", b)
	}
	want := []string{"list", "read"}
	if !reflect.DeepEqual(u["kv/metadata/core/x"].Capabilities, want) {
		t.Fatalf("user metadata %#v, want %#v", u["kv/metadata/core/x"].Capabilities, want)
	}
}

func TestInvalidGrammar(t *testing.T) {
	bad := []string{"", "/a", "a/", "a//b", "a/*/b", "a/x*", "a/+x", "a/{x}", "a/../b", "a/x%y", "a x"}
	for _, path := range bad {
		if err := ValidatePath(path); err == nil {
			t.Errorf("ValidatePath(%q) unexpectedly succeeded", path)
		}
	}
}

func TestJSONDeterministic(t *testing.T) {
	got, err := CompileJSON([]AccessRule{{
		Backend: "kv", Paths: []string{"b", "a"}, Permissions: []string{"read", "create"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Path map[string]ACLRule `json:"path"`
	}
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	want := `{"path":{"kv/data/a":{"capabilities":["create","read"]},` +
		`"kv/data/b":{"capabilities":["create","read"]},` +
		`"kv/metadata/a":{"capabilities":["read"]},` +
		`"kv/metadata/b":{"capabilities":["read"]}}}`
	if string(got) != want {
		t.Fatalf("JSON %s", got)
	}
}

func TestPriorityUnsafeOverlapIsRejected(t *testing.T) {
	// Both rules first wildcard at the same segment. Vault gives the broad
	// metadata/* path higher priority than metadata/+/foo/* because the latter
	// contains a + segment. Copying the user read grant to metadata/* would
	// broaden it, so the compiler must reject this configuration.
	_, _, err := CompileAdditive(
		[]AccessRule{{Backend: "kv", Paths: []string{"*"}, Permissions: []string{"list"}}},
		[]AccessRule{{Backend: "kv", Paths: []string{"+/foo/*"}, Permissions: []string{"read"}}},
	)
	if err == nil {
		t.Fatal("expected unsafe overlap error")
	}
}

func TestLaterWildcardPathInheritsBaseline(t *testing.T) {
	_, u, err := CompileAdditive(
		[]AccessRule{{Backend: "kv", Paths: []string{"*"}, Permissions: []string{"list"}}},
		[]AccessRule{{Backend: "kv", Paths: []string{"core/+/postgres/*"}, Permissions: []string{"read"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := u["kv/metadata/core/+/postgres/*"].Capabilities; !reflect.DeepEqual(got, []string{"list", "read"}) {
		t.Fatalf("got metadata capabilities %#v", got)
	}
}
