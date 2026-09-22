package config

import (
	"strings"
	"testing"
	"time"
)

const validDocument = `
vault:
  address: https://vault.example.test:8443
secretBackends:
  - mountPath: secrets/core
oidc:
  mountPath: oidc
  identityClaim: email
  requireVerifiedEmail: true
  tokenTTL: 5m
  baselineAccess:
    - backend: secrets/core
      paths: ["*"]
      permissions: [list]
  users:
    - email: alice@example.test
      access:
        - backend: secrets/core
          paths: [app/password]
          permissions: [read]
kubernetesAuth:
  - mountPath: kubernetes
    roles:
      - name: worker
        serviceAccount:
          name: worker
          namespace: apps
        tokenTTL: 1h
        access:
          - backend: secrets/core
            paths: [app/password]
            permissions: [read]
`

func TestParseAndValidateDefaultsAudience(t *testing.T) {
	c, err := ParseAndValidate([]byte(validDocument))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.KubernetesAuth[0].Roles[0].Audience; got != DefaultAudience {
		t.Fatalf("audience = %q, want %q", got, DefaultAudience)
	}
	if c.OIDC.TokenTTL != 5*time.Minute || c.KubernetesAuth[0].Roles[0].TokenTTL != time.Hour {
		t.Fatalf("durations were not decoded")
	}
}

func TestParseAndValidateRejectsDuplicateAndNull(t *testing.T) {
	dup := strings.Replace(
		validDocument, "address: https://vault.example.test:8443",
		"address: https://vault.example.test:8443\n  address: https://other.example.test", 1,
	)
	if _, err := ParseAndValidate([]byte(dup)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key error = %v", err)
	}
	null := strings.Replace(validDocument, "audience", "audience", 1)
	// Insert an explicit null into the otherwise valid workload role.
	null = strings.Replace(null, "tokenTTL: 1h", "audience: null\n        tokenTTL: 1h", 1)
	if _, err := ParseAndValidate([]byte(null)); err == nil || !strings.Contains(err.Error(), "null") {
		t.Fatalf("null error = %v", err)
	}
	emptyAudience := strings.Replace(validDocument, "tokenTTL: 1h", "audience: \"\"\n        tokenTTL: 1h", 1)
	if _, err := ParseAndValidate([]byte(emptyAudience)); err == nil || !strings.Contains(err.Error(), "audience") {
		t.Fatalf("empty audience error = %v", err)
	}
}

func TestValidationGrammar(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		ok         bool
	}{
		{"whole wildcard", "*", true}, {"suffix wildcard", "core/*", true}, {"plus", "core/+/postgres", true},
		{"partial wildcard", "core/team*", false}, {"wildcard middle", "core/*/x", false}, {"dot", "core/../x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAccessPath(tc.path, "path")
			if (err == nil) != tc.ok {
				t.Fatalf("validateAccessPath(%q) = %v", tc.path, err)
			}
		})
	}
	if err := ValidateVaultAddress("https://vault.example.test/"); err == nil {
		t.Fatal("trailing slash accepted")
	}
	if err := ValidateVaultAddress("HTTPS://vault.example.test"); err == nil {
		t.Fatal("uppercase scheme accepted")
	}
	if err := ValidateVaultAddress("https://127.0.0.1:8443"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateVaultAddress("https://[::1]:8443"); err != nil {
		t.Fatal(err)
	}
}

func TestDeterministicNames(t *testing.T) {
	if got, want := MountEmailHash("oidc", "alice@example.test"), "2ec6bb04620bd8aaa02a"; got != want {
		t.Fatalf("hash = %q, want %q", got, want)
	}
	if len(MountEmailHash("oidc", "alice@example.test")) != 20 {
		t.Fatal("hash must be 20 hex characters")
	}
	if UserPolicyName("abc") != "vao-user-abc" || HumanEntityName("abc") != "vao-human-abc" {
		t.Fatal("unexpected human names")
	}
	if got, want := WorkloadHash("kubernetes", "apps", "worker"), "d406a5937e4928f52eee"; got != want {
		t.Fatalf("workload hash = %q, want %q", got, want)
	}
}

func TestBootstrapPrefixConflict(t *testing.T) {
	c, err := ParseAndValidate([]byte(validDocument))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateWithBootstrap(c, "kubernetes/bootstrap"); err == nil {
		t.Fatal("bootstrap prefix conflict was accepted")
	}
	if err := ValidateWithBootstrap(c, "bootstrap"); err != nil {
		t.Fatal(err)
	}
}

func TestParserRejectsInvalidTypesAndUnknownFields(t *testing.T) {
	badDuration := strings.Replace(validDocument, "tokenTTL: 5m", "tokenTTL: 300", 1)
	if _, err := ParseAndValidate([]byte(badDuration)); err == nil {
		t.Fatal("numeric duration was accepted")
	}
	unknown := strings.Replace(
		validDocument, "address: https://vault.example.test:8443",
		"address: https://vault.example.test:8443\n  unexpected: true", 1,
	)
	if _, err := ParseAndValidate([]byte(unknown)); err == nil || !strings.Contains(err.Error(), "field unexpected") {
		t.Fatalf("unknown field error = %v", err)
	}
	customTag := strings.Replace(
		validDocument, "address: https://vault.example.test:8443",
		"address: !secret https://vault.example.test:8443", 1,
	)
	if _, err := ParseAndValidate([]byte(customTag)); err == nil || !strings.Contains(err.Error(), "custom YAML tags") {
		t.Fatalf("custom tag error = %v", err)
	}
}
