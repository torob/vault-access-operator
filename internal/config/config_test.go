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

func withAPIAddress(value string) string {
	return strings.Replace(
		validDocument, "address: https://vault.example.test:8443",
		"address: https://vault.example.test:8443\n  apiAddress: "+value, 1,
	)
}

func TestAPIAddressAccepted(t *testing.T) {
	for _, address := range []string{
		"https://vault-active.vault.svc:8200",
		"https://vault.internal.example.test:8200",
		"https://10.0.0.5:8200",
		"http://vault-active.vault.svc:8200",
		"http://vault-active.vault.svc",
		"http://vault-active.vault.svc.cluster.local:8200",
	} {
		c, err := ParseAndValidate([]byte(withAPIAddress(address)))
		if err != nil {
			t.Fatalf("apiAddress %q: %v", address, err)
		}
		if c.Vault.APIAddress != address || c.Vault.EffectiveAPIAddress() != address {
			t.Fatalf("apiAddress %q was not kept: %+v", address, c.Vault)
		}
	}
}

func TestAPIAddressRejected(t *testing.T) {
	for _, tc := range []struct{ name, address string }{
		{"http external host", "http://vault.example.test:8200"},
		{"http two-label host", "http://vault.vault:8200"},
		{"http IPv4", "http://10.0.0.5:8200"},
		{"http IPv6", `"http://[::1]:8200"`},
		{"http with path", "http://vault.vault.svc:8200/"},
		{"http with query", `"http://vault.vault.svc:8200?x=1"`},
		{"http with userinfo", "http://user@vault.vault.svc:8200"},
		{"http with bad port", "http://vault.vault.svc:99999"},
		{"uppercase HTTP", "HTTP://vault.vault.svc:8200"},
		{"uppercase HTTPS", "HTTPS://vault.example.test"},
		{"https with path", "https://vault.example.test/v1"},
		{"other scheme", "ftp://vault.vault.svc"},
		{"explicit empty", `""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAndValidate([]byte(withAPIAddress(tc.address)))
			if err == nil || !strings.Contains(err.Error(), "vault.apiAddress") {
				t.Fatalf("apiAddress %q error = %v, want a vault.apiAddress error", tc.address, err)
			}
		})
	}
	null := withAPIAddress("null")
	if _, err := ParseAndValidate([]byte(null)); err == nil || !strings.Contains(err.Error(), "null") {
		t.Fatalf("null apiAddress error = %v", err)
	}
}

func TestAddressStaysHTTPSOnly(t *testing.T) {
	// apiAddress relaxes only its own rule. vault.address is the UI origin.
	for _, address := range []string{"http://vault.vault.svc:8200", "http://vault.example.test"} {
		doc := strings.Replace(validDocument, "https://vault.example.test:8443", address, 1)
		if _, err := ParseAndValidate([]byte(doc)); err == nil || !strings.Contains(err.Error(), "vault.address") {
			t.Fatalf("address %q error = %v, want a vault.address error", address, err)
		}
	}
}

func TestEffectiveAPIAddressDefaultsToAddress(t *testing.T) {
	c, err := ParseAndValidate([]byte(validDocument))
	if err != nil {
		t.Fatal(err)
	}
	if c.Vault.APIAddress != "" {
		t.Fatalf("APIAddress = %q, want empty", c.Vault.APIAddress)
	}
	if got, want := c.Vault.EffectiveAPIAddress(), "https://vault.example.test:8443"; got != want {
		t.Fatalf("EffectiveAPIAddress() = %q, want %q", got, want)
	}
}

func TestCallbackIgnoresAPIAddress(t *testing.T) {
	c, err := ParseAndValidate([]byte(withAPIAddress("http://vault-active.vault.svc:8200")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := CallbackURL(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://vault.example.test:8443/ui/vault/auth/oidc/oidc/callback"; got != want {
		t.Fatalf("callback = %q, want %q", got, want)
	}
}

func TestIsServiceHost(t *testing.T) {
	for host, want := range map[string]bool{
		"vault.vault.svc":                      true,
		"vault-active.vault.svc.cluster.local": true,
		"a.b.svc.example":                      true,
		"vault.vault":                          false,
		"vault.vault.svc.":                     false,
		".vault.svc":                           false,
		"vault..svc":                           false,
		"Vault.vault.svc":                      false,
		"vault.vault.service":                  false,
		"vault.vault.svc..local":               false,
		"-vault.vault.svc":                     false,
		"10.0.0.5":                             false,
		"::1":                                  false,
		"":                                     false,
	} {
		if got := IsServiceHost(host); got != want {
			t.Errorf("IsServiceHost(%q) = %v, want %v", host, got, want)
		}
	}
}
