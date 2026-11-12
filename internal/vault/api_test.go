package vault

import "testing"

func TestNewAPIClientOrigins(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		ok            bool
	}{
		{"https DNS host", "https://vault.example.test:8443", true},
		{"https IPv4", "https://127.0.0.1:8200", true},
		{"https Service host", "https://vault.vault.svc:8200", true},
		{"http Service host", "http://vault.vault.svc:8200", true},
		{"http Service host without port", "http://vault-active.vault.svc", true},
		{"http Service host with cluster domain", "http://vault.vault.svc.cluster.local:8200", true},
		{"http external host", "http://vault.example.test:8200", false},
		{"http two-label host", "http://vault.vault:8200", false},
		{"http IPv4", "http://10.0.0.5:8200", false},
		{"http IPv6", "http://[::1]:8200", false},
		{"http localhost", "http://localhost:8200", false},
		{"http Service host with path", "http://vault.vault.svc:8200/", false},
		{"http Service host with query", "http://vault.vault.svc:8200?x=1", false},
		{"http Service host with userinfo", "http://user@vault.vault.svc:8200", false},
		{"http Service host with trailing dot", "http://vault.vault.svc.:8200", false},
		{"uppercase HTTP", "HTTP://vault.vault.svc:8200", false},
		{"uppercase HTTPS", "HTTPS://vault.example.test", false},
		{"other scheme", "ftp://vault.vault.svc", false},
		{"no scheme", "vault.vault.svc:8200", false},
		{"empty", "", false},
		{"https with path", "https://vault.example.test/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewAPIClient(tc.address, "")
			if tc.ok && (err != nil || c == nil) {
				t.Fatalf("NewAPIClient(%q) error = %v, want success", tc.address, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("NewAPIClient(%q) succeeded, want error", tc.address)
			}
		})
	}
}
