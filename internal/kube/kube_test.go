package kube

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInClusterAPIHost(t *testing.T) {
	for _, tc := range []struct{ name, host, port, want string }{
		{"ipv4", "10.0.0.1", "443", "https://10.0.0.1:443"},
		{"ipv6", "2001:db8::1", "6443", "https://[2001:db8::1]:6443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InClusterAPIHost(func(key string) string {
				if key == "KUBERNETES_SERVICE_HOST" {
					return tc.host
				}
				return tc.port
			})
			if err != nil || got != tc.want {
				t.Fatalf("got %q, err %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := InClusterAPIHost(func(key string) string {
		if key == "KUBERNETES_SERVICE_HOST" {
			return "10.0.0.1"
		}
		return ""
	}); err == nil {
		t.Fatal("missing port accepted")
	}
}

func TestNamespaceAndProjectedToken(t *testing.T) {
	dir := t.TempDir()
	nsPath := filepath.Join(dir, "namespace")
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(nsPath, []byte("vao-system\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("jwt-value"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := NamespaceFromFile(nsPath); err != nil || got != "vao-system" {
		t.Fatalf("namespace %q, err %v", got, err)
	}
	if got, err := LoadProjectedToken(tokenPath); err != nil || got != "jwt-value" {
		t.Fatalf("token %q, err %v", got, err)
	}
	if err := os.WriteFile(tokenPath, []byte(" jwt-value "), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProjectedToken(tokenPath); err == nil {
		t.Fatal("whitespace token accepted")
	}
}
