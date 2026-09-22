// Package kube contains the small amount of Kubernetes integration used by the
// operator.  Desired state remains in a ConfigMap; no custom resources are
// installed by VAO.
package kube

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const DefaultNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// NewInClusterClient creates a client using the pod's projected service
// account credentials.  It intentionally does not accept an external
// kubeconfig or an API server override.
func NewInClusterClient() (kubernetes.Interface, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("build in-cluster Kubernetes config: %w", err)
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("build Kubernetes client: %w", err)
	}
	return client, nil
}

// NamespaceFromFile reads and validates the namespace mounted by Kubernetes.
func NamespaceFromFile(path string) (string, error) {
	if path == "" {
		path = DefaultNamespaceFile
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("read service account namespace: %w", err)
	}
	ns := strings.TrimSpace(string(b))
	if ns == "" || strings.ContainsAny(ns, "\r\n\t ") {
		return "", fmt.Errorf("service account namespace is empty or invalid")
	}
	return ns, nil
}

// LoadProjectedToken reads a projected ServiceAccount token at the point it is
// needed.  Callers should invoke it again after token expiry/renewal failure.
func LoadProjectedToken(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("projected token path is empty")
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("read projected service account token: %w", err)
	}
	raw := string(b)
	token := strings.TrimSpace(raw)
	if token == "" || token != raw || strings.ContainsAny(token, "\r\n") {
		return "", fmt.Errorf("projected service account token is empty or malformed")
	}
	return token, nil
}

// InClusterAPIHost derives the Kubernetes API URL from the standard service
// environment variables.  No user supplied endpoint is accepted.
func InClusterAPIHost(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	rawHost := getenv("KUBERNETES_SERVICE_HOST")
	rawPort := getenv("KUBERNETES_SERVICE_PORT")
	host := strings.TrimSpace(rawHost)
	port := strings.TrimSpace(rawPort)
	if host == "" || port == "" {
		return "", fmt.Errorf("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required")
	}
	if host != rawHost || port != rawPort {
		return "", fmt.Errorf("kubernetes service environment contains surrounding whitespace")
	}
	if strings.ContainsAny(host, " \t\r\n") || strings.ContainsAny(port, " \t\r\n") {
		return "", fmt.Errorf("kubernetes service environment contains whitespace")
	}
	if p, err := net.LookupPort("tcp", port); err != nil {
		// LookupPort also accepts numeric service ports, but the error for a
		// malformed value is useful to callers.  Keep this check explicit.
		if p == 0 {
			return "", fmt.Errorf("invalid Kubernetes service port %q", port)
		}
	}
	if parsed := net.ParseIP(strings.Trim(host, "[]")); parsed == nil {
		// Kubernetes normally supplies a DNS name or an IPv4 address.  Validate
		// it as a URL host below rather than accepting arbitrary delimiters.
		if strings.ContainsAny(host, "/?#@") {
			return "", fmt.Errorf("invalid Kubernetes service host %q", host)
		}
		if strings.Contains(host, ":") {
			return "", fmt.Errorf("IPv6 Kubernetes service host must be a valid address")
		}
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := &url.URL{Scheme: "https", Host: net.JoinHostPort(strings.Trim(host, "[]"), port)}
	if u.Host == "" {
		return "", fmt.Errorf("invalid Kubernetes service host")
	}
	return u.String(), nil
}

// ConfigMapSource identifies the one ConfigMap data entry that is the desired
// state source.
type ConfigMapSource struct {
	Name string
	Key  string
}

func (s ConfigMapSource) normalized() ConfigMapSource {
	if s.Name == "" {
		s.Name = "vault-access"
	}
	if s.Key == "" {
		s.Key = "access.yaml"
	}
	return s
}

// ReadConfigMap returns the selected data entry and resource version.
func ReadConfigMap(
	ctx context.Context, client kubernetes.Interface, namespace string, source ConfigMapSource,
) (string, string, error) {
	source = source.normalized()
	cm, err := client.CoreV1().ConfigMaps(namespace).Get(ctx, source.Name, metav1.GetOptions{})
	if err != nil {
		return "", "", fmt.Errorf("get ConfigMap %s/%s: %w", namespace, source.Name, err)
	}
	data, ok := cm.Data[source.Key]
	if !ok {
		return "", cm.ResourceVersion, fmt.Errorf("ConfigMap %s/%s has no data key %q", namespace, source.Name, source.Key)
	}
	return data, cm.ResourceVersion, nil
}

// WatchConfigMaps creates a resource-version-aware watch for the selected
// ConfigMap.  Callers should relist when the stream closes or returns an error.
func WatchConfigMaps(
	ctx context.Context, client kubernetes.Interface, namespace string,
	source ConfigMapSource, resourceVersion string,
) (watch.Interface, error) {
	source = source.normalized()
	w, err := client.CoreV1().ConfigMaps(namespace).Watch(ctx, metav1.ListOptions{
		FieldSelector:   "metadata.name=" + source.Name,
		ResourceVersion: resourceVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("watch ConfigMap %s/%s: %w", namespace, source.Name, err)
	}
	return w, nil
}
