// Command vault-access-operator provides the offline validator and the
// in-cluster ConfigMap driven reconciler.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"

	"github.com/torob/vault-access-operator/internal/config"
	"github.com/torob/vault-access-operator/internal/kube"
	"github.com/torob/vault-access-operator/internal/reconcile"
	"github.com/torob/vault-access-operator/internal/vault"
)

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:])
	case "run":
		return runOperator(args[1:])
	case "version":
		if len(args) != 1 {
			return fmt.Errorf("version takes no arguments")
		}
		fmt.Printf("vault-access-operator %s (commit=%s, date=%s)\n", Version, Commit, BuildDate)
		return nil
	case "help", "-h", "--help":
		return usageError()
	default:
		return fmt.Errorf("unknown command %q (want validate, run, or version)", args[0])
	}
}

func usageError() error {
	return errors.New("usage: vault-access-operator validate --file <path> | run [flags] | version")
}

func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "configuration YAML file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("validate: --file is required")
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("validate: unexpected argument %q", fs.Arg(0))
	}
	d, err := config.ParseAndValidateFile(*file)
	if err != nil {
		return err
	}
	// Do not print the document: it may contain future sensitive fields even
	// though the current schema deliberately excludes secrets.
	fmt.Println("valid")
	_ = d
	return nil
}

type runOptions struct {
	configMapName  string
	configMapKey   string
	bootstrapMount string
	bootstrapRole  string
	bootstrapToken string
}

func parseRunOptions(args []string) (runOptions, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	o := runOptions{}
	fs.StringVar(&o.configMapName, "configmap-name", "vault-access", "desired-state ConfigMap name")
	fs.StringVar(&o.configMapKey, "configmap-key", "access.yaml", "desired-state ConfigMap data key")
	fs.StringVar(
		&o.bootstrapMount, "bootstrap-auth-mount", "vault-access-operator",
		"administrator-owned bootstrap Kubernetes auth mount",
	)
	fs.StringVar(&o.bootstrapRole, "bootstrap-role", "vault-access-operator", "bootstrap Kubernetes auth role")
	fs.StringVar(
		&o.bootstrapToken, "bootstrap-token-file", "/var/run/secrets/vao/token",
		"projected bootstrap ServiceAccount token path",
	)
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("run: unexpected argument %q", fs.Arg(0))
	}
	if o.bootstrapMount == "" || o.bootstrapRole == "" || o.bootstrapToken == "" {
		return o, errors.New("run: bootstrap mount, role, and token file are required")
	}
	return o, nil
}

func runOperator(args []string) error {
	o, err := parseRunOptions(args)
	if err != nil {
		return err
	}
	ns, err := kube.NamespaceFromFile(kube.DefaultNamespaceFile)
	if err != nil {
		return err
	}
	clientset, err := kube.NewInClusterClient()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	source := kube.ConfigMapSource{Name: o.configMapName, Key: o.configMapKey}
	data, rv, err := kube.ReadConfigMap(ctx, clientset, ns, source)
	if err != nil {
		return err
	}
	vc, err := reconcileRevision(ctx, clientset, ns, source, o, data, rv)
	if err != nil {
		log.Printf("initial reconciliation failed: %v", err)
	}
	_ = vc
	return watchLoop(ctx, clientset, ns, source, o, rv)
}

func reconcileRevision(
	ctx context.Context, clientset kubernetes.Interface, namespace string,
	source kube.ConfigMapSource, o runOptions, data, rv string,
) (*vault.APIClient, error) {
	// This helper is split from the watch loop so each revision follows the
	// same validation, bootstrap login, and full live preflight sequence.
	_ = clientset
	_ = namespace
	_ = source
	_ = rv
	d, err := config.ParseAndValidate([]byte(data))
	if err != nil {
		return nil, fmt.Errorf("ConfigMap revision %s is invalid: %w", rv, err)
	}
	token, err := kube.LoadProjectedToken(o.bootstrapToken)
	if err != nil {
		return nil, err
	}
	vc, err := vault.NewAPIClient(d.Vault.EffectiveAPIAddress(), "")
	if err != nil {
		return nil, err
	}
	vc.SetAuthScopes(d.OIDC.MountPath, authMountPaths(d))
	vc.AllowBootstrapMount(o.bootstrapMount)
	if _, _, err = vc.KubernetesLogin(ctx, o.bootstrapMount, o.bootstrapRole, token); err != nil {
		return vc, fmt.Errorf("bootstrap Vault login: %w", err)
	}
	if _, err = reconcile.Reconcile(ctx, vc, d, o.bootstrapMount); err != nil {
		return vc, err
	}
	return vc, nil
}

func authMountPaths(d *config.Document) []string {
	out := make([]string, 0, len(d.KubernetesAuth))
	for _, m := range d.KubernetesAuth {
		out = append(out, m.MountPath)
	}
	return out
}

// watchLoop relists after every closed or expired watch. It never applies a
// revision without first reading and parsing the complete selected data entry.
func watchLoop(
	ctx context.Context, clientset kubernetes.Interface, namespace string,
	source kube.ConfigMapSource, o runOptions, rv string,
) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		w, err := kube.WatchConfigMaps(ctx, clientset, namespace, source, rv)
		if err != nil {
			log.Printf("ConfigMap watch failed: %v", err)
			data, newRV, getErr := kube.ReadConfigMap(ctx, clientset, namespace, source)
			if getErr != nil {
				log.Printf("ConfigMap relist failed: %v", getErr)
				if ctx.Err() != nil {
					return nil
				}
				continue
			}
			if newRV != rv {
				if _, e := reconcileRevision(ctx, clientset, namespace, source, o, data, newRV); e != nil {
					log.Printf("reconciliation of revision %s failed: %v", newRV, e)
				}
				rv = newRV
			}
			continue
		}
		for event := range w.ResultChan() {
			if event.Type == watch.Error {
				w.Stop()
				break
			}
			cm, ok := event.Object.(*corev1.ConfigMap)
			if !ok {
				continue
			}
			if event.Type == watch.Deleted {
				log.Printf("ConfigMap %s/%s was deleted; retaining last reconciled state", namespace, source.Name)
				w.Stop()
				break
			}
			if cm.ResourceVersion == "" || cm.ResourceVersion == rv {
				continue
			}
			data, ok := cm.Data[source.Key]
			if !ok {
				log.Printf("ConfigMap revision %s has no data key %q; retaining last state", cm.ResourceVersion, source.Key)
				rv = cm.ResourceVersion
				continue
			}
			if _, e := reconcileRevision(ctx, clientset, namespace, source, o, data, cm.ResourceVersion); e != nil {
				log.Printf("reconciliation of revision %s failed: %v", cm.ResourceVersion, e)
				if !invalidDesiredState(e) {
					rv = ""
					w.Stop()
					break
				}
			}
			rv = cm.ResourceVersion
		}
		w.Stop()
		// A closed stream is recovered by relisting, which also handles stale
		// resource versions and watch compaction.
		data, newRV, err := kube.ReadConfigMap(ctx, clientset, namespace, source)
		if err != nil {
			log.Printf("ConfigMap relist failed: %v", err)
			continue
		}
		if newRV != rv {
			if _, e := reconcileRevision(ctx, clientset, namespace, source, o, data, newRV); e != nil {
				log.Printf("reconciliation of revision %s failed: %v", newRV, e)
			}
			rv = newRV
		}
	}
}

func invalidDesiredState(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "invalid") ||
		strings.Contains(s, "offline validation") ||
		strings.Contains(s, "parse YAML") ||
		strings.Contains(s, "has no data key")
}
