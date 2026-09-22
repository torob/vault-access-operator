# Manual kind E2E

This is a disposable, manual acceptance environment. It intentionally contains
commands and manifests rather than an automation script. Run the commands from
the host, inspect each result, and keep all initialization material and OIDC
client secrets outside the repository.

Create a kind cluster with stable HTTPS ports:

```sh
cat >/tmp/vao-kind.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: vao-e2e
nodes:
- role: control-plane
  extraPortMappings:
  - containerPort: 30443
    hostPort: 8443
    protocol: TCP
  - containerPort: 30444
    hostPort: 9443
    protocol: TCP
EOF
kind create cluster --config /tmp/vao-kind.yaml
kubectl create namespace vault
kubectl create namespace zitadel
kubectl create namespace vao-system
kubectl create namespace workload
```

Generate a local CA and certificates with both the external and cluster DNS
names. Store the key files under a temporary directory and never commit them:

```sh
tmpdir=$(mktemp -d)
openssl genrsa -out "$tmpdir/ca.key" 4096
openssl req -x509 -new -nodes -key "$tmpdir/ca.key" -sha256 -days 7 \
  -subj '/CN=vao-e2e CA' -out "$tmpdir/ca.crt"
cat >"$tmpdir/san.cnf" <<'EOF'
[req]
distinguished_name=req
req_extensions=v3
[v3]
subjectAltName=DNS:vault.e2e.test,DNS:vault.vault.svc.cluster.local,DNS:zitadel.e2e.test,DNS:zitadel.zitadel.svc.cluster.local
EOF
openssl genrsa -out "$tmpdir/vault.key" 2048
openssl req -new -key "$tmpdir/vault.key" -subj '/CN=vault.e2e.test' -out "$tmpdir/vault.csr" -config "$tmpdir/san.cnf"
openssl x509 -req -in "$tmpdir/vault.csr" -CA "$tmpdir/ca.crt" -CAkey "$tmpdir/ca.key" -CAcreateserial -days 7 -sha256 -extensions v3 -extfile "$tmpdir/san.cnf" -out "$tmpdir/vault.crt"
openssl genrsa -out "$tmpdir/zitadel.key" 2048
openssl req -new -key "$tmpdir/zitadel.key" -subj '/CN=zitadel.e2e.test' -out "$tmpdir/zitadel.csr" -config "$tmpdir/san.cnf"
openssl x509 -req -in "$tmpdir/zitadel.csr" -CA "$tmpdir/ca.crt" -CAkey "$tmpdir/ca.key" -CAcreateserial -days 7 -sha256 -extensions v3 -extfile "$tmpdir/san.cnf" -out "$tmpdir/zitadel.crt"
kubectl -n vault create secret tls vault-tls --cert="$tmpdir/vault.crt" --key="$tmpdir/vault.key"
kubectl -n vault create configmap vao-e2e-ca --from-file=ca.crt="$tmpdir/ca.crt"
kubectl -n zitadel create secret tls zitadel-tls --cert="$tmpdir/zitadel.crt" --key="$tmpdir/zitadel.key"
kubectl -n zitadel create configmap vao-e2e-ca --from-file=ca.crt="$tmpdir/ca.crt"
```

Add the same names to the host and to pod DNS resolution:

```sh
printf '127.0.0.1 vault.e2e.test zitadel.e2e.test\n' | sudo tee -a /etc/hosts
```

Deploy PostgreSQL using `postgres:16.3` as a persistent StatefulSet and
Service, then deploy the official Zitadel API image
`ghcr.io/zitadel/zitadel:v4.16.2` (record the digest resolved by the run).
Zitadel v4's hosted Login V2 is a separate
`ghcr.io/zitadel/zitadel-login:v4.16.2` image; route `/ui/v2/login/` to that
container and the remaining paths to the Zitadel API over the same HTTPS
origin.
Configure Zitadel's external domain as `zitadel.e2e.test`, TLS
from `zitadel-tls`, PostgreSQL persistence, and issuer
`https://zitadel.e2e.test:9443`. Run Zitadel's initialization and setup commands
manually. Create one organization, project, and confidential OIDC application;
register exactly:

```text
https://vault.e2e.test:8443/ui/vault/auth/oidc/oidc/callback
```

Configure the application to emit `email` and `email_verified`, create one
verified and one unverified test user, and retain the client secret only in a
local shell variable or password manager. Never put it in a ConfigMap,
manifest, argument, or log.

Deploy `hashicorp/vault:2.1.1` with persistent file or single-node Raft
storage, TLS from `vault-tls`, and a non-dev server configuration. Record the
image digest, then initialize and unseal it
manually. Enable the KV-v2 mount, the administrator-owned bootstrap Kubernetes
auth mount and role, and the administrator-owned OIDC mount. Write OIDC
discovery URL, client ID, and client secret directly into Vault. Set the OIDC
default role to `managed-human-users`, Authorization Code response type, and
query response mode. Configure Kubernetes auth to use the Vault pod's local
ServiceAccount reviewer credentials and grant that ServiceAccount
`system:auth-delegator`. Seed only test KV values through the Vault CLI/API.

Create the operator bootstrap projected token and apply the repository
manifests:

```sh
kubectl -n vao-system apply -f deploy/namespace.yaml -f deploy/rbac.yaml
# Edit deploy/deployment.yaml with the Vault origin and image, then:
kubectl apply -f deploy/deployment.yaml
kubectl apply -f deploy/example-configmap.yaml
```

Set pod `hostAliases` (or an equivalent CoreDNS hosts entry) for both names and
mount the CA ConfigMap into Vault and the operator. The Git document must use
`https://vault.e2e.test:8443`; Vault's OIDC discovery URL must use
`https://zitadel.e2e.test:9443`.

After each step inspect `kubectl logs`, Vault audit/state, and ConfigMap
resource versions before continuing. Exercise fresh verified and unverified
OIDC logins, baseline and user grants, workload projected tokens, ConfigMap
grant additions/removals, Vault restart and unseal, and operator restart.
Confirm unmanaged aliases, metadata, policies, and group relationships remain.
Finally search logs and Kubernetes objects for accidental secret leakage before
deleting the cluster:

```sh
kubectl get pods,configmaps,secrets -A -o yaml
kubectl logs -n vao-system deploy/vault-access-operator
kind delete cluster --name vao-e2e
```
