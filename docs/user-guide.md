# Vault Access Operator user guide

This guide is for platform administrators and authors of the Git-managed access
document. It covers a provider-neutral deployment from administrator setup through
human and workload access. The [normative specification](../spec.md) is the source
of exhaustive validation, policy, identity, and ownership rules. Use the [manual
kind E2E procedure](e2e-manual.md) when you need a disposable lab.

## 1. Understand the operator model

Vault Access Operator (VAO) reads one YAML document from a Kubernetes ConfigMap and
reconciles that desired state with live Vault state. It is stateless: startup,
restarts, watch recovery, and retries reread the current ConfigMap revision and
Vault objects. The document describes access grants; it does not contain secret
values or provider credentials.

The ownership boundary is deliberate:

- VAO manages the configured Kubernetes auth mounts, their configuration and role
  inventory, and the OIDC role inventory at the configured OIDC mount. It manages
  only four OIDC Method Options: `listing_visibility`, `default_lease_ttl`,
  `max_lease_ttl`, and `token_type`, converging them to `unauth`, `5m`, `5m`, and
  `service` respectively.
- VAO manages generated `vao-*` ACL policies, the identities and policies derived
  from Git grants, and aliases in each configured auth mount's current accessor
  scope. It preserves non-VAO policies, metadata, group relationships, and aliases
  outside that scope.
- Administrators own Vault itself, TLS, existing KV-v2 mounts, the bootstrap
  Kubernetes auth mount and policy, the OIDC mount and its Configuration, and the
  OIDC confidential client. They also own the Vault server ServiceAccount and its
  Kubernetes `TokenReview` permission.
- Workload owners own ServiceAccounts and projected tokens. Access authors own the
  Git document and the review of changes to it.

VAO never reads, writes, copies, or reconciles secret values. A backend reference
only lets VAO verify an existing KV-v2 mount and compile ACL paths. VAO never
creates, changes, moves, or unmounts a backend and never calls an endpoint beneath
one. Generated ACL capabilities are for the human or workload identity, not for the
operator. Keep client secrets, Vault tokens, private keys, and recovery material
outside Git, ConfigMaps, logs, and process arguments.

## 2. Prerequisites and administrator setup

Complete these steps before applying the operator deployment. Provider-specific
choices and security-sensitive Vault changes belong to the platform administrator;
use the exact policy and live-check requirements in [spec.md](../spec.md#112-bootstrap-authentication-and-privileges).

### 2.1 Vault and KV-v2

Use a persistent Vault installation served over TLS. `vault.address` in the Git
document must be the exact external HTTPS origin of the Vault Web UI: a scheme,
host, and optional port, with no path, query, fragment, userinfo, whitespace, or
trailing slash. The operator derives the OIDC callback from this value.

By default VAO also sends its own Vault API calls to `vault.address`. If the
external UI origin is not reachable from the operator pod, set the optional
`vault.apiAddress` (section 3.1). The callback still comes from `vault.address`.

Create or verify every KV-v2 mount before reconciliation. VAO supports existing
KV-v2 mounts only; it checks their mount metadata and refuses a missing or
different engine type. The operator has no permission to read or mutate KV data or
metadata. Keep mount configuration and values under administrator or application
ownership.

### 2.2 Bootstrap Kubernetes auth

Create a separate, administrator-owned Kubernetes auth mount for VAO. The default
deployment values are:

- auth mount: `vault-access-operator`
- role: `vault-access-operator`
- Kubernetes ServiceAccount: `vault-access-operator` in namespace `vao-system`
- projected token audience: `vault-access-operator`
- projected token file: `/var/run/secrets/vao/token`

The role must bind exactly to the operator ServiceAccount, use a short token TTL and
explicit maximum TTL. Attach a separate, least-privilege administrator policy.
It may grant only the control-plane reads and writes needed by the configured
auth mounts, policies, and identities. It must not grant KV data or metadata
access, OIDC Configuration writes, broad `sys/mounts`
mutation, a VAO-managed `vao-*` policy, or a root/static long-lived token. The
complete endpoint list and the constrained OIDC tune stanza are in [the bootstrap
section of the specification](../spec.md#112-bootstrap-authentication-and-privileges).

The projected token in `deploy/deployment.yaml` uses `expirationSeconds: 600` and
is reread when VAO authenticates again. Provide an independent administrator or
break-glass recovery path; recovery must not depend on VAO-managed objects.

### 2.3 Administrator-owned OIDC setup

Create the OIDC auth mount yourself at the exact `oidc.mountPath` in Git. VAO does
not enable, replace, or configure this mount. In its Vault Configuration, set:

1. A nonempty HTTPS discovery base URL, without the
   `/.well-known/openid-configuration` suffix.
2. The confidential client's nonempty client ID and its client secret. Enter and
   rotate the secret directly in Vault; never put it in Git, Kubernetes, a flag, or
   a log.
3. `default_role=managed-human-users`.
4. Authorization Code response type (`oidc_response_types: [code]`) and query
   response mode (`oidc_response_mode: query`). Vault uses PKCE for this flow.

Register this one callback URL on the confidential client:

```text
<vault.address>/ui/vault/auth/<oidc.mountPath>/oidc/callback
```

For example, `vault.address: https://vault.example.test:8443` and
`oidc.mountPath: oidc` produce:

```text
https://vault.example.test:8443/ui/vault/auth/oidc/oidc/callback
```

Restrict this Vault client at the provider to intended staff and make the provider
return `email` and `email_verified: true`. A verified email proves control of that
address, not staff membership. Do not reassign an email address while it has active
Git grants. VAO verifies the readable Configuration contract but never reads,
writes, rotates, or verifies the confidential client secret.

### 2.4 Kubernetes auth for workloads

Workload authentication is in-cluster only. VAO, Vault, the Vault reviewer
ServiceAccount, and authenticated workloads must be in the same Kubernetes cluster.
The Vault pod must have its standard local ServiceAccount token and CA files and
its ServiceAccount must be allowed to create `TokenReview` requests, normally via
the `system:auth-delegator` ClusterRole.

The Kubernetes auth Configuration must use Vault's local reviewer mode:
`disable_local_ca_jwt=false`, with `token_reviewer_jwt` and `kubernetes_ca_cert`
absent or cleared. VAO derives the Kubernetes API address from
`KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`; there is no external
cluster or reviewer credential setting in the Git document. These prerequisites
are separate from the projected workload token described in section 5.2.

## 3. Author the Git-managed YAML

Start with the `access.yaml` data in
[`deploy/example-configmap.yaml`](../deploy/example-configmap.yaml). The file is a
Kubernetes ConfigMap manifest; the operator validator consumes the YAML document
inside its `access.yaml` key. A raw document has this shape:

```yaml
vault:
  address: https://vault.example.test:8443
  # apiAddress: http://vault-active.vault.svc:8200   # optional, see section 3.1

secretBackends:
  - mountPath: kv

oidc:
  mountPath: oidc
  identityClaim: email
  requireVerifiedEmail: true
  tokenTTL: 5m
  baselineAccess:
    - backend: kv
      paths: ["*"]
      permissions: [list]
  users:
    - email: alice@example.com
      access:
        - backend: kv
          paths: [team-a/application]
          permissions: [read]

kubernetesAuth:
  - mountPath: kubernetes
    roles:
      - name: example-workload
        serviceAccount:
          name: example-workload
          namespace: workload
        audience: vault
        tokenTTL: 1h
        access:
          - backend: kv
            paths: [team-a/application]
            permissions: [read]
```

### 3.1 Top-level fields

- `vault.address` is required and must pass the exact HTTPS-origin rules above.
- `vault.apiAddress` is optional. It is the origin for the Vault API calls of the
  operator. If you omit it, the operator uses `vault.address`. It never changes
  the OIDC callback, which always comes from `vault.address`. It follows the same
  origin rules as `vault.address`, with one difference: its scheme is `https`, or
  `http` only for a Kubernetes Service host, `<name>.<namespace>.svc` or
  `<name>.<namespace>.svc.<cluster domain>`. `http` with an IP address, an
  external host, a path, or an uppercase scheme is invalid. An empty value is
  invalid; omit the field instead. Example:

  ```yaml
  vault:
    address: https://vault.example.test:8443
    apiAddress: http://vault-active.vault.svc:8200
  ```

  **Security:** with `http`, the bootstrap ServiceAccount JWT and the Vault token
  cross the pod network without encryption. Use `http` only when you trust that
  network, for example when the CNI or a service mesh encrypts pod traffic.
  Prefer `https`.
- Each `secretBackends[].mountPath` is a complete, existing KV-v2 mount path. It
  is an exact reference: `secrets/core` must be referenced as `secrets/core`, not
  `core`. Internal `/` separators are allowed. Duplicate and segment-prefix
  conflicts are rejected.
- `oidc.mountPath` identifies the administrator-created OIDC mount. Set
  `identityClaim: email`, `requireVerifiedEmail: true`, and a positive whole-second
  `tokenTTL` no greater than `5m`. The fixed Vault role name is
  `managed-human-users`.
- `oidc.baselineAccess` is attached to every Git-listed human entity. Each
  `oidc.users[].email` must be unique case-insensitively and must match the
  provider's `email` claim exactly at login. User `access` is additive to baseline
  access.
- Each `kubernetesAuth` entry describes one in-cluster auth mount. Each role has a
  literal `name`, one ServiceAccount `name` and `namespace`, a positive whole-second
  `tokenTTL`, and access rules. If `audience` is omitted it is `vault`; an explicit
  audience must be nonempty and have no surrounding whitespace.

### 3.2 Paths and permissions

An access rule's `backend` must exactly equal one complete
`secretBackends[].mountPath`. `paths` is a nonempty list of logical secret paths;
it is not a raw Vault API path. Supported forms include:

| Path | Meaning |
| --- | --- |
| `core/backend-api-postgres` | One exact secret |
| `core/*` | The subtree below `core/` |
| `core/+/postgres` | `postgres` below exactly one child of `core/` |
| `core/+/postgres/*` | That child's `postgres` subtree |
| `*` | The complete backend |

`*` is allowed only as the complete path or final segment. `+` is a complete
segment and matches one level. Literal segments use `[A-Za-z0-9._-]+`; templates,
quotes, percent signs, whitespace, empty segments, and `.` or `..` are rejected.

The permission vocabulary is:

```text
list create read read-structure update patch delete-latest delete-versions
undelete-versions destroy-versions destroy-all
```

`list` grants metadata listing only. It never reads secret content and does not
automatically grant ancestor listings. `read` grants both KV-v2 data and metadata
read for the selected logical path. The remaining permissions compile to the
corresponding KV-v2 `data`, `metadata`, `subkeys`, `delete`, `undelete`, or
`destroy` policy paths. See [spec.md section 6](../spec.md#6-accessrule) for the
complete compilation table and wildcard precedence rules. The operator rejects a
configuration when Vault's most-specific path behavior could drop an additive
baseline grant or broaden access.

Backend references never create a mount, select a secret value, or authorize VAO
to perform the generated operation. They only describe ACLs that Vault will later
evaluate for a user or workload.

## 4. Validate and deploy safely

### 4.1 Validate offline

Run the validator in CI and before every ConfigMap revision. It needs no Vault
token, Kubernetes credentials, or network access and prints `valid` on success.
The checked-in example is wrapped in a ConfigMap, so extract its `access.yaml`
entry before validating it:

```sh
example=$(mktemp)
awk '/^  access.yaml: \|$/{inside=1; next} inside {if ($0 !~ /^    /) exit; sub(/^    /, ""); print}' \
  deploy/example-configmap.yaml >"$example"
go run ./cmd/vault-access-operator validate --file "$example"
rm -f "$example"
```

For an authored raw document, use its path directly:

```sh
vault-access-operator validate --file access.yaml
```

Validation is necessary but cannot prove that a mount exists, is KV-v2, has the
right live type, or that an OIDC provider and confidential client work. VAO repeats
the applicable read-only checks before its first Vault write.

### 4.2 Apply the manifests

1. Update the `access.yaml` data in a copy of
   `deploy/example-configmap.yaml`. Do not add client secrets, Vault tokens, or
   secret values.
2. Edit `deploy/deployment.yaml` for the target Vault origin and image. Set
   `VAULT_ADDR` to the same `vault.address` origin and keep `VAULT_CACERT` at
   `/etc/vao/ca/ca.crt` unless you also change the mount and environment together.
   The operator takes the Vault API origin from the document (`vault.apiAddress`,
   or else `vault.address`), not from `VAULT_ADDR`. Replace the example
   `hostAliases` with networking appropriate for your cluster.
   The currently pinned image is `ghcr.io/torob/vault-access-operator:v0.2.0`;
   choose a released version documented in [releasing.md](releasing.md).
3. Create the namespace and ConfigMap RBAC first:

   ```sh
   kubectl apply -f deploy/namespace.yaml -f deploy/rbac.yaml
   ```

4. Create a ConfigMap named `vault-access-ca` in `vao-system` with the trusted CA
   certificate under key `ca.crt`, matching the Deployment volume reference:

   ```sh
   kubectl -n vao-system create configmap vault-access-ca \
     --from-file=ca.crt=/path/to/vault-ca.crt
   ```

5. Apply the Deployment and desired-state ConfigMap. The
   checked-in manifests use namespace `vao-system`, ConfigMap `vault-access`, and
   data key `access.yaml`:

   ```sh
   kubectl apply -f deploy/deployment.yaml
   kubectl apply -f deploy/example-configmap.yaml
   ```

The RBAC Role grants the operator only `get`, `list`, and `watch` on ConfigMaps in
`vao-system`. The Deployment supplies the projected bootstrap token at
`/var/run/secrets/vao/token`, with audience `vault-access-operator`, and mounts the
CA ConfigMap at `/etc/vao/ca`.

The `run` flags in the checked-in Deployment are explicit and have these defaults:

```text
--configmap-name=vault-access
--configmap-key=access.yaml
--bootstrap-auth-mount=vault-access-operator
--bootstrap-role=vault-access-operator
--bootstrap-token-file=/var/run/secrets/vao/token
```

The process reads its namespace from
`/var/run/secrets/kubernetes.io/serviceaccount/namespace`; there is no namespace
flag and no polling-interval flag. If you use different names or paths, pass
`--configmap-name` and `--configmap-key` as needed, and pass the three
bootstrap overrides (`--bootstrap-auth-mount`, `--bootstrap-role`, and
`--bootstrap-token-file`) when changing bootstrap settings. Make the bootstrap
role, projected token, and administrator policy agree with those settings. The
bootstrap mount must not conflict with any configured OIDC or workload auth mount.

#### Deployment notes for `vault.apiAddress`

- **`VAULT_CACERT`:** the CA file is necessary only for `https`. VAO does not use
  a CA file for an `http` `vault.apiAddress`. Keep the CA mount if you also use an
  `https` origin that a public CA does not sign.
- **Egress:** if a NetworkPolicy limits the operator pod, the egress rule must
  reach the Vault pods, not only the Service. Kubernetes applies a NetworkPolicy
  after it resolves a Service to pod addresses, so allow the Vault pod selector
  (and its namespace) on the Vault container port. Allow DNS egress too. Check the
  port of the Vault container: it can differ from the Service port in
  `vault.apiAddress`.
- **Service endpoints:** use a Service that selects the active Vault pod, for
  example the `vault-active` Service of the Vault Helm chart, so that VAO talks to
  the active node directly.

### 4.3 Update a revision

After review and offline validation, update only the ConfigMap's `access.yaml`
entry and apply the manifest again:

```sh
kubectl apply -f deploy/example-configmap.yaml
```

VAO watches the ConfigMap `resourceVersion`, validates the complete new document,
performs live preflight, and then reconciles. It does not poll. Keep the previous
Git revision available for review, but do not expect an automatic rollback: a
completed revocation remains revoked even if a later operation fails.

## 5. Consume the access

### 5.1 Human login

Open the Vault Web UI at `vault.address` and choose the configured OIDC login
method. Vault uses `default_role=managed-human-users`; the user does not select a
role or enter one in the CLI. The provider returns the verified `email` claim,
Vault redirects through the exact callback registered in section 2.3, and VAO's
reconciled Identity entity supplies baseline plus user-specific policies for a
Git-listed address.

An eligible user can browse only what the generated policies permit. A verified
user absent from `oidc.users` receives Vault's built-in `default` policy but no VAO
baseline or user policy. Existing unmanaged Vault policies may still add effective
access; VAO preserves them.

### 5.2 Workload Kubernetes login

For each configured role, issue a projected ServiceAccount token whose `aud` list
contains the role's effective audience (`vault` in the example). A minimal pod
fragment is:

```yaml
spec:
  serviceAccountName: example-workload
  automountServiceAccountToken: false
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 3600
```

Mount that volume at `/var/run/secrets/vault` and read
`/var/run/secrets/vault/token` when authenticating to the configured Kubernetes
auth mount and role. For example, a workload using the Vault CLI can submit the
file without putting its contents in arguments:

```sh
vault write -field=auth.client_token auth/kubernetes/login \
  role=example-workload jwt=@/var/run/secrets/vault/token
```

Use the configured mount path if it is not `kubernetes`. Projected tokens rotate;
reopen and reread the file before each authentication or reauthentication. The
resulting Vault token is governed by the role's `tokenTTL`, `token_max_ttl`, and
`token_explicit_max_ttl`. The managed role sets `token_policies: []` and
`token_no_default_policy: false`: the token retains Vault's built-in `default`
policy, and VAO grants workload access through the Identity entity's
`vao-k8s-*` policy. Deleting and recreating a ServiceAccount with the same
namespace and name intentionally reuses the same Vault workload identity.

## 6. Operations and troubleshooting

### 6.1 Observe reconciliation

Inspect logs and the current ConfigMap revision with:

```sh
kubectl logs -n vao-system deploy/vault-access-operator
kubectl get configmap vault-access -n vao-system \
  -o jsonpath='{.metadata.resourceVersion}{"\n"}'
kubectl describe configmap vault-access -n vao-system
```

At startup VAO reads and reconciles the selected ConfigMap. It then watches for a
new `resourceVersion`; a closed or expired watch is recovered by relisting. Every
retry rereads the current ConfigMap and live Vault state. Reconciliation is
eventually consistent and can involve several Vault API calls, so inspect both the
operator log and Vault audit/state after a partial failure.

### 6.2 Invalid, missing, or deleted revisions

An invalid YAML or semantic revision is logged as invalid and leaves the last
reconciled Vault state unchanged. A revision missing the `access.yaml` key, or a
deleted `vault-access` ConfigMap, also retains the last state and is reported in
the log. VAO continues watching so a later valid revision can be applied. A valid
revision that fails a live check or a Vault write is reported as a reconciliation
failure and retried after watch recovery; it is not silently marked successful.

If a write may have succeeded before a connection error, do not guess. Allow VAO
to reread the live object and converge it. It does not recreate identities under a
fallback name or restore a completed revocation automatically.

### 6.3 Common bootstrap and TLS failures

- **TLS or address errors:** Confirm `VAULT_ADDR` is the exact HTTPS origin in the
  document, `VAULT_CACERT` points to the mounted `ca.crt`, and the certificate SAN
  covers the host. Do not disable certificate verification.
- **Bootstrap login denied:** Check that the projected token audience is
  `vault-access-operator`, the role binds `vao-system/vault-access-operator`, the
  bootstrap mount and role names match the Deployment settings, and the role
  has a short TTL.
- **Permission denied during preflight or apply:** Compare the administrator
  policy with the endpoint table in [spec.md](../spec.md#112-bootstrap-authentication-and-privileges).
  In particular, it must not rely on KV permissions and must constrain OIDC tune
  parameters. Add only the exact configured auth paths before retrying.
- **`vault.apiAddress` is rejected:** the error names `vault.apiAddress`. Use
  `https`, or `http` with a Service host, `<name>.<namespace>.svc[.<cluster
  domain>]`. An IP address, `localhost`, an external host, a path, or `HTTP://`
  is invalid. Remove an empty `apiAddress:` line.
- **Vault is not reachable through `vault.apiAddress`:** check that the Service
  has ready endpoints (`kubectl get endpoints -n <namespace> <service>`), that the
  port in the address is the Service port, and that a NetworkPolicy allows egress
  from the operator pod to the Vault pods and to DNS. The error
  `http: server gave HTTP response to HTTPS client` means the address uses `https`
  but the Vault listener serves plain HTTP. The error
  `Client sent an HTTP request to an HTTPS server` means the address uses `http`
  but the Vault listener uses TLS. Change the scheme to match the listener.
- **OIDC login redirects to the wrong host:** the callback still comes from
  `vault.address`. Change `vault.address`, not `vault.apiAddress`, and register the
  new callback at the provider.
- **Permission denied reading a policy:** VAO reads only `vao-*` policies. The
  bootstrap policy needs `list` on `sys/policies/acl` and `read` on
  `sys/policies/acl/vao-*`; it needs no read on other policies.
- **Auth-path conflict:** The bootstrap path, OIDC path, and workload paths may not
  be equal or segment-prefixes of one another. Change the Git path or the run flag
  and update the Vault/admin policy consistently.

### 6.4 Common OIDC and KV failures

- **OIDC preflight fails:** Verify that the configured path is an existing OIDC
  mount, its readable Configuration has the discovery base URL, client ID,
  `managed-human-users`, `code`, and `query` values, and the provider callback is
  an exact match. VAO cannot test or repair the client secret; test a fresh UI login
  after an administrator rotates it.
- **Login rejects a user:** Check that the provider supplies `email` and
  `email_verified: true`, that the client is restricted to intended staff, and that
  the emitted email matches the Git entry. Remove grants before an email address is
  reassigned.
- **KV backend preflight fails:** Confirm every declared mount exists and is KV-v2
  and that `backend` uses its complete, case-sensitive mount path. VAO will not
  create or reconfigure the mount.
- **Access validation fails:** Check the path grammar, wildcard placement, exact
  backend reference, duplicate/prefix conflicts, supported permission names, and
  the OIDC five-minute TTL limit. Re-run the offline validator before applying.

### 6.5 Removing access safely

Removing a rule updates the generated VAO policy and removes that grant. Removing a
human or workload removes its exact alias in the current auth-mount accessor scope
and its VAO policy attachments. VAO deletes the entity only after live checks show
that no other aliases, unmanaged policies, metadata, group relationships, or other
unmanaged state would be lost. Otherwise it preserves the entity and removes only
the VAO-managed alias and attachments.

Removing a `secretBackends` entry never changes the Vault mount, its configuration,
or anything stored beneath it. Removing or renaming an auth path leaves the old
mount untouched; it is not disabled or deleted by VAO. Objects outside configured
scopes and all non-VAO identity state remain administrator-owned. The `vao-*`
namespace is reserved for one VAO deployment per Vault instance, so do not create
unrelated policies or entities with that prefix.

## 7. Further reading

- [Normative specification](../spec.md)
- [Manual disposable kind E2E](e2e-manual.md)
- [Release and image documentation](releasing.md)
