# Vault Access Operator

Vault Access Operator (VAO) reconciles a strict, Git-managed YAML document
into Vault ACL policies, OIDC identities, and Kubernetes auth roles. It is
stateless: every retry reads the current ConfigMap and live Vault state.

See the [Vault Access Operator user guide](docs/user-guide.md) for the complete
administrator setup, authoring workflow, deployment steps, and troubleshooting.

Validate a document without credentials or network access:

```sh
vault-access-operator validate --file access.yaml
```

Run in a cluster with the supplied ServiceAccount, RBAC, projected bootstrap
token, and ConfigMap manifests:

```sh
vault-access-operator run \
  --bootstrap-auth-mount=vault-access-operator \
  --bootstrap-role=vault-access-operator \
  --bootstrap-token-file=/var/run/secrets/vao/token
```

By default VAO calls the Vault API at `vault.address`, which is also the Vault UI
origin that derives the OIDC callback. If that origin is not reachable from the
operator pod, set the optional `vault.apiAddress` for the API calls. It accepts
`https`, or `http` for a Kubernetes Service host only. The callback still comes
from `vault.address`:

```yaml
vault:
  address: https://vault.example.test:8443
  # apiAddress: http://vault-active.vault.svc:8200
```

With `http`, the bootstrap JWT and the Vault token cross the pod network without
encryption. Use it only on a trusted network.

The bootstrap Kubernetes auth role and policy are administrator-owned. The
role must be bound to the operator ServiceAccount, use the `vault-access-operator`
audience, and have an administrator policy limited to the control-plane
reads/writes described in `spec.md`. VAO never reads OIDC client secrets or
secret values.

## Administrator setup

1. Create a persistent, TLS-enabled Vault installation and initialize/unseal it
   using your normal break-glass procedure. Enable the required KV-v2 mounts;
   VAO only inspects their mount metadata.
2. Create an administrator-owned Kubernetes auth mount and bootstrap role. Bind
   it to the operator ServiceAccount in `vao-system`, use a short TTL, and
   attach a separate least-privilege policy.
   The policy must permit only the configured auth/policy/identity control-plane
   endpoints; it must not permit KV data or metadata endpoints.
3. Create the OIDC auth mount yourself. In its Configuration enter the
   discovery URL, client ID, and confidential client secret. Set its default
   role to `managed-human-users`; the operator checks these fields but never
   writes the Configuration or client secret.
4. Register the Vault UI callback at
   `https://<vault-host>/ui/vault/auth/oidc/oidc/callback` with the provider.
   Ensure the provider emits `email` and `email_verified` and restricts this
   client to intended staff.
5. Apply `deploy/rbac.yaml`, a projected token volume, and
   `deploy/example-configmap.yaml`; set the Vault address in the Deployment.
6. Run the offline validator in CI before applying every ConfigMap revision.
   Inspect operator logs and Vault state after each revision. Keep recovery
   material and all client secrets outside Git, Kubernetes ConfigMaps, logs,
   and process arguments.

See `spec.md` for the complete policy compiler, identity lifecycle, and manual
kind E2E procedure. The E2E environment is intentionally documented as manual
commands and does not add an automation script to this repository.

See [docs/releasing.md](docs/releasing.md) for the release process and the
currently supported container image.

## Development

The formatting and linting policy is in [CONTRIBUTING.md](CONTRIBUTING.md).
Run `make check` before submitting a change.
