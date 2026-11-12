# Vault Access Operator Specification

Status: proposed

## 1. Purpose

The Vault Access Operator reconciles a Git-managed access document into
HashiCorp Vault configuration. It manages human Web UI authentication, workload
authentication, Vault ACL policies, and the Vault Identity objects needed to
grant access before a human's first login.

The configuration is the desired state for resources in VAO-managed scopes.
VAO derives that state from Git and the current live Vault state on every
reconciliation. It must preserve objects, metadata, aliases, and policy
assignments outside those scopes. Administrators own the OIDC auth mount and
its Configuration; when its configured path passes live validation, VAO
manages the complete role inventory and the Method Options defined in section
7. Kubernetes auth mounts at configured paths are exclusively managed by VAO.
Every configured auth mount is an independent reconciliation scope. VAO also
exclusively manages that mount's Identity aliases, identified by exact alias
name and current mount accessor, under the identity rules in section 8.
No separate ownership, handover, creation-intent, approval, adoption,
creation-provenance, digest, or inventory state is required or persisted in
Kubernetes or Vault metadata.

> Deployment prerequisite: The OIDC provider must allow only intended staff
> users to authenticate to the Vault OIDC client. `email_verified: true` proves
> control of an email address, not staff membership. This restriction is
> specific to the Vault client; the provider may issue tokens for unrelated
> applications to other users. VAO neither configures nor verifies the
> provider-side restriction. An email with active Git grants must not be
> reassigned to another person.

## 2. Goals

- Use a compatible OIDC provider only for human login through the Vault Web UI.
- Use an administrator-managed confidential OIDC client and Authorization Code
  flow with PKCE. Keep its client secret out of Git and Kubernetes.
- Give each Git-listed, eligible, verified staff user baseline access while
  supporting additional access for configured email identities.
- Grant configured user access before the user's first Vault login without
  querying or modifying the OIDC provider.
- Use Kubernetes authentication independently for pods and other workloads.
- Compile a small, user-oriented permission vocabulary into correct KV-v2 ACL
  paths and Vault capabilities.
- Revoke operator-managed access when it disappears from the desired state.
- Never read, write, copy, or reconcile secret values.
- Never create a secret backend or change anything beneath one.

## 3. Non-goals

- Managing users, applications, or roles in the OIDC provider.
- Creating the OIDC auth mount, writing its Configuration, or rotating its
  client secret.
- Supporting OIDC login through the Vault CLI.
- Managing Vault Identity groups.
- Managing secret values or KV-v2 metadata.
- Mounting, moving, unmounting, or changing the configuration of secret
  engines.
- Managing auth mounts other than `oidc.mountPath` and the entries in
  `kubernetesAuth[].mountPath`.
- Authenticating workloads from a remote or different Kubernetes cluster.
- Treating email as a source of authorization outside the configured OIDC
  issuer and its verified `email` claim.

## 4. Consolidated configuration

The following is a complete example of the Git-managed configuration:

```yaml
vault:
  address: https://vault.torob.dev

secretBackends:
  - mountPath: kv
  - mountPath: kv-confidiential

oidc:
  mountPath: oidc

  identityClaim: email
  requireVerifiedEmail: true
  tokenTTL: 5m

  baselineAccess:
    - backend: kv
      paths:
        - "*"
      permissions:
        - list

  users:
    - email: hoseinalirezaee128@gmail.com
      access:
        - backend: kv
          paths:
            - core/backend-api-postgres
          permissions:
            - create
            - read
            - read-structure
            - update
            - patch
            - delete-latest
            - delete-versions
            - undelete-versions
            - destroy-versions
            - destroy-all

        - backend: kv-confidiential
          paths:
            - team-a/application
          permissions:
            - read

kubernetesAuth:
  - mountPath: kubernetes

    roles:
      - name: backend-api

        serviceAccount:
          name: backend-api
          namespace: core

        audience: vault
        tokenTTL: 1h

        access:
          - backend: kv
            paths:
              - core/backend-api-postgres
            permissions:
              - read
```

The required OIDC `tokenTTL` controls human Vault sessions and must be no more
than five minutes. A Kubernetes authentication role has its own independent
`tokenTTL`. The example explicitly sets
`audience: vault`; omitting it has the same effect.

### 4.1 Address, auth-path, and role-name validation

`vault.address` is required and is the external Vault UI origin used for the
callback. It must be an absolute HTTPS URL with a nonempty DNS name or IP
address and an optional valid TCP port. An IPv6 address must be bracketed. The
scheme is exactly lowercase `https`; userinfo, a path (including a trailing
`/`), query, fragment, whitespace, control characters, and percent-encoded
characters are invalid. VAO rejects invalid input rather than normalizing or
silently changing the derived callback. The actual Vault UI must be served at
this origin.

`vault.apiAddress` is optional. It is the origin that VAO uses for its own
Vault API calls. When it is omitted, VAO calls the Vault API at
`vault.address`. Use it when the external UI origin is not reachable from the
operator pod, for example when Vault runs in the same cluster and VAO can reach
it through a Kubernetes Service. The field never changes the derived OIDC
callback: the callback always comes from `vault.address`. An explicit empty or
null value is invalid; omit the field instead.

`vault.apiAddress` follows every origin rule of `vault.address` above: an
absolute URL with a nonempty DNS name or IP address and an optional valid TCP
port, a bracketed IPv6 address, an exactly lowercase scheme, and no userinfo,
path, query, fragment, whitespace, control character, or percent-encoded
character. It differs in one way. Its scheme is `https`, or `http` only when the
host is a Kubernetes Service name:

- `<name>.<namespace>.svc`, or
- `<name>.<namespace>.svc.<cluster domain>`.

Every label of such a name must be a lowercase DNS-1123 label. `http` with an
IP address, `localhost`, an external host, a name with fewer labels, or an
uppercase scheme (`HTTP://`) is invalid. The Vault client repeats this check
and refuses `http` for any other host. `vault.address` always stays HTTPS-only.

> **Security note.** With an `http` `vault.apiAddress`, the bootstrap
> ServiceAccount JWT and the Vault token that VAO receives cross the pod
> network without encryption. Any party that can observe or change pod-network
> traffic can capture them. Use `http` only when that network is trusted, for
> example when the CNI or a service mesh encrypts pod traffic. VAO does not
> check the `<cluster domain>` suffix against the real cluster domain, so a
> name such as `vault.team.svc.example.com` also passes the check. Review every
> change to this field. Prefer `https` whenever Vault has a certificate that VAO
> trusts.

`oidc.mountPath` and each `kubernetesAuth[].mountPath` are required paths
relative to `auth/`. They may contain `/` between literal segments but may
not begin or end with `/`. Segments must match `[A-Za-z0-9._-]+` and must not
be empty, `.` or `..`; wildcard, template, percent-encoded, whitespace, and
control characters are invalid. Paths are case-sensitive. Across OIDC and
Kubernetes auth mounts, exact duplicates and segment-prefix conflicts are
invalid. They must also be distinct from, and must not have a segment-prefix
conflict with, the administrator-owned bootstrap Kubernetes auth mount. The
offline validator checks the Git-defined paths; reconciliation checks the
deployment-configured bootstrap path and live Vault mounts before any write.

Every `kubernetesAuth[].roles[].name` is required and must be exactly one
literal segment matching `[A-Za-z0-9._-]+`, excluding `.` and `..`.
Duplicate role names within one Kubernetes auth mount are invalid. Role names
are case-sensitive and are never URL-decoded or normalized. The OIDC role name
is fixed to `managed-human-users` and is not a Git field.

## 5. Secret backend references

Each entry in `secretBackends` identifies an existing KV-v2 mount. The
complete `mountPath` is the backend's unique identifier and is preserved when
the operator constructs Vault policy paths. There is no separate backend
`name` or `type`.

```yaml
secretBackends:
  - mountPath: kv
  - mountPath: secrets/core
  - mountPath: secrets/confidential
```

Requirements:

- The operator supports only existing KV-v2 mounts. The public schema has no
  backend `name` or `type` selector.
- Internal `/` characters are allowed, so `kv`, `secrets/core`, and
  `secrets/confidential` are valid mount paths.
- A mount path must not begin or end with `/`.
- A mount path must not be empty and must not contain empty, `.`, or `..`
  path segments.
- Every literal mount-path segment must match `[A-Za-z0-9._-]+`. This excludes
  wildcard and template syntax; `+`, `*`, braces, quotes, percent signs,
  whitespace, and control characters are invalid in a mount path.
- Mount paths are case-sensitive and are compared without case folding.
- Every mount path must be exactly unique. An exact duplicate is invalid.
- Segment-prefix conflicts are invalid. For example, `foo` conflicts with
  `foo/bar` because one configured backend would contain the other.
- Sibling mounts are valid. For example, `foo/bar` and `foo/baz` do not
  conflict.
- The referenced mount must already exist in Vault.
- The operator must verify that the referenced mount is KV version 2 and reject
  the configuration if it is not.
- Backends are references only. Read-only inspection of Vault's mount
  information is allowed to verify existence and KV-v2 type.
- The operator never creates, mounts, moves, reconfigures, or unmounts a secret
  backend. It never makes a mutating request to any endpoint beneath a secret
  backend, including data, metadata, version deletion, or backend configuration
  endpoints.
- Removing a reference must not alter the Vault mount or anything stored or
  configured beneath it.

## 6. AccessRule

`oidc.baselineAccess`, `oidc.users[].access`, and
`kubernetesAuth[].roles[].access` use the same `AccessRule` schema:

```yaml
backend: <complete-and-exact-secretBackends[].mountPath>
paths:
  - <exact-path-or-supported-wildcard-pattern>
permissions:
  - <permission>
```

`AccessRule.backend` must equal one complete
`secretBackends[].mountPath` exactly. Backend lookup is case-sensitive and
does not use aliases, basename matching, or prefix matching. For example, when
the declared mount is `secrets/core`, an access rule must use
`backend: secrets/core`; `backend: core` is invalid.

### 6.1 Path matching

Each AccessRule contains one backend and one or more paths that all receive the
same permissions. There is no separate `scope` field. Scope is expressed
directly in each `paths` item:

| Path item | Meaning |
| --- | --- |
| `core/backend-api-postgres` | Exactly one secret |
| `core/*` | All secrets and prefixes below `core/` |
| `core/+/postgres` | A `postgres` secret under exactly one child of `core/` |
| `core/+/postgres/*` | The subtree below `postgres` under exactly one child of `core/` |
| `*` | The entire backend |

Validation rules:

- `paths` is required, must contain at least one item, and is treated as a
  set. Item ordering has no authorization meaning.
- The scalar `path` field is not supported. Supporting only `paths` avoids
  two equivalent representations of the same rule.
- Duplicate path items within one AccessRule are rejected.
- Every path item is relative to the backend and must not start or end with
  `/`.
- Path items represent logical secret paths, not raw Vault API paths. The
  operator inserts the required KV-v2 API component during compilation. A
  component such as `data` or `metadata` in this field is therefore treated
  literally as part of the logical secret path.
- Every literal path segment must match `[A-Za-z0-9._-]+`. Empty, `.`, and
  `..` segments are invalid. Vault policy templating is not supported:
  `{{...}}` and all other braces, quotes, percent signs, whitespace, and
  control characters are rejected rather than interpreted or normalized.
- `*` is allowed only as the complete path or as the entire final segment
  after `/`.
- `+` is allowed only as an entire path segment. It matches exactly one
  non-empty segment and never crosses `/`. Multiple `+` segments are allowed,
  and they may precede a final `*`.
- Partial wildcard segments such as `team+`, `+team`, or `team*` and wildcard
  characters inside a literal segment are rejected.
- The operator must not silently broaden or normalize an invalid path.
- Paths requiring different permissions use separate AccessRules.
- Paths belonging to different mounts use separate AccessRules; one AccessRule
  cannot cross backends.

Vault's `*` is a suffix glob, while `+` matches one path segment. Neither is a
general regular expression. Wildcard syntax applies only to `AccessRule.paths`;
`AccessRule.backend` remains an exact, literal mount-path reference.
The operator must serialize every generated policy with a safe HCL or JSON
serializer, never by raw interpolation of configured path strings. The offline
validator and reconciler enforce identical path rules before any Vault write.

### 6.2 Permission vocabulary

The supported permissions are:

```text
list
create
read
read-structure
update
patch
delete-latest
delete-versions
undelete-versions
destroy-versions
destroy-all
```

Permissions are grants only. The operator does not generate `deny`
capabilities. Removing a grant from the desired state removes the corresponding
operator-managed capability.

### 6.3 KV-v2 compilation

For backend `M` and every configured item `P` in `paths`, permissions
compile as follows:

| Permission | Vault policy path | Vault capability |
| --- | --- | --- |
| `list` on exact `P` | `M/metadata/P` | `list` |
| `list` on subtree `P/*` | `M/metadata/P` and `M/metadata/P/*` | `list` on both |
| `list` on entire backend `*` | `M/metadata` and `M/metadata/*` | `list` on both |
| `create` | `M/data/P` | `create` |
| `read` | `M/data/P` | `read` |
| `read` | `M/metadata/P` | `read` |
| `read-structure` | `M/subkeys/P` | `read` |
| `update` | `M/data/P` | `update` |
| `patch` | `M/data/P` | `patch` |
| `delete-latest` | `M/data/P` | `delete` |
| `delete-versions` | `M/delete/P` | `update` |
| `undelete-versions` | `M/undelete/P` | `update` |
| `destroy-versions` | `M/destroy/P` | `update` |
| `destroy-all` | `M/metadata/P` | `delete` |

`list` means "list children at this directory prefix," not "make this secret
visible." For an exact `P`, it grants only `list` on `M/metadata/P`; a leaf
secret usually has no children to return. For a subtree `P/*`, it grants
`list` on both its base `M/metadata/P` and subtree
`M/metadata/P/*`. For `*`, it grants `list` on both the backend root
`M/metadata` and `M/metadata/*`. A `+` segment does not itself make a pattern
a subtree: `core/+/postgres` follows the exact rule, while
`core/+/postgres/*` follows the base-plus-subtree rule. The operator never
grants `list` on ancestor prefixes automatically.

Listing a parent returns all immediate child names without filtering them by
per-secret read permissions; it never returns secret values. Secret names must
therefore not contain information that listing users must not see.

The complete backend mount path is substituted for `M`; internal `/`
characters are preserved. For example:

```yaml
secretBackends:
  - mountPath: secrets/core

access:
  - backend: secrets/core
    paths:
      - backend-api/postgres
    permissions:
      - read
```

Because `read` grants both secret-content and metadata reads, this produces:

```text
secrets/core/data/backend-api/postgres
secrets/core/metadata/backend-api/postgres
```

The operator must not shorten the mount to `core` or insert the KV-v2 API
component before the end of the complete mount path.

The operator preserves supported wildcards when compiling each KV-v2 endpoint.
For example, `paths: ["backend-api/+/postgres"]` with `read` on
`secrets/core` generates `read` capabilities on both
`secrets/core/data/backend-api/+/postgres` and
`secrets/core/metadata/backend-api/+/postgres`. It does not match
`backend-api/team-a/nested/postgres`.

Multiple paths with identical permissions can share one AccessRule:

```yaml
access:
  - backend: secrets/core
    paths:
      - backend-api/postgres
      - backend-api/redis
      - backend-api/rabbitmq
    permissions:
      - read
      - update
```

The operator expands this into three independent logical rules before merging
overlapping policy paths and compiling Vault ACLs.

These backend paths appear only inside generated ACL policy documents. The
operator does not perform the operations that the policies authorize: a
generated `create`, `update`, `delete`, or `destroy` grant is for a user or
workload, never permission for the operator to change the backend.

`read` deliberately includes metadata `read`, which allows viewing version
history. Secret content remains protected by `read` on `M/data/P`.

`list` is metadata-only. For example, the entire-backend baseline rule in the
consolidated configuration must produce only these two ACL paths:

```hcl
path "kv/metadata" {
  capabilities = ["list"]
}

path "kv/metadata/*" {
  capabilities = ["list"]
}
```

It must never produce `read` or any other capability on `kv/data/*`.
Consequently, VAO-generated baseline permissions can discover secret names
and directories but cannot read secret content. This is not an exclusivity
guarantee for a user's effective Vault token: VAO preserves existing,
unmanaged entity and group policies, which may grant additional access.

An exact secret grant without a `list` grant on a parent directory can be used
through its known path, but it might not be discoverable by navigating the
Vault UI. Adding `list` on the exact secret path itself does not list that
secret from its parent.

## 7. Human authentication with OIDC

### 7.1 Git-managed OIDC inputs

Git provides the mount path, identity contract, token lifetime, baseline
access, and user grants. It does not provide the OIDC discovery URL, client ID,
client secret, Vault role name, response mode, response type, redirect URI,
scope list, audience list, or raw Vault token settings. Discovery and client
settings remain administrator-owned live Vault Configuration.

The operator is provider-neutral: it uses Vault's standard OIDC auth method and
does not call a provider-specific API. A provider is compatible with this
design only if it supports OIDC discovery, a confidential client using
Authorization Code flow with PKCE and a real client secret, the exact Vault
Web UI redirect URI, and `email` plus `email_verified: true` claims available
to Vault during login.
The `email` scope requests these claims, but a provider must actually supply
them; OIDC compatibility alone does not guarantee a verified email for every
user. A provider that cannot provide those claims is outside this
specification.

Before deployment, administrators must restrict authentication to the Vault
OIDC client to intended staff users at the provider. VAO cannot enforce or
verify that restriction. Users outside that staff population may still receive
tokens for other applications. Administrators must also ensure that an email
address with active Git grants is not reassigned to another person. For Torob,
non-reassignment while grants are active is an operational assumption. Other
deployments must establish the same guarantee or revoke Git grants before an
address is reassigned.

The only exposed human token lifetime is:

```yaml
tokenTTL: 5m
```

`oidc.tokenTTL` is required. It must be a positive duration in whole seconds
and no greater than `5m`; zero, negative, fractional-second, and longer values
are invalid. VAO sets the generated role's `token_ttl`, `token_max_ttl`, and
`token_explicit_max_ttl` to this value. The OIDC mount's VAO-managed maximum
lease TTL is `5m`, so neither an initial human token nor a renewal can extend
past five minutes from issuance. Kubernetes role TTLs are independent.

The OIDC discovery URL and client ID are administrator-configured fields under
`auth/<oidc.mountPath>/config`; neither is a Git-managed field. VAO reads the
live `oidc_discovery_url` and `oidc_client_id` during preflight but never
compares them with Git values or writes them. The live discovery URL must be a
nonempty absolute HTTPS URL with a nonempty host and no userinfo, query,
fragment, whitespace, or control characters; a provider-specific path and
trailing slash are allowed. It must not include the
`/.well-known/openid-configuration` suffix. VAO may fetch the discovery
document and verify that its `issuer` exactly matches the live Vault discovery
URL. The client ID must be nonempty; it is non-secret and remains in Vault
Configuration. The client secret is entered only by administrators in Vault
and is never a Git configuration field.

`identityClaim` must be `email`, and `requireVerifiedEmail` must be `true`
in this version of the specification. Keeping these fields explicit documents
the identity contract while preventing weaker alternatives.

### 7.2 Administrator OIDC setup

The operator uses the stable internal role name:

```text
managed-human-users
```

That name is an implementation detail and cannot be overridden by users.

Administrators and VAO complete setup in this order:

1. In the Vault UI, open **Access → Auth Methods → Enable new method → OIDC**
   and enable the mount at the exact `oidc.mountPath` in Git.
2. In that mount's **Configuration**, enter a nonempty HTTPS discovery URL, a
   nonempty client ID, a real client secret for the provider's confidential
   client, and `default_role=managed-human-users`. Set Authorization Code only
   (`oidc_response_types: [code]`) and query response mode
   (`oidc_response_mode: query`). These values are administrator-owned live
   Vault settings; they do not come from Git.
3. Register the exact derived callback below on the provider's confidential
   client. Restrict that client to intended staff and make its ID token supply
   `email` and `email_verified: true`.
4. Deploy VAO with this `oidc.mountPath` in the Git configuration. After its
   read-only live checks pass, VAO creates or reconciles the
   `managed-human-users` role and generated access objects.
5. Test a fresh Vault UI login and the intended secret-browsing flow after VAO
   reports successful reconciliation.

The administrator-owned Configuration in step 2 is equivalent to:

```yaml
auth/oidc/config:
  oidc_discovery_url: <OIDC_ISSUER_URL>
  oidc_client_id: <OIDC_CLIENT_ID>
  oidc_client_secret: <ADMIN-ENTERED-SECRET>
  default_role: managed-human-users
  oidc_response_types:
    - code
  oidc_response_mode: query
```

Despite its Vault API name, `oidc_discovery_url` receives the configured base
issuer URL, not the full `/.well-known/openid-configuration` URL.

Administrators own the OIDC mount and every field under
`auth/<oidc.mountPath>/config`. They create and update Configuration, protect
the client secret in Vault, and rotate it directly there when needed. After a
rotation, they test a fresh UI login. The secret stays out of Git and
Kubernetes. VAO never accepts, reads, stores, sends, clears, or rotates it, and
never makes a write to `auth/<oidc.mountPath>/config`. Vault does not expose the
stored secret through its config read API, so VAO does not verify its value or
presence during reconciliation. A failed login after rotation requires
administrator investigation of the confidential-client Configuration.

VAO may read `auth/<oidc.mountPath>/config` to check the readable contract
fields: a nonempty `oidc_discovery_url`, a nonempty `oidc_client_id`,
`default_role`, `oidc_response_types`, and `oidc_response_mode`. A missing,
malformed, or structurally incompatible live value stops reconciliation before
any Vault write; VAO reports the live-configuration problem for the
administrator to correct. VAO does not compare the discovery URL or client ID
with Git. Other Configuration fields remain administrator-owned and VAO does
not overwrite them. If the discovery document is readable, VAO may verify its
`issuer` against the live Vault discovery URL.

The operator derives the only allowed redirect URI from `vault.address` and
`oidc.mountPath`:

```text
<vault.address>/ui/vault/auth/<oidc.mountPath>/oidc/callback
```

For the example, this is:

```text
https://vault.torob.dev/ui/vault/auth/oidc/oidc/callback
```

This exact URI must be registered on the provider's confidential client. The
operator does not add the CLI callback.

### 7.3 VAO-managed OIDC Method Options

When the configured OIDC path passes live validation, VAO manages only these
OIDC auth-mount Method Options, applied via
`sys/auth/<oidc.mountPath>/tune`:

| Method Option | Desired value | Reason |
| --- | --- | --- |
| `listing_visibility` | `unauth` | Show the OIDC mount on the Vault UI login screen |
| `default_lease_ttl` | `5m` | Give the mount a bounded default token lifetime |
| `max_lease_ttl` | `5m` | Cap human token lifetimes at the mount |
| `token_type` | `service` | Issue service tokens for the Vault UI |

VAO reads the mount's Method Options and updates only these four fields when
they drift. It must leave all other tune fields unchanged, including
description, audit settings, headers, plugin version, and mount locality. It
must never use the tune endpoint to change Configuration or another mount.
Edits to these four fields are drift and VAO reconciles them to the specified
values. Administrators retain ownership of every other tune field.
If a change to `listing_visibility` requires a mount reload before the Vault
UI reflects it, an administrator performs that reload and checks UI visibility;
VAO does not reload the mount.

### 7.4 Derived OIDC role

The generated role is equivalent to:

```yaml
auth/oidc/role/managed-human-users:
  role_type: oidc
  user_claim: email

  oidc_scopes:
    - email

  bound_claims:
    email_verified: true

  allowed_redirect_uris:
    - https://vault.torob.dev/ui/vault/auth/oidc/oidc/callback

  token_policies: []
  token_no_default_policy: false

  token_ttl: 5m
  token_max_ttl: 5m
  token_explicit_max_ttl: 5m
```

The role deliberately has no `bound_audiences`. Vault adds the mandatory
`openid` protocol scope; the configured additional scope is only `email`.
The `profile` scope is not requested.

`token_policies: []` means that the OIDC role itself receives no VAO ACL
policy. `token_no_default_policy: false` deliberately leaves Vault's built-in
`default` policy on every human token, including tokens for verified users who
are absent from Git. VAO attaches the baseline and user-specific policies to
the reconciled Identity entity instead; it never attaches VAO policies to the
OIDC token. The default policy supplies Vault self-service and UI capabilities
but no KV access, so an unlisted verified user receives `default` without VAO
baseline or user access. Configured Kubernetes workload roles also keep the
built-in `default` policy while attaching VAO access through the Identity
entity, as specified in section 9. The independent bootstrap role follows
section 11.2.

Vault's OIDC Authorization Code flow uses PKCE. The provider's application
must be a confidential client and authenticate to its token endpoint with the
administrator-managed client secret stored in Vault. The OIDC role uses the
configured `oidc.tokenTTL`, which cannot exceed `5m`.

### 7.5 Login behavior

- A user logs in through the Vault Web UI without selecting or entering a role.
- Vault uses `default_role=managed-human-users`.
- The OIDC provider must supply `email` and `email_verified` claims to Vault.
- Vault rejects the login unless `email_verified` is `true`.
- A user listed under `oidc.users` receives `baselineAccess` and that user's
  configured additional access through the mount-scoped Identity entity that
  VAO reconciles.
- An OIDC user who is not listed in Git receives no VAO baseline or
  user-specific policy from this role, although other Vault policies may still
  grant access.

The configured email must match the value the provider emits in the `email`
claim.
Because email is the identity key, reassigning an email address can transfer
that email's configured Vault access to the new owner. Email lifecycle controls
at the identity provider are therefore part of the security boundary. An
address must not be reassigned while its Git grants remain active; revoke the
grants first if non-reassignment cannot be guaranteed.

## 8. Policies and Vault Identity

The `vao-` namespace is reserved for all VAO-managed Vault objects, including
ACL policies and Identity entities such as `vao-human-*` and `vao-k8s-*`. For a given Vault
instance, one VAO deployment exclusively manages every object whose name starts
with `vao-`; the prefix itself authorizes VAO to reuse and reconcile those
objects. For ACL policies, it also authorizes detachment and deletion. Identity
entities and aliases follow the scoped deletion rules in this section. VAO
does not store historical ownership records, creation records, adoption
records, or document digests. Administrators and other controllers must not
create or use the reserved prefix. Deployment topology must ensure that
exactly one VAO deployment reconciles a given Vault instance.
Namespace authority does not expand the permitted API operations, configured
auth-mount boundaries, or secret-backend access defined in this specification.

Each configured auth mount is an independent reconciliation scope. VAO
exclusively manages its aliases, including implicit aliases created by Vault
at login. Alias identity is `(exact alias name, current mount accessor)`.
An alias with the same name on another mount or an old accessor is a different
alias and grants no authority in the current scope. This specification keeps
the existing public configuration: `oidc.users` describes human users at
`oidc.mountPath`; each `kubernetesAuth[].roles[]` entry describes one workload
at its configured mount, using the namespace/name alias contract in section 9.

The generated policy and entity names are deterministic:

```text
mountEmailHash = first 20 lowercase hex characters of
                 SHA-256(UTF-8(auth-mount-path) || 0x00 || UTF-8(email))
workloadHash = first 20 lowercase hex characters of
               SHA-256(UTF-8(auth-mount-path) || 0x00 ||
                       UTF-8(namespace/service-account-name))
roleHash  = first 20 lowercase hex characters of
            SHA-256(UTF-8(kubernetes auth mountPath) || 0x00 || UTF-8(role name))

baseline ACL policy: vao-oidc-baseline
user ACL policy:     vao-user-<mountEmailHash>
human entity:        vao-human-<mountEmailHash>
workload ACL policy: vao-k8s-<roleHash>
workload entity:     vao-k8s-<workloadHash>
```

The auth-mount path and email are hashed exactly as written in the
configuration; the operator does not silently trim, lowercase, or otherwise
normalize either value. No `users[].id` is required or supported. Configured
emails must be unique under Vault's case-insensitive alias matching within each
mount, and distinct users or workload roles must not resolve to the same
generated name. The operator must detect such collisions before any write and
fail reconciliation.
For both entity types, `auth-mount-path` is the literal configured path
relative to `auth/`, such as `oidc` or `kubernetes`, rather than an accessor.
The workload hash uses the exact namespace, a literal `/`, and the exact
ServiceAccount name, without a UID. The same email or namespace/name under
two mount paths produces distinct entity names. Replacing a mount at the same
path changes alias identity but leaves these derived names stable. Policies
and entities occupy separate Vault object namespaces, so a workload policy
and entity may both have a `vao-k8s-*` name without being the same object.
Without a separate user ID, changing an email is treated as removing one user
and adding another; preserving the former Vault identity requires an explicit
migration outside ordinary reconciliation.

The prefix and hash make names recognizable without displaying the full email,
but a hash is not anonymization: someone who can guess the email can reproduce
it. The reserved prefix supplies authority to reuse and reconcile VAO objects.
Canonical user mapping still comes from the exact live alias name and current
mount accessor. A non-`vao-*` identity remains protected from replacement or
merging based only on a name collision.

### 8.1 Baseline policy

The operator creates one stable, VAO-managed ACL policy from
`oidc.baselineAccess`:

```text
vao-oidc-baseline
```

It attaches that policy to every Git-listed human entity that VAO reconciles in
the configured OIDC mount. The OIDC role has no VAO ACL token policies, so
arbitrary OIDC users do not receive this baseline policy. Keeping the policy
name stable means updates to its contents affect tokens issued to entities that
already reference it.

For a configured user, the live entity is expected to have the following VAO
policy attachments; non-VAO policies remain unchanged:

```yaml
identity/entity/id/<live-id>:
  name: vao-human-<mountEmailHash>
  policies:
    - vao-oidc-baseline
    - vao-user-<mountEmailHash>
```

### 8.2 Normative user and workload identity reconciliation

The following six-step algorithm is normative for every Git-listed human user
or workload in a configured mount. The human specialization derives
`vao-human-<mountEmailHash>` and `vao-user-<mountEmailHash>`; the Kubernetes
specialization derives `vao-k8s-<workloadHash>` and its alias as specified in
section 9. Each run performs the procedure after full preflight:

1. Look up the exact alias name on the current mount accessor: the configured
   email for a human user, or the Kubernetes namespace/service-account alias
   for a workload.
2. If absent, create the deterministic entity, create that exact alias for the
   current accessor, and attach the VAO policies. Human entities receive
   baseline and user policies; workload entities receive workload policies.
3. If present, follow the alias's `canonical_id` to the live entity and use
   that canonical entity for reconciliation, regardless of its current name.
4. Preserve the entity ID, aliases, metadata, group relationships, non-VAO
   policies, and every other unmanaged field while reconciling VAO attachments.
5. Rename the canonical entity in place by ID if its name differs from the
   deterministic name. This includes implicit entities whose current names do
   not start with `vao-`.
6. Before any creation or rename, check the deterministic name. If it belongs
   to another entity, report a collision before writing; never replace or merge
   identities based only on the name. Do not reassign an existing alias or
   resolve conflicting canonical IDs by name. Partial creation is recovered
   through live inspection under section 11.3, without a fallback name.

For OIDC, the alias name remains the exact configured email because Vault
matches it against `user_claim=email`; it is not prefixed with `vao-`. VAO
does not query the provider for a user ID. Implicit entities and aliases created
by login before provisioning receive no VAO access initially. Once the user or
workload appears in Git, VAO discovers the mount-scoped alias, adopts and
renames the entity in place if needed, and reconciles its policies without an
adoption record.

For example, an early login for Alice may create entity `entity-123` with ID
`E` and alias `(alice@example.com, <current-oidc-accessor>)`. Adding Alice to
Git renames that same ID `E` to the derived `vao-human-*` name and attaches
the baseline and user policies. If that name already belongs to ID `F`, VAO
reports a collision and leaves both identities unchanged.

VAO lists and reads live entities to remove obsolete VAO policy attachments,
including attachments on entities no longer reachable through a configured
user or workload alias. Changes must preserve policies needed by other current scopes.
A non-`vao-*` identity must never be replaced solely because its name
collides. Live alias authority permits the in-place rename above; it does not
authorize replacing the entity or discarding its unmanaged state.

### 8.3 Additive permissions and Vault path specificity

Baseline and user-specific permissions are logically additive. Vault ACL path
selection, however, gives precedence to a more-specific path pattern; it does
not always union capabilities from a less-specific matching glob.

To preserve the public additive contract, the operator must compile each user
entity policy from the logical union of:

```text
oidc.baselineAccess + that user's access
```

It must account for Vault's most-specific-match precedence when exact paths,
`+` segments, and final `*` globs overlap. Every more-specific generated path
must include all capabilities inherited from applicable broader rules,
including a baseline rule. If the compiler cannot represent an overlap
without broadening or dropping a grant, it must reject the configuration
before writing policies. The baseline policy is attached to each reconciled
Git-listed entity, never to the OIDC role. The user policy includes inherited
baseline capabilities where needed to preserve the additive contract; an
unlisted OIDC user has no VAO entity policy.

For example, baseline `list` on the entire `kv` backend and an exact user
`read` plus `destroy-all` grant produce these effective metadata rules on the
reconciled entity. The base and subtree rules come from the baseline policy;
the more-specific exact rule in the user policy must retain its inherited
`list` capability:

```hcl
path "kv/metadata" {
  capabilities = ["list"]
}

path "kv/metadata/*" {
  capabilities = ["list"]
}

path "kv/metadata/core/backend-api-postgres" {
  capabilities = ["list", "read", "delete"]
}
```

Likewise, baseline `list` on the entire `kv` backend and user `read` on exact
`core/+/postgres` require the generated
`kv/metadata/core/+/postgres` rule to contain both `list` and `read`. If the
user instead has `list` and `read` on subtree `core/+/postgres/*`, the entity
policy must include both the base and subtree rules:

```hcl
path "kv/metadata/core/+/postgres" {
  capabilities = ["list"]
}

path "kv/metadata/core/+/postgres/*" {
  capabilities = ["list", "read"]
}
```

The baseline policy still provides `kv/metadata` and `kv/metadata/*` in both
cases. Vault would otherwise select the more-specific `+` rule and drop the
broader baseline `list` capability on overlapping requests.

The inherited `list` capability remains metadata-only and does not grant
secret content access.

### 8.4 User and workload removal and scoped identity deletion

VAO compares live aliases at each configured mount's current accessor with
that scope's current desired identities. OIDC scopes use exact configured
emails; Kubernetes scopes use namespace/name aliases from configured workload
entries. Aliases outside these desired sets, including implicit login-created
aliases, are eligible for scoped removal without a historical inventory.

For a removed user or workload:

1. Read the live alias and canonical entity, then remove only that user or
   workload's exact alias at the configured mount's current accessor. Capture the
   canonical ID transiently so subsequent steps can inspect it again.
2. Delete the corresponding entity by ID only if live inspection confirms
   that no current desired user or workload needs it, it has no aliases on other mounts
   or accessors, and it has no unmanaged identity state. Entity deletion also
   deletes every alias still attached to it, so every remaining alias must be
   inside this scope and eligible for removal. The `vao-` prefix or the
   just-inspected managed alias establishes authority without creation
   provenance; neither waives these deletion checks.
3. Ensure that the removed user or workload's VAO policy attachments are gone. A
   successful entity deletion removes its attachments; if the entity survives,
   explicitly detach the removed user's or workload's policy and any baseline attachment
   no longer required by another current Git user. Remove obsolete attachments
   discovered on other live entities too, then delete the removed identity's
   managed `vao-user-*` or `vao-k8s-*` policy after attachment cleanup succeeds. Do not delete
   the shared baseline policy while it remains desired.
4. If the entity is shared or has unmanaged state, preserve it and remove only
   the alias from step 1 and the obsolete VAO policy attachments. Preserve all
   other aliases, policies, metadata, group relationships, and unmanaged fields.

Unmanaged identity state includes non-VAO policies, metadata, direct or
inherited group relationships, and other externally managed identity fields.
VAO must inspect these before deletion; unreadable or incomplete evidence is
not evidence that they are absent. It must not clear such state to make an
entity eligible for deletion. Any alias at another mount, including another
configured scope or a replaced mount's old accessor, prevents entity deletion.
VAO does not change Identity groups or their relationships.

For example, removing Alice deletes her configured-mount alias. If entity `E`
also has an LDAP alias, a non-VAO policy, metadata, or group membership, VAO
keeps `E` and that unmanaged state while removing Alice's VAO attachments.
If `E` is otherwise unused and all deletion checks pass, VAO deletes it. An
unlisted Alice may log in again and recreate an implicit entity and alias,
but that login grants no VAO baseline or user policy.

## 9. Kubernetes authentication

Kubernetes authentication is dedicated to workloads and is independent of the
human OIDC configuration.

The operator supports only in-cluster Kubernetes authentication. The operator,
Vault server, reviewer ServiceAccount, and workloads being authenticated must
belong to the same Kubernetes cluster. No Kubernetes API host or cluster
selector is exposed in the public configuration.

This restriction is intentional for simplicity. It avoids external cluster
credentials, per-cluster trust configuration, and multi-cluster reconciliation
branches. Supporting remote or multiple Kubernetes clusters requires an
explicit future specification change.

The only supported TokenReview strategy uses the Kubernetes ServiceAccount of
the Vault server pod. Reviewer selection is not exposed in the public
configuration. Supporting only this mode is an intentional simplicity choice:
it avoids reviewer credentials in Git, eliminates reviewer-mode branching in
the API and reconciler, and keeps one auditable authentication path. It is not
an accidental implementation limitation; adding another reviewer strategy
requires an explicit future specification change.

For the example auth mount, the operator derives the equivalent Vault
auth-method configuration:

```yaml
auth/kubernetes/config:
  kubernetes_host: <derived-in-cluster-Kubernetes-API-URL>
  disable_local_ca_jwt: false

  # Must be absent or cleared:
  # token_reviewer_jwt
  # kubernetes_ca_cert
```

The operator derives `kubernetes_host` from its standard in-cluster
environment:

```text
https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}
```

The implementation must construct a syntactically valid URL, including correct
bracketing if `KUBERNETES_SERVICE_HOST` is an IPv6 literal. It must fail
reconciliation if the in-cluster service environment is unavailable rather
than accepting a user-supplied or fallback external endpoint.

Each Kubernetes role may set one `audience` string. If the field is omitted,
the operator defaults it to `vault`. If present, the value must be a nonempty
string with no leading or trailing whitespace; explicit `null`, an empty
string, and whitespace-only values are invalid. A nonempty custom audience is
allowed and is passed to Vault unchanged. The operator must always write the
effective, nonempty audience to the Vault role, even when the field was
omitted from Git, and must reconcile an existing managed role away from an
empty or different audience. The audience identifies the intended recipient
of the workload token; it is separate from OIDC `bound_audiences`.

For the example role, the operator derives the equivalent Vault role fields:

```yaml
auth/kubernetes/role/backend-api:
  bound_service_account_names:
    - backend-api
  bound_service_account_namespaces:
    - core
  audience: vault
  alias_name_source: serviceaccount_name
  token_policies: []
  token_no_default_policy: false
  token_ttl: 1h
  token_max_ttl: 1h
  token_explicit_max_ttl: 1h
```

This is one Vault role for the Git workload entry. The role carries no VAO ACL
token policies. Vault's built-in `default` policy remains on the issued token;
VAO attaches the workload policy to the Identity entity resolved from the
role's alias. For this example, the managed policy name is
`vao-k8s-<roleHash>`, where `roleHash` is derived from the configured
Kubernetes auth-mount path `kubernetes` and role name `backend-api` using the
naming rule in section 8. Including the mount path prevents roles with the same
name under different Kubernetes auth mounts from sharing a policy name.

The workload entity name is `vao-k8s-<workloadHash>`, where:

```text
workloadHash = first 20 lowercase hex characters of
               SHA-256(UTF-8(auth-mount-path) || 0x00 ||
                       UTF-8(namespace/service-account-name))
```

With `mountPath: kubernetes`, namespace `core`, and service account `backend-api`,
the alias name is typically `core/backend-api`, scoped by the current mount
accessor. The exact alias name is the value Vault derives from
`alias_name_source: serviceaccount_name`; VAO must read it live rather than
assuming a provider-specific normalization.

The operator always sets:

```yaml
alias_name_source: serviceaccount_name
token_policies: []
token_no_default_policy: false
```

Alias-source selection is not exposed in the public configuration. The only
supported source is `serviceaccount_name`, so the alias name is normally
`<namespace>/<service-account-name>` and the current mount accessor scopes its
identity. The operator must reconcile an existing configured role away from a
different alias source. Deleting and recreating a ServiceAccount with the same
namespace and name intentionally reuses the same Vault alias, canonical
entity, and entity policies. This trades UID-level separation for stable
workload identity and must be documented to workload owners.

Every Git workload entry has one Vault role. VAO attaches its deterministic
`vao-k8s-*` policy to the canonical workload entity and never to the issued
Kubernetes token. A workload entity may also carry unmanaged policies,
metadata, aliases, and group relationships, all of which VAO preserves.

The configured Kubernetes mount is an independent alias scope. VAO manages
aliases created for its configured roles at the mount's current accessor and
never transfers an alias across mounts or accessors. Removing a role makes its
managed `vao-k8s-*` entity policy and any alias no longer required by that role
eligible for reconciliation; VAO must reread the alias's entity and apply section 8.4's
shared-alias and unmanaged-state checks before deleting the entity. It removes
only aliases in the current configured scope and preserves aliases, policies,
metadata, and group relationships outside that scope. Workload aliases do not
receive human baseline or user policies.

For each Git workload, apply the six-step mount-scoped identity algorithm in
section 8.2: look up the exact derived alias and current accessor, create the
deterministic entity and alias when absent, follow an existing alias to its
canonical entity, preserve its unmanaged state, rename it in place by ID when
needed, and report a deterministic-name collision without replacement or
merge. A workload alias is not obsolete merely because a UID is absent from
Git; the configured role and its current namespace/name determine the desired
alias. Workload access removal reconciles the role, alias, entity policies, and
scoped deletion checks together.

Although Vault represents service-account names and namespaces as lists, the
public configuration intentionally exposes one `serviceAccount.name` and one
`serviceAccount.namespace` per role. Each Git workload entry is one Vault role
and one desired workload entity; additional identities use additional roles.

The public schema exposes one `tokenTTL` value per authentication role. The
operator maps it to `token_ttl`, `token_max_ttl`, and
`token_explicit_max_ttl` so the issued Vault token cannot outlive the
configured limit.

### 9.1 Local Vault ServiceAccount reviewer

The operator must keep `disable_local_ca_jwt=false` and ensure
`token_reviewer_jwt` and `kubernetes_ca_cert` are absent. Omitting these fields
from an update is insufficient if Vault would retain previous values; the
operator must actively converge them to the unset state.

Vault then reads and periodically rereads its pod's local credentials:

```text
/var/run/secrets/kubernetes.io/serviceaccount/token
/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
```

The first is the reviewer JWT used to call the Kubernetes TokenReview API. It
is separate from the workload ServiceAccount JWT submitted to Vault's login
endpoint and from the Vault token returned after successful authentication.

This mode requires:

- The operator and Vault to run in the same Kubernetes cluster.
- Workloads using this auth mount to belong to that same cluster.
- The operator pod to receive `KUBERNETES_SERVICE_HOST` and
  `KUBERNETES_SERVICE_PORT` from Kubernetes.
- The local ServiceAccount credentials to be mounted in the Vault pod at the
  standard paths.
- The Vault pod's ServiceAccount to have permission to create TokenReview
  requests, normally through the `system:auth-delegator` ClusterRole.

The operator does not support static reviewer tokens, using each client's JWT
as the reviewer, user-configurable API endpoints, or remote-cluster reviewer
credentials. Managing the Vault ServiceAccount's Kubernetes RBAC binding is
outside this operator's Vault reconciliation scope.

### 9.2 Workload token contract

The workload must present a Kubernetes service-account token whose `aud` list
contains the role's effective audience. In this example the audience is
`vault`; a custom role audience requires the same custom value on the token.
A recommended workload fragment is:

```yaml
spec:
  serviceAccountName: backend-api
  automountServiceAccountToken: false

  containers:
    - name: backend-api
      image: <IMAGE>
      volumeMounts:
        - name: vault-token
          mountPath: /var/run/secrets/vault
          readOnly: true

  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 3600
```

The token is available at:

```text
/var/run/secrets/vault/token
```

`automountServiceAccountToken: false` prevents an additional Kubernetes API
token from being injected. A workload that also needs Kubernetes API access may
set it to `true`; the default Kubernetes token and the explicit Vault-audience
token then coexist.

Projected tokens rotate. An application that authenticates directly must
reopen and reread the token file before each Vault authentication or
reauthentication attempt. It should use and renew the resulting Vault token
between logins. Vault Agent or Vault Proxy may manage this lifecycle instead.

## 10. Offline validation and CI

The operator distribution must include a standalone, read-only validator for
the complete Git-managed configuration document:

```text
vault-access-operator validate --file access.yaml
```

This command must run without a Vault token, Kubernetes credentials, or network
access. It must exit successfully only when the document is structurally and
semantically valid under this specification; otherwise it must exit nonzero
with actionable diagnostics identifying the offending field or AccessRule.
CI must run it against every proposed configuration before that configuration
is deployed. The command must not mutate Vault, Kubernetes, the input file, or
other external state.

Offline validation includes:

- Strict YAML parsing: reject duplicate keys, missing required fields, unknown
  fields, invalid types, and unsupported configuration variants.
- Validate `vault.address` as the exact HTTPS UI origin, the optional
  `vault.apiAddress` as an HTTPS origin or an HTTP Kubernetes Service origin,
  auth mount paths and Kubernetes role names under section 4.1, secret-backend
  mount paths, uniqueness, segment-prefix conflicts, and exact
  `AccessRule.backend` references. Reject OIDC discovery URL, OIDC client ID,
  or OIDC client-secret fields in the Git document; those are
  administrator-configured Vault fields.
- Validate every AccessRule's nonempty `paths`, wildcard syntax, duplicate
  paths, literal-segment character set, and supported permissions. Reject
  Vault policy templates and confirm safe policy serialization.
- Validate OIDC and Kubernetes role fields, URLs, durations, uniqueness, and
  other fixed constraints described in this document. `oidc.tokenTTL` must be
  a positive whole-second duration no greater than `5m`; the derived
  `managed-human-users` role must have `token_no_default_policy: false` and
  `token_policies: []`, with token TTL fields equal to the configured value.
- For every Kubernetes role, resolve an omitted `audience` to `vault` and
  reject explicit null, empty, whitespace-only, or surrounding-whitespace
  values before policy compilation or any Vault write.
- Derive VAO-managed names and reject duplicate emails or generated-name
  collisions. Human entity and user-policy names include the exact auth-mount
  path and email using the hash in section 8.
- Compile all proposed ACL rules in memory, including exact, subtree, and
  entire-backend `list` base paths, and reject any overlap or Vault
  path-priority interaction that cannot preserve the specified additive
  permissions without broadening access.

The reconciler must reuse the same parser, validation rules, and ACL compiler
and validate the complete desired state before making any Vault write. An
invalid document must leave previously reconciled Vault state unchanged.

Offline validation cannot establish live facts: whether referenced mounts
exist and are KV-v2, whether an OIDC provider is reachable and supplies the
required claims, whether the administrator configured a working confidential
client, whether configured auth paths have the required live types and
readable OIDC Configuration, whether each configured mount has its current
accessor, whether aliases resolve to the expected canonical entities, whether
deterministic entity names collide, whether entity deletion checks pass, or
whether Vault and Kubernetes prerequisites are satisfied. Reconciliation
performs the applicable readable live checks before mutating Vault and reports
failures clearly. The OIDC client secret is not readable, so successful
reconciliation does not prove that a fresh OIDC login will work. Passing CI
validation is necessary but does not guarantee live reconciliation or login
will succeed.

This specification does not require a Kubernetes CRD or admission webhook.
If one is added later, its apply-time validation must complement, not replace,
the offline validator and reconciliation checks.

### 10.1 Binary and Kubernetes configuration interface

The operator distribution provides the executable `vault-access-operator`.
Its public commands are:

```text
vault-access-operator validate --file <path>
vault-access-operator run [flags]
vault-access-operator version
```

`validate` is the offline validator defined above. It reads a local file and
does not contact Kubernetes, Vault, or any other network service.

`run` is the long-running operator process. Its desired-state document is read
from one Kubernetes ConfigMap in the operator's own namespace. The selected
ConfigMap data entry contains the complete YAML document described by this
specification. The default source is:

```text
ConfigMap name: vault-access
Data key:      access.yaml
```

The source can be changed with these deployment flags:

```text
--configmap-name <name>
--configmap-key <key>
```

The operator derives its namespace from the in-cluster ServiceAccount
namespace file at:

```text
/var/run/secrets/kubernetes.io/serviceaccount/namespace
```

There is no namespace flag and no support for watching a ConfigMap in another
namespace. If the namespace file is unavailable, `run` must fail before any
Vault write. The operator must use the in-cluster Kubernetes API environment;
the public interface does not accept a user-configurable Kubernetes API host,
cluster selector, or external kubeconfig.

The `run` command must have permission to `get`, `list`, and `watch` ConfigMaps
in its own namespace. It reads the selected ConfigMap at startup and watches
for additions and updates. On a new `resourceVersion`, it parses and fully
validates the selected data entry before any Vault write. An invalid update,
missing key, or deleted ConfigMap must leave the last reconciled Vault state
unchanged and must be reported clearly. The operator continues watching so a
later valid revision can be applied. Watch disconnects must be recovered by
re-listing and establishing a new watch.

Configuration changes are event-driven; `run` has no polling-interval flag.
Transient Kubernetes and Vault failures may use an implementation-defined
retry backoff, but every retry must reread the current ConfigMap revision and
live Vault state before applying changes.

The bootstrap deployment settings in section 11.2 are supplied to `run` as
deployment arguments and are never read from the Git-managed ConfigMap:

```text
--bootstrap-auth-mount <path>
--bootstrap-role <name>
--bootstrap-token-file <path>
```

The token value itself must never be accepted as a command-line argument or
stored in the ConfigMap. `run` must not expose flags for the OIDC client
secret, a Vault token, a Kubernetes API endpoint, or a TokenReview reviewer
credential.

`version` prints build information and does not require the desired-state
ConfigMap or Vault credentials.

## 11. Reconciliation and scope authority

The Git document is state-of-the-world for resources in the configured VAO
scopes. Every configured auth mount is an independent scope with its own live
accessor, role inventory, and exclusively VAO-managed alias set. Scope
independence does not bypass full-document preflight or permit one scope to
delete another scope's aliases or policy attachments. Each reconciliation
rereads the current document and live Vault state and converges:

- the four VAO-managed OIDC Method Options and the complete role inventory in
  the configured OIDC mount; the mount and its Configuration remain
  administrator-owned;
- each configured Kubernetes auth mount, its VAO-managed Configuration, and
  its complete role inventory;
- every generated baseline, user, and workload ACL policy in the `vao-*`
  namespace, plus deterministic `vao-human-*` and `vao-k8s-*` Identity
  entities;
- aliases identified by exact name and current accessor in each configured
  mount, including implicit aliases created at login; and
- VAO policy attachments on workload and human Identity entities, with no VAO
  ACL token policies on OIDC or configured workload roles.

VAO maintains no separate authority or recovery records in Kubernetes or Vault
metadata: no ownership, handover, consumed approval ID, creation intent,
creation record, adoption record, document digest, or persistent inventory.
The desired-state ConfigMap remains unchanged. Stable names derive desired
policies, entities, and roles, while live Vault reads identify current objects
on every run. Vault IDs and mount accessors may be held transiently in memory
but must be relearned on retries; they are never persisted as ownership evidence.

All objects whose names start with `vao-` are exclusively managed by one VAO
deployment per Vault instance. The prefix itself authorizes VAO to reuse and
reconcile each such object. For ACL policies, it also authorizes removal of
attachments and deletion. VAO reads each policy and entity from live Vault
state, reconciles policy documents and managed identity fields, and treats an
unrelated object under that prefix as VAO-managed. It removes obsolete policy
attachments before policy deletion. It removes obsolete aliases within each
configured mount and deletes entities only under section 8.4's live checks.
Canonical implicit entities are adopted and renamed in place through their
managed aliases, even if their existing names are not prefixed with `vao-`.
Identity IDs and all unmanaged state survive that rename. Aliases, policies,
metadata, and group relationships outside VAO's scope are preserved; name
collisions never authorize replacing or merging identities.
Administrators and other controllers must not use the reserved prefix; a
break-glass write under it is therefore subject to the next live
reconciliation.

The accepted stateless limitations are explicit: an unrelated `vao-*` object,
including an ACL policy or Identity entity, is treated as VAO-managed, and a
replacement auth mount at the same configured path is managed after its
applicable live checks pass. The namespace authority covers both policies and
Identity entities, but historical ownership and creation provenance are not
preserved. Protection against mount replacement is not a guarantee. Alias
lookup uses the new accessor; stale aliases on an old accessor do not establish
a current mapping and prevent deletion of an entity that still carries them.
Live name collisions still block identity creation or rename, and shared or
unmanaged state still prevents entity deletion.

### 11.1 Auth-mount boundary

Read-only inspection of Vault's auth-mount registry is allowed to discover
mounts, verify their types and accessors, and detect path conflicts. Each
current accessor defines an independent alias scope; it is not persisted
authority. Auth-method mutations are limited to the currently configured
`oidc.mountPath` and `kubernetesAuth[].mountPath` values and each path's
specified scope. Identity API operations additionally follow section 8.

Administrators create the OIDC mount and own every field under its
Configuration. VAO never enables, disables, moves, or writes that
Configuration. When the configured path exists as an OIDC mount and its
readable Configuration contract passes validation, VAO manages the complete
role inventory there and the four Method Options in section 7.3. The expected
role is created or reconciled as drift; extra roles in the configured OIDC
mount are removed. Other OIDC Method Options remain administrator-owned.
If the path is absent or has another auth type, VAO reports a preflight
failure and does not create or replace the OIDC mount.

When a configured Kubernetes mount is absent, VAO may create it. When it
exists as a Kubernetes mount, VAO manages it by path after the live type and
boundary checks pass. Its Configuration and complete role inventory are
reconciled to Git, including correcting drift in existing roles and
Configuration. Extra roles in the configured mount are removed. A replacement
auth mount at the same configured path is managed after the applicable live
checks pass; no prior accessor or approval is required.
If a configured path exists with a different auth type, VAO reports a
preflight failure rather than mutating that mount.

VAO never mutates an auth mount outside the configured paths. Removing or
renaming a path reports the resulting old mount for deliberate administrator
cleanup and does not disable, delete, or reconfigure it. Its old aliases also
leave VAO's managed alias scope and must not be deleted through that former
path. Obsolete `vao-*` policies and attachments remain eligible for
reconciliation under the reserved namespace; entity deletion must still
preserve aliases outside the current scope.

### 11.2 Bootstrap authentication and privileges

VAO authenticates to Vault through a separate, platform-admin-owned Kubernetes
auth mount, never a mount named by `oidc.mountPath` or
`kubernetesAuth[].mountPath`. A platform administrator may create a dedicated
mount such as `auth/vault-access-operator` or reuse a suitable admin-owned
Kubernetes auth mount. VAO never reconciles that bootstrap mount or its role.

Bootstrap setup includes a role bound to VAO's Kubernetes ServiceAccount name
and namespace, a dedicated nonempty audience (for example,
`vault-access-operator`) matched by VAO's projected ServiceAccount token, a
short Vault token TTL and explicit maximum TTL, and a separate admin-owned
least-privilege ACL policy. The admin-owned bootstrap policy must never be one
of the `vao-*` policies VAO reconciles; VAO must not have any VAO-managed policy
attached to its own token. Root and long-lived static Vault tokens are
prohibited for routine operation.

The following are deployment settings, **not** fields in the Git-managed Vault
desired-state document:

```yaml
vaultBootstrap:
  kubernetesAuthMountPath: vault-access-operator
  roleName: vault-access-operator
  projectedServiceAccountTokenPath: /var/run/secrets/vao/token
```

VAO must reread the rotating projected JWT whenever it authenticates or
reauthenticates, renew its short-lived Vault token where allowed, and
reauthenticate before the token expires or after renewal failure. The
platform administrator must provide a recovery route through an independent
admin auth method or documented break-glass procedure; recovery must not
depend on VAO-managed mounts or policies.

The admin-owned bootstrap ACL grants only the Vault control-plane endpoints
VAO needs. Paths below are relative to the Vault API (omit `/v1/`).
`<oidc>` and `<kubernetes>` are the exact configured auth mount paths;
the administrator must update this ACL before permitting new mount paths in
Git.

| Vault ACL path | Capabilities | Purpose |
| --- | --- | --- |
| `sys/auth` | `read` | Inspect auth mount types and accessors |
| `sys/mounts` | `read` | Verify existing KV-v2 mounts without secret-data access |
| `sys/auth/<kubernetes>` | `create`, `read`, `update`, `sudo` | Enable and inspect only configured Kubernetes auth mounts; never grant `delete` |
| `auth/<oidc>/config` | `read` | Check administrator-owned OIDC Configuration; never write it |
| `auth/<kubernetes>/config` | `create`, `read`, `update` | Reconcile VAO-managed Kubernetes Configuration |
| `sys/auth/<oidc>/tune` | `read`, `update`, `sudo`, with `allowed_parameters` below | Read and reconcile only the four VAO-managed OIDC Method Options in section 7.3 |
| `auth/<oidc>/role`, `auth/<kubernetes>/role` | `list` | Inspect complete role inventories |
| `auth/<oidc>/role/*`, `auth/<kubernetes>/role/*` | `create`, `read`, `update`, `delete` | Reconcile roles only inside currently configured mounts |
| `sys/policies/acl` | `list` | Inventory policies |
| `sys/policies/acl/vao-*` | `create`, `read`, `update`, `delete` | Manage only VAO-prefixed ACL policies |
| `identity/lookup/entity` | `update` | Look up a canonical entity by exact alias name and current mount accessor |
| `identity/entity`, `identity/entity-alias` | `create`, `update` | Create human entities and exact mount-scoped aliases |
| `identity/entity/id`, `identity/entity-alias/id` | `list` | List live entities and aliases for reconciliation |
| `identity/entity/id/*` | `read`, `update`, `delete` | Inspect, rename, reconcile, and conditionally delete live entities by Vault ID under section 8.4 |
| `identity/entity-alias/id/*` | `read`, `update`, `delete` | Inspect and conditionally remove aliases by Vault ID within the current mount scope |

VAO lists every ACL policy name but reads the document of a `vao-*` policy
only. It never reads, writes, or deletes any other policy.

The OIDC tune grant must constrain request parameters. The administrator uses
this ACL stanza, with `<oidc>` replaced by the exact mount path, and grants no
broader rule that would bypass it:

```hcl
path "sys/auth/<oidc>/tune" {
  capabilities = ["read", "update", "sudo"]
  allowed_parameters = {
    "listing_visibility" = []
    "default_lease_ttl" = []
    "max_lease_ttl" = []
    "token_type" = []
  }
}
```

The empty lists allow VAO to submit values for those four keys; omitted keys
are denied. VAO must still submit only the desired values in section 7.3 and
read back the result.

Vault Identity write endpoints cannot be perfectly constrained to configured
emails or mount accessors by ACL path. Exact alias-plus-accessor lookup,
read-before-write and read-before-delete checks, preservation of non-VAO
policies and metadata, group-relationship checks, and Git review are therefore
mandatory safeguards. VAO's Vault token requires no `<kv-mount>/*` secret-data
or metadata capability, no mutation on `sys/mounts/*`, no OIDC Configuration
write capability, and no mutation on any other auth mount. The OIDC tune ACL
restricts submitted parameter names; VAO must read current options, send only
the desired values when updating, and verify all other readable fields remain
unchanged. Kubernetes RBAC needs only the desired-state ConfigMap access and
the bootstrap credentials; no additional ownership state is required.

On removal from desired state:

- Removing an access rule updates all affected generated policies.
- Removing a user follows section 8.4: remove the exact mount-scoped alias,
  conditionally delete the entity only when it has no other aliases or
  unmanaged state, then remove VAO attachments and delete the managed
  `vao-user-*` policy.
- If an entity is shared or has unmanaged data, the operator preserves the
  entity and removes only its VAO-managed alias and policy attachments.
- Removing a secret-backend reference never changes the Vault mount or any
  state beneath it; only VAO-managed ACL policies may change.

The operator must not manage Vault Identity groups. Baseline and
user-specific human access come from policies attached to Git-listed entity
objects; the internal OIDC role carries no VAO ACL policies.

### 11.3 Apply plan and partial failures

Vault reconciliation is eventually consistent, not atomic across API calls.
Before its first Vault write for a revision, VAO must complete static
validation and every feasible read-only live check, including current auth
mount types, administrator-owned OIDC Configuration, role inventories, policy
documents, live aliases, and live entity attachments. For the OIDC mount,
preflight requires a structurally usable live Configuration: nonempty
discovery URL, nonempty client ID, `default_role=managed-human-users`,
Authorization Code response type, and query response mode. VAO never compares
the live discovery URL or client ID with Git; it may verify the discovery
document issuer against the live discovery URL. It then builds a dependency-aware
apply plan: perform access reductions and revocations before new grants where
safe, create policies before attaching them to entities, remove a
mount-scoped alias before evaluating its entity for deletion, and detach
policies before deleting them.

Every operation must be idempotent. After any error or process restart, VAO
must reread the current ConfigMap revision and actual Vault state and retry
toward that current Git desired state; it must not assume that a preceding API
call succeeded or failed. Transient entity IDs, alias IDs, and mount accessors
may be relearned from those reads but never become persisted authority. A
completed revocation or eligible entity deletion must not be automatically
restored as a rollback. VAO must report a partial failure and identify
remaining unreconciled resources without exposing tokens or secret values. It
must not report success until all VAO-managed resources match the desired
state.

For example, revision A grants Bob access while Alice remains authorized.
Revision B removes Alice, but her revocation fails. Bob's grant from A
remains; VAO reports a partial failure and retries Alice's revocation. It
neither rolls Bob back nor reports success. If Bob's new grant and Alice's
revocation are in the same apply plan, and Alice's revocation can safely run
first, a failed revocation must defer Bob's grant.

If a policy, alias, or identity write has an uncertain result, the next attempt
reads the live object before deciding whether to retry. A partial alias/entity
creation is resolved through the exact alias-plus-accessor lookup and target
name check; VAO neither creates a fallback name nor merges identities. A
partial removal is resumed only after rereading aliases, IDs, unmanaged state,
and group relationships. If an entity is now eligible for deletion, VAO may
delete it and its attached aliases; if deletion evidence is incomplete, it
preserves the entity and reports the remaining revocation. Loss of
process-local IDs or accessors does not require a new adoption record; the next
preflight learns current values from Vault. No rollback recreates a removed
alias or entity automatically.

## 12. Security invariants

The implementation must preserve these invariants:

1. A real confidential-client secret is configured and rotated by
   administrators directly in Vault. It is never a Git or Kubernetes field,
   and VAO never accepts, reads, writes, clears, or verifies it. VAO never
   writes OIDC Configuration.
2. Only the derived Vault Web UI callback is allowed.
3. Human login requires the verified `email` claim. Provider-side restriction
   of the Vault OIDC client to intended staff is a deployment prerequisite,
   not a property established by `email_verified: true` or verified by VAO.
   Emails with active Git grants must not be reassigned.
4. The internal OIDC role name is not user-configurable.
5. `oidc.tokenTTL` is required, positive, and at most `5m`. Human tokens
    cannot exceed that configured TTL or the OIDC mount's `5m` maximum, and the
    generated OIDC role always has `token_policies: []` and
    `token_no_default_policy=false` for every token it issues. This deliberately
    preserves Vault's built-in `default` policy on every OIDC token, including
    tokens for verified users absent from Git; `default` grants self-service/UI
    capabilities but no KV access. Baseline and user-specific VAO access is
    attached to reconciled Identity entities, never the OIDC role or token, so
    an OIDC user absent from Git receives no VAO baseline. Configured Kubernetes
    workload roles likewise retain `default`; their VAO policy is attached to
    the workload Identity entity.
6. `list` grants only KV-v2 metadata listing at the requested directory
   prefix and never grants `read` on a KV-v2 data path or automatically lists
   ancestors.
7. VAO generates no implicit secret-content grant beyond the configured
   AccessRules. Its baseline cannot read secret content unless Git explicitly
   grants that permission; existing unmanaged entity or group policies may
   still add effective access and are preserved.
8. User and baseline grants are additive despite Vault path-specificity rules.
9. The operator never reads or mutates secret content.
10. Reconciliation manages the reserved `vao-*` object namespace, including
    ACL policies and deterministic Identity entities, together with each
    configured auth mount's independent alias scope. It preserves non-VAO
    policies, Identity metadata, group relationships, and aliases outside
    configured scopes; removes obsolete `vao-*` policy attachments before
    deleting obsolete policies; and deletes an entity only under the live
    checks in section 8.4. A non-`vao-*` canonical entity may be renamed in
    place only after its live alias authorizes that mount-scoped reconciliation.
11. Each configured auth mount is an independent alias scope. Alias identity
    is the exact `(alias name, current mount accessor)` pair. VAO may remove
    an alias only in the configured scope and may delete its entity only after
    the live checks in section 8.4 prove that no other aliases or unmanaged
    identity state remain.
12. Kubernetes TokenReview always uses the Vault pod's local ServiceAccount;
    alternative reviewer modes and static reviewer credentials are rejected.
13. Kubernetes authentication is in-cluster only; the API endpoint is derived
    from the operator's Kubernetes service environment and is not configurable.
14. Kubernetes roles always use `alias_name_source=serviceaccount_name`, with
    the alias typically `<namespace>/<service-account-name>` scoped by the
    current mount accessor. Deleting and recreating the same namespace/name
    intentionally reuses the same identity and entity policies. Every
    configured workload role has `token_policies: []` and
    `token_no_default_policy: false`; its issued token retains Vault's built-in
    `default` policy, while its `vao-k8s-*` policy is attached to the workload
    entity, never to the role's `token_policies` list.
15. The operator may inspect secret-backend mount information but never creates
    a secret backend or mutates any endpoint beneath one. Generated ACL rules
    do not grant the operator access to those endpoints.
16. The operator may inspect auth mounts. It never creates or writes
    Configuration under an OIDC mount; after live validation of the configured
    path, it manages only that mount's complete role inventory and the four
    Method Options in section 7.3. It creates or reconciles configured
    Kubernetes auth mounts by path, including correcting drift and removing
    extra roles, and never mutates another auth mount or an endpoint beneath
    one.
17. VAO authenticates through an independent admin-owned Kubernetes auth
    mount, using a rotating projected token and a short-lived Vault token.
    A separate admin-owned bootstrap ACL policy grants the required Vault
    control-plane permissions and no KV secret-data access. VAO has no
    VAO-managed policy attached to its token. Routine root and static
    long-lived tokens are prohibited, and recovery is independent of VAO.
18. The offline validator and reconciler use the same literal-segment,
    wildcard, no-template, and safe policy-serialization rules; invalid
    desired state causes no Vault writes.
19. Reconciliation is eventually consistent and stateless. Every retry and
    restart rereads the current ConfigMap and live Vault state; VAO never
    assumes an uncertain write outcome, reports success before all VAO-managed
    resources match Git, or rolls back a completed revocation or eligible
    entity deletion automatically.
20. Every managed Kubernetes auth role has a nonempty effective audience:
    `vault` by default or the configured nonempty override. Empty values are
    rejected, never propagated to Vault.
21. All `vao-*` objects are treated as VAO-managed for this Vault instance,
    including an unrelated ACL policy or Identity entity under that prefix.
    The prefix authorizes reuse and reconciliation without historical ownership
    or creation provenance. Policy deletion is allowed after attachment
    removal; Identity aliases are removed only within their configured mount
    scope, and entities are deleted only when section 8.4's live checks prove
    no other aliases or unmanaged state remain. Non-`vao-*` identities remain
    protected from replacement or merging based only on name collisions.
    Historical ownership and mount-replacement protection are not guarantees;
    a replacement mount at a configured path is managed after its live checks.

## 13. Implementation references

- [Vault JWT/OIDC authentication](https://developer.hashicorp.com/vault/docs/auth/jwt)
- [Vault JWT/OIDC API](https://developer.hashicorp.com/vault/api-docs/auth/jwt)
- [Vault auth mount and Method Options API](https://developer.hashicorp.com/vault/api-docs/system/auth)
- [Vault ACL policy API](https://developer.hashicorp.com/vault/api-docs/system/policies)
- [Vault policy syntax and path matching](https://developer.hashicorp.com/vault/docs/concepts/policies)
- [Vault Identity concepts](https://developer.hashicorp.com/vault/docs/concepts/identity)
- [Vault Identity entity API](https://developer.hashicorp.com/vault/api-docs/secret/identity/entity)
- [Vault Identity entity-alias API](https://developer.hashicorp.com/vault/api-docs/secret/identity/entity-alias)
- [Vault KV-v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)
- [Vault Kubernetes authentication](https://developer.hashicorp.com/vault/docs/auth/kubernetes)
- [Kubernetes projected service-account tokens](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection)
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [Proof Key for Code Exchange (PKCE)](https://www.rfc-editor.org/rfc/rfc7636)
