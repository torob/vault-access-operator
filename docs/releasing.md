# Releasing

Releases are published from version tags. The tag must start with `v` followed
by the release version, for example `v0.1.0`.

Pushing a matching tag starts the [release workflow](../.github/workflows/release.yml),
which builds and publishes this image for `linux/amd64`:

```text
ghcr.io/torob/vault-access-operator:<version>
```

The workflow pushes only the version tag and creates a GitHub release with
automatically generated notes. To publish a future release, update the pinned
image in `deploy/deployment.yaml` to the new version, commit that manifest
change, then create and push the matching annotated tag. The deployment
manifest must be updated whenever a new version is pinned; no `latest` tag is
published.

For the first release:

```sh
git tag -a v0.1.0 -m 'Release v0.1.0'
git push origin v0.1.0
```
