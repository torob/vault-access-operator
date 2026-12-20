# Contributing

## Linting and formatting policy

Go source is formatted with the `gofmt` version shipped with the Go version in
`go.mod`. A change is ready to submit only when it is `gofmt`-clean, passes
`go vet`, passes the package tests, and passes the checked-in
`.golangci.yml` configuration. Use `golangci-lint` v2.16.0 locally to match CI.
Go source lines must be at most 120 characters; the `lll` check enforces this.

The policy covers every Go file in the repository, including tests. Markdown
and Kubernetes YAML use UTF-8, LF line endings, a final newline, and two-space
indentation where indentation applies. Keep Markdown prose readable and wrap
prose at 120 characters where doing so does not alter a URL or command.
Review these Markdown and YAML conventions when editing those files.

Run the complete local gate with:

```sh
make check
```

Individual targets are available when iterating:

```sh
make fmt          # format Go files in place
make fmt-check    # fail if any Go file needs formatting
make test
make vet
make lint
```

CI pins the `golangci-lint` release and runs the same formatting, vet, test,
and lint checks. Do not add per-file linter suppressions to bypass a failure;
fix the code or document a narrowly scoped, reviewed exception in
`.golangci.yml`.
