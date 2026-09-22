GO ?= go
GOFMT ?= gofmt
GOLANGCI_LINT ?= golangci-lint

GO_FILES := $(shell find . -type f -name '*.go' -not -path './.git/*' -not -path './vendor/*')

.PHONY: fmt fmt-check test vet lint check

fmt:
	$(GOFMT) -w $(GO_FILES)

fmt-check:
	@unformatted=$$($(GOFMT) -l $(GO_FILES)) || exit; \
	if [ -n "$$unformatted" ]; then \
		printf 'Go files need gofmt:\n%s\n' "$$unformatted"; \
		exit 1; \
	fi

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

check: fmt-check vet test lint
