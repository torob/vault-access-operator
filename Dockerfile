# syntax=docker/dockerfile:1.7
FROM golang:1.27.1 AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/vault-access-operator ./cmd/vault-access-operator

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vault-access-operator /vault-access-operator
USER nonroot:nonroot
ENTRYPOINT ["/vault-access-operator"]
