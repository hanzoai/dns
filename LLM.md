# Hanzo Dns

## Overview
Go module: github.com/coredns/coredns

## Tech Stack
- **Language**: Go

## Build & Run
```bash
go build ./...
go test ./...
```

## Structure
```
dns/
  ADOPTERS.md
  CODEOWNERS
  CODE_OF_CONDUCT.md
  CONTRIBUTING.md
  Dockerfile
  GOVERNANCE.md
  LICENSE
  LLM.md
  Makefile
  Makefile.doc
  Makefile.docker
  Makefile.release
  README.md
  SECURITY.md
  core/
```

## Key Files
- `README.md` -- Project documentation
- `go.mod` -- Go module definition
- `Makefile` -- Build automation
- `Dockerfile` -- Container build

## Image
- `Dockerfile` compiles a static binary (`CGO_ENABLED=0`, tags `grpcnotrace metrics`) and copies it onto `gcr.io/distroless/static-debian12:nonroot`: uid 65532, no shell, no package manager.
- The binary carries no file capability. The LAN resolver pod (hanzo-inc/universe `infra/lan/bare-metal-k3s/04-hanzo-dns.yaml`) drops every capability and binds :53 through the `net.ipv4.ip_unprivileged_port_start` sysctl; a file-capability binary does not start there.
- `hanzo.yml` `images:` builds `ghcr.io/hanzoai/dns` for `linux/amd64` and `linux/arm64`. The caller (`.hanzo/workflows/cicd.yml`, hanzoai/ci `@v1`) defaults to `mode: delegate`: the gate runs on the forge runner, then the build door (`POST api.hanzo.ai/v1/build`) builds each architecture on a node of that architecture.
- The version is `CoreVersion` in `coremain/version.go`; `hanzo.yml` `version:` reads it, so one edit moves both. A `v*` tag publishes `:<tag>`, `:<tag minus v>`, `:latest` and `:sha-<short7>`. `ghcr.io/hanzoai/dns` also holds the retired 0.x zone API images.
- Read the multi-arch digest back after a build: `crane manifest ghcr.io/hanzoai/dns:v1.14.3 | jq -r '.manifests[].platform | .os+"/"+.architecture'` lists both; `crane digest` gives the index digest the manifest pins.

## Smoke test
`go test ./smoke` builds the binary as the Dockerfile does, asserts every plugin the resolver Corefile uses is listed by `-plugins` (cache, errors, forward, health, hosts, kubernetes, loop, prometheus, ready, reload, rewrite, template), then runs it on loopback ports under a non-privileged user with that Corefile and queries it over UDP and TCP: hosts, rewrite, forward, template NXDOMAIN, `/health`, `/ready`, `/metrics`. The kubernetes block is not run: it needs an API server. Change the Corefile in the manifest and this list together.
