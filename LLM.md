# Hanzo DNS

## Overview
Go module: `github.com/hanzoai/dns`
Binary: `dns` (`Hanzo DNS`, entrypoint `/dns` in container image)
Config: `Dnsfile` (canonical) with automatic fallback to `Corefile` for drop-in Kubernetes compatibility.

## Tech Stack
- **Language**: Go 1.27.1
- **Native Transport**: Pure-PQ mTLS 1.3 ZAP (`zap://`, canonical default port `9999`, HIP-0114; server in `core/dnsserver/server_zap.go` + `plugin/zap` client/upstream) via `zap-proto.io/go/transport` (`ML-KEM-1024 + ML-DSA-65`), `hanzo.ai/fabric` (`*.zt` routing for both `<svc>.zt` and `<svc>.<org>.zt`), and `plugin/rnszt` (direct `.zt` / `.rns.zt` / federated `hanzo.zt.` / `lux.zt.` / `zoo.zt.` resolution over `hanzod:9182` `ZAP_OP_MESH_RESOLVE = 0x56`).

## Build & Run
```bash
go build -tags "grpcnotrace metrics" -trimpath -o dns .
go test -tags "grpcnotrace metrics" -race ./core/dnsserver/... ./plugin/zap/... ./coremain/... ./smoke/...
```

## Structure
```
dns/
  Dockerfile
  LLM.md
  Makefile
  README.md
  dns.go
  directives_generate.go
  go.mod
  hanzo.yml
  plugin.cfg
  core/
  coremain/
  plugin/
    hanzodns/
    rnszt/
    zap/
  smoke/
```

## Image
- `Dockerfile` compiles a static binary (`CGO_ENABLED=0`, tags `grpcnotrace metrics`) as `/dns` (`ENTRYPOINT ["/dns"]`) and copies it onto `gcr.io/distroless/static-debian12:nonroot`: uid 65532, no shell, no package manager.
- Exposes `53/tcp`, `53/udp`, and `9999/tcp` (Pure-PQ ZAP, canonical default port; explicit `:port` overrides such as `zap://.:9654` remain supported).
- The binary carries no file capability. The cluster resolver pod (`cluster deployment manifest`) drops every capability and binds `:53` through the `net.ipv4.ip_unprivileged_port_start` sysctl; a file-capability binary does not start there.
- `hanzo.yml` `images:` builds `ghcr.io/hanzoai/dns` (mirrored to `oci.hanzo.ai/hanzoai/dns`) for `linux/amd64` and `linux/arm64`.
- The version is `CoreVersion` in `coremain/version.go`; `hanzo.yml` `version:` reads it, so one edit moves both.

## Smoke test
`go test ./smoke` builds the `dns` binary as the Dockerfile does, asserts `Hanzo DNS` version branding (no `CoreDNS`), asserts every required plugin is compiled in (`cache`, `errors`, `forward`, `hanzodns`, `health`, `hosts`, `kubernetes`, `loop`, `prometheus`, `ready`, `reload`, `rewrite`, `rnszt`, `template`, `zap`), then runs it on loopback ports under a non-privileged user with UDP/TCP and Pure-PQ `zap://` listeners and queries it over UDP, TCP, and Pure-PQ ZAP (`ML-KEM-1024 + ML-DSA-65`).
