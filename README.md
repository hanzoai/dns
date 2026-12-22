<p align="center"><img src=".github/hero.svg" alt="Hanzo DNS" width="880"></p>

# Hanzo DNS

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/dns&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/dns&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/dns&ref=main&action=deploy)

**Hanzo DNS** (`dns`) is Hanzo's authoritative and recursive DNS server and forwarder, built in Go with native Pure-PQ ZAP transport (`ML-KEM-1024 + ML-DSA-65`) and Zero Trust fabric routing (`*.zt`). Derived from [CoreDNS](https://coredns.io) (Apache-2.0) with full upstream license and attribution retained.

## Transports

Hanzo DNS listens for and forwards DNS messages over:
* **ZAP** (`zap://`, default port `9654`) — Native Pure-PQ mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65`) multiplexed binary framing via `zap-proto.io/go/transport` carrying raw RFC 1035 wire DNS messages with zero gRPC/protobuf/HTTP/2 overhead.
* **UDP / TCP** (standard DNS, default port `53`).
* **TLS** — DoT (RFC 7858, port `853`).
* **HTTPS / HTTPS3** — DoH / DoH3 (RFC 8484, port `443`).
* **QUIC** — DoQ (RFC 9250, port `853`).
* **gRPC** (port `443`).

## Quick Start

Create a `Dnsfile` (or `Corefile`, automatically loaded as a drop-in fallback):

```
.:53 {
    errors
    health :8080
    ready :8181
    zap . zap://dns.zt:9654 zap://dns.myorg.zt:9654 {
        tls /etc/hanzo/pq-zap-tls/tls.crt /etc/hanzo/pq-zap-tls/tls.key /etc/hanzo/pq-zap-tls/ca.crt
        policy sequential
    }
    log
}

zap://.:9654 {
    tls /etc/hanzo/pq-zap-tls/tls.crt /etc/hanzo/pq-zap-tls/tls.key /etc/hanzo/pq-zap-tls/ca.crt
    hanzodns
}
```

Build and run:

```bash
go build -tags "grpcnotrace metrics" -trimpath -o dns .
./dns -version
./dns -conf Dnsfile
```

> Extra plugins may be enabled at generation time via `DNS_PLUGINS` (or `COREDNS_PLUGINS`) in `plugin.cfg` format followed by `go generate dns.go`.

## Testing

```bash
go test -tags "grpcnotrace metrics" -race ./core/dnsserver/... ./plugin/zap/... ./coremain/... ./smoke/...
```

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
