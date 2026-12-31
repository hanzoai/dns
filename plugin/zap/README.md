# zap

## Name

*zap* - forwards raw RFC 1035 wire DNS queries over native Pure-PQ mTLS 1.3 ZAP transport (`ML-KEM-1024 + ML-DSA-65`).

## Description

The *zap* plugin proxies DNS messages over pooled, multiplexed `zap-proto.io/go/transport` binary frames with strict Pure-PQ TLS 1.3 (`ML-KEM-1024` key exchange and `ML-DSA` certificates). Classical TLS and plaintext fallbacks are rejected fail-closed.

Targets ending in `.zt` — both short default-org names (`dns.zt`) and org-qualified multi-tenant names (`dns.hanzo.zt`, `dns.myorg.zt`) — are dialed through `hanzo.ai/fabric`. Direct IP or hostname targets are dialed over TCP + Pure-PQ TLS 1.3. Port-less `zap://` endpoints default to canonical port `9999` (HIP-0114); an explicit `:port` (for example `zap://dns.zt:9654`) overrides the default.

## Syntax

```
zap FROM TO... {
    except IGNORED_NAMES...
    tls [CERT KEY] [CA]
    tls_servername NAME
    policy random|round_robin|sequential
    expire DURATION
    fallthrough [ZONES...]
}
```

## Examples

Forward all queries to a ZAP upstream over Hanzo Zero Trust fabric:

```
.:53 {
    zap . zap://dns.zt zap://dns.myorg.zt {
        tls /etc/hanzo/pq-zap-tls/tls.crt /etc/hanzo/pq-zap-tls/tls.key /etc/hanzo/pq-zap-tls/ca.crt
        policy sequential
    }
}
```

Serve DNS over native Pure-PQ ZAP:

```
zap://. {
    tls /etc/hanzo/pq-zap-tls/tls.crt /etc/hanzo/pq-zap-tls/tls.key /etc/hanzo/pq-zap-tls/ca.crt
    hanzodns
}
```
