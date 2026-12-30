# rnszt

## Name

*rnszt* - resolves `.zt`, `.rns.zt`, and federated org (`.hanzo.zt`, `.lux.zt`, `.zoo.zt`) names directly from `hanzod`'s RNS-verified `ML-DSA-65` path table over Strict Pure-PQ ZAP (`:9182`, `ZAP_OP_MESH_RESOLVE = 0x56`).

## Syntax

```
rnszt [ZONES...] {
    endpoints zap+pq://dgx.zt:9182 zap+pq://evo.zt:9182 zap+pq://van.zt:9182
    tls_dir /etc/hanzo/pq-zap-tls
    federated_ca_dir /etc/hanzo/pq-federated-ca
    server_name hanzo-pq-zap.internal
    ttl 15s
    stale_ttl 5m
    timeout 3s
    fallthrough [ZONES...]
}
```

- **ZONES**: optional zone list (defaults to `zt.`, `rns.zt.`, `hanzo.zt.`, `lux.zt.`, `zoo.zt.`).
- **endpoints**: one or more `hanzod` Pure-PQ ZAP endpoints (`zap+pq://host:port`, default port `9182`).
- **tls_dir**: directory containing `{tls.crt, tls.key, ca.crt}` FIPS 204 ML-DSA certificates (default `/etc/hanzo/pq-zap-tls`). Classical ECDSA/P-256, RSA, and Ed25519 certificates are rejected fail-closed.
- **federated_ca_dir**: optional directory (or `HANZO_PQ_FEDERATED_CA_DIR`) holding strictly Name-Constrained per-org ML-DSA root CAs (`hanzo.crt`, `lux.crt`, `zoo.crt` or `<org>/ca.crt`) scoping `*.hanzo.zt` -> Hanzo CA, `*.lux.zt` -> Lux CA, `*.zoo.zt` -> Zoo CA.
- **server_name**: TLS SNI verified on `hanzod:9182` certificates (default `hanzo-pq-zap.internal`).
- **ttl**: fresh cache TTL and synthesized DNS RR TTL (default `15s`).
- **stale_ttl**: stale-while-revalidate survival window during peer flaps (default `5m`).
- **timeout**: per-endpoint ZAP RPC timeout (default `3s`).
- **fallthrough**: fall through to the next plugin on NXDOMAIN.

## Synthesized Records

For any verified `ZtRecord` returned by `ZAP_OP_MESH_RESOLVE` (`0x56`):
- `A` / `AAAA`: resolved IPv4 / IPv6 mesh addresses.
- `SRV` (`_zap._tcp.<name>.zt` and `_zap._tcp.<dest_hash>.rns.zt`): ZAP service port and target FQDN with additional `A`/`AAAA` glue.
- `TXT`: `dest_hash=<32hex> endpoint=zap+pq://... hops=<n>`.

## Transport & IAM Multi-Tenant Privacy

Every connection enforces Strict Pure-PQ mTLS 1.3 (`TLS 1.3`, pure FIPS 203 `ML-KEM-1024` only, FIPS 204 `ML-DSA` certificates, `NextProtos: nil`, unconditional P-256 ban) and speaks the byte-for-byte `[u32 LE len][ZAP\0 v2]` correlated frame contract of `hanzod:9182` (`quasar_zap.rs` + `mesh_rns.rs`).

Authenticated caller identity (`org`/`sub` from Pure-PQ mTLS `ServerZAP` or IAM context) is forwarded on `0x56` `ZAP_OP_MESH_RESOLVE` and scopes every cache entry strictly by `(caller_scope, qname)`. Unauthorized or unauthenticated lookups for private tenant names (`<svc>.<tenant>.<brand>.zt`) return blind `NXDOMAIN` identical to non-existent names (zero existence oracle).
