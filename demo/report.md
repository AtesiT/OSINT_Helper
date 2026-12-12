# OSINT report — domain: `example.com`

*Generated 2026-12-12T13:53:02Z by attestkit*

> INCONCLUSIVE — some sources did not answer; do not read silence as absence.
>
> 1 of 4 applicable sources answered; 3 did not — treat any absence as unproven.

## Sources that did not answer

These are the holes in this report. Anything they would have found is missing.

- **crtsh** — FAILED: crt.sh did not answer: network error for https://crt.sh/?q=%25.example.com&output=json: TLS/SSL connection has been closed (EOF) (_ssl.c:992)
- **rdap** — FAILED: network error for https://rdap.org/domain/example.com: TLS/SSL connection has been closed (EOF) (_ssl.c:992)
- **wayback** — FAILED: network error for http://web.archive.org/cdx/search/cdx?url=example.com%2F%2A&output=json&fl=timestamp%2Coriginal%2Cstatuscode%2Cmimetype&collapse=urlkey&limit=200: Remote end closed connection without response

## Coverage

| source | outcome | found | baseline | queries | ms | note |
|---|---|---|---|---|---|---|
| crtsh | FAILED | 0 | - | 0 | 526 | crt.sh did not answer: network error for https://crt.sh/?q=%25.example.com&output=json: TLS/SSL connection has been closed (EOF) (_ssl.c:992) |
| dns | ok | 9 | - | 5 | 8 |  |
| github | skipped | 0 | - | 0 | 0 | does not handle domain selectors |
| github-org | skipped | 0 | - | 0 | 0 | does not handle domain selectors |
| rdap | FAILED | 0 | - | 0 | 540 | network error for https://rdap.org/domain/example.com: TLS/SSL connection has been closed (EOF) (_ssl.c:992) |
| wayback | FAILED | 0 | - | 0 | 561 | network error for http://web.archive.org/cdx/search/cdx?url=example.com%2F%2A&output=json&fl=timestamp%2Coriginal%2Cstatuscode%2Cmimetype&collapse=urlkey&limit… |

## Findings

### Domains

| Value | Label | Sources | Corroboration |
|---|---|---|---|
| `elliott.ns.cloudflare.com` | nameserver for example.com | dns | 1 |
| `hera.ns.cloudflare.com` | nameserver for example.com | dns | 1 |

### IP addresses

| Value | Label | Sources | Corroboration |
|---|---|---|---|
| `104.20.23.154` | IPv4 of example.com | dns | 1 |
| `172.66.147.243` | IPv4 of example.com | dns | 1 |
| `2606:4700:10::6814:179a` | IPv6 of example.com | dns | 1 |
| `2606:4700:10::ac42:93f3` | IPv6 of example.com | dns | 1 |

### Other records

| Value | Label | Sources | Corroboration |
|---|---|---|---|
| `_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9` | TXT of example.com | dns | 1 |
| `v=spf1 -all` | TXT of example.com | dns | 1 |

## Provenance

Every finding above is backed by at least one recorded request. Exact queries,
HTTP status and the SHA-256 of the response body are in `report.json`.

---

*attestkit reports what it observed, not what it concludes. A missing result from a
failed source is a hole, never a negative.*
