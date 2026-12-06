# Kaynakli Rapor MCP (v4.3.0)

Deterministic citation, SSRF-safe live URL evidence fetching, RFC 6962 Merkle proofs, and signed numeric claim verification Server Actor (`SINGLE_TENANT_PER_RUN`, Python stdlib only, zero ASCII-36 characters).

## Capabilities

- Extracts signed numeric claims (`-12.5%`, `-500 USD`, `USD 500`, `EUR`, `TRY`, `GBP`) with ISO-date guarding (`2026-12-04`) and URL sanitization.
- Strict grounding verdicts: `OLCUM` (exact source match), `HESAP` (topological arithmetic), `KAYNAKSIZ` (no evidence), `CELISKILI` (sign/currency/value conflict).
- SSRF-safe live URL fetching (`safe_url_fetcher.py`): `http`/`https` allowlist, IPv4/IPv6 private/loopback/metadata/6to4/Teredo blocking, IP-pinned connections, max 3 redirects with cumulative deadline, 512 KiB cap, max 10 URLs, per-URL `snapshot_sha256`.
- RFC 6962 Merkle transparency receipts and fail-closed inclusion proof verification (`verify_claim_inclusion_proof`).
- Standby HTTP hardening: `Origin` DNS-rebinding guard (`403`/`-32003`, `KR_MCP_ALLOWED_ORIGINS`), `MCP-Protocol-Version` echo, `Idempotency-Key` PPE deduplication, synthetic Apify auto-bill guard, bounded Standby memory (`1000` sessions / `3600s` TTL / `5000` charge events).

## HTTP Interface & OpenAPI 3.0.3

Packaged in `mcp_http_server.py`, `safe_url_fetcher.py`, `kaynakli_rapor_mcp_verifier.py`, `Dockerfile`, `.actor/actor.json`, `.actor/input_schema.json`, and `.actor/openapi.json` per:
- Apify Server Actors: https://docs.apify.com/actors/development/programming-interface/server-actors
- Apify Web Server Schema: https://docs.apify.com/actors/development/actor-definition/web-server-schema
- Apify Charge Events API: https://docs.apify.com/api/v2/post-charge-run
- MCP Streamable HTTP 2025-03-26: https://modelcontextprotocol.io/specification/2025-03-26/basic/transports

Endpoints: `GET /`, `GET /health`, `GET /openapi.json`, `GET /metrics`, `GET|POST|DELETE|OPTIONS /mcp` (`MAX_BATCH_SIZE=50`, `403`/`-32003` Origin guard, `404`/`-32001` session guard, `1 MiB` `413` limit).

## Apify Store Pay-Per-Event (PPE)

| Event | Rate (micro_usd) | Rate (USD) |
| --- | ---: | ---: |
| `apify-actor-start` | 50 | 0.000050 USD |
| `claim-verified` | 4000 | 0.004000 USD |

Live runs (`APIFY_IS_AT_HOME=1`) charge `claim-verified` via `POST /v2/actor-runs/{runId}/charge` with `idempotency-key` (never manually POSTing synthetic platform events). Terms: https://docs.apify.com/legal/store-publishing-terms-and-conditions and https://docs.apify.com/actors/monetize/pay-per-event.

## MCP Tools

- `verify_report_claims`: signed numeric claim verification + RFC 6962 `merkle_transparency` receipt.
- `annotate_report`: inline `[OLCUM]`/`[HESAP]`/`[KAYNAKSIZ]`/`[CELISKILI]` Markdown annotation + receipt.
- `fetch_and_verify_report_claims`: SSRF-safe live URL fetching + claim verification/annotation.
- `verify_claim_inclusion_proof`: fail-closed RFC 6962 Section 2.1.1 Merkle inclusion proof verifier.
- `audit_apify_tos_and_ppe`: Apify Store ToS and zero ASCII-36 compliance audit.

## Verification

```bash
python3 -m unittest discover -s is_sevkiyat_06_kaynakli_rapor_mcp/tests -v
```
