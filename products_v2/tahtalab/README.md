# Tahta Lab EUDR Compliance Suite (`tahtalab-eudr-dds` v1.2.1)

Standalone, zero-dependency Python 3.11+ engine and CLI for **EU Deforestation Regulation (EUDR)** solid-timber Due Diligence Statements (DDS), **Regulation (EU) 2025/2650** Art. 4a / Annex III one-off Simplified Declarations, **Implementing Regulation (EU) 2025/1093** country risk benchmarking, TRACES NT GeoJSON (RFC 7946 / WGS-84), physical segregation & Chain-of-Custody (CoC) yield auditing, XXE-hardened XML verification, and SARIF 2.1.0 compliance reporting.

## Regulatory Scope
- **Regulation (EU) 2023/1115** (EUDR Annex I wood/furniture HS-4 headings, Art. 1(2) pre-2023-06-29 scope, Art. 2(28) geolocation, Art. 3 cumulative deforestation-free and legality conditions, Art. 9(1)(d) plot geometry, Art. 25 minimum 4 percent EU-turnover statutory maximum fine floor, Art. 37 EUTR transitional window).
- **Commission Implementing Regulation (EU) 2025/1093** (22 May 2025): official low-risk (1 percent operator checks, incl. EU-27 and Turkiye TR), standard-risk (3 percent default), and high-risk (9 percent operator and volume checks: BY, KP, MM, RU) country classification.
- **Regulation (EU) 2025/2650** (19 December 2025): Art. 2(15a) & Art. 4a / Annex III one-off Simplified Declaration for micro/small primary operators in low-risk countries; Art. 4a(3) material-change update trigger; Art. 4(5) & Art. 5 downstream operator/trader 5-year reference retention, non-SME TRACES NT registration, and substantiated concerns escalation; Art. 38(3) 2024-12-31 establishment cutoff for 2027-06-30 non-EUTR deferral.
- **RFC 7946 Section 3.1.6** (right-hand rule: exterior polygon rings counter-clockwise, interior hole rings clockwise; >= 6 decimal digits; closed non-self-intersecting rings; 4.0 ha polygon threshold; 25 MB TRACES NT payload cap).

## Core Capabilities
1. **Fail-Closed TRACES NT GeoJSON & Winding Validator** (`tahtalab_eudr_dds_exporter.py` v1.2.1): Exact `Decimal` signed shoelace orientation check, segment self-intersection rejection, >= 6 decimal coordinate precision enforcement, and equirectangular geodesic area cross-check.
2. **Art. 4a / Annex III Simplified Declaration & 2025/1093 Benchmarking Engine** (`tahtalab_eudr_2025_2650_engine.py` v1.1.1, TL2650-SEC-01..08 hardened): 3-gate eligibility test, Directive 2013/34/EU + 2023/2775 2-of-3 undertaking classifier (USD-only), Art. 38(3) 2024-12-31 establishment cutoff, deterministic `TL-EUDR-SD-V1-...` XML/JSON export & XXE-hardened verifier, and Art. 4a(3) material-change detection.
3. **Downstream Chain, Physical Segregation & Art. 25 Fine Exposure Auditor**: Verifies 5-year upstream reference retention (`DDS_REF` or `SIMPLIFIED_DECL_ID`), non-SME TRACES NT registration, zero unknown-origin mixing, Art. 4(5)/5 substantiated concerns lockout, and exact-Decimal USD statutory fine floor.
4. **Multi-Lot Geodesic Overlap & Sustainable Yield Auditor** (`tahtalab_eudr_batch_yield_overlap_auditor.py` v1.2.0): Cross-lot polygon overlap checks and species-specific sustainable yield cap enforcement.
5. **SARIF 2.1.0 Compliance Output & Zero ASCII-36 Hygiene**: All monetary values strictly in USD, zero external dependencies, zero ASCII-36 characters.

## Quick Start
```bash
python3 products_v2/tahtalab/src/tahtalab_eudr_dds_exporter.py --self-test
python3 products_v2/tahtalab/src/tahtalab_eudr_2025_2650_engine.py --self-test
python3 products_v2/tahtalab/src/tahtalab_eudr_2025_2650_engine.py --country-risk TR
python3 products_v2/tahtalab/src/tahtalab_eudr_batch_yield_overlap_auditor.py --self-test
pytest -q -W error products_v2/tahtalab/tests
```
