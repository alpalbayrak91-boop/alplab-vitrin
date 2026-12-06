# Kiosk HACCP Sim (KONU-9 Robotic Dessert Kiosk)

Deterministic pure-stdlib Python package (`kiosk-haccp-sim` v1.1.1) for robotic dessert kiosk unit economics, M/G/1 peak-hour queue dynamics, fail-closed HACCP cold-chain lockout auditing (EU Regulation 852/2004 and NSF/ANSI 25), and restock buffer optimization.

## Capabilities

- **365-Day M/G/1 Queue & FIFO Spoilage Simulator (`kiosk_queue_spoilage_sim.py`):** Exact `Decimal` USD accounting (`0.0001 USD` quantization) for `GANTRY-3AXIS-V1` (24,500 USD CAPEX, 45 servings/hr) and `COBOT-6DOF-V1` (38,000 USD CAPEX, 60 servings/hr) across `LOW_DEMAND`, `BASE_DEMAND`, and `HIGH_DEMAND` scenarios plus Monte Carlo p5/p50/p95 monthly profit distributions.
- **Fail-Closed HACCP Cold-Chain Auditor (`kiosk_cli.py`):** Detects non-monotonic timestamps (`KIOSK-HACCP-001`), conflicting duplicate timestamps (`KIOSK-HACCP-002`), missing telemetry for stocked zones (`KIOSK-HACCP-003`), telemetry blackout gaps > 15 min (`KIOSK-HACCP-004`), cumulative health-timer excursions (`KIOSK-HACCP-005`), and critical instant temperature breaches (`KIOSK-HACCP-006`). Emits SHA-256 tamper-evident receipts and SARIF 2.1.0 reports.
- **Restock Buffer Optimizer (`kiosk_haccp_and_restock_optimizer.py`):** Sweeps `restock_buffer_factor` to balance stockout revenue loss against 2-day chilled FIFO spoilage.
- **CIP Sanitation & 3-Tier TOU Tariff Scheduler (`kiosk_cip_energy_tariff_scheduler.py`):** Audits NSF/ANSI 25 & FDA Food Code 4-602.11 thermal pasteurization and optimizes 24-hour TOU electricity + peak-kW demand charges.
- **v1.1.1 Security Hardening (`KK-SEC-01..08`):** Enforces finite `Decimal`/float bounds and exponent-DoS caps, rejects `bool`-as-`int` confusion and negative durations, locks out duplicate CIP `cycle_id` replays, guards CLI JSON ingestion with POSIX `O_NONBLOCK` + `S_ISREG` FIFO/2 MiB caps and RFC 8259 strict `parse_constant`, sanitizes SARIF `artifactLocation.uri`, rejects unknown SKU keys in HACCP inventory, and enforces TOU/simulation invariants with `allow_nan=False` and zero `chr(36)`.

## CLI Usage

```bash
# Run deterministic self-test
kiosk-cli self-test

# Simulate 365-day single year (GANTRY-3AXIS-V1 or COBOT-6DOF-V1)
kiosk-cli simulate --arch GANTRY-3AXIS-V1 --arrivals 65 --seed 20261204

# Audit cold-chain telemetry JSON (exit 0 = open, exit 2 = fail-closed lockout)
kiosk-cli haccp --input telemetry.json --max-gap-min 15 --sarif

# Sweep restock buffer grid
kiosk-cli optimize --arch GANTRY-3AXIS-V1 --arrivals 65 --buffers 0.95,1.05,1.15,1.25,1.35

# CIP Sanitation & 3-Tier TOU Tariff Scheduler
kiosk-cli cip-tariff --arch GANTRY-3AXIS-V1 --tariff STANDARD_3TIER_TOU
kiosk-cli cip-tariff --audit-input cip_log.json --sarif
```

## Tests

```bash
python3 -m unittest discover -s products_v2/kiosk/tests -v
```
