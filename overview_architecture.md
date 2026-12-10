# Architecture overview — part11-audit-trail

Detailed design lives in [`docs/architecture.md`](docs/architecture.md) and the README (ALCOA+ map, Part 11 clause map, known limitations). This file is the short map; it does not repeat them.

## Purpose
Demonstrate tamper-evident electronic records and e-signatures in the spirit of 21 CFR Part 11, with ALCOA+ properties enforced in code: an append-only, hash-chained SQLite audit log, an integrity verifier, Ed25519 signatures bound to a record hash, a FastAPI service and a React/TS viewer. Portfolio demonstration; the README grades several clauses as "Demo" and makes no compliance claim.

## Module map
| Path | Role |
|---|---|
| `app/log_service.py` | `AuditLog`, the only write path; SQLite triggers abort UPDATE/DELETE |
| `app/verifier.py` | `verify_chain`: recompute hashes, report `first_broken_link` |
| `app/auth.py`, `app/records.py`, `app/signatures.py` | Demo auth (scrypt), in-memory records (each put logged with content hash), sign/verify service |
| `app/main.py` | FastAPI app and endpoints (see README API table) |
| `crypto/` | `hashing.py`, `signing.py`; takes plain `str`/`bytes`/`dict`, never imports `app` or `schemas` |
| `schemas/models.py` | Pydantic v2 models |
| `dashboard/` | React/TS viewer (Vite); live mode against the API, seed mode for GitHub Pages |
| `tests/` | pytest, plus `seed_parity.json` shared with the dashboard build |

## Data flow
```
client -> POST /events | PUT /records | POST /sign -> AuditLog.append()
       -> entry_hash = sha256(before_hash, actor, action, record_type, record_id, ts, after_hash)
          chained to previous entry (genesis = 64 zeros) -> SQLite audit_events
GET /verify-chain, /audit-trail/{id} -> verifier recomputes every link
POST /sign -> authenticate -> capture record hash -> Ed25519 over canonical ESignature JSON -> log esign:<meaning>
```

## Key decisions
- **Single write path** (`AuditLog`) plus DB triggers, so even raw SQL cannot rewrite history; timestamps are server-set and clients cannot send hashes (422).
- **Isolated `/crypto`** with only stdlib `hashlib` and the `cryptography` library; no homegrown scheme.
- **Per-record trail returns whole-chain integrity**, because a break anywhere undermines every record's trail (`docs/architecture.md`).
- **TypeScript mirror of the hashing** in `dashboard/src/verify.ts`, proven equal to Python by `tests/seed_parity.json` and `dashboard/scripts/check-seed.mjs` at build time, so the Pages demo detects tampering rather than painting it.
- **`# ponytail:` markers** record deliberate simplifications and their upgrade paths in code.

## Constraints
Python >= 3.12 (CI runs 3.12 and 3.13); pinned dependencies in `pyproject.toml`; Node 22 (>= 22.18) for the dashboard build. Signing key from `AUDIT_SIGNING_KEY` (ephemeral with a warning when unset); ingest guarded by `AUDIT_INTERNAL_TOKEN` (open when unset, with a startup warning).

## Known limitations (from README)
Tail truncation is not detectable by the chain alone (fix: signed head checkpoint, planned, not built); a single server Ed25519 key signs for all users (planned, not built: per-signer keys); demo single-factor auth with no MFA or lockout and no 11.300 controls; records and signatures are in memory, only the audit log persists.

## Verification
CI (`.github/workflows/ci.yml`): `ruff check .`, `mypy` (strict) on `app schemas crypto`, pytest with 100% line and branch coverage gate; dashboard job runs `tsc --noEmit` and `npm run build`. A separate Pages workflow deploys the dashboard seed mode from `main`. The repo's `CLAUDE.md` cites 94 tests; a static count of `def test` finds 65, so the difference is presumably parametrization (not verified, pytest was not run).
