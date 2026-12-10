# Changelog — part11-audit-trail

Dates from git history (all commits are on 2026-09-20; the phase labels are the repo's own commit subjects). Newest first. No tagged releases exist; `pyproject.toml` version is 0.1.0.

## 2026-09-20 (evening)
- Docs: README badges for Python, coverage, Part 11 and ALCOA+.

## 2026-09-20 (Phases 6-7)
- Tests/CI: tamper-test hardening and a CI coverage gate (`--cov-fail-under=100`, line and branch).
- Docs: README with ALCOA+ to design-decision map, hash-chain diagram and 21 CFR Part 11 clause map; related projects; interview Q&A; refreshed `CLAUDE.md` summary.

## 2026-09-20 (Phases 4-5)
- Added: HTTP API (`/events`, `/audit-trail/{id}`, `/sign`, `/verify-chain`, `/verify-signature`) and a React/TypeScript audit viewer with a tamper simulation.
- Added: e-signature capture with demo authentication and an explicit signature `meaning`; Ed25519 signing; post-signature tamper detection; signing logged as an audit event.

## 2026-09-20 (Phases 1-3)
- Added: append-only SQLite audit log (UPDATE/DELETE triggers), sha256 hash chain, integrity verifier and tamper tests.
- Added: Pydantic v2 schemas (`AuditEvent`, `ESignature`, `IntegrityCheckResult`).
- Added: project scaffold: FastAPI health endpoint, isolated `/crypto`, CI and Pages workflows, Documenter `CLAUDE.md`.
