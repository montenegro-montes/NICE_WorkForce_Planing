# Validation record

Validated locally on 2026-09-06 with Python 3.12.0, Streamlit 1.63.0, and PostgreSQL 16.4.

## Final test run

```text
TEST_DATABASE_URL='host=127.0.0.1 port=55432 user=postgres dbname=ciso_annotation_test' \
  web-annotation/.venv/bin/python -m pytest web-annotation/tests -q
28 passed in 5.74s
```

This run included all eight optional PostgreSQL tests; none were skipped. A temporary local
PostgreSQL installation was used without creating or accessing an external project.

Verified:

- 500 unique pair identifiers derived from technique–Task pairs, despite only 50 source case IDs.
- All 962 NICE Tasks loaded and ordered; original audit CSV SHA-256 hashes unchanged.
- Approximate 70/15/15 draws, reproducible tie-breaks, priority order, and exhausted-group behavior.
- Abstention exclusion, three-to-five-vote escalation, unresolved cases, and reference-checked nominal alpha.
- Required consent/judgment, blinded rendering, conditional searchable alternatives, finishing and resuming.
- Persistent duplicate prevention, SQL foreign keys/checks, server-generated timestamps, repeatable migration/import.
- Anonymous direct table/admin access denied, signed-request tampering and expiry rejected.
- Concurrent submissions respect pair targets; duplicate races preserve one original response.
- Production adapter/UI retry after simulated HTTP response loss following an actual PostgreSQL commit.
- Password-gated dashboard, logout, no administrative reads before authentication.
- Public release allowlists and secret-pattern scanning of deliverable source files.

## Local server smoke test

The actual Streamlit server started on `127.0.0.1:8501` in explicitly labeled local demo mode.
Both `/` and `/_stcore/health` returned HTTP 200; the health endpoint returned `ok`.
Interactive behavior was exercised using Streamlit AppTest, including the production adapter
connected through a test HTTP bridge to real local PostgreSQL. No graphical-browser screenshot
or real Supabase HTTP gateway was used for these checks.

## Remaining hosted checks

A real Supabase project/keys and optional OIDC client are required to verify hosted API gateway
behavior, provider callbacks, and the Community Cloud deployment. These were not configured or
accessed. No real participant data was collected, no external resource was created, and nothing
was published to Hugging Face. The dataset license remains deliberately unselected.
