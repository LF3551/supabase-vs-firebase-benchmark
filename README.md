# supabase-vs-firebase-benchmark

Scripts for the article [Supabase vs Firebase: What a Polling Bug Costs and Where Each One Leaks](https://www.alekseialeinikov.com/en/blog/topics/data/supabase-vs-firebase-pricing-rls-sql-connect-tested)
([German version](https://www.alekseialeinikov.com/de/blog/topics/data/supabase-vs-firebase-kosten-dsgvo-rls-test)).

Reproducible tests comparing Supabase's PostgreSQL + PostgREST Row Level Security (RLS) stack,
Google Cloud Firestore's Security Rules engine, and monthly / incident billing across Supabase,
Cloud Firestore, and Firebase SQL Connect (formerly Firebase Data Connect).

## What is tested

| Script | What it verifies |
| --- | --- |
| `rls_test.py` | **Part 1:** PostgREST + PostgreSQL RLS authorization traps (a new table with no `GRANT`, then the `GRANT` alone without RLS; missing `ENABLE ROW LEVEL SECURITY`, RLS enabled with zero policies, `UPDATE` tenant-ID spoof without `WITH CHECK`, SQL `VIEW` bypassing RLS without `security_invoker = true`). **Part 2:** eight RLS policy patterns timed on 250,000 rows across 2,500 teams and 25,000 users (5 runs each, median of last 4, `EXPLAIN (ANALYZE, BUFFERS)`). Three of them (`P1b`, `P2b`, `P4b`) change one thing at a time, so the effect of the index, of the `(SELECT auth.uid())` wrapper and of the `SECURITY DEFINER` helper can be read separately. |
| `firestore/rules_test.mjs` | Five Cloud Firestore Security Rules cases in the official Firestore Emulator: rules-are-not-filters (`PERMISSION_DENIED` on unfiltered list), missing client `limit()` clause failing with 3 matching docs in the DB, the hard 10-call `exists()`/`get()` ceiling per single-document request, recursive wildcard `/{document=**}` overriding `allow read: if false`, and partial-field `role: "admin"` escalation without `affectedKeys().hasOnly(...)`. |
| `billing_model.py` | Deterministic monthly and 24-hour runaway-loop cost calculator across 4 workloads using official published pricing for Supabase (Free / Pro with Spend Cap ON and OFF), Cloud Firestore (`us-central1`, `europe-west3` and multi-region), and Firebase SQL Connect + Cloud SQL for PostgreSQL. Firebase Authentication is priced both ways: plain (no per-user charge) and after the Identity Platform upgrade. |

## Versions

PostgreSQL 17.12 (`postgres:17-alpine`), PostgREST 12.2.8 (`postgrest/postgrest:v12.2.8`),
`firebase-tools` 16.0.1 on Eclipse Temurin JRE 25 (`eclipse-temurin:25-jre`),
`@firebase/rules-unit-testing` 5.0.0, `firebase` JS SDK 12.x (`@firebase/firestore` 12.19.0),
Python 3.13 with `psycopg[binary]` 3.2.6, `httpx` 0.28.1, `PyJWT` 2.10.1.

## Run

Requires Docker, Python 3, and [uv](https://docs.astral.sh/uv/).

```bash
docker compose up -d postgres postgrest
uv run --python 3.13 rls_test.py
docker compose run --rm firestore-emulator
python3 billing_model.py
docker compose down -v
```

## Limits

Single-container local runs verify authorization semantics, query plans, buffer reads, and relative
RLS policy overhead on 250,000 rows; absolute wall-clock milliseconds are not cloud-hosted capacity
benchmarks. Billing calculations model published list prices and exclude custom enterprise discounts.
