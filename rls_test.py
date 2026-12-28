#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11,<3.14"
# dependencies = [
#   "psycopg[binary]==3.2.6",
#   "httpx==0.28.1",
#   "PyJWT==2.10.1",
# ]
# ///
"""
Supabase-style PostgreSQL Row Level Security (RLS) + PostgREST benchmark.

Part 1 — Authorization traps tested over HTTP via PostgREST:
  0. New table with no GRANT (permission denied), then the GRANT alone without RLS (all rows open).
  1. Table created via SQL migration without ENABLE ROW LEVEL SECURITY (anon leaks all rows).
  2. ENABLE ROW LEVEL SECURITY with zero policies (silent 200 OK empty array, no 403).
  3. UPDATE policy checking user_id without validating target team_id in WITH CHECK (cross-tenant move).
  4. SQL VIEW without security_invoker = true bypassing base-table RLS as view owner.

Part 2 — Eight RLS policy patterns timed on 250,000 orders across 2,500 teams & 25,000 users:
  P1.  No index on user_id, bare auth.uid() (Seq Scan, helper evaluated per row).
  P1b. No index, (SELECT auth.uid()) (Seq Scan, helper evaluated once as an InitPlan).
  P2.  Index + custom VOLATILE plpgsql helper called bare (index cannot be used).
  P2b. Index + stock STABLE sql auth.uid() called bare (index is used without any wrapper).
  P3.  Index + (SELECT auth.uid()).
  P4.  Multi-tenant subquery policy, no indexes, RLS on team_members, VOLATILE helper.
  P4b. Same subquery policy with stock helpers and both indexes (run after P5).
  P5.  SECURITY DEFINER STABLE uuid[] helper wrapped in (SELECT ...) + both indexes.

Each query runs 5 times inside an authenticated transaction; we verify identical row counts
and report the median of the last 4 runs plus EXPLAIN (ANALYZE, BUFFERS) shared buffer hits.
"""

from __future__ import annotations

import json
import re
import statistics
import time
import uuid

import httpx
import jwt
import psycopg

PG_DSN = "postgresql://postgres:benchpassword@127.0.0.1:55432/appdb"
PGRST_URL = "http://127.0.0.1:53000"
JWT_SECRET = "super-secret-jwt-token-with-at-least-32-characters-long"

TOTAL_TEAMS = 2_500
TOTAL_USERS = 25_000
TOTAL_ORDERS = 250_000


def deterministic_uuid(prefix: str, n: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{prefix}-{n}"))


USER_1 = deterministic_uuid("user", 1)
TEAM_1 = deterministic_uuid("team", 1)
TEAM_2 = deterministic_uuid("team", 2)
OTHER_TEAM = deterministic_uuid("team", 999)


def make_token(role: str, sub: str | None = None) -> str:
    payload: dict[str, object] = {"role": role, "iat": 1_766_000_000, "exp": 1_900_000_000}
    if sub:
        payload["sub"] = sub
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def wait_for_postgrest() -> None:
    for _ in range(40):
        try:
            r = httpx.get(f"{PGRST_URL}/", timeout=1.5)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("PostgREST did not become ready on port 53000")


def reload_postgrest_schema(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute("NOTIFY pgrst, 'reload schema';")
    conn.commit()
    time.sleep(0.5)


def seed_dataset(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT version();")
        pg_ver = cur.fetchone()[0].split(",")[0]
        print(f"Engine: {pg_ver} + PostgREST v12.2.8")

        cur.execute(
            """
            DROP VIEW IF EXISTS api.team_revenue_unsafe CASCADE;
            DROP VIEW IF EXISTS api.team_revenue_safe CASCADE;
            DROP TABLE IF EXISTS api.orders CASCADE;
            DROP TABLE IF EXISTS api.team_members CASCADE;

            CREATE TABLE api.team_members (
                team_id uuid NOT NULL,
                user_id uuid NOT NULL,
                role text NOT NULL DEFAULT 'member'
            );

            CREATE TABLE api.orders (
                id bigint PRIMARY KEY,
                team_id uuid NOT NULL,
                user_id uuid NOT NULL,
                amount_cents integer NOT NULL,
                status text NOT NULL,
                created_at timestamptz NOT NULL
            );

            GRANT SELECT, INSERT, UPDATE, DELETE ON api.orders TO anon, authenticated;
            GRANT SELECT ON api.team_members TO anon, authenticated;
            """
        )

        # Deterministic UUID generation inside SQL using md5() -> uuid so 250k rows load in ~0.7s.
        cur.execute(
            """
            CREATE OR REPLACE FUNCTION pg_temp.det_uuid(prefix text, n bigint)
            RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
                SELECT (
                    substr(h, 1, 8) || '-' ||
                    substr(h, 9, 4) || '-5' ||
                    substr(h, 14, 3) || '-a' ||
                    substr(h, 18, 3) || '-' ||
                    substr(h, 21, 12)
                )::uuid
                FROM md5(prefix || '-' || n::text) AS h
            $$;
            """
        )

        # Grab exact SQL-generated UUIDs for user 1, team 1, team 2, team 999 so JWT matches rows.
        cur.execute(
            "SELECT pg_temp.det_uuid('user', 1)::text, pg_temp.det_uuid('team', 1)::text, "
            "pg_temp.det_uuid('team', 2)::text, pg_temp.det_uuid('team', 999)::text;"
        )
        global USER_1, TEAM_1, TEAM_2, OTHER_TEAM
        USER_1, TEAM_1, TEAM_2, OTHER_TEAM = cur.fetchone()

        # 25,000 users; each user belongs to 2 teams = 50,000 membership rows.
        cur.execute(
            f"""
            INSERT INTO api.team_members (team_id, user_id, role)
            SELECT
                pg_temp.det_uuid('team', ((u - 1) % {TOTAL_TEAMS}) + 1),
                pg_temp.det_uuid('user', u),
                'member'
            FROM generate_series(1, {TOTAL_USERS}) AS u
            UNION ALL
            SELECT
                pg_temp.det_uuid('team', (u % {TOTAL_TEAMS}) + 1),
                pg_temp.det_uuid('user', u),
                'member'
            FROM generate_series(1, {TOTAL_USERS}) AS u;
            """
        )

        # 250,000 orders across 2,500 teams (100 orders/team, 10 orders/user).
        cur.execute(
            f"""
            INSERT INTO api.orders (id, team_id, user_id, amount_cents, status, created_at)
            SELECT
                g,
                pg_temp.det_uuid('team', ((g - 1) % {TOTAL_TEAMS}) + 1),
                pg_temp.det_uuid('user', ((g - 1) % {TOTAL_USERS}) + 1),
                1000 + ((g * 37) % 90000),
                CASE WHEN g % 5 = 0 THEN 'paid' ELSE 'open' END,
                timestamptz '2026-01-01 00:00:00+00' + (g || ' seconds')::interval
            FROM generate_series(1, {TOTAL_ORDERS}) AS g;

            ANALYZE api.team_members;
            ANALYZE api.orders;
            """
        )
    conn.commit()
    reload_postgrest_schema(conn)


def run_security_traps(conn: psycopg.Connection) -> dict[str, object]:
    anon_jwt = make_token("anon")
    user_jwt = make_token("authenticated", USER_1)
    anon_headers = {"Authorization": f"Bearer {anon_jwt}", "Prefer": "count=exact"}
    user_headers = {"Authorization": f"Bearer {user_jwt}", "Prefer": "count=exact"}

    results: dict[str, object] = {}

    # Trap 0 (the 2026 Supabase default): a new table with no explicit GRANT is not reachable at all.
    with conn.cursor() as cur:
        cur.execute(
            """
            DROP TABLE IF EXISTS api.invoices;
            CREATE TABLE api.invoices (id bigint PRIMARY KEY, team_id uuid NOT NULL, cents integer NOT NULL);
            INSERT INTO api.invoices SELECT g, gen_random_uuid(), 100 FROM generate_series(1, 1000) AS g;
            """
        )
    conn.commit()
    reload_postgrest_schema(conn)
    r0_anon = httpx.get(f"{PGRST_URL}/invoices?limit=5", headers=anon_headers)
    r0_user = httpx.get(f"{PGRST_URL}/invoices?limit=5", headers=user_headers)
    # The usual fix for that error is a GRANT. Without ENABLE ROW LEVEL SECURITY it opens every row.
    with conn.cursor() as cur:
        cur.execute("GRANT SELECT ON api.invoices TO anon, authenticated;")
    conn.commit()
    r0_after = httpx.get(f"{PGRST_URL}/invoices?limit=5", headers=anon_headers)
    results["trap0_no_grant_then_grant_without_rls"] = {
        "no_grant_anon_status": r0_anon.status_code,
        "no_grant_anon_code": r0_anon.json().get("code"),
        "no_grant_anon_message": r0_anon.json().get("message"),
        "no_grant_authenticated_status": r0_user.status_code,
        "after_grant_anon_status": r0_after.status_code,
        "after_grant_anon_range": r0_after.headers.get("content-range"),
    }

    # Trap 1: SQL migration created table in exposed schema without ENABLE ROW LEVEL SECURITY.
    r1 = httpx.get(f"{PGRST_URL}/orders?select=id,amount_cents&limit=5", headers=anon_headers)
    results["trap1_rls_off_anon"] = {
        "http_status": r1.status_code,
        "content_range": r1.headers.get("content-range"),
        "rows_in_page": len(r1.json()),
    }

    # Trap 2: ENABLE ROW LEVEL SECURITY turned on, zero policies added yet.
    with conn.cursor() as cur:
        cur.execute("ALTER TABLE api.orders ENABLE ROW LEVEL SECURITY;")
    conn.commit()
    r2 = httpx.get(f"{PGRST_URL}/orders?select=id&limit=5", headers=user_headers)
    results["trap2_rls_on_no_policy"] = {
        "http_status": r2.status_code,
        "content_range": r2.headers.get("content-range"),
        "rows_returned": len(r2.json()),
    }

    # Trap 3: UPDATE policy checks user_id in USING, no explicit WITH CHECK preventing team_id spoof.
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE POLICY orders_select_own ON api.orders
                FOR SELECT TO authenticated
                USING (user_id = (SELECT auth.uid()));
            CREATE POLICY orders_update_naive ON api.orders
                FOR UPDATE TO authenticated
                USING (user_id = (SELECT auth.uid()));
            """
        )
    conn.commit()

    r3_hijack = httpx.patch(
        f"{PGRST_URL}/orders?id=eq.1",
        headers={**user_headers, "Prefer": "return=minimal"},
        json={"team_id": OTHER_TEAM},
    )
    with conn.cursor() as cur:
        cur.execute("SELECT team_id::text FROM api.orders WHERE id = 1;")
        moved_to = cur.fetchone()[0]
        # Restore row and tighten WITH CHECK
        cur.execute("UPDATE api.orders SET team_id = %s WHERE id = 1;", (TEAM_1,))
        cur.execute("DROP POLICY orders_update_naive ON api.orders;")
        cur.execute(
            """
            CREATE POLICY orders_update_checked ON api.orders
                FOR UPDATE TO authenticated
                USING (user_id = (SELECT auth.uid()))
                WITH CHECK (
                    user_id = (SELECT auth.uid())
                    AND team_id IN (
                        SELECT tm.team_id FROM api.team_members tm
                        WHERE tm.user_id = (SELECT auth.uid())
                    )
                );
            """
        )
    conn.commit()
    r3_blocked = httpx.patch(
        f"{PGRST_URL}/orders?id=eq.1",
        headers={**user_headers, "Prefer": "return=minimal"},
        json={"team_id": OTHER_TEAM},
    )
    results["trap3_update_team_spoof"] = {
        "without_team_check_status": r3_hijack.status_code,
        "without_team_check_body": r3_hijack.text[:160],
        "spoof_succeeded": moved_to == OTHER_TEAM,
        "with_team_check_status": r3_blocked.status_code,
        "with_team_check_error": r3_blocked.json() if r3_blocked.content else None,
    }

    # Trap 4: Default SQL VIEW runs as view owner (postgres, BYPASSRLS) unless security_invoker = true.
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE VIEW api.team_revenue_unsafe AS
                SELECT team_id, count(*) AS orders_n, sum(amount_cents) AS cents
                FROM api.orders GROUP BY team_id;
            CREATE VIEW api.team_revenue_safe WITH (security_invoker = true) AS
                SELECT team_id, count(*) AS orders_n, sum(amount_cents) AS cents
                FROM api.orders GROUP BY team_id;
            GRANT SELECT ON api.team_revenue_unsafe TO anon, authenticated;
            GRANT SELECT ON api.team_revenue_safe TO anon, authenticated;
            """
        )
    conn.commit()
    reload_postgrest_schema(conn)

    r4_unsafe = httpx.get(f"{PGRST_URL}/team_revenue_unsafe?limit=5", headers=anon_headers)
    r4_safe = httpx.get(f"{PGRST_URL}/team_revenue_safe?limit=5", headers=anon_headers)
    results["trap4_view_bypass_rls"] = {
        "default_view_anon_status": r4_unsafe.status_code,
        "default_view_anon_range": r4_unsafe.headers.get("content-range"),
        "security_invoker_anon_status": r4_safe.status_code,
        "security_invoker_anon_range": r4_safe.headers.get("content-range"),
    }
    return results


BUFFERS_RE = re.compile(r"Buffers: shared hit=(\d+)(?: read=(\d+))?")
EXEC_RE = re.compile(r"Execution Time: ([0-9.]+) ms")


def measure_sql(conn: psycopg.Connection, query: str) -> dict[str, object]:
    claims = json.dumps({"role": "authenticated", "sub": USER_1})
    times_ms: list[float] = []
    buffers_hit = 0
    row_count = -1
    plan_top = ""
    orders_scan = ""

    with conn.cursor() as cur:
        for i in range(5):
            cur.execute("BEGIN;")
            cur.execute("SET LOCAL ROLE authenticated;")
            cur.execute("SELECT set_config('request.jwt.claims', %s, true);", (claims,))

            cur.execute(query)
            rows = cur.fetchall()
            if row_count == -1:
                row_count = len(rows)
            elif len(rows) != row_count:
                raise AssertionError(f"Row count mismatch: {len(rows)} != {row_count}")

            cur.execute(f"EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) {query}")
            explain_lines = [r[0] for r in cur.fetchall()]
            cur.execute("COMMIT;")

            full = "\n".join(explain_lines)
            m_exec = EXEC_RE.search(full)
            m_buf = BUFFERS_RE.findall(full)
            if not m_exec:
                raise RuntimeError(f"Could not parse EXPLAIN output:\n{full}")
            times_ms.append(float(m_exec.group(1)))
            if i == 4:
                plan_top = explain_lines[0].split(" (actual")[0].strip()
                m_scan = re.search(r"((?:Seq|Index Only|Index|Bitmap Heap) Scan)[^\n]* on orders", full)
                orders_scan = m_scan.group(1) if m_scan else ""
                # Last Buffers line or sum top-level shared hits
                buffers_hit = max((int(h) for h, _ in m_buf), default=0)

    return {
        "rows": row_count,
        "median_ms": round(statistics.median(times_ms[1:]), 3),
        "all_runs_ms": [round(x, 3) for x in times_ms],
        "shared_buffers_hit": buffers_hit,
        "plan": plan_top,
        "orders_scan": orders_scan,
    }


def run_rls_performance(conn: psycopg.Connection) -> dict[str, object]:
    perf: dict[str, object] = {}
    user_query = "SELECT id, amount_cents, created_at FROM api.orders ORDER BY created_at DESC;"

    def reset_policies(cur: psycopg.Cursor) -> None:
        cur.execute(
            """
            DROP POLICY IF EXISTS orders_select_own ON api.orders;
            DROP POLICY IF EXISTS orders_update_checked ON api.orders;
            DROP POLICY IF EXISTS p_bench ON api.orders;
            DROP POLICY IF EXISTS tm_bench ON api.team_members;
            DROP INDEX IF EXISTS api.idx_orders_user_created;
            DROP INDEX IF EXISTS api.idx_orders_team_created;
            DROP INDEX IF EXISTS api.idx_tm_user_team;
            """
        )

    # P1: Unindexed user_id + auth.uid()
    with conn.cursor() as cur:
        reset_policies(cur)
        cur.execute(
            "CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated USING (user_id = auth.uid());"
        )
    conn.commit()
    perf["P1_unindexed_auth_uid"] = measure_sql(conn, user_query)

    # P1b: still no index, but the helper is wrapped in (SELECT ...). Isolates the InitPlan effect on a Seq Scan.
    with conn.cursor() as cur:
        cur.execute("DROP POLICY p_bench ON api.orders;")
        cur.execute(
            "CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));"
        )
    conn.commit()
    perf["P1b_unindexed_initplan_uid"] = measure_sql(conn, user_query)

    # P2: Indexed user_id + custom plpgsql VOLATILE helper without (SELECT ...) -> index ignored / per-row call!
    with conn.cursor() as cur:
        reset_policies(cur)
        cur.execute("CREATE INDEX idx_orders_user_created ON api.orders (user_id, created_at DESC);")
        cur.execute("ANALYZE api.orders;")
        cur.execute(
            "CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated USING (user_id = auth.uid_plpgsql());"
        )
    conn.commit()
    perf["P2_indexed_plpgsql_no_initplan"] = measure_sql(conn, user_query)

    # P2b: same index, stock STABLE sql auth.uid() called bare (no wrapper). Isolates the index effect:
    # a STABLE function is a valid index condition, so the wrapper is not what makes this case fast.
    with conn.cursor() as cur:
        cur.execute("DROP POLICY p_bench ON api.orders;")
        cur.execute(
            "CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated USING (user_id = auth.uid());"
        )
    conn.commit()
    perf["P2b_indexed_bare_stable_uid"] = measure_sql(conn, user_query)

    # P3: Indexed user_id + (SELECT auth.uid()) InitPlan
    with conn.cursor() as cur:
        cur.execute("DROP POLICY p_bench ON api.orders;")
        cur.execute(
            "CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));"
        )
    conn.commit()
    perf["P3_indexed_initplan_uid"] = measure_sql(conn, user_query)

    # Multi-tenant benchmark: user belongs to 2 teams -> 200 orders across 250,000 rows.
    # P4: Unindexed team_members + RLS on team_members + non-initplan subquery
    with conn.cursor() as cur:
        reset_policies(cur)
        cur.execute("ALTER TABLE api.team_members ENABLE ROW LEVEL SECURITY;")
        cur.execute(
            "CREATE POLICY tm_bench ON api.team_members FOR SELECT TO authenticated USING (user_id = auth.uid_plpgsql());"
        )
        cur.execute(
            """
            CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated
            USING (team_id IN (SELECT team_id FROM api.team_members WHERE user_id = auth.uid_plpgsql()));
            """
        )
    conn.commit()
    perf["P4_multitenant_naive_subquery"] = measure_sql(conn, user_query)

    # P5: SECURITY DEFINER STABLE array helper wrapped in (SELECT ...) + composite indexes
    with conn.cursor() as cur:
        cur.execute("DROP POLICY p_bench ON api.orders;")
        cur.execute("CREATE INDEX idx_tm_user_team ON api.team_members (user_id, team_id);")
        cur.execute("CREATE INDEX idx_orders_team_created ON api.orders (team_id, created_at DESC);")
        cur.execute("ANALYZE api.team_members; ANALYZE api.orders;")
        cur.execute(
            """
            CREATE OR REPLACE FUNCTION auth.user_team_ids()
            RETURNS uuid[]
            LANGUAGE sql
            STABLE
            SECURITY DEFINER
            SET search_path = api, pg_temp
            AS $$
                SELECT coalesce(array_agg(team_id), '{}')
                FROM api.team_members
                WHERE user_id = (SELECT auth.uid())
            $$;
            GRANT EXECUTE ON FUNCTION auth.user_team_ids() TO authenticated;

            CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated
            USING (team_id = ANY((SELECT auth.user_team_ids())::uuid[]));
            """
        )
    conn.commit()
    perf["P5_multitenant_security_definer_array_indexed"] = measure_sql(conn, user_query)

    # P4b: same indexes as P5, but the plain subquery policy with stock helpers and RLS still on
    # team_members. Isolates what the SECURITY DEFINER array helper adds once indexes exist.
    with conn.cursor() as cur:
        cur.execute("DROP POLICY p_bench ON api.orders;")
        cur.execute("DROP POLICY tm_bench ON api.team_members;")
        cur.execute(
            "CREATE POLICY tm_bench ON api.team_members FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));"
        )
        cur.execute(
            """
            CREATE POLICY p_bench ON api.orders FOR SELECT TO authenticated
            USING (team_id IN (SELECT team_id FROM api.team_members WHERE user_id = (SELECT auth.uid())));
            """
        )
    conn.commit()
    perf["P4b_multitenant_subquery_indexed_stock_helpers"] = measure_sql(conn, user_query)

    return perf


def main() -> None:
    wait_for_postgrest()
    with psycopg.connect(PG_DSN) as conn:
        seed_dataset(conn)
        traps = run_security_traps(conn)
        perf = run_rls_performance(conn)

    # Sanity assertions: own-user policies return 10 rows; 2-team policies return 200 rows.
    assert perf["P1_unindexed_auth_uid"]["rows"] == perf["P2_indexed_plpgsql_no_initplan"]["rows"] == perf["P3_indexed_initplan_uid"]["rows"] == 10
    assert perf["P1b_unindexed_initplan_uid"]["rows"] == perf["P2b_indexed_bare_stable_uid"]["rows"] == 10
    assert perf["P4b_multitenant_subquery_indexed_stock_helpers"]["rows"] == 200
    assert perf["P4_multitenant_naive_subquery"]["rows"] == perf["P5_multitenant_security_definer_array_indexed"]["rows"] == 200

    print("\n=== PART 1: SUPABASE / POSTGRES + POSTGREST AUTHORIZATION TRAPS ===")
    print(json.dumps(traps, indent=2))
    print("\n=== PART 2: RLS POLICY LATENCY & BUFFERS ON 250,000 ROWS ===")
    print(json.dumps(perf, indent=2))


if __name__ == "__main__":
    main()
