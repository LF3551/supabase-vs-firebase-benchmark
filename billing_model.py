#!/usr/bin/env python3
"""
Deterministic monthly bill comparison across 4 realistic workloads using official
published pricing (verified December 2026):

1. Supabase (Free $0 / Pro $25 base, includes $10 compute credit = Micro instance):
   - Included on Pro: 100,000 MAU (+$0.00325/MAU), 8 GB DB disk (+$0.125/GB),
     100 GB file storage (+$0.0213/GB), 250 GB uncached egress (+$0.09/GB).
   - SQL reads/writes are NOT metered per row; heavier workloads upgrade compute
     (Small $15 -> net +$5 after $10 credit; Medium $60 -> net +$50; Large $110 -> net +$100).
   - Spend Cap is ON by default on Pro. It keeps the bill at $25 + compute, and once a quota
     (disk, egress, MAU) is exceeded Supabase applies restrictions after a grace period
     (API requests answered with HTTP 402, read-only database). Compute is never capped.
   - Egress in the model is uncached egress; cached egress has its own 250 GB quota ($0.03/GB).

2. Firebase Cloud Firestore (Blaze pay-as-you-go, includes Spark daily/monthly free quotas):
   - Free quotas: 50,000 reads/day (1.5M/30d), 20,000 writes/day (600k/30d),
     20,000 deletes/day, 1 GiB storage, 10 GiB/mo egress, 50,000 Auth MAU.
   - Single-region us-central1: $0.03 / 100k reads, $0.09 / 100k writes, $0.15 / GiB-mo storage.
   - Single-region europe-west3 (Frankfurt): $0.039 / 100k reads, $0.117 / 100k writes, $0.117 / GiB-mo.
   - Multi-region (e.g. nam5 / eur3): $0.06 / 100k reads, $0.18 / 100k writes, $0.18 / GiB-mo storage.
   - Network egress (Google Cloud standard internet egress after 10 GiB free): ~$0.12 / GiB.
   - Plain Firebase Authentication (email, social, anonymous sign-in) has NO per-MAU charge.
     Only projects upgraded to Identity Platform (needed for MFA, SAML/OIDC, blocking functions,
     multi-tenancy) pay per MAU above 50k: $0.0055 / MAU (50k–100k), $0.0046 / MAU (100k–1M).
     The model prints both variants.

3. Firebase SQL Connect (formerly Firebase Data Connect, Blaze + Cloud SQL for PostgreSQL):
   - Operations: 250,000 GraphQL queries/mutations free per month, then $0.90 / 1,000,000 operations
     (counted per request, NOT per row returned!).
   - Underlying Cloud SQL for PostgreSQL: starts at ~$9.37/mo (db-f1-micro, after 3-mo trial) for light
     loads, ~$48/mo (2 vCPU / 8 GB enterprise/shared-comparable) for production SaaS, +$0.17/GB SSD.
   - Same Firebase Auth MAU and egress tiers above.
"""

from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class Workload:
    name: str
    mau: int
    db_gb: float
    egress_gb: float
    requests_per_month: int        # API / GraphQL / list queries per month
    rows_per_read_request: int     # rows/documents returned per read request
    writes_per_month: int          # document/row writes per month
    supabase_compute_total: float  # $10 Micro, $15 Small, $60 Medium, $110 Large
    cloud_sql_instance: float      # equivalent Cloud SQL Postgres monthly compute


def firebase_auth_cost(mau: int, identity_platform: bool = False) -> float:
    # Plain Firebase Authentication does not bill per MAU; Identity Platform does above 50k.
    if not identity_platform or mau <= 50_000:
        return 0.0
    tier1 = min(mau - 50_000, 50_000) * 0.0055
    tier2 = max(0, mau - 100_000) * 0.0046
    return tier1 + tier2


def supabase_cost(w: Workload, spend_cap_on: bool = False) -> dict[str, object]:
    # Check if eligible for Free tier
    if (
        w.mau <= 50_000
        and w.db_gb <= 0.5
        and w.egress_gb <= 5.0
        and w.supabase_compute_total <= 10.0
    ):
        return {"plan": "Free", "total_usd": 0.0}

    base = 25.0
    compute_net = max(0.0, w.supabase_compute_total - 10.0)
    if spend_cap_on:
        # With Spend Cap ON, overages beyond Pro quotas are throttled/blocked rather than billed.
        overages_possible = (w.mau > 100_000) or (w.db_gb > 8.0) or (w.egress_gb > 250.0)
        return {
            "plan": "Pro (Spend Cap ON)",
            "total_usd": round(base + compute_net, 2),
            "restricted_after_grace_period": overages_possible,
        }

    mau_over = max(0, w.mau - 100_000) * 0.00325
    db_over = max(0.0, w.db_gb - 8.0) * 0.125
    egress_over = max(0.0, w.egress_gb - 250.0) * 0.09
    return {
        "plan": "Pro (Spend Cap OFF)",
        "total_usd": round(base + compute_net + mau_over + db_over + egress_over, 2),
        "breakdown": {
            "base_plus_compute": round(base + compute_net, 2),
            "mau_overage": round(mau_over, 2),
            "db_disk_overage": round(db_over, 2),
            "egress_overage": round(egress_over, 2),
        },
    }


FIRESTORE_RATES = {
    # location: (reads / 100k, writes / 100k, storage / GiB-month)
    "us-central1": (0.03, 0.09, 0.15),
    "europe-west3": (0.039, 0.117, 0.117),
    "multi-region (eur3/nam5)": (0.06, 0.18, 0.18),
}


def firestore_cost(
    w: Workload, location: str = "us-central1", identity_platform: bool = False
) -> dict[str, object]:
    doc_reads = w.requests_per_month * w.rows_per_read_request
    billable_reads = max(0, doc_reads - 50_000 * 30)
    billable_writes = max(0, w.writes_per_month - 20_000 * 30)
    billable_gb = max(0.0, w.db_gb - 1.0)
    billable_egress = max(0.0, w.egress_gb - 10.0)

    read_rate, write_rate, storage_rate = FIRESTORE_RATES[location]

    reads_usd = (billable_reads / 100_000.0) * read_rate
    writes_usd = (billable_writes / 100_000.0) * write_rate
    storage_usd = billable_gb * storage_rate
    egress_usd = billable_egress * 0.12
    auth_usd = firebase_auth_cost(w.mau, identity_platform)

    total = reads_usd + writes_usd + storage_usd + egress_usd + auth_usd
    return {
        "location": location,
        "doc_reads_total": doc_reads,
        "total_usd": round(total, 2),
        "breakdown": {
            "reads": round(reads_usd, 2),
            "writes": round(writes_usd, 2),
            "storage": round(storage_usd, 2),
            "egress": round(egress_usd, 2),
            "auth": round(auth_usd, 2),
        },
    }


def sql_connect_cost(w: Workload, identity_platform: bool = False) -> dict[str, object]:
    total_ops = w.requests_per_month + w.writes_per_month
    billable_ops = max(0, total_ops - 250_000)
    ops_usd = (billable_ops / 1_000_000.0) * 0.90
    sql_disk_usd = w.db_gb * 0.17
    egress_usd = max(0.0, w.egress_gb - 10.0) * 0.12
    auth_usd = firebase_auth_cost(w.mau, identity_platform)
    total = w.cloud_sql_instance + sql_disk_usd + ops_usd + egress_usd + auth_usd
    return {
        "total_ops": total_ops,
        "total_usd": round(total, 2),
        "breakdown": {
            "cloud_sql_compute_and_disk": round(w.cloud_sql_instance + sql_disk_usd, 2),
            "sql_connect_ops": round(ops_usd, 2),
            "egress": round(egress_usd, 2),
            "auth": round(auth_usd, 2),
        },
    }


WORKLOADS = [
    Workload(
        name="1_mvp_prototype",
        mau=5_000,
        db_gb=0.4,
        egress_gb=4.0,
        requests_per_month=60_000,
        rows_per_read_request=20,   # 1.2M doc reads/mo (< 1.5M free quota)
        writes_per_month=150_000,   # < 600k free quota
        supabase_compute_total=10.0,
        cloud_sql_instance=9.37,    # $0 during 3-mo trial, $9.37 after
    ),
    Workload(
        name="2_read_heavy_b2b_saas_dashboard",
        mau=30_000,
        db_gb=16.0,
        egress_gb=180.0,
        requests_per_month=15_000_000,
        rows_per_read_request=25,   # 375M doc reads/mo!
        writes_per_month=15_000_000,
        supabase_compute_total=60.0,  # Medium dedicated compute ($60 - $10 credit = +$50)
        cloud_sql_instance=48.0,
    ),
    Workload(
        name="3_high_mau_consumer_mobile",
        mau=250_000,
        db_gb=10.0,
        egress_gb=120.0,
        requests_per_month=8_000_000,
        rows_per_read_request=5,    # 40M doc reads/mo
        writes_per_month=10_000_000,
        supabase_compute_total=60.0,
        cloud_sql_instance=48.0,
    ),
    Workload(
        name="4_runaway_24h_useEffect_loop",
        # 400 open browser tabs polling a 150-item feed once per second for 24 hours:
        # 400 * 86,400 = 34,560,000 requests * 150 docs = 5,184,000,000 document reads in 24h!
        # Egress assumption: about 10 KB per compressed 150-row response -> 34.56M * 10 KB = ~346 GB.
        # Uncompressed JSON at ~0.5 KB/row would be ~2,470 GB; see the article for that variant.
        mau=12_000,
        db_gb=4.0,
        egress_gb=350.0,
        requests_per_month=34_560_000,
        rows_per_read_request=150,
        writes_per_month=500_000,
        supabase_compute_total=15.0,  # Small instance ($15 - $10 = +$5)
        cloud_sql_instance=48.0,
    ),
]


def main() -> None:
    report = {}
    for w in WORKLOADS:
        report[w.name] = {
            "supabase_default_cap_on": supabase_cost(w, spend_cap_on=True),
            "supabase_cap_off": supabase_cost(w, spend_cap_on=False),
            "firebase_sql_connect": sql_connect_cost(w),
            "firestore_us_central1": firestore_cost(w, "us-central1"),
            "firestore_europe_west3": firestore_cost(w, "europe-west3"),
            "firestore_multi_region": firestore_cost(w, "multi-region (eur3/nam5)"),
        }
        if w.mau > 50_000:
            # Same workload after upgrading Firebase Authentication to Identity Platform.
            report[w.name]["with_identity_platform"] = {
                "auth_usd": round(firebase_auth_cost(w.mau, True), 2),
                "firebase_sql_connect": sql_connect_cost(w, True)["total_usd"],
                "firestore_us_central1": firestore_cost(w, "us-central1", True)["total_usd"],
                "firestore_europe_west3": firestore_cost(w, "europe-west3", True)["total_usd"],
                "firestore_multi_region": firestore_cost(w, "multi-region (eur3/nam5)", True)["total_usd"],
            }
    print("=== PART 4: MONTHLY & INCIDENT BILLING MODEL (USD) ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
