import {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} from "@firebase/rules-unit-testing";
import {
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  setDoc,
  updateDoc,
  where,
} from "firebase/firestore";

const RULES_MAIN = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    // Case 1 & 2: Tenant-scoped orders with a 50-doc list cap.
    match /orders/{orderId} {
      allow get: if request.auth != null
                 && resource.data.teamId == request.auth.token.teamId;
      allow list: if request.auth != null
                  && resource.data.teamId == request.auth.token.teamId
                  && request.query.limit <= 50;
    }

    // Case 3a: 10 cross-document get() calls in a single rule -> succeeds.
    match /chain10/{id} {
      allow get: if request.auth != null
        && exists(/databases/$(database)/documents/flags/f1)
        && exists(/databases/$(database)/documents/flags/f2)
        && exists(/databases/$(database)/documents/flags/f3)
        && exists(/databases/$(database)/documents/flags/f4)
        && exists(/databases/$(database)/documents/flags/f5)
        && exists(/databases/$(database)/documents/flags/f6)
        && exists(/databases/$(database)/documents/flags/f7)
        && exists(/databases/$(database)/documents/flags/f8)
        && exists(/databases/$(database)/documents/flags/f9)
        && exists(/databases/$(database)/documents/flags/f10);
    }

    // Case 3b: 11 cross-document exists()/get() calls -> hits hard 10-call per-request ceiling!
    match /chain11/{id} {
      allow get: if request.auth != null
        && exists(/databases/$(database)/documents/flags/f1)
        && exists(/databases/$(database)/documents/flags/f2)
        && exists(/databases/$(database)/documents/flags/f3)
        && exists(/databases/$(database)/documents/flags/f4)
        && exists(/databases/$(database)/documents/flags/f5)
        && exists(/databases/$(database)/documents/flags/f6)
        && exists(/databases/$(database)/documents/flags/f7)
        && exists(/databases/$(database)/documents/flags/f8)
        && exists(/databases/$(database)/documents/flags/f9)
        && exists(/databases/$(database)/documents/flags/f10)
        && exists(/databases/$(database)/documents/flags/f11);
    }

    // Case 5a: Naive profile update rule without affectedKeys().hasOnly(...)
    match /profiles_naive/{uid} {
      allow read, update: if request.auth != null && request.auth.uid == uid;
    }

    // Case 5b: Hardened profile update rule restricting mutable keys
    match /profiles_safe/{uid} {
      allow read: if request.auth != null && request.auth.uid == uid;
      allow update: if request.auth != null
        && request.auth.uid == uid
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['displayName', 'bio']);
    }
  }
}
`;

// Separate ruleset demonstrating Case 4: recursive wildcard OR-semantics leak
const RULES_WILDCARD_TRAP = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // Broad workspace wildcard added early in development:
    match /workspaces/{wsId}/{document=**} {
      allow read: if request.auth != null;
    }
    // Later attempt to lock down billing secrets inside a workspace:
    match /workspaces/{wsId}/admin_secrets/{secretId} {
      allow read: if false;
    }
  }
}
`;

async function main() {
  const env = await initializeTestEnvironment({
    projectId: "demo-bench",
    firestore: { host: "127.0.0.1", port: 8080, rules: RULES_MAIN },
  });

  // Seed data bypassing rules
  await env.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    // Only 3 docs for team-1, plus 3 docs for team-2 (6 total — well below 50!)
    for (let i = 1; i <= 3; i++) {
      await setDoc(doc(db, "orders", `t1-${i}`), { teamId: "team-1", total: i * 100 });
      await setDoc(doc(db, "orders", `t2-${i}`), { teamId: "team-2", total: i * 100 });
    }
    for (let i = 1; i <= 12; i++) {
      await setDoc(doc(db, "flags", `f${i}`), { on: true });
    }
    await setDoc(doc(db, "chain10", "doc1"), { ok: true });
    await setDoc(doc(db, "chain11", "doc1"), { ok: true });
    await setDoc(doc(db, "profiles_naive", "u1"), { displayName: "Alex", role: "member", plan: "free" });
    await setDoc(doc(db, "profiles_safe", "u1"), { displayName: "Alex", role: "member", plan: "free" });
  });

  const userCtx = env.authenticatedContext("u1", { teamId: "team-1" });
  const db = userCtx.firestore();

  const out = {};

  // Case 1: Rules are NOT filters — unfiltered collection read fails completely instead of returning user's 3 docs.
  const errUnfiltered = await assertFails(getDocs(query(collection(db, "orders"), limit(10))));
  out.case1_rules_not_filters = {
    unfiltered_with_limit10: errUnfiltered.code,
  };

  // Case 2: Filtered by teamId, database only has 3 matching docs, WITHOUT limit(50) -> STILL FAILS!
  const errNoLimit = await assertFails(
    getDocs(query(collection(db, "orders"), where("teamId", "==", "team-1")))
  );
  const okWithLimit = await assertSucceeds(
    getDocs(query(collection(db, "orders"), where("teamId", "==", "team-1"), limit(50)))
  );
  out.case2_missing_query_limit_clause = {
    matching_docs_in_db: 3,
    without_limit_clause: errNoLimit.code,
    with_limit_50: `ALLOW (${okWithLimit.size} docs)`,
  };

  // Case 3: Cross-document exists()/get() hard ceiling (10 allowed, 11th fails with PERMISSION_DENIED)
  await assertSucceeds(getDoc(doc(db, "chain10", "doc1")));
  const err11 = await assertFails(getDoc(doc(db, "chain11", "doc1")));
  out.case3_cross_doc_get_ceiling = {
    ten_exists_calls: "ALLOW (bills 1 + 10 document reads)",
    eleven_exists_calls: err11.code,
  };

  // Case 5: Partial update privilege escalation without affectedKeys().hasOnly(...)
  await assertSucceeds(updateDoc(doc(db, "profiles_naive", "u1"), { role: "admin", plan: "enterprise" }));
  const escalated = (await getDoc(doc(db, "profiles_naive", "u1"))).data();
  const errSafeRole = await assertFails(updateDoc(doc(db, "profiles_safe", "u1"), { role: "admin" }));
  await assertSucceeds(updateDoc(doc(db, "profiles_safe", "u1"), { displayName: "Alexey" }));
  out.case5_field_level_privilege_escalation = {
    naive_role_after_client_patch: escalated.role,
    safe_role_patch: errSafeRole.code,
    safe_displayName_patch: "ALLOW",
  };

  // Case 4: Recursive wildcard /{document=**} overrides `allow read: if false` on child collection
  const envWildcard = await initializeTestEnvironment({
    projectId: "demo-bench",
    firestore: { host: "127.0.0.1", port: 8080, rules: RULES_WILDCARD_TRAP },
  });
  await envWildcard.withSecurityRulesDisabled(async (ctx) => {
    await setDoc(doc(ctx.firestore(), "workspaces/ws1/admin_secrets/stripe_key"), {
      secret: "sk_live_example_redacted",
    });
  });
  const wsUserDb = envWildcard.authenticatedContext("u1").firestore();
  const leaked = await assertSucceeds(
    getDoc(doc(wsUserDb, "workspaces/ws1/admin_secrets/stripe_key"))
  );
  out.case4_recursive_wildcard_override = {
    child_rule: "allow read: if false;",
    parent_wildcard: "match /workspaces/{wsId}/{document=**} { allow read: if request.auth != null; }",
    actual_result: `ALLOW (leaked doc exists=${leaked.exists()})`,
  };

  console.log("=== PART 3: FIRESTORE SECURITY RULES EMULATOR RESULTS ===");
  console.log(JSON.stringify(out, null, 2));

  await envWildcard.cleanup();
  await env.cleanup();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
