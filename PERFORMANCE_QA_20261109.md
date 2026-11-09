# RAYYAN LAB LIMS — Performance QA (2026-11-09)

Scope: invoice entry, result entry, print preview, printing, general navigation. **No live changes authorized.** Preserve approved reports, QR permanence, permissions, interpretations and accounting.

## Confirmed code observations (main snapshot 7741beef7ae974ec9caf6b983b96a9edf703f639)
- Root index.html is 1,738,197 bytes; connector cannot return its full content in one response. Large source size alone does not prove slow runtime.
- server.js uses PostgreSQL pool max 5 by default; actual deployment settings and contention unknown.
- requireAuth performs a users/collection_centers SELECT on each authenticated request. Do not remove this security check.
- GET /api/invoices applies ILIKE with leading wildcard on invoice_no, mr_number, patient_name and phone, with LIMIT 100.
- GET /api/results-center/snapshot constructs nested JSON per invoice and computes per-test status from test_results; possible heavy workload, unmeasured.
- GET /api/results performs access verification then a separate results query; preserve center isolation.

## Measurement plan (before any optimization)
1. Capture browser Performance and Network traces for invoice search/save, result load/save, preview, print; compare main and second computer.
2. Record API latency (p50/p95), SQL execution time and rows returned; inspect Render/Neon resource metrics and cold starts.
3. Check EXPLAIN (ANALYZE, BUFFERS) only on safe read-only representative queries in a non-production environment; review existing indexes before proposing any migration.
4. Profile synchronous frontend DOM/render/layout and repeated listeners. Keep report layout/pagination identical.
5. Apply isolated fixes on QA branch and run invoice/results/print/QR/permission regression tests before any PR/deploy.

## Status
Investigation only. No performance fix implemented, no timings measured, no database changes, no deployment.
