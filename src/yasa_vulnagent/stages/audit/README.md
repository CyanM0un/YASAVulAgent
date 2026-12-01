# Audit stage

Static vulnerability auditing runs in two phases backed by the shared run-scoped `workspace.sqlite`:

## Phase A: SQLite-Driven Bounded Batch Specialists (`node.py`)
`_plan_audit_batches` deterministically partitions pending work into small bounded batches executed concurrently (bounded by `max_concurrency`):
1. **Entry batches**: confirmed entries from `discover` (skipping entries already covered on resume), split to at most 10 entries per batch (oversized files are chunked by line order; small sibling files are packed by module) with pre-rendered sibling `entity_authz_matrix`.
2. **Discover-gap batches**: unread `discover` `status="gap"` targets scheduled as explicit Phase A work items (up to 4 gaps per batch).
3. **Shared-sinks & history batch**: dedicated sink-to-source pass using YASA (`search_symbol`, `get_reference_by_function`, `get_call_graph`) across shared helpers, outbound validators, first-party `overrides/`, and `security_history`.

Each specialist batch uses YASA + targeted `read_file` slices, persists findings via `record_finding` and closures via `record_coverage`, and injects live SQLite progress on compaction via `WorkspaceStore.summarize_progress`.

## Phase B: Context-Isolated Verifiers (`node.py`, `tools.py`)
Independent `AuditVerifier` sessions with zero shared conversation history verify every `candidate` finding against source code and issue `confirmed`, `needs_validation`, or `rejected` verdicts via `submit_static_verdict`.

Artifacts are written under `stages/audit/` (`stage.json`, `audit.json`, `report.md`, `usage.json`, `sessions/`).
