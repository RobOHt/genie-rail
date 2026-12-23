# GenieRail — Stacksync Genies, MCP Gateway & Two-Way Sync Verification Workbench

**Live Demo:** https://roboht.github.io/genie-rail/

GenieRail is a full-stack verification workbench, deterministic policy/sync engine (Python 3 + TypeScript bit-exact SHA-256 parity), Flask + Pydantic v2 REST control plane, PostgreSQL 16 ledger schema, read-only stdio MCP server, and upstream patch set built from a hands-on audit of Stacksync's live public APIs, OpenAPI 3.1 specs, MCP Gateway Policies, and open-source Python/Node repositories (`stacksync-workflows-cdk@65b6621`, `workflows-cdk@180cf7c`, and `stacksyncdata/skills@a8ee793`).

![GenieRail Live UAT — Genie Guardrails & Approvals](docs/uat/01-genie-guardrails.png)

## Field Rules: the gateway's guardrail, for Genies

**Open it directly:** https://roboht.github.io/genie-rail/?view=fields

![Field rules on the Escalation triage example](docs/uat/06-field-rules.png)

Stacksync's MCP Gateway can turn a guardrail into an enforced [Only these can change](https://docs.stacksync.com/mcp/gateway-policies) rule. A Genie skill has on, off and approval, so two of the published Genie examples keep their field limit in the instructions, and the [Escalation triage](https://docs.stacksync.com/ai-agents/examples/escalation-triage) page says plainly that Update Records "can change any ticket field the Zendesk connection's user can".

This view loads those two examples as documented and puts the same writes through approval off, Require approval, and the gateway's rule. The rule lets the documented runs through on their own and blocks the writes the instructions forbid, before Zendesk or Salesforce is called.

- The check is [`python/field_rule.py`](python/field_rule.py), with the same logic in [`src/engine/fieldRule.ts`](src/engine/fieldRule.ts) for the page. Both are tested on [`evals/field_rules.json`](evals/field_rules.json), where the expected results are written by hand.
- The rows marked "My test" are mine, and the rest come from the docs pages, read on December 23, 2026.
- It runs on sample data and never calls Stacksync, Zendesk, Salesforce or a model. It compares field names only, so it leaves out the related records and plain language rules that the gateway also handles.

## What Came Out of Real Hands-On Use

While auditing Stacksync's live documentation, public OpenAPI 3.1 specs (`openapi.json` 128 ops + `openapi-genies.json` 3 ops), public Docs MCP server (`docs.stacksync.com/api/mcp`), Docs Ask API (`docs.stacksync.com/api/ask`), and all four public `stacksyncdata/*` GitHub repositories, I reproduced and verified the following concrete bugs and architectural edge cases:

1. **`stacksyncdata/stacksync-workflows-cdk@65b6621` (`patches/01-stacksync-workflows-cdk-privacy-health-isolation.patch`, 48/48 upstream `pytest` passing):**
   - `lib/stacksync_cdk/app.py:107` logs the full `config.py` exception message (`str(error)`) even though `/health` intentionally strips it to `type(error).__name__` so secrets cannot leak.
   - `lib/stacksync_cdk/app.py:235` logs full unhandled handler tracebacks and echoes raw `str(error)` into the HTTP 500 JSON envelope.
   - `lib/stacksync_cdk/app.py:393` returns `HTTP 200 {"data":{"status":"healthy"}}` on `/health` when 0 modules are discovered under `modules/` (unlike `workflows-cdk@e122449`, which returns `503`).
   - `lib/stacksync_cdk/app.py:244` permanently inserts each `module.version_dir` onto global `sys.path`, so `modules/orders/v2/execute.py` silently imports `modules/orders/v1/helper.py` from `sys.modules` when both versions share a sibling helper filename.
2. **`stacksyncdata/workflows-cdk@180cf7c` (`patches/02-workflows-cdk-sentry-url-scrub-py312.patch`):**
   - `src/workflows_cdk/core/sentry.py` strips URLs with `.split("?")[0]`, leaving HTTP Basic Auth userinfo (`https://user:secret@host/path`) and OAuth callback fragments (`#access_token=...`) intact in `extra.api_url`, `tags.request_url`, `request.url`, and breadcrumbs, while missing `/modules/` route path extraction and residual `request.headers`/`cookies`/`data`/`user` fields.
   - `src/workflows_cdk/core/cdk_version.py` imports `pkg_resources`, which crashes with `ModuleNotFoundError` on Python 3.12+/3.13 (replaced with `importlib.metadata.version`).
3. **`stacksyncdata/skills@a8ee793` (`patches/03-skills-windows-posix-path-validator.patch`):**
   - `scripts/validate-skills.mjs:402` calls `displayPath(repositoryRoot, path).split('/')`. On Windows `relative()` returns `\`, leaving `publishedNames` empty and failing all 40 skills and every entry in `skills.sh.json`. Normalizing `displayPath()` to POSIX `/` in `scripts/lib/skill-files.mjs` makes `node scripts/validate-skills.mjs` pass (`40 SKILL.md files pass`).
   - Cross-checking `skills/data/apps.json` (49 apps) against live `docs.stacksync.com/connectors.json` (83 connectors) surfaces 6 conflicting slugs for identical apps (`amazon-s3` vs `aws-s3-bucket`, `customer-io` vs `customerio`, `dynamics365-*` vs `dynamics-365-*`, `sqlserver` vs `sql-server`) plus 45 missing connectors in `apps.json` and 11 missing in `connectors.json`.
4. **Live OpenAPI 3.1 & Docs Ask AI Audit (`src/data/liveAuditData.json`):**
   - 7 workflow and email-alias endpoints declare `region` as `required: false` / nullable while their own description states `"Required: without it the route answers 404"`.
   - 29 of 45 `POST` operations across both specs (27/43 in `openapi.json`, 2/2 in `openapi-genies.json`) omit `Idempotency-Key`.
   - 0 of 131 operations declare `429` / `Retry-After` or `5xx` schemas.
   - Live `POST https://docs.stacksync.com/api/ask` returned raw `HTTP 500` with a 0-byte body (instead of the documented `503` fallback) when upstream returned `AI_APICallError: Bad Gateway` (confirmed on `docs.stacksync.com/api/mcp` and the live `Ask AI` drawer, and still failing the same way on December 23, 2026).

## What GenieRail Includes

| Module | What it does |
| --- | --- |
| **1. Genie Guardrails & Approvals** | Audits three stress setups, named after Stacksync's examples but with tools on that those examples turn off, for approval side-doors (`api_call`, `code_execution`, `execute_browser`, `modify_scheduled_task`), `web_search` exfiltration over sensitive data, `genies_save` silent list wipes (including Trigger deletion), raw secret leaks, and deterministic `awaiting_approval` -> `approve_once` / `reject` / immutable 409 / idempotent replay runtime gating. |
| **2. MCP Gateway Policy X-Ray** | Evaluates Stacksync's documented `Default Policy` + custom user/group policy composition side-by-side under **Most-Permissive-Wins** vs **Fail-Closed Deny-Overrides**, surfacing silent privilege escalations, paused-policy `Default Policy` fallback traps, connector-upgrade future-action expansion, read-scrub nullification, and free-text value leaks (`$450,000` in `deal_name`). |
| **3. Two-Way Sync Issues & Retry Rail** | Classifies transient (`429`, `502`/`503`/`504`, `UNABLE_TO_LOCK_ROW`) vs structural (`OAuth`, `Schema Drift`, `Duplicate`, `Validation`) failures, runs destination match-key duplicate pre-checks before failed-create retries, shows failed-vs-latest source record delta diffs, enforces Stacksync's direction-specific resolution rules, flags ignored-create resurrection, and computes Delete Protection `ON DELETE CASCADE` blast radius. |
| **4. Live Audit & Verified Patches** | Filterable linter over all 131 real Stacksync OpenAPI 3.1 operations, 6-conflict slug drift matrix, live `docs.stacksync.com/api/ask` 500-vs-503 incident card, interactive Sentry URL scrubber tester, and full unified diffs for all 3 upstream patches. |
| **5. Parity Evals & Full Stack** | Live 60-case SHA-256 parity runner (`evals/cases.json`) verified across Python (`pytest`) and TypeScript (`vitest`), plus Flask 3.1 + Pydantic v2 + SQLite control plane (`python/app.py`), PostgreSQL 16 DDL (`python/schema.sql`), and read-only stdio MCP server (`python/mcp_server.py`). |

## Screenshots (Live UAT on GitHub Pages)

| MCP Policy X-Ray | Two-Way Sync Rail |
| --- | --- |
| ![MCP Policy X-Ray](docs/uat/02-mcp-policy-xray.png) | ![Two-Way Sync Rail](docs/uat/03-sync-triage-rail.png) |

| Live Audit & Patches | 60-Case SHA-256 Parity Evals |
| --- | --- |
| ![Live Audit & Patches](docs/uat/04-live-audit-patches.png) | ![Parity Evals](docs/uat/05-parity-evals.png) |

## Quick Start & Testing

```bash
# 1. Frontend typecheck, production build, and Vitest 60-case SHA-256 parity suite
npm install
npm run typecheck
npm run build
npm test

# 2. Python parity engine, Flask API, SQLite immutability, stdio MCP server & patch tests
pytest -v

# 3. Run the Flask control plane locally
python python/app.py

# 4. Run the read-only stdio MCP server
python python/mcp_server.py
```

## How It Was Tested

- **Python (`pytest -v`):** 89/89 passing (14 field rule cases, all 60 canonical SHA-256 eval cases, Flask REST & SQLite HTTP 409 approval immutability tests, end-to-end stdio JSON-RPC MCP subprocess tests over all 5 tools, unified diff validation across all 3 upstream patches, and PostgreSQL 16 `schema.sql` DDL checks).
- **TypeScript (`npm test` / `vitest run`):** 36/36 passing, with the same 14 field rule cases and checks on the documented examples, and verifying **60/60 bit-exact SHA-256 parity** against `evals/cases.json` and `src/data/evalCases.json`, plus 22 CPython `urlsplit` URL scrubber parity vectors.
- **Upstream Patch Verification:** Applied `01-stacksync-workflows-cdk-privacy-health-isolation.patch` against `stacksync-workflows-cdk@65b6621` (48/48 upstream `pytest` passing) and `03-skills-windows-posix-path-validator.patch` against `stacksyncdata/skills@a8ee793` (`node scripts/validate-skills.mjs` passes all 40 `SKILL.md` files on Windows).
- **Live End-to-End Browser UAT:** Verified every tab, interactive control, state transition, and zero console/page errors directly against `https://roboht.github.io/genie-rail/` in the T3 browser (screenshots archived in `docs/uat/`).
