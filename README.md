# mcp-rfc9728-probe

**Zero-dependency Node 22 CLI & GitHub Action that probes any remote Streamable HTTP MCP server across 10 RFC 9728, OAuth 2.1 (PKCE `S256`), CORS, and JSON-RPC compliance checks — plus 3 additive advisory checks (`HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`, `SSRF_METADATA_TARGET`) motivated by 36 live Dec 2026 MCP server probes.**

Built for teams shipping remote MCP servers to **Claude**, **ChatGPT**, and **Cursor** who want fast CI verification before submission—without pulling in a single npm dependency.

[![CI](https://github.com/yibai2175-ai/mcp-rfc9728-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-rfc9728-probe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://nodejs.org/)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-success.svg)](./package.json)

> **Quick funnel:** Run the 1-command CLI probe below → test interactively in [`/playground`](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) (`actionbridge-mcp` live revision `00077-zzk`, `22` live read-only `/mcp` tools, `7/7` probe PASS, `11` live `ssrf_imds` presets) or [self-audit the 22 live tools (`5,883` tok / `95/100 PASS` / `BURIED_NORMATIVE_CONSTRAINT`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) → optional [Pack 06 `v7.2` (`$19 w/ MCP19`)](https://yibai4.gumroad.com/l/wzhtph), [Bundle `v6.5` (`$45 w/ BUNDLE45`)](https://yibai4.gumroad.com/l/hrtmnw), or [`$149` 48h Migration Sprint](https://yibai4.gumroad.com/l/tzjabr).
>
> **More resources:** [Free RFC 9728 Metadata Generator](https://yibai2175-ai.github.io/tools/rfc9728-generator/) · [`30/30` EN/JP Browser Tools (`60` pages)](https://yibai2175-ai.github.io/tools/) · [Glama MCP Connector (`TDQS 4.2/5.0`)](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) · [Reference Server: `mcp-oauth21-starter`](https://github.com/yibai2175-ai/mcp-oauth21-starter)

---

## Visual Preview & Case Study

![Probing Remote MCP Servers for RFC 9728 & OAuth 2.1 Compliance in CI](https://yibai2175-ai.github.io/assets/devto/fig_5333139.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## Why This Exists

Remote MCP directories reject servers for predictable, silent protocol bugs: missing `resource_metadata` in `401 WWW-Authenticate`, trailing-slash mismatches between `/mcp` and `/mcp/`, missing PKCE `S256`, stripped `Mcp-Session-Id` CORS headers, missing `readOnlyHint`/`destructiveHint` annotations, or broken `-32600` JSON-RPC error handling.

`mcp-rfc9728-probe` catches all 10 in under a second—locally in your terminal or automatically on every PR with a Markdown summary written to `$GITHUB_STEP_SUMMARY`.

---

## Quick Start (CLI)

Requires **Node.js 22+**. Zero dependencies to install.

```bash
# Run directly from a local clone
node bin/mcp-rfc9728-probe.mjs https://mcp.example.com/mcp

# Or install globally via npm / GitHub
npm install -g github:yibai2175-ai/mcp-rfc9728-probe
mcp-rfc9728-probe https://mcp.example.com/mcp
```

### Common Workflows

```bash
# Full 10/10 check with an OAuth Bearer token (prefer MCP_PROBE_TOKEN env var in CI)
MCP_PROBE_TOKEN="$TOKEN" node bin/mcp-rfc9728-probe.mjs https://mcp.example.com/mcp

# Machine-readable JSON output
node bin/mcp-rfc9728-probe.mjs https://mcp.example.com/mcp --json

# GitHub-flavored Markdown report with compliance badge & check summary table
node bin/mcp-rfc9728-probe.mjs https://mcp.example.com/mcp --markdown

# Generate copy-paste middleware fixing the top 4 measured failures
node bin/mcp-rfc9728-probe.mjs --fix-snippet express
node bin/mcp-rfc9728-probe.mjs --fix-snippet cloudflare https://api.example.com/mcp
node bin/mcp-rfc9728-probe.mjs --fix-snippet fastapi

# Intentionally public (unauthenticated) Streamable HTTP MCP endpoint
node bin/mcp-rfc9728-probe.mjs https://mcp.example.com/mcp --public-mcp

# Local development server on loopback HTTP (localhost, *.localhost, 127.0.0.1, ::1 spared by default)
node bin/mcp-rfc9728-probe.mjs http://127.0.0.1:8080/mcp --allow-http-localhost --token dev-token

# Explicitly opt into probing private/RFC 1918/IMDS/CGNAT/ULA/link-local targets
node bin/mcp-rfc9728-probe.mjs https://10.0.0.5/mcp --allow-private

# Run the built-in mock server verification suite (42 offline tests)
node bin/mcp-rfc9728-probe.mjs --self-test
```

### Copy-Paste Fix Snippets (`--fix-snippet`)

`--fix-snippet express|cloudflare|fastapi` works offline (with optional `<url>` to tailor canonical URI and metadata path) and outputs ready-to-paste middleware fixing the top 4 measured failures (the verbatim CLI header below prints the initial **40-server** benchmark snapshot; see the updated **52-server** benchmark below):

1. `cors-expose-mcp-session-id` (`85.0%` missing in 40-server snapshot; `84.6%` across 52 servers) — explicit `Access-Control-Expose-Headers: Mcp-Session-Id`
2. `cors-preflight-options` (`57.5%` failing in 40-server snapshot; `53.8%` across 52 servers) — `OPTIONS` `204` preflight headers
3. `trailing-slash-safety` (`55.0%` failing in 40-server snapshot; `57.7%` across 52 servers) — `HTTP 308` permanent redirect `/mcp/` → `/mcp` before auth middleware
4. `protected-resource-metadata` (`17.9%` failing in 40-server snapshot; `25.0%` across 40 OAuth servers in 52-server study) — RFC 9728 `/.well-known/oauth-protected-resource` route + `401 WWW-Authenticate` helper

Prefer a browser UI? Open the free **[MCP CORS / HTTP 308 / RFC 9728 Middleware Generator](https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/)**, **[RFC 9728 PRM JSON Generator (#23)](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/)**, or **[307/308, CORS & JSON-RPC Simulator (#26)](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/)**.

```bash
$ node bin/mcp-rfc9728-probe.mjs --fix-snippet express | head -n 16
// mcp-rfc9728-probe --fix-snippet express
// Fixes the top 4 measured Streamable HTTP MCP failures:
//   1. cors-expose-mcp-session-id  (85.0% failing)
//   2. cors-preflight-options      (57.5% failing)
//   3. trailing-slash-safety       (55.0% failing)
//   4. protected-resource-metadata (17.9% failing)
// Interactive generator: https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/

const CANONICAL_RESOURCE = "https://mcp.example.com/mcp";
const RESOURCE_PATH = "/mcp";
const PRM_PATH = "/.well-known/oauth-protected-resource/mcp";
const AUTH_SERVERS = ["https://auth.example.com"];
const ALLOWED_ORIGINS = new Set([
  "https://claude.ai",
  'https://chatgpt.com',
]);
```

### Markdown Compliance Badge & Table (`--markdown`)

```markdown
## MCP RFC 9728 Compliance Report — PASS (7/7)

![MCP RFC 9728 Compliance](https://img.shields.io/badge/MCP%20RFC%209728-7%2F7%20PASS-brightgreen)

- **Target:** `https://mcp.example.com/mcp`
- **Mode:** `oauth`
- **Passed:** 7 | **Failed:** 0 | **Skipped:** 3

| # | Status | Check | Details |
|---:|:------:|-------|---------|
| 1 | `PASS` | HTTPS + canonical no-trailing-slash /mcp URI | Canonical URI valid: https://mcp.example.com/mcp |
| 2 | `PASS` | 401 WWW-Authenticate: Bearer resource_metadata=... challenge header | HTTP 401 with Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp" |
| 3 | `PASS` | /.well-known/oauth-protected-resource JSON validity & resource exact match | Valid RFC 9728 metadata; resource exact match; 1 authorization server(s). |
| 4 | `PASS` | authorization_servers metadata code_challenge_methods_supported includes S256 | Verified 1 authorization server(s); all advertise PKCE "S256". |
| 5 | `PASS` | OPTIONS CORS preflight support | OPTIONS returned HTTP 204; ACAO="https://claude.ai". |
| 6 | `PASS` | Access-Control-Expose-Headers includes Mcp-Session-Id | Mcp-Session-Id exposed on OPTIONS and POST. |
| 7 | `SKIP` | POST /mcp JSON-RPC initialize response | Skipped authenticated initialize: pass --token <bearer>. |
| 8 | `SKIP` | tools/list schema & annotations (readOnlyHint/destructiveHint) | Skipped authenticated tools/list. |
| 9 | `SKIP` | Invalid JSON-RPC -32600 error handling | Skipped invalid JSON-RPC test. |
| 10 | `PASS` | Trailing-slash /mcp/ redirect/rejection safety | Trailing-slash POST returned safe HTTP 308 Permanent Redirect. |
```

### CLI Options

| Flag | Description |
|------|-------------|
| `--json` | Output structured JSON report |
| `--markdown` | Output GitHub-flavored Markdown report with shields.io compliance badge & summary table |
| `--fix-snippet <stack>` | Output copy-paste middleware (`express`, `cloudflare`, or `fastapi`) fixing top 4 measured failures |
| `--token <bearer>` | Bearer token for authenticated `initialize`, `tools/list`, and `-32600` checks (or set `MCP_PROBE_TOKEN`) |
| `--public-mcp` | Treat endpoint as intentionally public (skips OAuth 2.1 / RFC 9728 checks #2–#4) |
| `--allow-http-localhost` | Allow `http://` scheme on loopback hosts (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) only |
| `--allow-private` | Opt into dialing private/IMDS/CGNAT/ULA/link-local/`127.0.0.2` targets (never allows non-`http(s)` schemes or `@` userinfo) |
| `--timeout <ms>` | Per-request timeout in milliseconds (default: `10000`) |
| `--origin <url>` | `Origin` header sent during CORS preflight check (default: `https://claude.ai`) |
| `--self-test` | Run the built-in compliant & static-key mock server test suite |
| `-v, --version` | Print version |
| `-h, --help` | Show help message |

**Exit codes:** `0` when all applicable checks pass (or snippet/help/version printed), `1` when any applicable check fails (or on invalid invocation). Bearer tokens are redacted from all text, JSON, and Markdown outputs.

---

## GitHub Action (CI / PR Compliance Gate)

Drop this into `.github/workflows/mcp-compliance.yml` to probe staging/production after every deploy and post a formatted compliance report straight to `$GITHUB_STEP_SUMMARY`:

```yaml
name: MCP RFC 9728 Compliance

on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  probe:
    runs-on: ubuntu-latest
    steps:
      - name: Probe remote MCP endpoint
        id: mcp_probe
        uses: yibai2175-ai/mcp-rfc9728-probe@v1.0.0
        with:
          url: https://mcp.example.com/mcp
          token: ${{ secrets.MCP_PROBE_TOKEN }} # optional; omit for unauth 7/7 check
          fail-on-error: 'true'

      - name: Print score
        if: always()
        run: echo "Compliance score: ${{ steps.mcp_probe.outputs.score }} (passed=${{ steps.mcp_probe.outputs.all-passed }})"
```

### Action Outputs

| Output | Example | Description |
|--------|---------|-------------|
| `all-passed` | `true` | `"true"` when all applicable checks pass |
| `score` | `10/10` | Score formatted as `<passed>/<applicable>` |
| `passed` | `10` | Count of passing checks |
| `failed` | `0` | Count of failing checks |
| `skipped` | `0` | Count of skipped checks |
| `applicable` | `10` | Non-skipped checks evaluated |
| `total` | `10` | Total check count (`10`) |
| `json-path` | `/tmp/mcp-rfc9728-probe.json` | Path to full structured JSON report |

---

## The 10 Compliance Checks

| # | Check ID | What It Verifies |
|---:|----------|------------------|
| 1 | `canonical-https-uri` | HTTPS enforced, no userinfo/query/fragment, canonical `/mcp` path with no trailing slash |
| 2 | `www-authenticate-challenge` | Unauthenticated `POST` returns `401` with `WWW-Authenticate: Bearer resource_metadata="..."` |
| 3 | `protected-resource-metadata` | `/.well-known/oauth-protected-resource` returns valid JSON, exact `resource` match, and non-empty `authorization_servers` |
| 4 | `authorization-server-pkce-s256` | RFC 8414 / OIDC Authorization Server metadata matches issuer and includes `"S256"` in `code_challenge_methods_supported` |
| 5 | `cors-preflight-options` | `OPTIONS` returns `2xx` with `Access-Control-Allow-Origin`, `POST` allowed method, and required headers |
| 6 | `cors-expose-mcp-session-id` | `Access-Control-Expose-Headers` explicitly includes `Mcp-Session-Id` (not just `*`) |
| 7 | `jsonrpc-initialize` | `POST /mcp` JSON-RPC `initialize` returns valid `2.0` response (JSON or SSE `text/event-stream`) |
| 8 | `tools-list-schema-annotations` | `tools/list` tools define `name`, `description`, `inputSchema` (`type: "object"`), and boolean `readOnlyHint`/`destructiveHint` |
| 9 | `invalid-jsonrpc-32600` | Invalid JSON-RPC request object (`{"foo":"bar"}`) returns JSON-RPC error `-32600` |
| 10 | `trailing-slash-safety` | `POST /mcp/` safely rejects (`400`/`404`/`405`/`421`) or issues `308` to exact canonical URI (no `200`, `301`, or `302`) |

> **Note on auth modes:** When running without `--token` on a properly protected OAuth server, checks #7–#9 report `SKIP` (because the `401` auth gate blocks unauthenticated RPC calls) and the CLI exits `0` when checks #1–#6 and #10 pass (`7/7`). Pass `--token <bearer>` (or `MCP_PROBE_TOKEN`) for the full `10/10` verification.

### 3 Additive Advisory Checks (Non-Breaking)

Motivated by **36 live Dec 2026 MCP server probes**, `runProbe()` also emits three additive advisory checks in `report.advisoryChecks` (with any `FAIL` warning findings duplicated in `report.warnings`, and rendered under `Advisory Warnings` in text/Markdown reports only when triggered). Existing `checks` (`1–10`), `summary` (`7/7` / `10/10`, `total: 10`), and exit codes remain 100% backward-compatible. Both `classifyBlockedSsrfHost` and `validateProbeTargetUrl` are exported from `lib/probe.mjs`.

| Advisory ID | Severity | What It Detects |
|---|---|---|
| `HTTPS_DOWNGRADE_REDIRECT` | `warning` | Probing an `https://` endpoint's trailing-slash variant (`/mcp/`) returns `301`/`302`/`303`/`307`/`308` with a `Location:` header starting with `http://` (catching Uvicorn/Render/FastAPI reverse-proxy plaintext downgrades when forwarded proto headers are ignored). |
| `BROWSER_ORIGIN_BLOCKED` | `warning` | Unauthenticated no-Origin `POST` returns `200`/`204`/`401`, while the same `POST` with `Origin: https://claude.ai` (or `--origin`) returns `403` (catching strict CORS/Origin allowlists that block web MCP clients). |
| `SSRF_METADATA_TARGET` | `warning` | Active pre-flight outbound SSRF egress guard (default on; opt out with `--allow-private`). Blocks dialing IMDS `169.254.169.254`, cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), RFC 1918, CGNAT `100.64.0.0/10`, dotted & hex `::ffff:0:0/96` mapped private/IMDS/loopback, private RFC 6052 NAT64 `64:ff9b::/96`, IPv6 ULA `fc00::/7`, link-local `fe80::/10` + zone IDs, `0.0.0.0/8`, `::`, and `127.0.0.2`+ BEFORE `fetch()` (`fetchCount === 0`), and refuses to dial SSRF-blocked `Location` redirect targets or `WWW-Authenticate` `resource_metadata` / PRM `authorization_servers[]` URLs. Explicit dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`) and public hosts (e.g. `100.63.255.254`, `[64:ff9b::101:101]`) are spared. |

---

## Programmatic Usage

```js
import { runProbe, formatMarkdownReport } from './lib/probe.mjs';

const report = await runProbe('https://mcp.example.com/mcp', {
  token: process.env.MCP_PROBE_TOKEN,
  timeoutMs: 10_000,
});

console.log(report.summary.score); // e.g. "10/10"
console.log(formatMarkdownReport(report));
```

---

## Failed Checks? Fix Them Fast

| Resource | What You Get |
|----------|--------------|
| **[Live MCP Playground (`00077-zzk`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground)** | Live Cloud Run revision `actionbridge-mcp-00077-zzk` (`ec59d9c`, `608/608`, `53` suites, `22` live read-only `/mcp` tools, `11` live `ssrf_imds` presets, `7/7` probe PASS, `5,883` tok / `95/100 PASS`). Repo `main` `624a175` adds `632/632` (`55` suites, `18/18` Domain 1 SSRF parity); deploy pending policy grant. |
| **[Self-Audit Live 22 Tools (Dogfood)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood)** | Runs `audit_mcp_token_budget` with `BURIED_NORMATIVE_CONSTRAINT` against the live `22` tools (`5,883` tok / `95/100 PASS`, `buriedClauses: 0`) |
| **[`mcp-token-budget-guard` (MIT)](https://github.com/yibai2175-ai/mcp-token-budget-guard)** | Offline MCP token-budget CLI including the `BURIED_NORMATIVE_CONSTRAINT` compression-survival check |
| **[RFC 9728 Metadata & PRM Generators (#23)](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/)** | Copy-paste `/.well-known/oauth-protected-resource` JSON, comma-bug-free `WWW-Authenticate` & middleware snippets |
| **[JWT `aud`/PKCE Inspector (#24)](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/)** | Offline 6-point RFC 8707 JWT `aud`/`iss`/`scope`/`exp` validator & Web Crypto PKCE `S256` verifier |
| **[`mcp-oauth21-starter` (MIT)](https://github.com/yibai2175-ai/mcp-oauth21-starter)** | Minimal open-source OAuth 2.1 + PKCE `S256` Streamable HTTP MCP starter repo |
| **[Pack 06 `v7.2` — Production MCP & OAuth 2.1 Kit (`$19 w/ MCP19`)](https://yibai4.gumroad.com/l/wzhtph)** | Complete hardened templates for Cloudflare Workers, Node, Python, FastAPI, reverse proxies, and directory submissions |
| **[All-Access Bundle `v6.5` (Packs 01-06) (`$45 w/ BUNDLE45`, `67% OFF`)](https://yibai4.gumroad.com/l/hrtmnw)** | `$135` individual value, reg. `$59` — Packs 01–06 + all STEM Suites |
| **[48h Migration Sprint (`$149`)](https://yibai4.gumroad.com/l/tzjabr)** | Done-for-you migration from legacy static API keys or SSE to compliant RFC 9728 + OAuth 2.1 Streamable HTTP in 48 hours |

---

## Development & Self-Test

```bash
npm run check   # node --check syntax verification
npm test        # runs full 42-test offline mock server, SSRF egress guard & action.yml smoke suite
```

---

## Live Playground & 52-Server 2026 Benchmark

Test real Streamable HTTP MCP workflows and inspect findings from our historical **52-server snapshot** (`40` OAuth, `12` public; `0` URL overlap):

- **Canonical 52-Server Snapshot (`2026-12-22T02:26Z–04:25Z UTC`):** **`228/379` applicable checks PASS (`60.2%`)** · **`3/52` (`5.8%`) perfect `7/7`** (`WorkOS`, `ActionBridge MCP`, `Firecrawl`) · **`44/52` (`84.6%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`30/52` (`57.7%`)** failing `/mcp/` trailing-slash safety · **`28/52` (`53.8%`)** failing `OPTIONS` CORS preflight · **`10/40` (`25.0%`)** invalid/missing RFC 9728 PRM or `401 WWW-Authenticate` · **`10/17` (`58.8%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the historical 10-public-server (`97`-tool) token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 5-Tab MCP Playground (`00077-zzk` live vs `624a175` CI)** (`22` live tools, `11` `ssrf_imds` presets, `7/7` probe PASS) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report** | [EN](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) · [&#26085;&#26412;&#35486;](https://yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools (`30/30` EN/JP, `60` localized pages)** | [PRM Generator (#23)](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JWT/PKCE (#24)](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [`stdio`→HTTP (#25)](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [SSE→HTTP (#27)](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [Scopes (#28)](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [DCR/CIMD (#29)](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [Readiness Scorecard (#30)](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v7.2` — Production MCP & OAuth 2.1 Kit (`$19 w/ MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle `v6.5` (Packs 01-06)** (`$135 → $45 w/ BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

MIT © [Yibai Studio / ActionBridge Labs](https://github.com/yibai2175-ai) · Contact: `yibai2175@gmail.com`
