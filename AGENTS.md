# AGENTS.md — mcp-rfc9728-probe

Repository rules for AI coding agents working on this RFC 9728 / OAuth 2.1 MCP compliance probe CLI and GitHub Action.

## 1. Architecture & Key Paths
- `lib/probe.mjs`: Zero-dependency Node 22 ESM library implementing 10 core RFC 9728 / OAuth 2.1 / PKCE `S256` / CORS / JSON-RPC checks plus 3 additive advisories (`HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`, `SSRF_METADATA_TARGET`).
- `bin/mcp-rfc9728-probe.mjs`: CLI entrypoint supporting `--self-test`, `--fix-snippet`, `--json`, `--markdown`, `--help`, and `--version`.
- `test/selftest.mjs`: Deterministic offline unit and local mock-server test suite.
- `action.yml`, `package.json`, `.github/workflows/ci.yml`: GitHub Action definition, ESM/bin exports, and Node 22 CI.

## 2. Verification Commands
- Syntax check: `npm run check`
- Unit & mock-server tests: `npm test`
- CLI self-test & smoke: `npm run self-test && node bin/mcp-rfc9728-probe.mjs --version && node bin/mcp-rfc9728-probe.mjs --fix-snippet express > /dev/null`

## 3. Non-Negotiable Invariants
- **Zero npm dependencies & Node >=22**: Use only Node 22 built-ins; keep all unit and self-tests deterministic and fully offline via local mock servers.
- **Stable check contract**: Keep the 10 core check IDs and exit codes stable; add new diagnostics only as non-breaking additive advisories.
- **Token safety**: Prefer `MCP_PROBE_TOKEN` over CLI flags and never echo or log bearer tokens in CLI output, JSON reports, or Markdown summaries.
- **Public OPSEC & pricing hygiene**: Never introduce retired monthly subscription wording, internal Drive IDs, private emails/drafts, local filesystem paths, secrets, or personal identifying info.
