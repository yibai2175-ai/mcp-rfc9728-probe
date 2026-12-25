#!/usr/bin/env node
/**
 * mcp-rfc9728-probe CLI (Node 22 built-ins only).
 *
 * Usage:
 *   mcp-rfc9728-probe <url> [options]
 *   mcp-rfc9728-probe --self-test
 *
 * MIT License — Yibai Studio / ActionBridge Labs
 */

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  VERSION,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_ORIGIN,
  FIX_SNIPPET_STACKS,
  runProbe,
  formatTextReport,
  formatMarkdownReport,
  generateFixSnippet,
} from '../lib/probe.mjs';

const HELP_TEXT = `mcp-rfc9728-probe v${VERSION}
Probe a Streamable HTTP MCP endpoint across 10 RFC 9728 / OAuth 2.1 compliance checks.

Usage:
  mcp-rfc9728-probe <https://mcp.example.com/mcp> [options]
  mcp-rfc9728-probe --fix-snippet <express|cloudflare|fastapi> [url]
  mcp-rfc9728-probe --self-test

Options:
  --json                  Output structured JSON report
  --markdown              Output GitHub-flavored Markdown report with compliance badge
  --fix-snippet <stack>   Print copy-paste middleware fixing the top 4 measured failures
                          (stacks: ${FIX_SNIPPET_STACKS.join(', ')})
  --token <bearer>        Bearer token for authenticated initialize / tools/list / -32600 checks
                          (also reads MCP_PROBE_TOKEN env var to avoid exposing secrets in argv)
  --public-mcp            Treat endpoint as intentionally public (skips OAuth 2.1 / RFC 9728 checks)
  --allow-http-localhost  Allow http:// scheme for loopback hosts (localhost, *.localhost, 127.0.0.1, ::1)
  --allow-private         Allow private/IMDS/CGNAT/ULA/link-local/127.0.0.2 targets (never allows non-http(s) or @)
  --timeout <ms>          Per-request timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS})
  --origin <url>          Origin header for CORS preflight check (default: ${DEFAULT_ORIGIN})
  --self-test             Run built-in mock server verification suite
  -v, --version           Print version
  -h, --help              Show this help message

Interactive middleware generator:
  https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/

Exit codes:
  0  All applicable compliance checks passed (or snippet/help/version printed)
  1  One or more compliance checks failed (or invalid invocation)
`;

function parseArgs(argv) {
  const opts = {
    url: null,
    json: false,
    markdown: false,
    fixSnippet: null,
    token: process.env.MCP_PROBE_TOKEN || undefined,
    publicMcp: false,
    allowHttpLocalhost: false,
    allowPrivate: false,
    selfTest: false,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    origin: DEFAULT_ORIGIN,
    help: false,
    version: false,
    error: null,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--markdown') {
      opts.markdown = true;
    } else if (arg === '--fix-snippet') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        opts.error = `Missing value for --fix-snippet (expected: ${FIX_SNIPPET_STACKS.join(', ')})`;
        return opts;
      }
      const stack = next.toLowerCase();
      if (!FIX_SNIPPET_STACKS.includes(stack)) {
        opts.error = `Invalid --fix-snippet stack "${next}" (expected: ${FIX_SNIPPET_STACKS.join(', ')})`;
        return opts;
      }
      opts.fixSnippet = stack;
      i += 1;
    } else if (arg.startsWith('--fix-snippet=')) {
      const val = arg.slice('--fix-snippet='.length).toLowerCase();
      if (!val || !FIX_SNIPPET_STACKS.includes(val)) {
        opts.error = `Invalid --fix-snippet stack "${val || ''}" (expected: ${FIX_SNIPPET_STACKS.join(', ')})`;
        return opts;
      }
      opts.fixSnippet = val;
    } else if (arg === '--public-mcp') {
      opts.publicMcp = true;
    } else if (arg === '--allow-http-localhost') {
      opts.allowHttpLocalhost = true;
    } else if (arg === '--allow-private') {
      opts.allowPrivate = true;
    } else if (arg === '--self-test') {
      opts.selfTest = true;
    } else if (arg === '--token') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        opts.error = 'Missing value for --token';
        return opts;
      }
      opts.token = next;
      i += 1;
    } else if (arg.startsWith('--token=')) {
      const val = arg.slice('--token='.length);
      if (!val) {
        opts.error = 'Missing value for --token';
        return opts;
      }
      opts.token = val;
    } else if (arg === '--timeout') {
      const next = argv[i + 1];
      const num = Number(next);
      if (!next || !Number.isFinite(num) || num <= 0) {
        opts.error = 'Invalid positive integer for --timeout';
        return opts;
      }
      opts.timeoutMs = num;
      i += 1;
    } else if (arg.startsWith('--timeout=')) {
      const num = Number(arg.slice('--timeout='.length));
      if (!Number.isFinite(num) || num <= 0) {
        opts.error = 'Invalid positive integer for --timeout';
        return opts;
      }
      opts.timeoutMs = num;
    } else if (arg === '--origin') {
      const next = argv[i + 1];
      if (!next) {
        opts.error = 'Missing value for --origin';
        return opts;
      }
      opts.origin = next;
      i += 1;
    } else if (arg.startsWith('--origin=')) {
      const val = arg.slice('--origin='.length);
      if (!val) {
        opts.error = 'Missing value for --origin';
        return opts;
      }
      opts.origin = val;
    } else if (arg.startsWith('-')) {
      opts.error = `Unknown option: ${arg}`;
      return opts;
    } else if (!opts.url) {
      opts.url = arg;
    } else {
      opts.error = `Unexpected extra argument: ${arg}`;
      return opts;
    }
  }

  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.error) {
    process.stderr.write(`Error: ${opts.error}\n\n${HELP_TEXT}`);
    process.exit(1);
  }

  if (opts.help) {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
  }

  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }

  if (opts.selfTest) {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const selftestPath = path.resolve(here, '..', 'test', 'selftest.mjs');
    const result = spawnSync(process.execPath, [selftestPath], { stdio: 'inherit' });
    process.exit(result.status === 0 ? 0 : 1);
  }

  if (opts.fixSnippet) {
    if (opts.json || opts.markdown) {
      process.stderr.write('Error: --fix-snippet cannot be combined with --json or --markdown.\n');
      process.exit(1);
    }
    const snippet = generateFixSnippet(opts.fixSnippet, {
      targetUrl: opts.url,
      origin: opts.origin,
    });
    process.stdout.write(snippet);
    process.exit(0);
  }

  if (!opts.url) {
    process.stderr.write(`Error: Missing target MCP URL.\n\n${HELP_TEXT}`);
    process.exit(1);
  }

  if (opts.json && opts.markdown) {
    process.stderr.write('Error: Choose either --json or --markdown, not both.\n');
    process.exit(1);
  }

  const report = await runProbe(opts.url, {
    token: opts.token,
    publicMcp: opts.publicMcp,
    allowHttpLocalhost: opts.allowHttpLocalhost,
    allowPrivate: opts.allowPrivate,
    timeoutMs: opts.timeoutMs,
    origin: opts.origin,
  });

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (opts.markdown) {
    process.stdout.write(`${formatMarkdownReport(report)}\n`);
  } else {
    process.stdout.write(`${formatTextReport(report)}\n`);
  }

  process.exit(report.summary.allPassed ? 0 : 1);
}

main().catch((err) => {
  process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
