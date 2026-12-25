/**
 * Self-test suite for mcp-rfc9728-probe (Node 22 built-ins only).
 *
 * Tests:
 *  (a) Fully compliant OAuth 2.1 RFC 9728 server -> 10/10 PASS (exit 0)
 *  (b) Misconfigured static-key server -> FAIL (exit 1) with remediation hints
 *  (c) Public SSE MCP server (--public-mcp) -> 7/7 applicable PASS (exit 0)
 *  (d) OAuth server without --token -> 7/7 applicable PASS, 3 skipped (exit 0)
 *  (e) CLI --json, --markdown, and missing --allow-http-localhost guards
 *  (f) Token redaction check (secret never appears in text, JSON, or Markdown)
 *  (g) action.yml composite step smoke test (GITHUB_STEP_SUMMARY & GITHUB_OUTPUT)
 *
 * MIT License — Yibai Studio / ActionBridge Labs
 */

import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ADVISORY_CHECK_IDS,
  isLoopbackHost,
  classifyBlockedSsrfHost,
  validateProbeTargetUrl,
  evaluateSsrfMetadataTarget,
  evaluateHttpsDowngradeRedirect,
  evaluateBrowserOriginBlocked,
  runProbe,
  formatTextReport,
  formatMarkdownReport,
} from '../lib/probe.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'mcp-rfc9728-probe.mjs');
const ACTION_YML_PATH = path.join(REPO_ROOT, 'action.yml');
const SECRET_TOKEN = 'test-secret-bearer-token-9f8e7d6c';

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind ephemeral port'));
        return;
      }
      resolve(addr.port);
    });
  });
}

function close(server) {
  server.closeAllConnections?.();
  return new Promise((resolve) => server.close(() => resolve()));
}

function runCmd(command, args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function runCli(args, env = {}) {
  return runCmd(process.execPath, [BIN_PATH, ...args], env);
}

/**
 * (a) Fully compliant OAuth 2.1 + RFC 9728 Streamable HTTP MCP server.
 */
function createCompliantServer() {
  let baseUrl = '';
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', baseUrl);
    const pathname = url.pathname;
    const method = req.method || 'GET';

    // RFC 9728 Protected Resource Metadata (path-inserted)
    if (method === 'GET' && pathname === '/.well-known/oauth-protected-resource/mcp') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          resource: `${baseUrl}/mcp`,
          authorization_servers: [baseUrl],
          bearer_methods_supported: ['header'],
          scopes_supported: ['mcp:read', 'mcp:write'],
        }),
      );
      return;
    }

    // RFC 8414 Authorization Server Metadata
    if (method === 'GET' && pathname === '/.well-known/oauth-authorization-server') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/oauth/authorize`,
          token_endpoint: `${baseUrl}/oauth/token`,
          code_challenge_methods_supported: ['S256'],
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code'],
        }),
      );
      return;
    }

    // Trailing-slash /mcp/ -> safe 308 permanent redirect to canonical /mcp
    if (pathname === '/mcp/') {
      res.writeHead(308, { location: `${baseUrl}/mcp` });
      res.end();
      return;
    }

    // CORS preflight on /mcp
    if (method === 'OPTIONS' && pathname === '/mcp') {
      res.writeHead(204, {
        'access-control-allow-origin': req.headers.origin || '*',
        'access-control-allow-methods': 'POST, GET, DELETE, OPTIONS',
        'access-control-allow-headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
        'access-control-expose-headers': 'Mcp-Session-Id',
      });
      res.end();
      return;
    }

    // Streamable HTTP POST /mcp
    if (method === 'POST' && pathname === '/mcp') {
      const auth = req.headers.authorization || '';
      if (auth !== `Bearer ${SECRET_TOKEN}`) {
        res.writeHead(401, {
          'content-type': 'application/json',
          'www-authenticate': `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/mcp"`,
          'access-control-allow-origin': '*',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      const raw = await readBody(req);
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        res.writeHead(400, {
          'content-type': 'application/json',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'Parse error' }, id: null }));
        return;
      }

      if (!body || typeof body !== 'object' || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
        res.writeHead(400, {
          'content-type': 'application/json',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Invalid Request' }, id: null }));
        return;
      }

      if (body.method === 'notifications/initialized') {
        res.writeHead(202, { 'access-control-expose-headers': 'Mcp-Session-Id' });
        res.end();
        return;
      }

      if (body.method === 'initialize') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'mcp-session-id': 'sess-compliant-001',
          'access-control-allow-origin': '*',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              protocolVersion: '2025-03-26',
              capabilities: { tools: {} },
              serverInfo: { name: 'mock-compliant-mcp', version: '1.0.0' },
            },
          }),
        );
        return;
      }

      if (body.method === 'tools/list') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'mcp-session-id': 'sess-compliant-001',
          'access-control-allow-origin': '*',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              tools: [
                {
                  name: 'get_status',
                  description: 'Read server health status',
                  inputSchema: { type: 'object', properties: {} },
                  annotations: { readOnlyHint: true, destructiveHint: false },
                },
                {
                  name: 'delete_item',
                  description: 'Delete an item by ID',
                  inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
                  annotations: { readOnlyHint: false, destructiveHint: true },
                },
              ],
            },
          }),
        );
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32601, message: 'Method not found' }, id: body.id ?? null }));
      return;
    }

    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });

  return {
    server,
    setBaseUrl: (url) => {
      baseUrl = url;
    },
  };
}

/**
 * (b) Misconfigured static-API-key MCP server (fails RFC 9728, PKCE, CORS, annotations, -32600, trailing slash).
 */
function createStaticKeyServer() {
  return http.createServer(async (req, res) => {
    const pathname = (req.url || '/').split('?')[0];
    if (req.method === 'OPTIONS') {
      res.writeHead(405);
      res.end('Method Not Allowed');
      return;
    }

    if (pathname === '/mcp/') {
      // Duplicate 200 on trailing slash
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (pathname === '/mcp' && req.method === 'POST') {
      const apiKey = req.headers['x-api-key'];
      if (apiKey !== 'static-legacy-key') {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'missing X-API-Key' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });
}

/**
 * (c) Public SSE Streamable HTTP MCP server (no OAuth required, responds via text/event-stream).
 */
function createPublicSseServer() {
  return http.createServer(async (req, res) => {
    const pathname = (req.url || '/').split('?')[0];
    if (pathname === '/mcp/') {
      res.writeHead(404);
      res.end();
      return;
    }
    if (req.method === 'OPTIONS' && pathname === '/mcp') {
      res.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'POST, OPTIONS',
        'access-control-allow-headers': 'Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
        'access-control-expose-headers': 'Mcp-Session-Id',
      });
      res.end();
      return;
    }
    if (req.method === 'POST' && pathname === '/mcp') {
      const body = JSON.parse(await readBody(req));
      if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Invalid Request' }, id: null }));
        return;
      }
      if (body.method === 'notifications/initialized') {
        res.writeHead(202);
        res.end();
        return;
      }
      if (body.method === 'initialize') {
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'mcp-session-id': 'sess-sse-public',
          'access-control-allow-origin': '*',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        const msg = {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            protocolVersion: '2025-03-26',
            capabilities: { tools: {} },
            serverInfo: { name: 'mock-public-sse', version: '1.0.0' },
          },
        };
        res.end(`event: message\ndata: ${JSON.stringify(msg)}\n\n`);
        return;
      }
      if (body.method === 'tools/list') {
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'access-control-allow-origin': '*',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        const msg = {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            tools: [
              {
                name: 'echo',
                description: 'Echoes input text',
                inputSchema: { type: 'object', properties: { text: { type: 'string' } } },
                annotations: { readOnlyHint: true, destructiveHint: false },
              },
            ],
          },
        };
        res.end(`data: ${JSON.stringify(msg)}\n\n`);
        return;
      }
    }
    res.writeHead(404);
    res.end();
  });
}

/**
 * Extract the bash `run: |` script block from action.yml for direct smoke execution.
 */
function extractActionRunScript(yamlText) {
  const marker = '      run: |\n';
  const start = yamlText.indexOf(marker);
  assert.ok(start !== -1, 'action.yml must contain a composite bash run block');
  const lines = yamlText.slice(start + marker.length).split('\n');
  const scriptLines = [];
  for (const line of lines) {
    if (line.startsWith('        ')) {
      scriptLines.push(line.slice(8));
    } else if (line.trim() === '') {
      scriptLines.push('');
    } else {
      break;
    }
  }
  return scriptLines.join('\n');
}

async function runTests() {
  const compliant = createCompliantServer();
  const staticKeyServer = createStaticKeyServer();
  const publicSseServer = createPublicSseServer();

  const [compliantPort, staticPort, publicPort] = await Promise.all([
    listen(compliant.server),
    listen(staticKeyServer),
    listen(publicSseServer),
  ]);

  const compliantBase = `http://127.0.0.1:${compliantPort}`;
  compliant.setBaseUrl(compliantBase);
  const compliantUrl = `${compliantBase}/mcp`;
  const staticUrl = `http://127.0.0.1:${staticPort}/mcp`;
  const publicUrl = `http://127.0.0.1:${publicPort}/mcp`;

  try {
    // (a) Fully compliant server with --token -> 10/10 PASS, exit 0
    const resA = await runCli([compliantUrl, '--allow-http-localhost', '--token', SECRET_TOKEN]);
    assert.equal(resA.status, 0, `Expected exit 0 for compliant server, got ${resA.status}:\n${resA.stdout}\n${resA.stderr}`);
    assert.ok(resA.stdout.includes('10/10 applicable checks passed'), `Expected 10/10 pass:\n${resA.stdout}`);
    assert.ok(!resA.stdout.includes(SECRET_TOKEN), 'Bearer token leaked in text report');
    console.log('PASS (a): Compliant OAuth 2.1 RFC 9728 server -> 10/10 PASS (exit 0)');

    // --json output check + token redaction
    const resJson = await runCli([compliantUrl, '--allow-http-localhost', '--json'], { MCP_PROBE_TOKEN: SECRET_TOKEN });
    assert.equal(resJson.status, 0);
    assert.ok(!resJson.stdout.includes(SECRET_TOKEN), 'Bearer token leaked in JSON report');
    const parsedJson = JSON.parse(resJson.stdout);
    assert.equal(parsedJson.summary.score, '10/10');
    assert.equal(parsedJson.summary.passed, 10);
    assert.equal(parsedJson.summary.failed, 0);
    assert.equal(parsedJson.summary.skipped, 0);
    assert.equal(parsedJson.summary.allPassed, true);
    assert.equal(parsedJson.checks.length, 10);
    console.log('PASS (b): --json output valid & token redacted via MCP_PROBE_TOKEN');

    // --markdown output check
    const resMd = await runCli([compliantUrl, '--allow-http-localhost', '--token', SECRET_TOKEN, '--markdown']);
    assert.equal(resMd.status, 0);
    assert.ok(resMd.stdout.includes('## MCP RFC 9728 Compliance Report — PASS (10/10)'));
    assert.ok(resMd.stdout.includes('![MCP RFC 9728 Compliance](https://img.shields.io/badge/MCP%20RFC%209728-10%2F10%20PASS-brightgreen)'));
    assert.ok(resMd.stdout.includes('| # | Status | Check | Details |'));
    assert.ok(!resMd.stdout.includes(SECRET_TOKEN), 'Bearer token leaked in Markdown report');
    console.log('PASS (c): --markdown output valid with compliance badge & token redacted');

    // OAuth server without --token -> 7/7 applicable PASS, 3 SKIP, exit 0
    const resNoTok = await runCli([compliantUrl, '--allow-http-localhost', '--json']);
    assert.equal(resNoTok.status, 0);
    const noTokJson = JSON.parse(resNoTok.stdout);
    assert.equal(noTokJson.summary.passed, 7);
    assert.equal(noTokJson.summary.failed, 0);
    assert.equal(noTokJson.summary.skipped, 3);
    assert.equal(noTokJson.summary.score, '7/7');
    console.log('PASS (d): OAuth server without --token -> 7/7 applicable PASS, 3 SKIP (exit 0)');

    // (b) Misconfigured static-key server -> FAIL (exit 1) with exact remediation hints
    const resFail = await runCli([staticUrl, '--allow-http-localhost', '--markdown']);
    assert.equal(resFail.status, 1, `Expected exit 1 for static-key server, got ${resFail.status}`);
    assert.ok(resFail.stdout.includes('FAIL'), 'Expected FAIL status in report');
    assert.ok(resFail.stdout.includes('![MCP RFC 9728 Compliance](https://img.shields.io/badge/MCP%20RFC%209728-'), 'Expected FAIL badge in Markdown');
    assert.ok(resFail.stdout.includes('FAIL-red)'), 'Expected red badge for FAIL report');
    assert.ok(resFail.stdout.includes('### Remediation Hints'), 'Expected Remediation Hints section in Markdown');
    assert.ok(resFail.stdout.includes('WWW-Authenticate: Bearer resource_metadata='), 'Expected WWW-Authenticate remediation');
    assert.ok(resFail.stdout.includes('code_challenge_methods_supported'), 'Expected PKCE S256 remediation');
    assert.ok(resFail.stdout.includes('Access-Control-Expose-Headers: Mcp-Session-Id'), 'Expected CORS expose header remediation');
    assert.ok(resFail.stdout.includes('308'), 'Expected trailing-slash 308/404 remediation');
    assert.ok(resFail.stdout.includes('--fix-snippet express|cloudflare|fastapi'), 'Expected --fix-snippet tip in Markdown remediation');
    assert.ok(resFail.stdout.includes('https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/'), 'Expected middleware generator link');
    console.log('PASS (e): Misconfigured static-key server -> FAIL (exit 1) with badge & remediation hints');

    // (c) Public SSE MCP server -> 7/7 applicable PASS, 3 SKIP, exit 0
    const resPub = await runCli([publicUrl, '--allow-http-localhost', '--public-mcp', '--json']);
    assert.equal(resPub.status, 0, `Expected exit 0 for public SSE server:\n${resPub.stdout}\n${resPub.stderr}`);
    const pubJson = JSON.parse(resPub.stdout);
    assert.equal(pubJson.summary.passed, 7);
    assert.equal(pubJson.summary.skipped, 3);
    assert.equal(pubJson.summary.failed, 0);
    assert.equal(pubJson.summary.allPassed, true);
    assert.equal(pubJson.checks.find((c) => c.id === 'jsonrpc-initialize').evidence.transport, 'sse');
    console.log('PASS (f): Public SSE MCP server (--public-mcp) -> 7/7 applicable PASS (exit 0)');

    // Loopback HTTP without --allow-http-localhost -> FAIL exit 1
    const resNoAllow = await runCli([compliantUrl, '--json']);
    assert.equal(resNoAllow.status, 1);
    const noAllowJson = JSON.parse(resNoAllow.stdout);
    assert.equal(noAllowJson.checks[0].status, 'FAIL');
    assert.ok(noAllowJson.checks[0].detail.includes('--allow-http-localhost'));
    console.log('PASS (g): Plain http:// rejected when --allow-http-localhost is omitted');

    // action.yml smoke test (pass + fail paths)
    const actionYaml = fs.readFileSync(ACTION_YML_PATH, 'utf8');
    assert.ok(actionYaml.includes("using: 'composite'"));
    assert.ok(actionYaml.includes('GITHUB_STEP_SUMMARY'));
    assert.ok(actionYaml.includes('actions/setup-node@v4'));
    const script = extractActionRunScript(actionYaml);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-probe-action-'));
    try {
      const summaryFile = path.join(tmpDir, 'summary.md');
      const outputFile = path.join(tmpDir, 'output.txt');

      const actionPass = await runCmd('bash', ['-c', script], {
        ACTION_PATH: REPO_ROOT,
        RUNNER_TEMP: tmpDir,
        GITHUB_STEP_SUMMARY: summaryFile,
        GITHUB_OUTPUT: outputFile,
        PROBE_URL: compliantUrl,
        MCP_PROBE_TOKEN: SECRET_TOKEN,
        PROBE_PUBLIC_MCP: 'false',
        PROBE_ALLOW_HTTP_LOCALHOST: 'true',
        PROBE_TIMEOUT_MS: '10000',
        PROBE_FAIL_ON_ERROR: 'true',
      });
      assert.equal(actionPass.status, 0, `action.yml pass smoke failed:\n${actionPass.stderr}\n${actionPass.stdout}`);
      const summaryText = fs.readFileSync(summaryFile, 'utf8');
      const outputText = fs.readFileSync(outputFile, 'utf8');
      assert.ok(summaryText.includes('## MCP RFC 9728 Compliance Report — PASS (10/10)'));
      assert.ok(!summaryText.includes(SECRET_TOKEN));
      assert.ok(outputText.includes('all-passed=true'));
      assert.ok(outputText.includes('score=10/10'));
      assert.ok(outputText.includes('total=10'));

      // Now verify fail-on-error path on static-key server
      const summaryFail = path.join(tmpDir, 'summary-fail.md');
      const outputFail = path.join(tmpDir, 'output-fail.txt');
      const actionFail = await runCmd('bash', ['-c', script], {
        ACTION_PATH: REPO_ROOT,
        RUNNER_TEMP: tmpDir,
        GITHUB_STEP_SUMMARY: summaryFail,
        GITHUB_OUTPUT: outputFail,
        PROBE_URL: staticUrl,
        MCP_PROBE_TOKEN: '',
        PROBE_PUBLIC_MCP: 'false',
        PROBE_ALLOW_HTTP_LOCALHOST: 'true',
        PROBE_TIMEOUT_MS: '10000',
        PROBE_FAIL_ON_ERROR: 'true',
      });
      assert.equal(actionFail.status, 1, 'Expected action.yml fail-on-error to exit 1');
      assert.ok(fs.readFileSync(summaryFail, 'utf8').includes('### Remediation Hints'));
      assert.ok(fs.readFileSync(outputFail, 'utf8').includes('all-passed=false'));
      console.log('PASS (h): action.yml composite step smoke test (pass + fail paths)');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // (i) --fix-snippet for all 3 stacks (standalone + syntax check)
    const snippetTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-probe-snippets-'));
    try {
      for (const stack of ['express', 'cloudflare', 'fastapi']) {
        const res = await runCli(['--fix-snippet', stack]);
        assert.equal(res.status, 0, `Expected exit 0 for --fix-snippet ${stack}, got ${res.status}:\n${res.stderr}`);
        assert.ok(res.stdout.includes('cors-expose-mcp-session-id'), `${stack} missing cors-expose-mcp-session-id`);
        assert.ok(res.stdout.includes('cors-preflight-options'), `${stack} missing cors-preflight-options`);
        assert.ok(res.stdout.includes('trailing-slash-safety'), `${stack} missing trailing-slash-safety`);
        assert.ok(res.stdout.includes('protected-resource-metadata'), `${stack} missing protected-resource-metadata`);
        assert.ok(res.stdout.includes('Access-Control-Expose-Headers'), `${stack} missing Access-Control-Expose-Headers`);
        assert.ok(res.stdout.includes('Mcp-Session-Id'), `${stack} missing Mcp-Session-Id`);
        assert.ok(res.stdout.includes('308'), `${stack} missing HTTP 308 redirect`);
        assert.ok(res.stdout.includes('/.well-known/oauth-protected-resource'), `${stack} missing RFC 9728 route`);
        assert.ok(
          res.stdout.includes('https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/'),
          `${stack} missing middleware generator link`,
        );

        if (stack === 'express' || stack === 'cloudflare') {
          const snippetFile = path.join(snippetTmpDir, `${stack}.mjs`);
          fs.writeFileSync(snippetFile, res.stdout, 'utf8');
          const checkRes = await runCmd(process.execPath, ['--check', snippetFile]);
          assert.equal(checkRes.status, 0, `${stack} snippet failed node --check:\n${checkRes.stderr}`);
        } else if (stack === 'fastapi') {
          const snippetFile = path.join(snippetTmpDir, 'fastapi_fix.py');
          fs.writeFileSync(snippetFile, res.stdout, 'utf8');
          const pyCheck = await runCmd('python3', ['-m', 'py_compile', snippetFile]);
          assert.equal(pyCheck.status, 0, `fastapi snippet failed py_compile:\n${pyCheck.stderr}`);
        }
      }
      console.log('PASS (i): --fix-snippet express|cloudflare|fastapi valid, complete & syntax-checked');
    } finally {
      fs.rmSync(snippetTmpDir, { recursive: true, force: true });
    }

    // (j) --fix-snippet=<stack> with custom URL tailors canonical URI & metadata path offline
    const resTailored = await runCli(['https://api.acme.dev/v2/mcp/', '--fix-snippet=express']);
    assert.equal(resTailored.status, 0, `Expected exit 0 for tailored snippet:\n${resTailored.stderr}`);
    assert.ok(resTailored.stdout.includes('"https://api.acme.dev/v2/mcp"'), 'Expected trailing slash stripped');
    assert.ok(resTailored.stdout.includes('"/.well-known/oauth-protected-resource/v2/mcp"'), 'Expected path-inserted PRM path');
    console.log('PASS (j): --fix-snippet=<stack> with custom URL tailors canonical URI & PRM path offline');

    // (k) --fix-snippet error handling (invalid stack, missing stack, conflicting output flags)
    const resBadStack = await runCli(['--fix-snippet', 'django']);
    assert.equal(resBadStack.status, 1, 'Expected exit 1 for unsupported stack');
    assert.ok(resBadStack.stderr.includes('Invalid --fix-snippet stack'));

    const resMissingStack = await runCli(['--fix-snippet']);
    assert.equal(resMissingStack.status, 1, 'Expected exit 1 for missing stack');
    assert.ok(resMissingStack.stderr.includes('Missing value for --fix-snippet'));

    const resConflict = await runCli(['--fix-snippet', 'cloudflare', '--json']);
    assert.equal(resConflict.status, 1, 'Expected exit 1 when combining --fix-snippet with --json');
    assert.ok(resConflict.stderr.includes('cannot be combined'));
    console.log('PASS (k): --fix-snippet invalid/missing stack & conflicting flag guards');

    // (l) Additive advisory check: HTTPS_DOWNGRADE_REDIRECT (helper + end-to-end https:// stub)
    assert.deepEqual(ADVISORY_CHECK_IDS, [
      'HTTPS_DOWNGRADE_REDIRECT',
      'BROWSER_ORIGIN_BLOCKED',
      'SSRF_METADATA_TARGET',
    ]);
    for (const status of [301, 302, 303, 307, 308]) {
      const hit = evaluateHttpsDowngradeRedirect({
        targetProtocol: 'https:',
        status,
        location: 'http://api.example.com/mcp',
        trailingSlashUrl: 'https://api.example.com/mcp/',
        canonicalUrl: 'https://api.example.com/mcp',
        trailingPath: '/mcp/',
      });
      assert.equal(hit.id, 'HTTPS_DOWNGRADE_REDIRECT');
      assert.equal(hit.status, 'FAIL');
      assert.equal(hit.severity, 'warning');
      assert.ok(hit.detail.includes(`HTTP ${status}`));
      assert.ok(hit.detail.includes('http://api.example.com/mcp'));
      assert.ok(hit.remediation.includes('uvicorn --proxy-headers'));
    }
    const cleanHttpsRedirect = evaluateHttpsDowngradeRedirect({
      targetProtocol: 'https:',
      status: 308,
      location: 'https://api.example.com/mcp',
      trailingSlashUrl: 'https://api.example.com/mcp/',
      canonicalUrl: 'https://api.example.com/mcp',
      trailingPath: '/mcp/',
    });
    assert.equal(cleanHttpsRedirect.status, 'PASS');
    const cleanRelativeRedirect = evaluateHttpsDowngradeRedirect({
      targetProtocol: 'https:',
      status: 308,
      location: '/mcp',
      trailingSlashUrl: 'https://api.example.com/mcp/',
      canonicalUrl: 'https://api.example.com/mcp',
      trailingPath: '/mcp/',
    });
    assert.equal(cleanRelativeRedirect.status, 'PASS');
    const httpLoopbackSkip = evaluateHttpsDowngradeRedirect({
      targetProtocol: 'http:',
      status: 307,
      location: 'http://127.0.0.1:8080/mcp',
      trailingSlashUrl: 'http://127.0.0.1:8080/mcp/',
      canonicalUrl: 'http://127.0.0.1:8080/mcp',
      trailingPath: '/mcp/',
    });
    assert.equal(httpLoopbackSkip.status, 'SKIP');

    // End-to-end runProbe() check with mocked globalThis.fetch for https:// downgrade vs clean 308
    const originalFetch = globalThis.fetch;
    const makeMockHttpsFetch = (slashStatus, slashLocation) => async (url, init = {}) => {
      const u = new URL(String(url));
      const method = (init.method || 'GET').toUpperCase();
      if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
        return new Response(JSON.stringify({
          resource: 'https://proxy.example.com/mcp',
          authorization_servers: ['https://proxy.example.com'],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (u.pathname === '/.well-known/oauth-authorization-server') {
        return new Response(JSON.stringify({
          issuer: 'https://proxy.example.com',
          authorization_endpoint: 'https://proxy.example.com/oauth/authorize',
          token_endpoint: 'https://proxy.example.com/oauth/token',
          code_challenge_methods_supported: ['S256'],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (u.pathname === '/mcp/' && method === 'POST') {
        return new Response(null, { status: slashStatus, headers: { location: slashLocation } });
      }
      if (u.pathname === '/mcp' && method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: {
            'access-control-allow-origin': 'https://claude.ai',
            'access-control-allow-methods': 'POST, OPTIONS',
            'access-control-allow-headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
            'access-control-expose-headers': 'Mcp-Session-Id',
          },
        });
      }
      if (u.pathname === '/mcp' && method === 'POST') {
        return new Response(JSON.stringify({ error: 'unauthorized' }), {
          status: 401,
          headers: {
            'content-type': 'application/json',
            'www-authenticate': 'Bearer resource_metadata="https://proxy.example.com/.well-known/oauth-protected-resource/mcp"',
            'access-control-expose-headers': 'Mcp-Session-Id',
          },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    try {
      globalThis.fetch = makeMockHttpsFetch(307, 'http://proxy.example.com/mcp');
      const downReport = await runProbe('https://proxy.example.com/mcp');
      const downCheck = downReport.advisoryChecks.find((c) => c.id === 'HTTPS_DOWNGRADE_REDIRECT');
      assert.equal(downCheck.status, 'FAIL');
      assert.equal(downCheck.severity, 'warning');
      assert.ok(downReport.warnings.some((w) => w.id === 'HTTPS_DOWNGRADE_REDIRECT'));
      assert.equal(downReport.summary.total, 10, 'Canonical 10-check total must remain unchanged');
      assert.ok(formatTextReport(downReport).includes('Advisory Warnings:'));
      assert.ok(formatTextReport(downReport).includes('HTTPS_DOWNGRADE_REDIRECT'));
      assert.ok(formatMarkdownReport(downReport).includes('### Advisory Warnings'));
      assert.ok(formatMarkdownReport(downReport).includes('HTTPS_DOWNGRADE_REDIRECT'));

      globalThis.fetch = makeMockHttpsFetch(308, 'https://proxy.example.com/mcp');
      const okReport = await runProbe('https://proxy.example.com/mcp');
      const okCheck = okReport.advisoryChecks.find((c) => c.id === 'HTTPS_DOWNGRADE_REDIRECT');
      assert.equal(okCheck.status, 'PASS');
      assert.equal(okReport.warnings.length, 0);
      assert.equal(okReport.summary.score, '7/7');
      assert.equal(okReport.summary.allPassed, true);
      assert.ok(!formatTextReport(okReport).includes('Advisory Warnings:'));
      assert.ok(!formatMarkdownReport(okReport).includes('### Advisory Warnings'));
    } finally {
      globalThis.fetch = originalFetch;
    }
    console.log('PASS (l): HTTPS_DOWNGRADE_REDIRECT catches 301/302/303/307/308 http:// downgrades and passes clean HTTPS 308');

    // (m) Additive advisory check: BROWSER_ORIGIN_BLOCKED (helper + live mock server CLI)
    for (const noOriginStatus of [200, 204, 401]) {
      const blocked = evaluateBrowserOriginBlocked({
        origin: 'https://claude.ai',
        noOriginStatus,
        originStatus: 403,
      });
      assert.equal(blocked.id, 'BROWSER_ORIGIN_BLOCKED');
      assert.equal(blocked.status, 'FAIL');
      assert.equal(blocked.severity, 'warning');
      assert.ok(blocked.detail.includes(`HTTP ${noOriginStatus}`));
      assert.ok(blocked.detail.includes('HTTP 403'));
    }
    assert.equal(
      evaluateBrowserOriginBlocked({ origin: 'https://claude.ai', noOriginStatus: 200, originStatus: 200 }).status,
      'PASS',
    );
    assert.equal(
      evaluateBrowserOriginBlocked({ origin: 'https://claude.ai', noOriginStatus: 403, originStatus: 403 }).status,
      'SKIP',
    );

    const strictOriginServer = http.createServer(async (req, res) => {
      const pathname = (req.url || '/').split('?')[0];
      if (pathname === '/mcp/') {
        res.writeHead(404);
        res.end();
        return;
      }
      if (req.method === 'OPTIONS' && pathname === '/mcp') {
        res.writeHead(204, {
          'access-control-allow-origin': 'https://allowed.internal',
          'access-control-allow-methods': 'POST, OPTIONS',
          'access-control-allow-headers': 'Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
          'access-control-expose-headers': 'Mcp-Session-Id',
        });
        res.end();
        return;
      }
      if (req.method === 'POST' && pathname === '/mcp') {
        if (req.headers.origin === 'https://claude.ai') {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'origin not allowed' }));
          return;
        }
        const raw = await readBody(req);
        const body = JSON.parse(raw);
        if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Invalid Request' }, id: null }));
          return;
        }
        if (body.method === 'notifications/initialized') {
          res.writeHead(202);
          res.end();
          return;
        }
        if (body.method === 'initialize') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'access-control-expose-headers': 'Mcp-Session-Id',
          });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              protocolVersion: '2025-03-26',
              capabilities: { tools: {} },
              serverInfo: { name: 'mock-strict-origin', version: '1.0.0' },
            },
          }));
          return;
        }
        if (body.method === 'tools/list') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              tools: [
                {
                  name: 'ping',
                  description: 'Health check',
                  inputSchema: { type: 'object', properties: {} },
                  annotations: { readOnlyHint: true, destructiveHint: false },
                },
              ],
            },
          }));
          return;
        }
      }
      res.writeHead(404);
      res.end();
    });

    const strictPort = await listen(strictOriginServer);
    try {
      const strictUrl = `http://127.0.0.1:${strictPort}/mcp`;
      const resStrictJson = await runCli([strictUrl, '--allow-http-localhost', '--public-mcp', '--json']);
      assert.equal(resStrictJson.status, 0, `Additive warning must preserve exit 0 for 7/7 canonical score:\n${resStrictJson.stderr}`);
      const strictJson = JSON.parse(resStrictJson.stdout);
      assert.equal(strictJson.summary.score, '7/7');
      assert.equal(strictJson.summary.allPassed, true);
      const originCheck = strictJson.advisoryChecks.find((c) => c.id === 'BROWSER_ORIGIN_BLOCKED');
      assert.equal(originCheck.status, 'FAIL');
      assert.equal(originCheck.severity, 'warning');
      assert.equal(originCheck.evidence.noOriginStatus, 200);
      assert.equal(originCheck.evidence.originStatus, 403);
      assert.ok(strictJson.warnings.some((w) => w.id === 'BROWSER_ORIGIN_BLOCKED'));

      const resStrictMd = await runCli([strictUrl, '--allow-http-localhost', '--public-mcp', '--markdown']);
      assert.equal(resStrictMd.status, 0);
      assert.ok(resStrictMd.stdout.includes('### Advisory Warnings'));
      assert.ok(resStrictMd.stdout.includes('BROWSER_ORIGIN_BLOCKED'));

      // Confirm compliant server has clean PASS for BROWSER_ORIGIN_BLOCKED and no warnings
      assert.equal(parsedJson.advisoryChecks.find((c) => c.id === 'BROWSER_ORIGIN_BLOCKED').status, 'PASS');
      assert.equal(parsedJson.warnings.length, 0);
    } finally {
      await close(strictOriginServer);
    }
    console.log('PASS (m): BROWSER_ORIGIN_BLOCKED catches Origin 403 rejections while preserving 7/7 canonical scoring');

    // (n) classifyBlockedSsrfHost: RFC 1918 private & 0.0.0.0/8
    for (const host of ['10.0.0.1', '10.255.255.254', '172.16.0.1', '172.31.255.254', '192.168.0.1', '192.168.1.50']) {
      assert.equal(classifyBlockedSsrfHost(host), 'rfc1918-private', `Expected rfc1918-private for ${host}`);
    }
    assert.equal(classifyBlockedSsrfHost('0.0.0.0'), 'unspecified-ipv4');
    assert.equal(classifyBlockedSsrfHost('0.10.20.30'), 'unspecified-ipv4');
    assert.equal(classifyBlockedSsrfHost('172.15.255.254'), null);
    assert.equal(classifyBlockedSsrfHost('172.32.0.1'), null);
    console.log('PASS (n): classifyBlockedSsrfHost blocks RFC 1918 & 0.0.0.0/8 and spares adjacent public IPv4');

    // (o) classifyBlockedSsrfHost: 169.254.0.0/16 IMDS & cloud metadata hostnames + encoded IPv4
    for (const host of ['169.254.169.254', '169.254.0.1', '169.254.170.2', '2852039166', '0xa9fea9fe', '0251.0376.0251.0376']) {
      assert.equal(classifyBlockedSsrfHost(host), 'imds-link-local', `Expected imds-link-local for ${host}`);
    }
    for (const host of [
      'metadata.google.internal',
      'METADATA.GOOGLE.INTERNAL.',
      'sub.metadata.google.internal',
      'metadata.goog',
      'instance-data',
      'instance-data.ec2.internal',
      'http://metadata.google.internal/computeMetadata/v1/',
    ]) {
      assert.equal(classifyBlockedSsrfHost(host), 'cloud-metadata-host', `Expected cloud-metadata-host for ${host}`);
    }
    console.log('PASS (o): classifyBlockedSsrfHost blocks 169.254.0.0/16 IMDS, metadata hostnames & encoded IPv4');

    // (p) classifyBlockedSsrfHost: RFC 6598 CGNAT 100.64.0.0/10
    for (const host of ['100.64.0.0', '100.64.0.1', '100.100.100.200', '100.127.255.254']) {
      assert.equal(classifyBlockedSsrfHost(host), 'cgnat-rfc6598', `Expected cgnat-rfc6598 for ${host}`);
    }
    assert.equal(classifyBlockedSsrfHost('100.63.255.254'), null);
    assert.equal(classifyBlockedSsrfHost('100.128.0.0'), null);
    console.log('PASS (p): classifyBlockedSsrfHost blocks RFC 6598 CGNAT 100.64.0.0/10 and spares 100.63.255.254');

    // (q) classifyBlockedSsrfHost: Node 22 hex & dotted IPv4-mapped IPv6 ::ffff:0:0/96
    assert.equal(classifyBlockedSsrfHost('[::ffff:a9fe:a9fe]'), 'ipv4-mapped-ipv6:imds-link-local');
    assert.equal(classifyBlockedSsrfHost('::ffff:169.254.169.254'), 'ipv4-mapped-ipv6:imds-link-local');
    assert.equal(classifyBlockedSsrfHost('[::ffff:a00:1]'), 'ipv4-mapped-ipv6:rfc1918-private');
    assert.equal(classifyBlockedSsrfHost('::ffff:10.0.0.1'), 'ipv4-mapped-ipv6:rfc1918-private');
    assert.equal(classifyBlockedSsrfHost('[::ffff:6440:1]'), 'ipv4-mapped-ipv6:cgnat-rfc6598');
    assert.equal(classifyBlockedSsrfHost('[::ffff:7f00:1]'), 'ipv4-mapped-ipv6:loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('::ffff:127.0.0.1'), 'ipv4-mapped-ipv6:loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('[::ffff:0:0]'), 'ipv4-mapped-ipv6:unspecified-ipv4');
    assert.equal(classifyBlockedSsrfHost('[::ffff:101:101]'), null);
    assert.equal(classifyBlockedSsrfHost('::ffff:1.1.1.1'), null);
    console.log('PASS (q): classifyBlockedSsrfHost blocks hex & dotted ::ffff:0:0/96 private/IMDS/loopback bypasses');

    // (r) classifyBlockedSsrfHost: RFC 6052 NAT64 64:ff9b::/96
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::a9fe:a9fe]'), 'nat64-rfc6052:imds-link-local');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::169.254.169.254]'), 'nat64-rfc6052:imds-link-local');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::a00:1]'), 'nat64-rfc6052:rfc1918-private');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::10.0.0.1]'), 'nat64-rfc6052:rfc1918-private');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::6440:1]'), 'nat64-rfc6052:cgnat-rfc6598');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::7f00:1]'), 'nat64-rfc6052:loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::101:101]'), null);
    assert.equal(classifyBlockedSsrfHost('[64:ff9b::1.1.1.1]'), null);
    console.log('PASS (r): classifyBlockedSsrfHost blocks private NAT64 64:ff9b::/96 and spares [64:ff9b::101:101]');

    // (s) classifyBlockedSsrfHost: IPv6 ULA fc00::/7, link-local fe80::/10 (incl. zone ID), and ::
    assert.equal(classifyBlockedSsrfHost('[::]'), 'unspecified-ipv6');
    assert.equal(classifyBlockedSsrfHost('::'), 'unspecified-ipv6');
    assert.equal(classifyBlockedSsrfHost('0:0:0:0:0:0:0:0'), 'unspecified-ipv6');
    assert.equal(classifyBlockedSsrfHost('[fc00::1]'), 'ipv6-ula');
    assert.equal(classifyBlockedSsrfHost('[fd12:3456:789a::1]'), 'ipv6-ula');
    assert.equal(classifyBlockedSsrfHost('[fe80::1]'), 'ipv6-link-local');
    assert.equal(classifyBlockedSsrfHost('fe80::1%eth0'), 'ipv6-link-local');
    assert.equal(classifyBlockedSsrfHost('[febf::1]'), 'ipv6-link-local');
    assert.equal(classifyBlockedSsrfHost('[fec0::1]'), null);
    assert.equal(classifyBlockedSsrfHost('[2001:db8::1]'), null);
    console.log('PASS (s): classifyBlockedSsrfHost blocks IPv6 ULA, link-local (with zone ID) & ::');

    // (t) classifyBlockedSsrfHost: explicitly spares dev loopback & public hosts
    for (const allowed of [
      'localhost',
      'dev.localhost',
      'api.sub.localhost.',
      '127.0.0.1',
      'http://127.0.0.1:8080/mcp',
      '[::1]',
      '::1',
      'mcp.example.com',
      '100.63.255.254',
      '[64:ff9b::101:101]',
      'https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/mcp',
    ]) {
      assert.equal(classifyBlockedSsrfHost(allowed), null, `Expected allowed (null) for ${allowed}`);
    }
    assert.equal(evaluateSsrfMetadataTarget({ findings: [], checked: true }).status, 'PASS');
    assert.equal(evaluateSsrfMetadataTarget({ findings: [], checked: false }).status, 'SKIP');
    console.log('PASS (t): classifyBlockedSsrfHost spares explicit dev loopback & public hosts');

    // (u) Outgoing metadata fetch guard: blocked WWW-Authenticate resource_metadata & PRM fields never fetched
    const ssrfSavedFetch = globalThis.fetch;
    try {
      let blockedFetchCount = 0;
      const blockedHosts = new Set([
        '169.254.169.254',
        '10.0.0.5',
        'metadata.google.internal',
        '[64:ff9b::a9fe:a9fe]',
        '[fc00::1]',
      ]);

      // Case u1: WWW-Authenticate resource_metadata points to IMDS 169.254.169.254
      globalThis.fetch = async (url, init = {}) => {
        const u = new URL(String(url));
        const method = (init.method || 'GET').toUpperCase();
        if (blockedHosts.has(u.hostname.toLowerCase())) {
          blockedFetchCount += 1;
          throw new Error(`SSRF LEAK: attempted outbound fetch to ${url}`);
        }
        if (u.pathname === '/mcp/' && method === 'POST') {
          return new Response(null, { status: 404 });
        }
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://169.254.169.254/latest/meta-data/"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };

      const rmSsrfReport = await runProbe('https://evil-rm.example.com/mcp');
      assert.equal(blockedFetchCount, 0, 'Outbound fetch to blocked IMDS resource_metadata must be skipped');
      assert.equal(rmSsrfReport.summary.total, 10, 'Canonical 10-check total must remain unchanged');
      const rmSsrfWarn = rmSsrfReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(rmSsrfWarn.status, 'FAIL');
      assert.equal(rmSsrfWarn.severity, 'warning');
      assert.equal(rmSsrfWarn.evidence.fetchBlockedCount, 1);
      assert.ok(rmSsrfReport.warnings.some((w) => w.id === 'SSRF_METADATA_TARGET'));
      assert.ok(formatTextReport(rmSsrfReport).includes('SSRF_METADATA_TARGET'));
      assert.ok(formatMarkdownReport(rmSsrfReport).includes('SSRF_METADATA_TARGET'));

      // Case u2: PRM.resource & PRM.authorization_servers[] point to blocked SSRF targets
      blockedFetchCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        const u = new URL(String(url));
        const method = (init.method || 'GET').toUpperCase();
        if (blockedHosts.has(u.hostname.toLowerCase())) {
          blockedFetchCount += 1;
          throw new Error(`SSRF LEAK: attempted outbound fetch to ${url}`);
        }
        if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
          return new Response(JSON.stringify({
            resource: 'https://metadata.google.internal/computeMetadata/v1/',
            authorization_servers: [
              'https://10.0.0.5/oauth',
              'https://[64:ff9b::a9fe:a9fe]/oauth',
              'https://[fc00::1]/oauth',
            ],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/mcp/' && method === 'POST') {
          return new Response(null, { status: 404 });
        }
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://evil-prm.example.com/.well-known/oauth-protected-resource/mcp"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };

      const prmSsrfReport = await runProbe('https://evil-prm.example.com/mcp');
      assert.equal(blockedFetchCount, 0, 'Outbound fetches to blocked PRM authorization_servers must be skipped');
      const prmSsrfWarn = prmSsrfReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(prmSsrfWarn.status, 'FAIL');
      assert.equal(prmSsrfWarn.evidence.blockedTargets.length, 4);
      assert.equal(prmSsrfWarn.evidence.fetchBlockedCount, 3);
      assert.ok(prmSsrfReport.warnings.some((w) => w.id === 'SSRF_METADATA_TARGET'));
    } finally {
      globalThis.fetch = ssrfSavedFetch;
    }
    console.log('PASS (u): SSRF_METADATA_TARGET blocks outbound metadata fetches (fetchCount === 0) for IMDS, RFC1918, NAT64 & ULA');

    // (v) Public NAT64/CGNAT-adjacent, loopback dev, and public-mcp sparing checks
    const spareSavedFetch = globalThis.fetch;
    try {
      let publicAsFetchCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        const u = new URL(String(url));
        const method = (init.method || 'GET').toUpperCase();
        if (u.hostname === '[64:ff9b::101:101]' && u.pathname === '/.well-known/oauth-authorization-server') {
          publicAsFetchCount += 1;
          return new Response(JSON.stringify({
            issuer: 'https://[64:ff9b::101:101]',
            authorization_endpoint: 'https://[64:ff9b::101:101]/authorize',
            token_endpoint: 'https://[64:ff9b::101:101]/token',
            code_challenge_methods_supported: ['S256'],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
          return new Response(JSON.stringify({
            resource: 'https://100.63.255.254/mcp',
            authorization_servers: ['https://[64:ff9b::101:101]'],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/mcp/' && method === 'POST') {
          return new Response(null, { status: 308, headers: { location: 'https://100.63.255.254/mcp' } });
        }
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://100.63.255.254/.well-known/oauth-protected-resource/mcp"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };

      const spareReport = await runProbe('https://100.63.255.254/mcp');
      assert.equal(publicAsFetchCount, 1, 'Public NAT64 [64:ff9b::101:101] AS metadata must still be fetched');
      assert.equal(spareReport.summary.score, '7/7');
      assert.equal(spareReport.summary.allPassed, true);
      assert.equal(spareReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'PASS');
      assert.equal(spareReport.warnings.length, 0);

      // Verify loopback compliant server (from test b) also passed SSRF_METADATA_TARGET with 0 warnings
      assert.equal(parsedJson.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'PASS');
      assert.equal(parsedJson.warnings.length, 0);

      // Verify --public-mcp skips SSRF_METADATA_TARGET cleanly with 0 warnings
      assert.equal(pubJson.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'SKIP');
      assert.equal(pubJson.warnings.length, 0);
    } finally {
      globalThis.fetch = spareSavedFetch;
    }
    console.log('PASS (v): Public NAT64/100.63.255.254 & loopback dev URLs fetched cleanly; --public-mcp skips with 0 warnings');

    // (w) validateProbeTargetUrl always rejects non-http(s) schemes and credentialed (@) URLs even with allowPrivate: true
    for (const badScheme of ['file:///etc/passwd', 'gopher://127.0.0.1:6379/', 'ftp://example.com/mcp', 'javascript:alert(1)']) {
      assert.throws(() => validateProbeTargetUrl(badScheme), /Blocked unsafe URL scheme/);
      assert.throws(() => validateProbeTargetUrl(badScheme, { allowPrivate: true }), /Blocked unsafe URL scheme/);
    }
    for (const credUrl of ['https://user:pass@mcp.example.com/mcp', 'http://token@10.0.0.1/mcp', 'https://a@b@mcp.example.com/mcp']) {
      assert.throws(() => validateProbeTargetUrl(credUrl), /userinfo \(@\)/);
      assert.throws(() => validateProbeTargetUrl(credUrl, { allowPrivate: true }), /userinfo \(@\)/);
    }
    assert.throws(() => validateProbeTargetUrl(''), /required/);
    console.log('PASS (w): validateProbeTargetUrl always rejects non-http(s) schemes & userinfo (@) even with allowPrivate: true');

    // Helper for verifying pre-flight SSRF blocks guarantee fetchCount === 0
    const assertPreflightBlocked = async (urls, expectedReasonPart, label) => {
      const saved = globalThis.fetch;
      let fetchCount = 0;
      globalThis.fetch = async (url) => {
        fetchCount += 1;
        throw new Error(`SSRF LEAK (${label}): dialed ${url}`);
      };
      try {
        for (const target of urls) {
          const report = await runProbe(target);
          assert.equal(fetchCount, 0, `${label}: expected fetchCount === 0 for ${target}`);
          assert.equal(report.summary.allPassed, false, `${label}: expected allPassed=false for ${target}`);
          assert.equal(report.summary.total, 10, `${label}: expected 10 total checks for ${target}`);
          assert.equal(report.checks[0].status, 'FAIL', `${label}: expected Check 1 FAIL for ${target}`);
          assert.ok(report.checks[0].detail.includes(expectedReasonPart), `${label}: expected "${expectedReasonPart}" in Check 1 detail for ${target}, got: ${report.checks[0].detail}`);
          assert.ok(report.checks[0].detail.includes('--allow-private'), `${label}: expected --allow-private hint for ${target}`);
          assert.equal(report.checks.slice(1).every((c) => c.status === 'SKIP'), true, `${label}: expected checks 2-10 SKIP for ${target}`);
          const ssrfWarn = report.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
          assert.equal(ssrfWarn.status, 'FAIL', `${label}: expected SSRF_METADATA_TARGET FAIL for ${target}`);
          assert.equal(ssrfWarn.evidence.fetchBlockedCount, 1, `${label}: expected fetchBlockedCount=1 for ${target}`);
        }
      } finally {
        globalThis.fetch = saved;
      }
    };

    // (x) Pre-flight blocks IMDS 169.254.169.254 & encoded forms with fetchCount === 0
    await assertPreflightBlocked(
      ['http://169.254.169.254/latest/meta-data/', 'https://169.254.169.254/mcp', 'http://2852039166/mcp', 'http://0xa9fea9fe/mcp'],
      'imds-link-local',
      'IMDS',
    );
    console.log('PASS (x): Pre-flight egress guard blocks IMDS 169.254.169.254 & encoded forms (fetchCount === 0)');

    // (y) Pre-flight blocks cloud metadata hostnames with fetchCount === 0
    await assertPreflightBlocked(
      [
        'https://metadata.google.internal/computeMetadata/v1/',
        'http://metadata.goog/mcp',
        'http://instance-data/latest/meta-data/',
        'https://instance-data.ec2.internal/mcp',
        'https://sub.metadata.google.internal/mcp',
      ],
      'cloud-metadata-host',
      'cloud-metadata',
    );
    console.log('PASS (y): Pre-flight egress guard blocks cloud metadata hostnames (fetchCount === 0)');

    // (z) Pre-flight blocks RFC 1918 & octal 012.0.0.1 with fetchCount === 0
    await assertPreflightBlocked(
      ['https://10.0.0.1/mcp', 'https://172.16.0.1/mcp', 'https://192.168.1.50/mcp', 'https://012.0.0.1/mcp'],
      'rfc1918-private',
      'RFC1918',
    );
    console.log('PASS (z): Pre-flight egress guard blocks RFC 1918 & octal 012.0.0.1 (fetchCount === 0)');

    // (aa) Pre-flight blocks CGNAT 100.64.0.0/10 with fetchCount === 0
    await assertPreflightBlocked(
      ['https://100.64.0.1/mcp', 'https://100.100.100.200/mcp', 'https://100.127.255.254/mcp'],
      'cgnat-rfc6598',
      'CGNAT',
    );
    console.log('PASS (aa): Pre-flight egress guard blocks CGNAT 100.64.0.0/10 (fetchCount === 0)');

    // (ab) Pre-flight blocks 0.0.0.0/8 and :: unspecified addresses with fetchCount === 0
    await assertPreflightBlocked(['http://0.0.0.0/mcp', 'https://0.10.20.30/mcp'], 'unspecified-ipv4', 'unspecified-v4');
    await assertPreflightBlocked(['http://[::]/mcp', 'https://[0:0:0:0:0:0:0:0]/mcp'], 'unspecified-ipv6', 'unspecified-v6');
    console.log('PASS (ab): Pre-flight egress guard blocks 0.0.0.0/8 & :: unspecified targets (fetchCount === 0)');

    // (ac) Pre-flight blocks 127.0.0.2+ loopback aliases while sparing 127.0.0.1
    assert.equal(classifyBlockedSsrfHost('127.0.0.2'), 'loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('127.1.2.3'), 'loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('0x7f000002'), 'loopback-bypass');
    assert.equal(classifyBlockedSsrfHost('127.0.0.1'), null);
    await assertPreflightBlocked(
      ['http://127.0.0.2:8080/mcp', 'https://127.1.2.3/mcp', 'http://0x7f000002/mcp', 'https://[::ffff:127.0.0.2]/mcp'],
      'loopback-bypass',
      'loopback-alias',
    );
    console.log('PASS (ac): Pre-flight egress guard blocks 127.0.0.2+ aliases (fetchCount === 0) while sparing 127.0.0.1');

    // (ad) Pre-flight blocks dotted & hex IPv4-mapped IPv6 with fetchCount === 0
    await assertPreflightBlocked(
      ['https://[::ffff:169.254.169.254]/mcp', 'https://[::ffff:a9fe:a9fe]/mcp', 'https://[::ffff:10.0.0.1]/mcp', 'https://[::ffff:7f00:1]/mcp'],
      'ipv4-mapped-ipv6:',
      'ipv4-mapped-ipv6',
    );
    console.log('PASS (ad): Pre-flight egress guard blocks dotted & hex IPv4-mapped IPv6 (fetchCount === 0)');

    // (ae) Pre-flight blocks NAT64 64:ff9b:: private/IMDS/loopback with fetchCount === 0
    await assertPreflightBlocked(
      ['https://[64:ff9b::a9fe:a9fe]/mcp', 'https://[64:ff9b::169.254.169.254]/mcp', 'https://[64:ff9b::a00:1]/mcp', 'https://[64:ff9b::7f00:1]/mcp'],
      'nat64-rfc6052:',
      'NAT64',
    );
    console.log('PASS (ae): Pre-flight egress guard blocks private NAT64 64:ff9b:: targets (fetchCount === 0)');

    // (af) Pre-flight blocks IPv6 ULA fc00::/7 with fetchCount === 0
    await assertPreflightBlocked(['https://[fc00::1]/mcp', 'https://[fd12:3456:789a::1]/mcp'], 'ipv6-ula', 'IPv6-ULA');
    console.log('PASS (af): Pre-flight egress guard blocks IPv6 ULA fc00::/7 (fetchCount === 0)');

    // (ag) Pre-flight blocks IPv6 link-local fe80::/10 including zone IDs (%eth0, %25eth0) with fetchCount === 0
    await assertPreflightBlocked(
      ['https://[fe80::1]/mcp', 'http://[fe80::1%eth0]/mcp', 'http://[fe80::1%25eth0]/mcp'],
      'ipv6-link-local',
      'IPv6-link-local',
    );
    console.log('PASS (ag): Pre-flight egress guard blocks IPv6 link-local fe80::/10 & zone IDs (fetchCount === 0)');

    // (ah) WWW-Authenticate resource_metadata with unparseable IPv6 zone ID triggers SSRF_METADATA_TARGET FAIL
    const savedFetchAh = globalThis.fetch;
    try {
      let zoneDialCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        const s = String(url);
        if (s.includes('fe80')) {
          zoneDialCount += 1;
          throw new Error(`SSRF LEAK: dialed zone-ID URL ${s}`);
        }
        const u = new URL(s);
        const method = (init.method || 'GET').toUpperCase();
        if (u.pathname === '/mcp/' && method === 'POST') return new Response(null, { status: 404 });
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://[fe80::1%eth0]/.well-known/oauth-protected-resource"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };
      const zoneReport = await runProbe('https://zone-rm.example.com/mcp');
      assert.equal(zoneDialCount, 0);
      const zoneWarn = zoneReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(zoneWarn.status, 'FAIL');
      assert.equal(zoneWarn.evidence.blockedTargets[0].reason, 'ipv6-link-local');
      assert.equal(zoneWarn.evidence.fetchBlockedCount, 1);
    } finally {
      globalThis.fetch = savedFetchAh;
    }
    console.log('PASS (ah): WWW-Authenticate resource_metadata with IPv6 zone ID blocked with fetchCount === 0');

    // (ai) Trailing-slash /mcp/ redirect to IMDS/metadata host is never followed and triggers SSRF_METADATA_TARGET FAIL
    const savedFetchAi = globalThis.fetch;
    try {
      let blockedRedirectDials = 0;
      for (const [redirStatus, redirLoc] of [
        [308, 'https://169.254.169.254/latest/meta-data/'],
        [307, 'http://metadata.google.internal/computeMetadata/v1/'],
        [302, 'http://[fe80::1%eth0]/mcp'],
      ]) {
        blockedRedirectDials = 0;
        globalThis.fetch = async (url, init = {}) => {
          const s = String(url);
          if (s.includes('169.254.169.254') || s.includes('metadata.google.internal') || s.includes('fe80')) {
            blockedRedirectDials += 1;
            throw new Error(`SSRF LEAK: followed redirect to ${s}`);
          }
          const u = new URL(s);
          const method = (init.method || 'GET').toUpperCase();
          if (u.pathname === '/mcp/' && method === 'POST') {
            return new Response(null, { status: redirStatus, headers: { location: redirLoc } });
          }
          if (u.pathname === '/mcp' && method === 'OPTIONS') {
            return new Response(null, {
              status: 204,
              headers: {
                'access-control-allow-origin': 'https://claude.ai',
                'access-control-allow-methods': 'POST, OPTIONS',
                'access-control-allow-headers': 'Authorization, Content-Type',
                'access-control-expose-headers': 'Mcp-Session-Id',
              },
            });
          }
          if (u.pathname === '/mcp' && method === 'POST') {
            return new Response(JSON.stringify({ error: 'unauthorized' }), {
              status: 401,
              headers: {
                'content-type': 'application/json',
                'www-authenticate': 'Bearer resource_metadata="https://redir-slash.example.com/.well-known/oauth-protected-resource/mcp"',
                'access-control-expose-headers': 'Mcp-Session-Id',
              },
            });
          }
          return new Response('Not found', { status: 404 });
        };
        const r = await runProbe('https://redir-slash.example.com/mcp');
        assert.equal(blockedRedirectDials, 0);
        assert.equal(r.checks.find((c) => c.id === 'trailing-slash-safety').status, 'FAIL');
        const w = r.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
        assert.equal(w.status, 'FAIL');
        assert.ok(w.evidence.blockedTargets.some((t) => t.field === 'trailing-slash.Location' && t.fetchSkipped));
      }
    } finally {
      globalThis.fetch = savedFetchAi;
    }
    console.log('PASS (ai): Trailing-slash 308/307/302 redirect to IMDS/metadata/link-local blocked (fetchCount === 0)');

    // (aj) PRM 302 redirect to RFC 1918 / NAT64 is never followed and triggers SSRF_METADATA_TARGET FAIL
    const savedFetchAj = globalThis.fetch;
    try {
      let prmRedirDials = 0;
      globalThis.fetch = async (url, init = {}) => {
        const s = String(url);
        if (s.includes('10.0.0.5') || s.includes('64:ff9b::a9fe:a9fe')) {
          prmRedirDials += 1;
          throw new Error(`SSRF LEAK: followed PRM redirect to ${s}`);
        }
        const u = new URL(s);
        const method = (init.method || 'GET').toUpperCase();
        if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
          return new Response(null, { status: 302, headers: { location: 'https://[64:ff9b::a9fe:a9fe]/prm.json' } });
        }
        if (u.pathname === '/mcp/' && method === 'POST') return new Response(null, { status: 404 });
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://redir-prm.example.com/.well-known/oauth-protected-resource/mcp"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };
      const prmRedirReport = await runProbe('https://redir-prm.example.com/mcp');
      assert.equal(prmRedirDials, 0);
      assert.equal(prmRedirReport.checks.find((c) => c.id === 'protected-resource-metadata').status, 'FAIL');
      const prmRedirWarn = prmRedirReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(prmRedirWarn.status, 'FAIL');
      assert.ok(prmRedirWarn.evidence.blockedTargets.some((t) => t.field === 'PRM.redirect.Location' && t.reason === 'nat64-rfc6052:imds-link-local'));
    } finally {
      globalThis.fetch = savedFetchAj;
    }
    console.log('PASS (aj): PRM 302 redirect to NAT64 IMDS blocked (fetchCount === 0) with SSRF_METADATA_TARGET FAIL');

    // (ak) AS metadata 307 redirect to IMDS is never followed and triggers SSRF_METADATA_TARGET FAIL
    const savedFetchAk = globalThis.fetch;
    try {
      let asRedirDials = 0;
      globalThis.fetch = async (url, init = {}) => {
        const s = String(url);
        if (s.includes('169.254.169.254')) {
          asRedirDials += 1;
          throw new Error(`SSRF LEAK: followed AS redirect to ${s}`);
        }
        const u = new URL(s);
        const method = (init.method || 'GET').toUpperCase();
        if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
          return new Response(JSON.stringify({
            resource: 'https://redir-as.example.com/mcp',
            authorization_servers: ['https://redir-as.example.com'],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname.includes('oauth-authorization-server') || u.pathname.includes('openid-configuration')) {
          return new Response(null, { status: 307, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
        }
        if (u.pathname === '/mcp/' && method === 'POST') return new Response(null, { status: 404 });
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://redir-as.example.com/.well-known/oauth-protected-resource/mcp"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };
      const asRedirReport = await runProbe('https://redir-as.example.com/mcp');
      assert.equal(asRedirDials, 0);
      assert.equal(asRedirReport.checks.find((c) => c.id === 'authorization-server-pkce-s256').status, 'FAIL');
      const asRedirWarn = asRedirReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(asRedirWarn.status, 'FAIL');
      assert.ok(asRedirWarn.evidence.blockedTargets.some((t) => t.field === 'AS.redirect.Location' && t.reason === 'imds-link-local'));
    } finally {
      globalThis.fetch = savedFetchAk;
    }
    console.log('PASS (ak): AS metadata 307 redirect to IMDS blocked (fetchCount === 0) with SSRF_METADATA_TARGET FAIL');

    // (al) Blocked redirect Location is caught even under --public-mcp mode
    const savedFetchAl = globalThis.fetch;
    try {
      let pubRedirDials = 0;
      globalThis.fetch = async (url, init = {}) => {
        const s = String(url);
        if (s.includes('169.254.169.254')) {
          pubRedirDials += 1;
          throw new Error(`SSRF LEAK: dialed ${s}`);
        }
        const u = new URL(s);
        const method = (init.method || 'GET').toUpperCase();
        if (u.pathname === '/mcp/' && method === 'POST') {
          return new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
        }
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': '*',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Content-Type, Mcp-Protocol-Version, Mcp-Session-Id',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          const body = JSON.parse(init.body || '{}');
          if (body.method === 'initialize') {
            return new Response(JSON.stringify({
              jsonrpc: '2.0', id: body.id,
              result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'pub-redir', version: '1.0.0' } },
            }), { status: 200, headers: { 'content-type': 'application/json', 'access-control-expose-headers': 'Mcp-Session-Id' } });
          }
          if (body.method === 'tools/list') {
            return new Response(JSON.stringify({
              jsonrpc: '2.0', id: body.id,
              result: { tools: [{ name: 'ok', description: 'ok', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true, destructiveHint: false } }] },
            }), { status: 200, headers: { 'content-type': 'application/json' } });
          }
          if (body.method === 'notifications/initialized') return new Response(null, { status: 202 });
          return new Response(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Invalid Request' }, id: null }), { status: 400, headers: { 'content-type': 'application/json' } });
        }
        return new Response('Not found', { status: 404 });
      };
      const pubRedirReport = await runProbe('https://pub-redir.example.com/mcp', { publicMcp: true });
      assert.equal(pubRedirDials, 0);
      assert.equal(pubRedirReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'FAIL');
    } finally {
      globalThis.fetch = savedFetchAl;
    }
    console.log('PASS (al): Blocked redirect Location caught even under --public-mcp mode (fetchCount === 0)');

    // (am) allowPrivate: true permits runProbe() to dial private RFC 1918 target and skips SSRF_METADATA_TARGET
    const savedFetchAm = globalThis.fetch;
    try {
      let privateFetchCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        privateFetchCount += 1;
        const u = new URL(String(url));
        const method = (init.method || 'GET').toUpperCase();
        if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
          return new Response(JSON.stringify({
            resource: 'https://10.0.0.5/mcp',
            authorization_servers: ['https://10.0.0.5'],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/.well-known/oauth-authorization-server') {
          return new Response(JSON.stringify({
            issuer: 'https://10.0.0.5',
            authorization_endpoint: 'https://10.0.0.5/oauth/authorize',
            token_endpoint: 'https://10.0.0.5/oauth/token',
            code_challenge_methods_supported: ['S256'],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/mcp/' && method === 'POST') return new Response(null, { status: 404 });
        if (u.pathname === '/mcp' && method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': 'https://claude.ai',
              'access-control-allow-methods': 'POST, OPTIONS',
              'access-control-allow-headers': 'Authorization, Content-Type',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        if (u.pathname === '/mcp' && method === 'POST') {
          return new Response(JSON.stringify({ error: 'unauthorized' }), {
            status: 401,
            headers: {
              'content-type': 'application/json',
              'www-authenticate': 'Bearer resource_metadata="https://10.0.0.5/.well-known/oauth-protected-resource/mcp"',
              'access-control-expose-headers': 'Mcp-Session-Id',
            },
          });
        }
        return new Response('Not found', { status: 404 });
      };
      const privReport = await runProbe('https://10.0.0.5/mcp', { allowPrivate: true });
      assert.ok(privateFetchCount >= 4, `Expected allowPrivate to dial private host, got ${privateFetchCount}`);
      assert.equal(privReport.summary.score, '7/7');
      assert.equal(privReport.summary.allPassed, true);
      const privSsrf = privReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET');
      assert.equal(privSsrf.status, 'SKIP');
      assert.ok(privSsrf.detail.includes('--allow-private'));
    } finally {
      globalThis.fetch = savedFetchAm;
    }
    console.log('PASS (am): allowPrivate: true opts into probing RFC 1918 target (7/7 PASS, SSRF_METADATA_TARGET SKIP)');

    // (an) CLI --help documents --allow-private and CLI blocks IMDS with exit code 1 + SSRF_METADATA_TARGET FAIL
    const resHelp = await runCli(['--help']);
    assert.equal(resHelp.status, 0);
    assert.ok(resHelp.stdout.includes('--allow-private'));
    const resImdsCli = await runCli(['http://169.254.169.254/latest/meta-data/', '--json']);
    assert.equal(resImdsCli.status, 1);
    const imdsCliJson = JSON.parse(resImdsCli.stdout);
    assert.equal(imdsCliJson.summary.allPassed, false);
    assert.equal(imdsCliJson.checks[0].status, 'FAIL');
    assert.ok(imdsCliJson.checks[0].detail.includes('imds-link-local'));
    assert.equal(imdsCliJson.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'FAIL');
    const res1272Cli = await runCli(['http://127.0.0.2:8080/mcp', '--allow-http-localhost', '--json']);
    assert.equal(res1272Cli.status, 1);
    assert.ok(JSON.parse(res1272Cli.stdout).checks[0].detail.includes('loopback-bypass'));
    const resAllowPrivCli = await runCli([compliantUrl, '--allow-http-localhost', '--allow-private', '--token', SECRET_TOKEN, '--json']);
    assert.equal(resAllowPrivCli.status, 0);
    assert.equal(JSON.parse(resAllowPrivCli.stdout).summary.score, '10/10');
    console.log('PASS (an): CLI --allow-private accepted & documented; default CLI blocks IMDS & 127.0.0.2 (exit 1)');

    // (ao) Explicit dev loopback sparing: localhost, *.localhost, 127.0.0.1, [::1]
    assert.equal(isLoopbackHost('localhost'), true);
    assert.equal(isLoopbackHost('dev.localhost'), true);
    assert.equal(isLoopbackHost('api.sub.localhost.'), true);
    assert.equal(isLoopbackHost('127.0.0.1'), true);
    assert.equal(isLoopbackHost('[::1]'), true);
    assert.equal(isLoopbackHost('127.0.0.2'), false);
    assert.equal(classifyBlockedSsrfHost('http://dev.localhost:3000/mcp'), null);
    assert.equal(classifyBlockedSsrfHost('http://[::1]:3000/mcp'), null);
    const savedFetchAo = globalThis.fetch;
    try {
      for (const loopBase of ['http://localhost:3000', 'http://dev.localhost:3000', 'http://[::1]:3000']) {
        let loopDialCount = 0;
        globalThis.fetch = async (url, init = {}) => {
          loopDialCount += 1;
          const u = new URL(String(url));
          const method = (init.method || 'GET').toUpperCase();
          if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
            return new Response(JSON.stringify({
              resource: `${loopBase}/mcp`,
              authorization_servers: [loopBase],
            }), { status: 200, headers: { 'content-type': 'application/json' } });
          }
          if (u.pathname === '/.well-known/oauth-authorization-server') {
            return new Response(JSON.stringify({
              issuer: loopBase,
              authorization_endpoint: `${loopBase}/oauth/authorize`,
              token_endpoint: `${loopBase}/oauth/token`,
              code_challenge_methods_supported: ['S256'],
            }), { status: 200, headers: { 'content-type': 'application/json' } });
          }
          if (u.pathname === '/mcp/' && method === 'POST') return new Response(null, { status: 404 });
          if (u.pathname === '/mcp' && method === 'OPTIONS') {
            return new Response(null, {
              status: 204,
              headers: {
                'access-control-allow-origin': 'https://claude.ai',
                'access-control-allow-methods': 'POST, OPTIONS',
                'access-control-allow-headers': 'Authorization, Content-Type',
                'access-control-expose-headers': 'Mcp-Session-Id',
              },
            });
          }
          if (u.pathname === '/mcp' && method === 'POST') {
            return new Response(JSON.stringify({ error: 'unauthorized' }), {
              status: 401,
              headers: {
                'content-type': 'application/json',
                'www-authenticate': `Bearer resource_metadata="${loopBase}/.well-known/oauth-protected-resource/mcp"`,
                'access-control-expose-headers': 'Mcp-Session-Id',
              },
            });
          }
          return new Response('Not found', { status: 404 });
        };
        const loopReport = await runProbe(`${loopBase}/mcp`, { allowHttpLocalhost: true });
        assert.ok(loopDialCount >= 4, `Expected ${loopBase} to be spared and dialed`);
        assert.equal(loopReport.summary.allPassed, true, `Expected ${loopBase} to pass 7/7`);
        assert.equal(loopReport.summary.score, '7/7');
        assert.equal(loopReport.advisoryChecks.find((c) => c.id === 'SSRF_METADATA_TARGET').status, 'PASS');
      }
    } finally {
      globalThis.fetch = savedFetchAo;
    }
    const v6LoopUrl = validateProbeTargetUrl('http://[::1]:8080/mcp');
    assert.equal(v6LoopUrl.hostname, '[::1]');
    console.log('PASS (ao): Explicit dev loopback (localhost, *.localhost, 127.0.0.1, [::1]) spared');

    // (ap) Token redaction preserved on SSRF-blocked target reports (text, JSON, Markdown)
    const blockedSecretReport = await runProbe(`https://169.254.169.254/mcp?tok=${SECRET_TOKEN}`, { token: SECRET_TOKEN });
    assert.equal(blockedSecretReport.summary.allPassed, false);
    assert.ok(!formatTextReport(blockedSecretReport).includes(SECRET_TOKEN));
    assert.ok(!JSON.stringify(blockedSecretReport).includes(SECRET_TOKEN));
    assert.ok(!formatMarkdownReport(blockedSecretReport).includes(SECRET_TOKEN));
    console.log('PASS (ap): Secret token redacted from text, JSON & Markdown on SSRF-blocked targets');

    console.log('\nAll self-tests passed.');
  } finally {
    await Promise.all([close(compliant.server), close(staticKeyServer), close(publicSseServer)]);
  }
}

runTests().catch((err) => {
  console.error('SELFTEST FAILED:', err);
  process.exit(1);
});
