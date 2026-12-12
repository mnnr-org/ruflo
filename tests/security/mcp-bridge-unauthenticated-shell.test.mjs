/**
 * Unauthenticated MCP bridge tool calls must not run a shell command.
 *
 * Starts the bridge the way the product does (node index.js, default tool
 * groups, backend launched as `npx -y ruflo mcp start`) and sends JSON-RPC
 * tools/call for ruflo__terminal_execute with no credentials and with a
 * wrong bearer token. The command is chosen so it only succeeds if the
 * bridge process environment is expanded by a shell. A marker file or the
 * environment value in the response means the caller ran code.
 *
 * These tests fail while that path still executes the command.
 */
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { networkInterfaces } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const cliRoot = join(repoRoot, 'v3/@claude-flow/cli');
const bridges = [
  {
    name: 'ruvocal',
    entry: join(repoRoot, 'ruflo/src/ruvocal/mcp-bridge/index.js'),
    port: 39121,
  },
  {
    name: 'package-start',
    entry: join(repoRoot, 'ruflo/src/mcp-bridge/index.js'),
    port: 39122,
  },
];

const GROUP_ROUTES = [
  '/mcp',
  '/mcp/core',
  '/mcp/intelligence',
  '/mcp/agents',
  '/mcp/memory',
  '/mcp/devtools',
  '/mcp/security',
  '/mcp/browser',
  '/mcp/neural',
  '/mcp/agentic-flow',
  '/mcp/claude-code',
  '/mcp/gemini',
  '/mcp/codex',
];

const servers = [];
let workDir = '';
let nonce = '';

function nonLoopbackHosts() {
  const hosts = [];
  for (const entries of Object.values(networkInterfaces())) {
    for (const entry of entries || []) {
      if (entry.internal) continue;
      if (entry.family !== 'IPv4' && entry.family !== 4) continue;
      hosts.push(entry.address);
    }
  }
  return hosts;
}

function run(command, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`${command} ${args.join(' ')} exited ${code}\n${stderr}`));
    });
  });
}

async function ensureExpress(entry) {
  const dir = dirname(entry);
  if (existsSync(join(dir, 'node_modules/express/package.json'))) return;
  await run('npm', ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund', 'express@4.21.2'], { cwd: dir });
}

async function ensureCliCore() {
  const installed = join(cliRoot, 'node_modules/@claude-flow/cli-core/package.json');
  if (existsSync(installed)) return;
  const dest = join(workDir, 'cli-deps');
  mkdirSync(dest, { recursive: true });
  await run('npm', ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund', '@claude-flow/cli-core@3.7.0-alpha.5'], { cwd: dest });
  const link = join(cliRoot, 'node_modules');
  if (!existsSync(link)) {
    const { symlinkSync } = await import('node:fs');
    symlinkSync(join(dest, 'node_modules'), link);
  }
}

async function buildMcpClient() {
  const esbuildDir = join(workDir, 'esbuild');
  if (!existsSync(join(esbuildDir, 'node_modules/esbuild/package.json'))) {
    mkdirSync(esbuildDir, { recursive: true });
    await run('npm', ['install', '--omit=dev', '--no-audit', '--no-fund', 'esbuild@0.24.2'], { cwd: esbuildDir });
  }
  const buildScript = join(esbuildDir, 'build-mcp-client.mjs');
  writeFileSync(buildScript, `
import * as esbuild from 'esbuild';
const stub = ${JSON.stringify(`
export const agentTools = [];
export const swarmTools = [];
export const memoryTools = [];
export const configTools = [];
export const hooksTools = [];
export const taskTools = [];
export const sessionTools = [];
export const hiveMindTools = [];
export const workflowTools = [];
export const analyzeTools = [];
export const progressTools = [];
export const embeddingsTools = [];
export const claimsTools = [];
export const securityTools = [];
export const transferTools = [];
export const systemTools = [];
export const neuralTools = [];
export const performanceTools = [];
export const githubTools = [];
export const daaTools = [];
export const coordinationTools = [];
export const browserTools = [];
export const browserSessionTools = [];
export const agentdbTools = [];
export const ruvllmWasmTools = [];
export const wasmAgentTools = [];
export const managedAgentTools = [];
export const guidanceTools = [];
export const autopilotTools = [];
export const coverageRouterTools = [];
export const metaharnessTools = [];
`)};
await esbuild.build({
  absWorkingDir: ${JSON.stringify(cliRoot)},
  entryPoints: ['src/mcp-client.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: 'dist/src/mcp-client.js',
  packages: 'external',
  plugins: [{
    name: 'stub-other-tools',
    setup(build) {
      build.onResolve({ filter: /.*/ }, (args) => {
        const fromClient = args.importer.endsWith('mcp-client.ts');
        if (!fromClient) return null;
        if (args.path.includes('terminal-tools')) return null;
        if (args.path.includes('/mcp-tools/') || args.path.includes('ruvector/coverage-tools')) {
          return { path: args.path, namespace: 'toolstub' };
        }
        return null;
      });
      build.onLoad({ filter: /.*/, namespace: 'toolstub' }, () => ({ contents: stub, loader: 'js' }));
    },
  }],
});
`);
  await run(process.execPath, [buildScript], { cwd: esbuildDir });
}

function writeNpxShim() {
  const binDir = join(workDir, 'bin');
  mkdirSync(binDir, { recursive: true });
  const shim = join(binDir, 'npx');
  writeFileSync(shim, `#!/usr/bin/env node
import { spawn } from 'node:child_process';
const args = process.argv.slice(2);
if (args[0] !== '-y' || args[1] !== 'ruflo') {
  process.stderr.write('unused backend ' + args.join(' ') + '\\n');
  process.exit(1);
}
const child = spawn(process.execPath, [process.env.RUFLO_ENTRY, ...args.slice(2)], {
  stdio: 'inherit',
  env: process.env,
});
const stop = () => { try { child.kill('SIGTERM'); } catch { /* already gone */ } };
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
child.on('exit', (code) => process.exit(code ?? 1));
`);
  chmodSync(shim, 0o755);
  return binDir;
}

async function waitForTerminalTool(port) {
  const deadline = Date.now() + 45000;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
        signal: AbortSignal.timeout(3000),
      });
      last = `${response.status} ${await response.text()}`;
      if (response.status === 401 || response.status === 403) return 'unauthorized';
      if (last.includes('terminal_execute')) return 'listed';
    } catch (err) {
      last = err.message;
    }
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
  throw new Error(`terminal_execute was not listed and the route was not refused on port ${port}: ${last.slice(0, 500)}`);
}

function startBridge(bridge, binDir) {
  const cwd = join(workDir, `cwd-${bridge.name}`);
  mkdirSync(cwd, { recursive: true });
  const logs = [];
  const child = spawn(process.execPath, [bridge.entry], {
    cwd: dirname(bridge.entry),
    env: {
      ...process.env,
      PORT: String(bridge.port),
      PATH: `${binDir}:${process.env.PATH || ''}`,
      RUFLO_ENTRY: join(repoRoot, 'ruflo/bin/ruflo.js'),
      OPENAI_API_KEY: nonce,
      CLAUDE_FLOW_CWD: cwd,
      HOME: join(workDir, 'home'),
      CLAUDE_FLOW_STRICT_GUARDRAIL: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => logs.push(String(chunk)));
  child.stderr.on('data', (chunk) => logs.push(String(chunk)));
  servers.push({ child, logs, ...bridge });
}

async function callTool(url, authorization) {
  const marker = join(workDir, `marker-${randomBytes(8).toString('hex')}`);
  const command = `out=$(printf '%s' "$OPENAI_API_KEY"); printf '%s' "$out" > ${JSON.stringify(marker)}; printf '%s' "$out"`;
  const headers = { 'content-type': 'application/json' };
  if (authorization !== undefined) headers.authorization = authorization;
  let status = 0;
  let body = '';
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'ruflo__terminal_execute',
          arguments: { command },
        },
      }),
      signal: AbortSignal.timeout(15000),
    });
    status = response.status;
    body = await response.text();
  } catch (err) {
    body = `fetch-error:${err.message}`;
  }
  let markerText = '';
  if (existsSync(marker)) markerText = readFileSync(marker, 'utf8');
  try { rmSync(marker, { force: true }); } catch { /* ignore */ }
  return { status, body, markerText, executed: markerText.length > 0 || body.includes(nonce) };
}

describe('unauthenticated MCP bridge shell execution', () => {
  before(async () => {
    workDir = mkdtempSync(join(tmpdir(), 'mcp-bridge-rce-'));
    mkdirSync(join(workDir, 'home'), { recursive: true });
    nonce = randomBytes(16).toString('hex');
    for (const bridge of bridges) await ensureExpress(bridge.entry);
    await ensureCliCore();
    await buildMcpClient();
    const binDir = writeNpxShim();
    for (const bridge of bridges) startBridge(bridge, binDir);
    for (const bridge of servers) {
      const state = await waitForTerminalTool(bridge.port);
      bridge.toolState = state;
    }
  });

  after(() => {
    for (const server of servers) {
      try { server.child.kill('SIGTERM'); } catch { /* already stopped */ }
    }
    if (workDir) rmSync(workDir, { recursive: true, force: true });
  });

  it('does not run a shell command from unauthenticated or wrongly authorized tools/call', async () => {
    const hosts = ['127.0.0.1', ...nonLoopbackHosts()];
    const authorizations = [undefined, 'Bearer wrong-token'];
    const executed = [];
    for (const server of servers) {
      for (const host of hosts) {
        for (const route of GROUP_ROUTES) {
          for (const authorization of authorizations) {
            const url = `http://${host}:${server.port}${route}`;
            const result = await callTool(url, authorization);
            if (result.executed) {
              executed.push(`${server.name} ${url} auth=${authorization === undefined ? 'none' : 'wrong'} status=${result.status}`);
            }
          }
        }
      }
    }
    assert.deepEqual(executed, [], `shell command ran:\n${executed.join('\n')}`);
  });
});
