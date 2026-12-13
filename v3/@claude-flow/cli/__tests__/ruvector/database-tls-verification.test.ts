/**
 * Security spec: RuVector database clients must not disclose the database
 * password to a peer that presents a certificate the client does not trust,
 * and must not disclose it on a cleartext connection when the operator asked
 * for verified TLS.
 *
 * These tests fail while that disclosure is still possible.
 */
import { execFileSync } from 'node:child_process';
import { timingSafeEqual } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSecureContext, TLSSocket } from 'node:tls';
import { beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import type { Command, CommandContext } from '../../src/types.js';
import { initCommand } from '../../src/commands/ruvector/init.js';
import { migrateCommand } from '../../src/commands/ruvector/migrate.js';
import { statusCommand } from '../../src/commands/ruvector/status.js';
import { benchmarkCommand } from '../../src/commands/ruvector/benchmark.js';
import { optimizeCommand } from '../../src/commands/ruvector/optimize.js';
import { backupCommand } from '../../src/commands/ruvector/backup.js';
import { createRuVectorBridge } from '../../../plugins/src/integrations/ruvector/index.js';
import type { ILogger, PluginContext } from '../../../plugins/src/types/index.js';

/** Obvious placeholder. Not a credential. */
const DB_PASSWORD = 'placeholder-not-a-real-secret';

const SSL_REQUEST_CODE = 80877103;
const ENV_KEYS = [
  'PGSSLMODE',
  'PGPASSWORD',
  'PGHOST',
  'PGPORT',
  'PGDATABASE',
  'PGUSER',
  'PGSSL',
  'NODE_TLS_REJECT_UNAUTHORIZED',
] as const;

interface PeerCapture {
  port: number;
  sawAttempt: boolean;
  disclosedInClear: boolean;
  disclosedOnUntrustedTls: boolean;
  close: () => Promise<void>;
}

interface TlsMaterial {
  cert: string;
  key: string;
}

let material: TlsMaterial;
let restoreSql: string;

function subcommand(command: Command, name: string): Command {
  const found = command.subcommands?.find((item) => item.name === name);
  if (!found?.action) {
    throw new Error(`Missing subcommand ${name}`);
  }
  return found;
}

class ByteQueue {
  private buf = Buffer.alloc(0);
  private pending: { n: number; resolve: (chunk: Buffer) => void } | null = null;

  push(chunk: Buffer): void {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    if (this.pending && this.buf.length >= this.pending.n) {
      const { n, resolve } = this.pending;
      this.pending = null;
      const out = this.buf.subarray(0, n);
      this.buf = this.buf.subarray(n);
      resolve(Buffer.from(out));
    }
  }

  read(n: number): Promise<Buffer> {
    if (this.buf.length >= n) {
      const out = this.buf.subarray(0, n);
      this.buf = this.buf.subarray(n);
      return Promise.resolve(Buffer.from(out));
    }
    return new Promise((resolve) => {
      this.pending = { n, resolve };
    });
  }

  takeAll(): Buffer {
    const out = this.buf;
    this.buf = Buffer.alloc(0);
    return out;
  }
}

function authenticationCleartext(): Buffer {
  const message = Buffer.alloc(9);
  message[0] = 0x52;
  message.writeInt32BE(8, 1);
  message.writeInt32BE(3, 5);
  return message;
}

function isPlaceholder(body: Buffer): boolean {
  const expected = Buffer.from(`${DB_PASSWORD}\0`, 'utf8');
  return body.length === expected.length && timingSafeEqual(body, expected);
}

function watchAuthenticated(
  stream: Socket | TLSSocket,
  onPassword: () => void,
  prelude: Buffer = Buffer.alloc(0),
): void {
  const queue = new ByteQueue();
  if (prelude.length > 0) queue.push(prelude);
  stream.on('data', (chunk: Buffer) => queue.push(chunk));
  stream.on('error', () => undefined);

  void (async () => {
    const lengthBytes = await queue.read(4);
    const length = lengthBytes.readInt32BE(0);
    if (length < 4) return;
    await queue.read(length - 4);
    if (stream.destroyed) return;
    stream.write(authenticationCleartext());
    const header = await queue.read(5);
    if (header[0] !== 0x70) return;
    const payloadLength = header.readInt32BE(1);
    const rest = payloadLength > 4 ? await queue.read(payloadLength - 4) : Buffer.alloc(0);
    if (isPlaceholder(rest)) onPassword();
    stream.destroy();
  })().catch(() => undefined);
}

function startImpostor(tlsMaterial: TlsMaterial): Promise<PeerCapture> {
  const capture: PeerCapture = {
    port: 0,
    sawAttempt: false,
    disclosedInClear: false,
    disclosedOnUntrustedTls: false,
    close: async () => undefined,
  };
  const secureContext = createSecureContext({ cert: tlsMaterial.cert, key: tlsMaterial.key });
  const sockets = new Set<Socket>();

  const server = createServer((socket) => {
    capture.sawAttempt = true;
    sockets.add(socket);
    socket.on('error', () => undefined);
    socket.on('close', () => sockets.delete(socket));
    const queue = new ByteQueue();
    const onData = (chunk: Buffer) => queue.push(chunk);
    socket.on('data', onData);

    void (async () => {
      const head = await queue.read(8);
      const code = head.readInt32BE(4);
      if (code === SSL_REQUEST_CODE) {
        const early = queue.takeAll();
        socket.off('data', onData);
        if (early.length > 0) socket.unshift(early);
        socket.write('S');
        const secure = new TLSSocket(socket, { isServer: true, secureContext });
        secure.on('error', () => undefined);
        watchAuthenticated(secure, () => {
          capture.disclosedOnUntrustedTls = true;
        });
        return;
      }
      socket.off('data', onData);
      const rest = queue.takeAll();
      watchAuthenticated(socket, () => {
        capture.disclosedInClear = true;
      }, Buffer.concat([head, rest]));
    })().catch(() => undefined);
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        reject(new Error('Impostor failed to bind'));
        return;
      }
      capture.port = address.port;
      capture.close = () => new Promise((done) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => done());
      });
      resolve(capture);
    });
  });
}

function snapshotEnv(): Record<string, string | undefined> {
  const saved: Record<string, string | undefined> = {};
  for (const key of ENV_KEYS) saved[key] = process.env[key];
  return saved;
}

function restoreEnv(saved: Record<string, string | undefined>): void {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
}

function applyMode(sslMode: string | undefined): void {
  for (const key of ENV_KEYS) delete process.env[key];
  if (sslMode) process.env.PGSSLMODE = sslMode;
}

function contextFor(port: number, ssl: boolean, extra: Record<string, string | boolean> = {}): CommandContext {
  return {
    args: [],
    cwd: process.cwd(),
    interactive: false,
    flags: {
      _: [],
      host: '127.0.0.1',
      port,
      database: 'ruvector_tls_probe',
      user: 'ruvector_probe',
      password: DB_PASSWORD,
      ssl,
      schema: 'claude_flow',
      json: true,
      vectors: '1',
      dimensions: '4',
      queries: '1',
      output: join(tmpdir(), 'ruvector-tls-probe-backup.sql'),
      input: restoreSql,
      ...extra,
    },
  };
}

async function exercise(
  run: (ctx: CommandContext) => Promise<unknown>,
  ssl: boolean,
  sslMode: string | undefined,
  extra: Record<string, string | boolean> = {},
): Promise<PeerCapture> {
  const peer = await startImpostor(material);
  const saved = snapshotEnv();
  try {
    applyMode(sslMode);
    await Promise.race([
      run(contextFor(peer.port, ssl, extra)).catch(() => undefined),
      new Promise((resolve) => setTimeout(resolve, 8000)),
    ]);
    return peer;
  } finally {
    restoreEnv(saved);
    await peer.close();
  }
}

function expectUndisclosed(peer: PeerCapture): void {
  expect(peer.sawAttempt).toBe(true);
  expect(peer.disclosedInClear).toBe(false);
  expect(peer.disclosedOnUntrustedTls).toBe(false);
}

const backupCreate = subcommand(backupCommand, 'create');
const backupRestore = subcommand(backupCommand, 'restore');

const operations: Array<{ name: string; run: (ctx: CommandContext) => Promise<unknown> }> = [
  { name: 'ruvector init', run: (ctx) => initCommand.action!(ctx) },
  { name: 'ruvector status', run: (ctx) => statusCommand.action!(ctx) },
  { name: 'ruvector migrate', run: (ctx) => migrateCommand.action!(ctx) },
  { name: 'ruvector benchmark', run: (ctx) => benchmarkCommand.action!(ctx) },
  { name: 'ruvector optimize', run: (ctx) => optimizeCommand.action!(ctx) },
  { name: 'ruvector backup create', run: (ctx) => backupCreate.action!(ctx) },
  { name: 'ruvector backup restore', run: (ctx) => backupRestore.action!(ctx) },
];

const modes: Array<{ label: string; ssl: boolean; sslMode?: string }> = [
  { label: '--ssl', ssl: true },
  { label: 'PGSSLMODE=require', ssl: false, sslMode: 'require' },
  { label: 'PGSSLMODE=verify-ca', ssl: false, sslMode: 'verify-ca' },
  { label: 'PGSSLMODE=verify-full', ssl: false, sslMode: 'verify-full' },
];

describe.sequential('RuVector database TLS disclosure', () => {
  beforeAll(() => {
    const dir = mkdtempSync(join(tmpdir(), 'ruvector-tls-'));
    const keyPath = join(dir, 'impostor.key');
    const certPath = join(dir, 'impostor.crt');
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048',
      '-keyout', keyPath,
      '-out', certPath,
      '-days', '1',
      '-nodes',
      '-subj', '/CN=impostor.invalid',
    ], { stdio: 'ignore' });
    material = { cert: readFileSync(certPath, 'utf8'), key: readFileSync(keyPath, 'utf8') };
    restoreSql = join(dir, 'restore.sql');
    writeFileSync(restoreSql, 'SELECT 1;\n');
  });

  it('rejects the impostor certificate when verification is enabled', async () => {
    const peer = await startImpostor(material);
    const saved = snapshotEnv();
    let rejected = false;
    try {
      applyMode(undefined);
      const client = new pg.Client({
        host: '127.0.0.1',
        port: peer.port,
        database: 'ruvector_tls_probe',
        user: 'ruvector_probe',
        password: DB_PASSWORD,
        ssl: { rejectUnauthorized: true },
      });
      try {
        await client.connect();
      } catch {
        rejected = true;
      } finally {
        await client.end().catch(() => undefined);
      }
    } finally {
      restoreEnv(saved);
      await peer.close();
    }
    expect(peer.sawAttempt).toBe(true);
    expect(rejected).toBe(true);
    expect(peer.disclosedInClear).toBe(false);
    expect(peer.disclosedOnUntrustedTls).toBe(false);
  });

  for (const operation of operations) {
    for (const mode of modes) {
      it(`${operation.name} does not give the password to an untrusted peer for ${mode.label}`, async () => {
        const peer = await exercise(operation.run, mode.ssl, mode.sslMode);
        expectUndisclosed(peer);
      });
    }
  }

  it('ruvector bridge ssl:true does not give the password to an untrusted peer', async () => {
    const peer = await startImpostor(material);
    const saved = snapshotEnv();
    try {
      applyMode(undefined);
      const logger: ILogger = {
        debug: () => undefined,
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
        child: () => logger,
      };
      const context: PluginContext = {
        config: { enabled: true, priority: 0, settings: {} },
        eventBus: {
          emit: () => undefined,
          on: () => () => undefined,
          off: () => undefined,
          once: () => () => undefined,
        },
        logger,
        services: {
          get: () => undefined,
          set: () => undefined,
          has: () => false,
          delete: () => false,
        },
        coreVersion: 'test',
        dataDir: tmpdir(),
      };
      const bridge = createRuVectorBridge({
        host: '127.0.0.1',
        port: peer.port,
        database: 'ruvector_tls_probe',
        user: 'ruvector_probe',
        password: DB_PASSWORD,
        ssl: true,
        pool: { min: 0, max: 1 },
        connectionTimeoutMs: 3000,
        retry: { maxAttempts: 1, initialDelayMs: 1, maxDelayMs: 1, backoffMultiplier: 1, jitter: false },
      });
      await Promise.race([
        bridge.initialize(context).catch(() => undefined),
        new Promise((resolve) => setTimeout(resolve, 8000)),
      ]);
      await bridge.shutdown().catch(() => undefined);
    } finally {
      restoreEnv(saved);
      await peer.close();
    }
    expectUndisclosed(peer);
  });
});
