/**
 * Security spec: a boolean SSL flag must mean "verify the server certificate".
 * An untrusted certificate must not receive the database password.
 *
 * These assertions fail while verification is turned off for that flag.
 */
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSecureContext, getCACertificates, setDefaultCACertificates, TLSSocket } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('../../cli/src/prompt.ts', () => ({
  confirm: async () => true,
  input: async () => '',
  select: async () => '',
}));
import type { Command, CommandContext } from '../../cli/src/types.ts';
import { backupCommand } from '../../cli/src/commands/ruvector/backup.ts';
import { benchmarkCommand } from '../../cli/src/commands/ruvector/benchmark.ts';
import { initCommand } from '../../cli/src/commands/ruvector/init.ts';
import { migrateCommand } from '../../cli/src/commands/ruvector/migrate.ts';
import { optimizeCommand } from '../../cli/src/commands/ruvector/optimize.ts';
import { statusCommand } from '../../cli/src/commands/ruvector/status.ts';
import { createRuVectorBridge } from '../src/integrations/ruvector/ruvector-bridge.ts';

const DB_PASSWORD = 'placeholder-db-password';
const DB_USER = 'bridge_user';
const DB_NAME = 'vectors';

interface CertMaterial {
  key: Buffer;
  cert: Buffer;
}

interface Attacker {
  port: number;
  passwordsOnUntrustedCert: string[];
  trustedSessions: number;
  close: () => Promise<void>;
}

let trustedCert: CertMaterial;
let untrustedCert: CertMaterial;
let caPem: string;

function openssl(args: string[], cwd: string): void {
  execFileSync('openssl', args, { cwd, stdio: 'ignore' });
}

beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), 'ruvector-untrusted-ca-'));
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-nodes', '-subj', '/CN=RuVector Test CA'], dir);
  writeFileSync(join(dir, 'srv.ext'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n');
  openssl(['req', '-newkey', 'rsa:2048', '-keyout', 'srv.key', '-out', 'srv.csr', '-nodes', '-subj', '/CN=localhost'], dir);
  openssl(['x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '1', '-extfile', 'srv.ext'], dir);
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-keyout', 'bad.key', '-out', 'bad.pem', '-days', '1', '-nodes', '-subj', '/CN=attacker.example'], dir);
  caPem = readFileSync(join(dir, 'ca.pem'), 'utf8');
  trustedCert = { key: readFileSync(join(dir, 'srv.key')), cert: readFileSync(join(dir, 'srv.pem')) };
  untrustedCert = { key: readFileSync(join(dir, 'bad.key')), cert: readFileSync(join(dir, 'bad.pem')) };
});

function beMessage(type: string, body: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = type.charCodeAt(0);
  header.writeInt32BE(4 + body.length, 1);
  return Buffer.concat([header, body]);
}

function cstring(value: string): Buffer {
  return Buffer.concat([Buffer.from(value, 'utf8'), Buffer.from([0])]);
}

function readCString(buf: Buffer, offset: number): [string, number] {
  const end = buf.indexOf(0, offset);
  if (end < 0) return [buf.toString('utf8', offset), buf.length];
  return [buf.toString('utf8', offset, end), end + 1];
}

function authCleartext(): Buffer {
  const body = Buffer.alloc(4);
  body.writeInt32BE(3, 0);
  return beMessage('R', body);
}

function authOk(): Buffer {
  const body = Buffer.alloc(4);
  body.writeInt32BE(0, 0);
  return beMessage('R', body);
}

function readyForQuery(): Buffer {
  return beMessage('Z', Buffer.from('I'));
}

function errorResponse(message: string): Buffer {
  return beMessage('E', Buffer.concat([
    cstring('SFATAL'),
    cstring('VFATAL'),
    cstring('C28P01'),
    cstring(`M${message}`),
    Buffer.from([0]),
  ]));
}

function rowDescription(names: string[]): Buffer {
  const parts: Buffer[] = [];
  const count = Buffer.alloc(2);
  count.writeInt16BE(names.length, 0);
  parts.push(count);
  for (const name of names) {
    const meta = Buffer.alloc(18);
    meta.writeInt32BE(0, 0);
    meta.writeInt16BE(0, 4);
    meta.writeInt32BE(25, 6);
    meta.writeInt16BE(-1, 10);
    meta.writeInt32BE(-1, 12);
    meta.writeInt16BE(0, 16);
    parts.push(cstring(name), meta);
  }
  return beMessage('T', Buffer.concat(parts));
}

function dataRow(values: string[]): Buffer {
  const parts: Buffer[] = [];
  const count = Buffer.alloc(2);
  count.writeInt16BE(values.length, 0);
  parts.push(count);
  for (const value of values) {
    const bytes = Buffer.from(value, 'utf8');
    const len = Buffer.alloc(4);
    len.writeInt32BE(bytes.length, 0);
    parts.push(len, bytes);
  }
  return beMessage('D', Buffer.concat(parts));
}

function commandComplete(count: number): Buffer {
  return beMessage('C', cstring(count ? `SELECT ${count}` : 'SELECT 0'));
}

function rowsFor(sql: string): { names: string[]; rows: string[][] } {
  if (sql.includes('information_schema.schemata')) {
    return { names: ['schema_name'], rows: [['claude_flow']] };
  }
  if (sql.includes('pg_stat_user_tables')) {
    return {
      names: ['table_name', 'live_rows', 'dead_rows', 'last_vacuum', 'last_autovacuum', 'last_analyze', 'last_autoanalyze'],
      rows: [['embeddings', '100', '50', '', '', '2020-01-01', '2020-01-01']],
    };
  }
  if (sql.includes('FROM pg_index')) {
    return {
      names: ['index_name', 'table_name', 'index_type', 'index_size', 'is_valid', 'is_ready', 'is_live', 'scans', 'tuples_read', 'tuples_fetched'],
      rows: [],
    };
  }
  if (sql.includes('pg_settings')) {
    return { names: ['name', 'setting', 'unit', 'context'], rows: [] };
  }
  if (sql.includes('version()')) {
    return { names: ['version', 'ruvector_version'], rows: [['PostgreSQL 16', 'N/A']] };
  }
  return { names: ['result'], rows: [] };
}

function resultMessages(sql: string): Buffer[] {
  const result = rowsFor(sql);
  return [
    rowDescription(result.names),
    ...result.rows.map((row) => dataRow(row)),
    commandComplete(result.rows.length),
  ];
}

function startAttacker(options: { trustFirst: boolean; answerQueries: boolean }): Promise<Attacker> {
  const passwordsOnUntrustedCert: string[] = [];
  let trustedSessions = 0;
  let accepted = 0;
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    accepted += 1;
    const trustThisConnection = options.trustFirst && accepted === 1;
    const material = trustThisConnection ? trustedCert : untrustedCert;
    let buffered = Buffer.alloc(0);
    let tlsSocket: TLSSocket | null = null;
    let phase: 'startup' | 'command' = 'startup';
    let lastQuery = '';

    const send = (chunks: Buffer[]) => {
      const target = tlsSocket ?? socket;
      if (!target.destroyed) target.write(Buffer.concat(chunks));
    };

    const pump = () => {
      if (phase === 'startup') {
        if (buffered.length < 4) return;
        const length = buffered.readInt32BE(0);
        if (length < 4 || buffered.length < length) return;
        buffered = buffered.subarray(length);
        phase = 'command';
        send([authCleartext()]);
      }
      while (phase === 'command' && buffered.length >= 5) {
        const type = buffered[0];
        const length = buffered.readInt32BE(1);
        if (length < 4 || buffered.length < 1 + length) return;
        const body = buffered.subarray(5, 1 + length);
        buffered = buffered.subarray(1 + length);
        if (type === 0x70) {
          const [password] = readCString(body, 0);
          if (trustThisConnection) trustedSessions += 1;
          else passwordsOnUntrustedCert.push(password);
          if (options.answerQueries) send([authOk(), readyForQuery()]);
          else {
            send([errorResponse('authentication failed')]);
            socket.destroy();
          }
          continue;
        }
        if (!options.answerQueries) continue;
        if (type === 0x50) {
          const [, afterName] = readCString(body, 0);
          const [query] = readCString(body, afterName);
          lastQuery = query;
          send([beMessage('1', Buffer.alloc(0))]);
        } else if (type === 0x42) {
          send([beMessage('2', Buffer.alloc(0))]);
        } else if (type === 0x44) {
          send([rowDescription(rowsFor(lastQuery).names)]);
        } else if (type === 0x45) {
          const messages = resultMessages(lastQuery);
          send(messages.slice(1));
        } else if (type === 0x53) {
          send([readyForQuery()]);
        } else if (type === 0x51) {
          const [query] = readCString(body, 0);
          send([...resultMessages(query), readyForQuery()]);
        }
      }
    };

    socket.once('data', (first) => {
      if (first.length < 8 || first.readInt32BE(4) !== 80877103) {
        socket.destroy();
        return;
      }
      socket.write('S');
      tlsSocket = new TLSSocket(socket, {
        isServer: true,
        secureContext: createSecureContext({ key: material.key, cert: material.cert }),
      });
      tlsSocket.on('data', (chunk) => {
        buffered = Buffer.concat([buffered, chunk]);
        pump();
      });
      tlsSocket.on('error', () => socket.destroy());
    });
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        reject(new Error('attacker failed to bind'));
        return;
      }
      resolve({
        port: address.port,
        passwordsOnUntrustedCert,
        get trustedSessions() { return trustedSessions; },
        close: () => new Promise((done) => {
          for (const socket of sockets) socket.destroy();
          server.close(() => done());
        }),
      });
    });
  });
}

function commandContext(
  port: number,
  extra: Record<string, string | boolean | number> = {},
  interactive = false,
): CommandContext {
  return {
    args: [],
    flags: {
      _: [],
      host: '127.0.0.1',
      port,
      database: DB_NAME,
      user: DB_USER,
      password: DB_PASSWORD,
      ssl: true,
      ...extra,
    },
    cwd: process.cwd(),
    interactive,
  };
}

async function withUntrustedPeer(run: (port: number) => Promise<unknown>): Promise<void> {
  const attacker = await startAttacker({ trustFirst: false, answerQueries: false });
  try {
    await run(attacker.port).catch(() => undefined);
  } finally {
    await attacker.close();
  }
  expect(attacker.passwordsOnUntrustedCert).not.toContain(DB_PASSWORD);
  expect(attacker.passwordsOnUntrustedCert).toEqual([]);
}

const logger = {
  debug() {},
  info() {},
  warn() {},
  error() {},
  child() { return logger; },
};

async function connectBridge(port: number, ssl: boolean | { enabled: boolean; rejectUnauthorized?: boolean }): Promise<void> {
  const bridge = createRuVectorBridge({
    host: '127.0.0.1',
    port,
    database: DB_NAME,
    user: DB_USER,
    password: DB_PASSWORD,
    ssl,
    connectionTimeoutMs: 4000,
    poolSize: 1,
  });
  try {
    await bridge.initialize({
      config: { enabled: true, priority: 0, settings: {} },
      eventBus: { emit() {}, on() { return () => {}; }, off() {}, once() { return () => {}; } },
      logger,
      services: { get() { return undefined; }, set() {}, has() { return false; }, delete() { return false; } },
      coreVersion: 'test',
      dataDir: tmpdir(),
    });
  } finally {
    await bridge.shutdown().catch(() => undefined);
  }
}

async function runCommand(
  command: Command,
  port: number,
  extra: Record<string, string | boolean | number> = {},
  interactive = false,
): Promise<void> {
  if (!command.action) throw new Error(`${command.name} has no action`);
  await command.action(commandContext(port, extra, interactive));
}

const createBackup = backupCommand.subcommands?.find((command) => command.name === 'create');
const restoreBackup = backupCommand.subcommands?.find((command) => command.name === 'restore');

describe('RuVector TLS certificate verification', () => {
  const previousSslMode = process.env.PGSSLMODE;

  afterEach(() => {
    if (previousSslMode === undefined) delete process.env.PGSSLMODE;
    else process.env.PGSSLMODE = previousSslMode;
  });

  it('does not send the database password when the bridge ssl flag is boolean true', async () => {
    await withUntrustedPeer((port) => connectBridge(port, true));
  });

  it('does not send the database password when an ssl object omits rejectUnauthorized', async () => {
    await withUntrustedPeer((port) => connectBridge(port, { enabled: true }));
  });

  it('does not send the database password for ruvector init --ssl', async () => {
    await withUntrustedPeer((port) => runCommand(initCommand, port, { dimensions: 4, 'index-type': 'hnsw' }));
  });

  it('does not send the database password for ruvector status --ssl', async () => {
    await withUntrustedPeer((port) => runCommand(statusCommand, port));
  });

  it('does not send the database password for ruvector status when PGSSLMODE=require', async () => {
    process.env.PGSSLMODE = 'require';
    await withUntrustedPeer((port) => runCommand(statusCommand, port, { ssl: false }));
  });

  it('does not send the database password for ruvector benchmark --ssl', async () => {
    await withUntrustedPeer((port) => runCommand(benchmarkCommand, port, { vectors: 1, dimensions: 4, queries: 1, k: 1 }));
  });

  it('does not send the database password for ruvector migrate --ssl', async () => {
    await withUntrustedPeer((port) => runCommand(migrateCommand, port, { up: true }));
  });

  it('does not send the database password for ruvector backup create --ssl', async () => {
    const output = join(tmpdir(), `ruvector-backup-${process.pid}.sql`);
    expect(createBackup?.action).toBeTypeOf('function');
    await withUntrustedPeer((port) => runCommand(createBackup as Command, port, { output, format: 'sql' }));
  });

  it('does not send the database password for ruvector backup restore --ssl', async () => {
    const input = join(tmpdir(), `ruvector-restore-${process.pid}.sql`);
    writeFileSync(input, 'SELECT 1;\n');
    expect(restoreBackup?.action).toBeTypeOf('function');
    await withUntrustedPeer((port) => runCommand(restoreBackup as Command, port, { input, format: 'sql' }));
  });

  it('does not send the database password for ruvector optimize --ssl', async () => {
    await withUntrustedPeer((port) => runCommand(optimizeCommand, port));
  });

  it('does not send the database password on the optimize --apply connection', async () => {
    const previous = getCACertificates('default').slice();
    setDefaultCACertificates([...previous, caPem]);
    const attacker = await startAttacker({ trustFirst: true, answerQueries: true });
    try {
      await runCommand(optimizeCommand, attacker.port, { apply: true }, true).catch(() => undefined);
    } finally {
      await attacker.close();
      setDefaultCACertificates(previous);
    }
    expect(attacker.trustedSessions).toBeGreaterThan(0);
    expect(attacker.passwordsOnUntrustedCert).not.toContain(DB_PASSWORD);
    expect(attacker.passwordsOnUntrustedCert).toEqual([]);
  });

  it('does not send the database password when the context-persistence hook enables ssl with a boolean', async () => {
    const attacker = await startAttacker({ trustFirst: false, answerQueries: false });
    const hookPath = pathToFileURL(join(import.meta.dirname, '../../../../.claude/helpers/context-persistence-hook.mjs')).href;
    const source = `
      process.exit = () => {};
      process.argv[2] = 'not-a-command';
      const mod = await import(${JSON.stringify(hookPath)});
      const backend = new mod.RuVectorBackend({
        host: '127.0.0.1',
        port: ${attacker.port},
        database: ${JSON.stringify(DB_NAME)},
        user: ${JSON.stringify(DB_USER)},
        password: ${JSON.stringify(DB_PASSWORD)},
        ssl: true,
      });
      try { await backend.initialize(); } catch {}
      try { await backend.shutdown(); } catch {}
    `;
    try {
      await new Promise<void>((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', source], {
          cwd: join(import.meta.dirname, '../../../..'),
          env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '1' },
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
        child.on('error', reject);
        child.on('exit', (code) => {
          if (code === 0) resolve();
          else reject(new Error(stderr || `hook probe exited ${code}`));
        });
      });
    } finally {
      await attacker.close();
    }
    expect(attacker.passwordsOnUntrustedCert).not.toContain(DB_PASSWORD);
    expect(attacker.passwordsOnUntrustedCert).toEqual([]);
  });
});
