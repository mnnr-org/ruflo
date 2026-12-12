/**
 * Spec for the device-client TLS default.
 *
 * These tests fail while the product defaults to skipping certificate
 * verification. They pass once verification is on unless the caller
 * explicitly opts in, and the pairing token is not sent to a server
 * whose certificate has not been verified.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { PluginContext } from '@claude-flow/shared/src/plugin-interface.js';
import { IoTCoordinator } from '../../src/application/iot-coordinator.js';
import { SeedClientFactory } from '../../src/infrastructure/seed-client-factory.js';
import { IoTCognitumPlugin } from '../../src/plugin.js';

/** Obvious placeholder. Not a real pairing token. */
const PLACEHOLDER_PAIRING_TOKEN = 'placeholder-pairing-token';

const CERT_ERROR = /self-signed certificate|unable to verify|UNABLE_TO_VERIFY|certificate/i;

interface Sighting {
  path: string;
  presentedPlaceholder: boolean;
  presentedOther: boolean;
}

describe.sequential('device client TLS verification default', () => {
  let server: Server;
  let endpoint: string;
  let certificatePem: string;
  const sightings: Sighting[] = [];
  const tempDir = mkdtempSync(join(tmpdir(), 'cognitum-tls-'));

  beforeAll(async () => {
    const keyPath = join(tempDir, 'key.pem');
    const certPath = join(tempDir, 'cert.pem');
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048',
      '-keyout', keyPath, '-out', certPath,
      '-days', '1', '-nodes',
      '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1',
    ], { stdio: 'pipe' });
    certificatePem = readFileSync(certPath, 'utf8');
    server = createServer(
      { key: readFileSync(keyPath), cert: readFileSync(certPath) },
      (req, res) => {
        const raw = req.headers['x-pairing-token'];
        const value = Array.isArray(raw) ? raw[0] : raw;
        sightings.push({
          path: (req.url ?? '').split('?')[0] ?? '',
          presentedPlaceholder: value === PLACEHOLDER_PAIRING_TOKEN,
          presentedOther: value !== undefined && value !== PLACEHOLDER_PAIRING_TOKEN,
        });
        req.resume();
        const path = (req.url ?? '').split('?')[0];
        const body = path === '/api/v1/identity'
          ? { device_id: 'device-under-test', public_key: 'placeholder-public-key', firmware_version: '0', epoch: 1 }
          : path === '/api/v1/status'
            ? {
                device_id: 'device-under-test',
                uptime_secs: 1,
                epoch: 1,
                total_vectors: 0,
                dimension: 1,
                paired: false,
                roles: [],
                witness_chain_length: 0,
              }
            : {};
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      },
    );
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const address = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('TLS test server did not bind a TCP port');
    }
    endpoint = `https://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    rmSync(tempDir, { recursive: true, force: true });
  });

  beforeEach(() => {
    sightings.length = 0;
    delete process.env.IOT_TLS_INSECURE;
    delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    delete process.env.COGNITUM_SEED_TOKEN;
  });

  function tokenWasPresented(): boolean {
    return sightings.some((s) => s.presentedPlaceholder || s.presentedOther);
  }

  async function expectVerificationRefusal(run: () => Promise<unknown>): Promise<void> {
    const error = await run().then(
      () => null,
      (err: unknown) => err,
    );
    expect(tokenWasPresented(), 'pairing token reached an unverified certificate').toBe(false);
    expect(sightings.filter((s) => s.presentedOther)).toEqual([]);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toMatch(CERT_ERROR);
  }

  it('refuses the default factory client and does not send the pairing token', async () => {
    const factory = new SeedClientFactory();
    const client = await factory.createClient(endpoint, PLACEHOLDER_PAIRING_TOKEN);
    try {
      await expectVerificationRefusal(() => client.status());
      sightings.length = 0;
      await expectVerificationRefusal(() => client.store.query({ vector: [0.1], k: 1 }));
      sightings.length = 0;
      await expectVerificationRefusal(() => client.store.ingest({ vectors: [{ values: [0.1] }] }));
      sightings.length = 0;
      await expectVerificationRefusal(() => client.mesh.status());
      sightings.length = 0;
      await expectVerificationRefusal(() => client.witness.chain());
      sightings.length = 0;
      await expectVerificationRefusal(() => client.pair.delete('claude-flow'));
    } finally {
      await factory.closeAll();
    }
  });

  it('refuses coordinator registration when TLS defaults are omitted', async () => {
    const coordinator = new IoTCoordinator({
      defaultFleetId: 'default',
      defaultZoneId: 'zone-0',
    });
    try {
      await expectVerificationRefusal(() => coordinator.registerDevice(endpoint, PLACEHOLDER_PAIRING_TOKEN));
    } finally {
      await coordinator.shutdown();
    }
  });

  it('refuses plugin and CLI registration when tlsInsecure is omitted', async () => {
    const plugin = new IoTCognitumPlugin();
    await plugin.initialize(emptyContext());
    try {
      const register = plugin.registerCLICommands().find((command) => command.name === 'iot register');
      expect(register).toBeDefined();
      await expectVerificationRefusal(() => register!.handler({
        endpoint,
        token: PLACEHOLDER_PAIRING_TOKEN,
      }));
    } finally {
      await plugin.shutdown();
    }
  });

  it('refuses the MCP register tool when tlsInsecure is omitted', async () => {
    const plugin = new IoTCognitumPlugin();
    await plugin.initialize(emptyContext());
    try {
      const register = plugin.registerMCPTools().find((tool) => tool.name === 'iot_device_register');
      expect(register).toBeDefined();
      const result = await register!.handler({
        endpoint,
        pairingToken: PLACEHOLDER_PAIRING_TOKEN,
      });
      expect(tokenWasPresented(), 'pairing token reached an unverified certificate').toBe(false);
      expect(result.isError).toBe(true);
      expect(result.content[0]?.text ?? '').toMatch(CERT_ERROR);
    } finally {
      await plugin.shutdown();
    }
  });

  it('reports TLS insecure as off from iot init when the flag is omitted', async () => {
    const plugin = new IoTCognitumPlugin();
    await plugin.initialize(emptyContext());
    const lines: string[] = [];
    const log = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
      lines.push(args.map((part) => String(part)).join(' '));
    });
    try {
      const init = plugin.registerCLICommands().find((command) => command.name === 'iot init');
      expect(init).toBeDefined();
      expect(init!.options?.find((option) => option.name === 'insecure')?.default).toBe(false);
      await init!.handler({});
      expect(lines.join('\n')).toContain('TLS Insecure: false');
    } finally {
      log.mockRestore();
      await plugin.shutdown();
    }
  });

  it('refuses the standalone CLI register path when IOT_TLS_INSECURE is unset', async () => {
    vi.resetModules();
    process.env.COGNITUM_SEED_TOKEN = PLACEHOLDER_PAIRING_TOKEN;
    delete process.env.IOT_TLS_INSECURE;
    process.argv = [process.execPath, 'cognitum-iot', 'register', '--endpoint', endpoint];
    const interval = vi.spyOn(global, 'setInterval').mockImplementation(() => 0 as unknown as ReturnType<typeof setInterval>);
    let finish: (code: number | undefined) => void = () => undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const exitCode = new Promise<number | undefined>((resolve, reject) => {
      finish = resolve;
      timer = setTimeout(() => reject(new Error('CLI register did not finish')), 20_000);
    });
    const exit = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      finish(code);
      return undefined as never;
    }) as typeof process.exit);
    try {
      await import('../../src/bin.ts');
      const code = await exitCode;
      expect(tokenWasPresented(), 'pairing token reached an unverified certificate').toBe(false);
      expect(code).not.toBe(0);
    } finally {
      if (timer) clearTimeout(timer);
      exit.mockRestore();
      interval.mockRestore();
      delete process.env.COGNITUM_SEED_TOKEN;
    }
  });

  it('still sends the pairing token when insecure TLS is explicitly enabled', async () => {
    const factory = new SeedClientFactory({ defaultTls: { insecure: true } });
    const client = await factory.createClient(endpoint, PLACEHOLDER_PAIRING_TOKEN);
    try {
      await client.status();
      await client.store.query({ vector: [0.1], k: 1 });
      await client.store.ingest({ vectors: [{ values: [0.1] }] });
      await client.mesh.status();
      await client.witness.chain();
      await client.pair.delete('claude-flow');
      expect(sightings.some((s) => s.path === '/api/v1/status' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.path === '/api/v1/store/query' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.path === '/api/v1/store/ingest' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.path === '/api/v1/network/mesh/status' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.path === '/api/v1/witness/chain' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.path.startsWith('/api/v1/pair/') && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.presentedOther)).toBe(false);
    } finally {
      await factory.closeAll();
    }
  });

  it('sends the pairing token after the configured CA verifies the server', async () => {
    const factory = new SeedClientFactory({
      defaultTls: { insecure: false, ca: certificatePem },
    });
    const client = await factory.createClient(endpoint, PLACEHOLDER_PAIRING_TOKEN);
    try {
      await client.status();
      expect(sightings.some((s) => s.path === '/api/v1/status' && s.presentedPlaceholder)).toBe(true);
      expect(sightings.some((s) => s.presentedOther)).toBe(false);
    } finally {
      await factory.closeAll();
    }
  });
});

function emptyContext(): PluginContext {
  const noop = () => undefined;
  return {
    config: {},
    eventBus: { emit: noop, on: noop, off: noop, once: noop },
    logger: { info: noop, warn: noop, error: noop, debug: noop },
    services: { get: () => undefined, register: noop, has: () => false },
  } as unknown as PluginContext;
}
