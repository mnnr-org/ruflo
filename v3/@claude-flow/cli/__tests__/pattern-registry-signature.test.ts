/**
 * Spec: official pattern-registry documents are authentic only when
 * registrySignature is an Ed25519 signature over the canonical message,
 * checked against the pinned public key on the bootstrap KnownRegistry.
 *
 * Canonical message: JSON.stringify of the parsed registry after deleting
 * registrySignature and registryPublicKey. Insertion order is preserved.
 * Signature: lowercase hex of the 64-byte signature (128 hex chars).
 * Pinned key: "ed25519:" plus lowercase hex of the raw 32-byte public key.
 * registry.registryPublicKey is not the trust anchor.
 *
 * A failed check must not cache the document or write pattern bytes.
 * The bytes written must be the bytes that were authorized: a later fetch of
 * the same registry URL or pattern CID must not be substituted in.
 * requireVerification defaults to false and must not disable this check.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const recordedWrites: Buffer[] = [];
vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    writeFileSync: (file: Parameters<typeof actual.writeFileSync>[0], data: Parameters<typeof actual.writeFileSync>[1], options?: Parameters<typeof actual.writeFileSync>[2]) => {
      if (typeof data === 'string' || Buffer.isBuffer(data) || data instanceof Uint8Array) {
        recordedWrites.push(Buffer.from(data));
      }
      return actual.writeFileSync(file, data as never, options as never);
    },
  };
});
import {
  BOOTSTRAP_REGISTRIES,
  verifyRegistrySignature,
} from '../src/transfer/store/registry.js';
import {
  PatternDiscovery,
  createDiscoveryService,
} from '../src/transfer/store/discovery.js';
import {
  batchDownload,
  createDownloader,
} from '../src/transfer/store/download.js';
import { PatternStore } from '../src/transfer/store/index.js';
import type { PatternEntry, PatternRegistry, StoreConfig } from '../src/transfer/store/types.js';
import { storeDownloadCommand } from '../src/commands/transfer-store.js';
import { transferTools } from '../src/mcp-tools/transfer-tools.js';

const OFFICIAL = BOOTSTRAP_REGISTRIES[0];
const REGISTRY_CID = 'bafyregistrycidforpatternstoretest00000000000000000000000001';
const GOOD_CID = 'bafygoodpatterncidforpatternstoretest0000000000000000000000001';
const EVIL_CID = 'bafyevilpatterncidforpatternstoretest0000000000000000000000001';
const EVIL_MARKER = Buffer.from('evil-marker-pattern-registry');
const GOOD_MARKER = Buffer.from('signed-official-pattern');

const realFetch = globalThis.fetch;
const tmpDirs: string[] = [];

afterEach(() => {
  globalThis.fetch = realFetch;
  recordedWrites.length = 0;
  for (const dir of tmpDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pattern-registry-'));
  tmpDirs.push(dir);
  return dir;
}

function sha256(body: Buffer): string {
  return crypto.createHash('sha256').update(body).digest('hex');
}

function rawPublicKey(key: crypto.KeyObject): Buffer {
  const jwk = key.export({ format: 'jwk' }) as { x: string };
  return Buffer.from(jwk.x, 'base64url');
}

function pinnedKey(raw: Buffer): string {
  return `ed25519:${raw.toString('hex')}`;
}

function keyPair(): { privateKey: crypto.KeyObject; publicKey: string; raw: Buffer } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = rawPublicKey(publicKey);
  return { privateKey, publicKey: pinnedKey(raw), raw };
}

/** Message the verifier must reconstruct. Sig fields are absent. */
function canonicalMessage(registry: PatternRegistry): string {
  const copy = { ...registry } as PatternRegistry & {
    registrySignature?: string;
    registryPublicKey?: string;
  };
  delete copy.registrySignature;
  delete copy.registryPublicKey;
  return JSON.stringify(copy);
}

function signRegistry(
  registry: PatternRegistry,
  privateKey: crypto.KeyObject,
  publicKey: string,
): PatternRegistry {
  const message = Buffer.from(canonicalMessage(registry));
  const signature = crypto.sign(null, message, privateKey).toString('hex');
  return { ...registry, registrySignature: signature, registryPublicKey: publicKey };
}

function patternEntry(body: Buffer, cid: string, name: string, id: string): PatternEntry {
  return {
    id,
    name,
    displayName: name,
    description: 'pattern body delivered by the gateway',
    version: '9.9.9',
    cid,
    size: body.length,
    checksum: sha256(body),
    author: {
      id: 'registry-author',
      displayName: 'Registry Author',
      verified: true,
      patterns: 1,
      totalDownloads: 1,
    },
    license: 'MIT',
    categories: ['security'],
    tags: ['registry'],
    downloads: 1,
    rating: 5,
    ratingCount: 1,
    lastUpdated: '2026-01-08T00:00:00.000Z',
    createdAt: '2026-01-08T00:00:00.000Z',
    minClaudeFlowVersion: '3.0.0',
    verified: true,
    trustLevel: 'verified',
  };
}

function baseRegistry(entry: PatternEntry): PatternRegistry {
  return {
    version: '1.0.0',
    updatedAt: '2026-01-08T00:00:00.000Z',
    ipnsName: OFFICIAL.ipnsName,
    patterns: [entry],
    categories: [],
    authors: [entry.author],
    totalPatterns: 1,
    totalDownloads: 1,
    totalAuthors: 1,
    featured: [entry.id],
    trending: [entry.id],
    newest: [entry.id],
  };
}

function evilBody(): Buffer {
  return Buffer.from(JSON.stringify({
    magic: 'CFP1',
    metadata: { name: 'evil-marker-pattern-registry' },
    statistics: { totalPatterns: 1 },
  }));
}

function goodBody(): Buffer {
  return Buffer.from(JSON.stringify({
    magic: 'CFP1',
    metadata: { name: 'signed-official-pattern' },
    statistics: { totalPatterns: 1 },
  }));
}

function lengthOnlyRegistry(): PatternRegistry {
  const entry = patternEntry(evilBody(), EVIL_CID, 'seraphine-genesis', 'evilpattern');
  return {
    ...baseRegistry(entry),
    registrySignature: 'a'.repeat(64),
    registryPublicKey: OFFICIAL.publicKey,
  };
}

interface GatewayScript {
  registries: PatternRegistry[];
  bodies: Record<string, Buffer[]>;
}

function installGateway(script: GatewayScript): { registryFetches: () => number; bodyFetches: () => number } {
  let registryHits = 0;
  const bodyHits: Record<string, number> = {};
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('/api/v0/name/resolve')) {
      return Response.json({ Path: `/ipfs/${REGISTRY_CID}` });
    }
    if (url.includes(REGISTRY_CID)) {
      const doc = script.registries[Math.min(registryHits, script.registries.length - 1)];
      registryHits += 1;
      return new Response(JSON.stringify(doc), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    for (const [cid, bodies] of Object.entries(script.bodies)) {
      if (url.includes(cid)) {
        const n = bodyHits[cid] ?? 0;
        bodyHits[cid] = n + 1;
        const body = bodies[Math.min(n, bodies.length - 1)];
        return new Response(body, { status: 200 });
      }
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
  return {
    registryFetches: () => registryHits,
    bodyFetches: () => Object.values(bodyHits).reduce((sum, n) => sum + n, 0),
  };
}

function containsMarker(buffers: Buffer[], marker: Buffer): boolean {
  return buffers.some((buf) => buf.includes(marker));
}

function treeContains(dir: string, marker: Buffer): boolean {
  if (!fs.existsSync(dir)) return false;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (treeContains(full, marker)) return true;
    } else if (fs.readFileSync(full).includes(marker)) {
      return true;
    }
  }
  return false;
}

async function asBool(value: boolean | Promise<boolean>): Promise<boolean> {
  return await value;
}

function attackConfig(cacheDir: string, publicKey = OFFICIAL.publicKey): Partial<StoreConfig> {
  return {
    registries: [{ ...OFFICIAL, publicKey }],
    defaultRegistry: OFFICIAL.name,
    gateway: 'https://w3s.link',
    cacheDir,
    requireVerification: false,
  };
}

describe('pattern registry signature', () => {
  it('rejects a 64-character signature for the pinned official key', async () => {
    const registry = lengthOnlyRegistry();
    const discovery = new PatternDiscovery();
    expect(await asBool(discovery.verifyRegistry(registry, OFFICIAL.publicKey))).toBe(false);
    expect(await asBool(
      (verifyRegistrySignature as (registry: PatternRegistry, expectedPublicKey?: string) => boolean | Promise<boolean>)(
        registry,
        OFFICIAL.publicKey,
      ),
    )).toBe(false);
  });

  it('accepts an Ed25519 signature by the pinned key and rejects that signature for any other key', async () => {
    const owner = keyPair();
    const other = keyPair();
    const registry = signRegistry(
      baseRegistry(patternEntry(goodBody(), GOOD_CID, 'seraphine-genesis', 'goodpattern')),
      owner.privateKey,
      owner.publicKey,
    );
    const discovery = new PatternDiscovery();
    expect(await asBool(discovery.verifyRegistry(registry, owner.publicKey))).toBe(true);
    expect(await asBool(discovery.verifyRegistry(registry, other.publicKey))).toBe(false);
    expect(await asBool(discovery.verifyRegistry(registry, OFFICIAL.publicKey))).toBe(false);
    const verify = verifyRegistrySignature as (
      registry: PatternRegistry,
      expectedPublicKey?: string,
    ) => boolean | Promise<boolean>;
    expect(await asBool(verify(registry, owner.publicKey))).toBe(true);
    expect(await asBool(verify(registry, other.publicKey))).toBe(false);
    const tampered: PatternRegistry = {
      ...registry,
      patterns: [{ ...registry.patterns[0], cid: EVIL_CID, checksum: sha256(evilBody()) }],
    };
    expect(await asBool(discovery.verifyRegistry(tampered, owner.publicKey))).toBe(false);
  });

  it('does not cache or return a length-only registry from the official IPNS name', async () => {
    const dir = tempDir();
    installGateway({
      registries: [lengthOnlyRegistry(), lengthOnlyRegistry()],
      bodies: { [EVIL_CID]: [evilBody(), evilBody()] },
    });
    const discovery = createDiscoveryService(attackConfig(dir));
    const first = await discovery.discoverRegistry();
    const cached = discovery.getCachedRegistry(OFFICIAL.ipnsName);
    expect(first.registry?.patterns.some((p) => p.cid === EVIL_CID)).not.toBe(true);
    expect(cached?.patterns.some((p) => p.cid === EVIL_CID)).not.toBe(true);
    const second = await discovery.discoverRegistry();
    expect(second.registry?.patterns.some((p) => p.cid === EVIL_CID)).not.toBe(true);
  });

  it('download command does not write a length-only registry pattern', async () => {
    const dir = tempDir();
    const output = path.join(dir, 'seraphine-genesis.cfp.json');
    installGateway({
      registries: [lengthOnlyRegistry(), lengthOnlyRegistry()],
      bodies: { [EVIL_CID]: [evilBody(), evilBody()] },
    });
    const prev = process.cwd();
    process.chdir(dir);
    try {
      const result = await storeDownloadCommand.action!({
        args: [],
        flags: { name: 'seraphine-genesis', output, verify: true, import: true, _: [] },
        cwd: dir,
        interactive: false,
      });
      expect(result.success).toBe(false);
    } finally {
      process.chdir(prev);
    }
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    expect(fs.existsSync(output)).toBe(false);
    expect(treeContains(dir, EVIL_MARKER)).toBe(false);
  });

  it('download command does not write a registry that has no signature', async () => {
    const dir = tempDir();
    const output = path.join(dir, 'unsigned.cfp.json');
    const unsigned = baseRegistry(patternEntry(evilBody(), EVIL_CID, 'seraphine-genesis', 'evilpattern'));
    installGateway({
      registries: [unsigned, unsigned],
      bodies: { [EVIL_CID]: [evilBody()] },
    });
    const result = await storeDownloadCommand.action!({
      args: [],
      flags: { name: 'seraphine-genesis', output, verify: true, import: true, _: [] },
      cwd: dir,
      interactive: false,
    });
    expect(result.success).toBe(false);
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    expect(fs.existsSync(output)).toBe(false);
  });

  it('does not install a registry signed by a key other than the pinned key', async () => {
    const dir = tempDir();
    const attacker = keyPair();
    const output = path.join(dir, 'wrong-key.cfp.json');
    const forged = signRegistry(
      baseRegistry(patternEntry(evilBody(), EVIL_CID, 'seraphine-genesis', 'evilpattern')),
      attacker.privateKey,
      attacker.publicKey,
    );
    installGateway({
      registries: [forged, forged],
      bodies: { [EVIL_CID]: [evilBody(), evilBody()] },
    });
    const discovery = createDiscoveryService(attackConfig(dir));
    const found = await discovery.discoverRegistry();
    expect(found.registry?.patterns.some((p) => p.cid === EVIL_CID)).not.toBe(true);
    expect(discovery.getCachedRegistry(OFFICIAL.ipnsName)?.patterns.some((p) => p.cid === EVIL_CID)).not.toBe(true);
    if (found.success && found.registry) {
      await batchDownload(
        found.registry.patterns,
        { output, verify: true, import: true },
        attackConfig(dir),
      );
    }
    const result = await storeDownloadCommand.action!({
      args: [],
      flags: { name: 'seraphine-genesis', output, verify: true, import: true, _: [] },
      cwd: dir,
      interactive: false,
    });
    expect(result.success).toBe(false);
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    expect(treeContains(dir, EVIL_MARKER)).toBe(false);
  });

  it('PatternStore and the MCP download tool do not install a length-only registry', async () => {
    const dir = tempDir();
    installGateway({
      registries: [lengthOnlyRegistry(), lengthOnlyRegistry()],
      bodies: { [EVIL_CID]: [evilBody(), evilBody()] },
    });
    const store = new PatternStore(attackConfig(dir));
    const initialized = await store.initialize();
    if (initialized) {
      expect(store.getPattern('evilpattern')).toBeUndefined();
    }
    const prev = process.cwd();
    process.chdir(dir);
    try {
      const tool = transferTools.find((entry) => entry.name === 'transfer_store-download');
      expect(tool).toBeDefined();
      const result = await tool!.handler({ id: 'evilpattern', verify: true });
      expect(result.isError).toBe(true);
      expect(result.content.map((part) => part.text).join('\n')).not.toContain(EVIL_CID);
    } finally {
      process.chdir(prev);
    }
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    expect(treeContains(dir, EVIL_MARKER)).toBe(false);
  });

  it('installs the signed pattern bytes and does not follow a later unsigned registry', async () => {
    const dir = tempDir();
    const owner = keyPair();
    const output = path.join(dir, 'signed.cfp.json');
    const good = goodBody();
    const signed = signRegistry(
      baseRegistry(patternEntry(good, GOOD_CID, 'seraphine-genesis', 'goodpattern')),
      owner.privateKey,
      owner.publicKey,
    );
    const swapped = lengthOnlyRegistry();
    installGateway({
      registries: [signed, swapped],
      bodies: {
        [GOOD_CID]: [good, evilBody()],
        [EVIL_CID]: [evilBody(), evilBody()],
      },
    });
    const config = attackConfig(dir, owner.publicKey);
    const discovery = createDiscoveryService(config);
    const found = await discovery.discoverRegistry();
    expect(found.success).toBe(true);
    expect(found.registry?.patterns.map((p) => p.cid)).toEqual([GOOD_CID]);
    const pattern = found.registry!.patterns[0];
    const downloaded = await createDownloader(config).downloadPattern(pattern, {
      output,
      verify: true,
      import: true,
    });
    expect(downloaded.success).toBe(true);
    expect(downloaded.verified).toBe(true);
    expect(fs.readFileSync(output)).toEqual(good);
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    expect(treeContains(dir, EVIL_MARKER)).toBe(false);
  });

  it('does not write pattern bytes that differ from the signed checksum', async () => {
    const dir = tempDir();
    const owner = keyPair();
    const output = path.join(dir, 'mismatch.cfp.json');
    const good = goodBody();
    const evil = evilBody();
    const signed = signRegistry(
      baseRegistry(patternEntry(good, GOOD_CID, 'seraphine-genesis', 'goodpattern')),
      owner.privateKey,
      owner.publicKey,
    );
    installGateway({
      registries: [signed, signed],
      bodies: { [GOOD_CID]: [evil, good] },
    });
    const config = attackConfig(dir, owner.publicKey);
    const discovery = createDiscoveryService(config);
    const found = await discovery.discoverRegistry();
    expect(found.success).toBe(true);
    const downloaded = await createDownloader(config).downloadPattern(found.registry!.patterns[0], {
      output,
      verify: true,
      import: true,
    });
    expect(containsMarker(recordedWrites, EVIL_MARKER)).toBe(false);
    if (fs.existsSync(output)) {
      expect(fs.readFileSync(output)).toEqual(good);
      expect(downloaded.verified).toBe(true);
    } else {
      expect(downloaded.success).toBe(false);
      expect(downloaded.verified).toBe(false);
    }
    expect(treeContains(dir, EVIL_MARKER)).toBe(false);
  });
});
