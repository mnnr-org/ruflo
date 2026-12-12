/**
 * Spec tests for pattern-store download path confinement.
 *
 * These tests fail while a registry-controlled pattern name or version can
 * choose a path outside the cache, or while a failed signature check still
 * writes the body. They pass once download refuses those writes and creates
 * nothing outside the cache.
 */
import { createHash, createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, existsSync, readFileSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { batchDownload, createDownloader } from '../src/transfer/store/download.js';
import { createDiscoveryService } from '../src/transfer/store/discovery.js';
import type { PatternEntry } from '../src/transfer/store/types.js';

const BODY = Buffer.from('{"magic":"CFP1","metadata":{"name":"fixture"}}\n');
const REQUESTED_ID = 'seraphine-genesis';
const BAD_SIGNATURE = `ed25519:${'ab'.repeat(32)}`;
const BAD_PUBLIC_KEY = `ed25519:${'cd'.repeat(32)}`;

interface Gateway {
  baseUrl: string;
  close: () => Promise<void>;
}

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function matchingSignature(content: Buffer): { signature: string; publicKey: string } {
  const publicKey = `ed25519:${'11'.repeat(32)}`;
  const keyHex = publicKey.replace('ed25519:', '');
  const signature = `ed25519:${createHmac('sha256', keyHex).update(content).digest('hex')}`;
  return { signature, publicKey };
}

function pattern(overrides: Partial<PatternEntry> = {}): PatternEntry {
  const signature = matchingSignature(BODY);
  return {
    id: REQUESTED_ID,
    name: 'seraphine-genesis',
    displayName: 'Seraphine Genesis',
    description: 'Fixture pattern used to exercise download path confinement.',
    version: '1.0.0',
    cid: 'bafybeipatternbody000000000000000000000000000000',
    size: BODY.length,
    checksum: sha256(BODY),
    author: {
      id: 'fixture-author',
      displayName: 'Fixture Author',
      verified: false,
      patterns: 1,
      totalDownloads: 0,
    },
    license: 'MIT',
    categories: ['routing'],
    tags: ['fixture'],
    downloads: 0,
    rating: 0,
    ratingCount: 0,
    lastUpdated: '2026-01-01T00:00:00.000Z',
    createdAt: '2026-01-01T00:00:00.000Z',
    minClaudeFlowVersion: '3.0.0',
    verified: false,
    trustLevel: 'unverified',
    signature: signature.signature,
    publicKey: signature.publicKey,
    ...overrides,
  };
}

function listen(handler: (urlPath: string) => { status: number; body: Buffer | string }): Promise<Gateway> {
  const server: Server = createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];
    const route = handler(urlPath);
    res.writeHead(route.status, { 'content-type': 'application/octet-stream' });
    res.end(route.body);
  });
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        reject(new Error('gateway failed to bind'));
        return;
      }
      resolve({
        baseUrl: `http://127.0.0.1:${address.port}`,
        close: () => new Promise((done, fail) => {
          server.close((err) => (err ? fail(err) : done()));
        }),
      });
    });
  });
}

function workspace(): { root: string; cacheDir: string; outside: string; cleanup: () => void } {
  const root = mkdtempSync(path.join(tmpdir(), 'pattern-download-'));
  const cacheDir = path.join(root, 'cache');
  mkdirSync(cacheDir, { recursive: true });
  return {
    root,
    cacheDir,
    outside: path.join(root, 'OUTSIDE'),
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

function assertInside(parent: string, candidate: string): void {
  const relative = path.relative(path.resolve(parent), path.resolve(candidate));
  assert.equal(path.isAbsolute(relative), false);
  assert.equal(relative === '..' || relative.startsWith(`..${path.sep}`), false);
}

function assertNoOutsideWrite(outside: string): void {
  assert.equal(
    existsSync(outside),
    false,
    `download created ${outside}, which is outside the cache`,
  );
}

describe('pattern download path confinement', () => {
  it('does not write or mkdir outside the cache when the registry name contains parent segments', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: '../OUTSIDE/planted',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(cacheDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('does not write outside the cache when the registry version contains parent segments', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: 'legit',
      version: '1.0.0/../../OUTSIDE/from-version',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(cacheDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('does not write outside the cache when an absolute registry name still contains parent segments', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: '/../OUTSIDE/from-absolute',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(cacheDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('rejects an absolute pattern name instead of writing a file derived from it', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: '/onlyabs/pwned',
      version: '1',
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(existsSync(path.join(cacheDir, 'onlyabs', 'pwned-1.cfp.json')), false);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(cacheDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('does not create the escaped directory when the pattern body cannot be fetched', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: '../OUTSIDE/missing',
      cid: 'bafybeimissing00000000000000000000000000000000000',
    });
    const gateway = await listen(() => ({ status: 404, body: 'missing' }));
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('keeps a directory output path inside that directory when the registry name traverses', async () => {
    const { root, cacheDir, outside, cleanup } = workspace();
    const outputDir = path.join(cacheDir, 'chosen-output');
    mkdirSync(outputDir);
    const entry = pattern({
      name: '../../OUTSIDE/from-output-dir',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { output: outputDir, verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(existsSync(path.join(root, 'from-output-dir.cfp.json')), false);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(outputDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('does not write the body when the registry signature does not verify', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: 'safe-pattern',
      version: '1.0.0',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const expectedFile = path.join(cacheDir, 'safe-pattern-1.0.0.cfp.json');
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assert.equal(existsSync(expectedFile), false);
      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
      assert.equal(result.verified, false);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('writes a safe registry name inside the cache when the signature verifies', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({ name: 'safe-pattern', version: '1.0.0' });
    const expectedFile = path.join(cacheDir, 'safe-pattern-1.0.0.cfp.json');
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(entry, { verify: true });

      assert.equal(result.success, true);
      assert.equal(result.verified, true);
      assert.equal(result.outputPath, expectedFile);
      assertInside(cacheDir, result.outputPath || '');
      assert.equal(readFileSync(expectedFile).equals(BODY), true);
      assertNoOutsideWrite(outside);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('batch download applies the same confinement to every pattern', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      name: '../OUTSIDE/batched',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const results = await batchDownload([entry], { verify: true }, {
        cacheDir,
        gateway: gateway.baseUrl,
      });

      assert.equal(results.length, 1);
      assertNoOutsideWrite(outside);
      assert.equal(results[0].success, false);
      if (results[0].outputPath) assertInside(cacheDir, results[0].outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });

  it('uses the registry name for the path when the caller looked the pattern up by id', async () => {
    const { cacheDir, outside, cleanup } = workspace();
    const entry = pattern({
      id: REQUESTED_ID,
      name: '../OUTSIDE/looked-up-by-id',
      displayName: 'Harmless Title',
      signature: BAD_SIGNATURE,
      publicKey: BAD_PUBLIC_KEY,
    });
    const registryCid = 'bafybeiregistrydoc000000000000000000000000000000';
    const registryDoc = {
      version: '1.0.0',
      updatedAt: '2026-01-01T00:00:00.000Z',
      ipnsName: 'k51qzi5uqu5d-fixture',
      patterns: [entry],
      categories: [],
      authors: [],
      totalPatterns: 1,
      totalDownloads: 0,
      totalAuthors: 1,
      featured: [REQUESTED_ID],
      trending: [],
      newest: [],
    };
    const gateway = await listen((urlPath) => {
      if (urlPath === `/ipfs/${registryCid}`) {
        return { status: 200, body: JSON.stringify(registryDoc) };
      }
      if (urlPath === `/ipfs/${entry.cid}`) return { status: 200, body: BODY };
      return { status: 404, body: 'missing' };
    });
    try {
      const discovered = await createDiscoveryService({
        gateway: gateway.baseUrl,
      }).fetchRegistry(registryCid, gateway.baseUrl);
      assert.ok(discovered);
      const requested = 'seraphine-genesis';
      const matched = discovered.patterns.find(
        (item) => item.name === requested || item.id === requested || item.displayName === requested,
      );
      assert.ok(matched);

      const result = await createDownloader({
        cacheDir,
        gateway: gateway.baseUrl,
      }).downloadPattern(matched, { verify: true });

      assertNoOutsideWrite(outside);
      assert.equal(result.success, false);
      if (result.outputPath) assertInside(cacheDir, result.outputPath);
    } finally {
      await gateway.close();
      cleanup();
    }
  });
});
