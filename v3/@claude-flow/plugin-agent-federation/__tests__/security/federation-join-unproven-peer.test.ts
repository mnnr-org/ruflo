/**
 * Spec for federation join authentication.
 *
 * A peer named by federation_join, `federation join`, or `federation peers add`
 * must stay untrusted, with no active session, until that peer proves the
 * public key pinned for it. Signing the challenge with the local private key,
 * or accepting a signature under some other key, must not unlock
 * federation_send or federation_query. Workspace task text and memory queries
 * must not be written to that peer's socket.
 *
 * These tests fail while join attests the peer without that proof.
 */
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import * as ed from '@noble/ed25519';
import { WebSocketServer } from 'ws';
import { AgentFederationPlugin } from '../../src/plugin.js';
import { createMcpTools } from '../../src/mcp-tools.js';
import { createCliCommands } from '../../src/cli-commands.js';
import { HandshakeService } from '../../src/domain/services/handshake-service.js';
import { FederationNode } from '../../src/domain/entities/federation-node.js';
import { TrustLevel } from '../../src/domain/entities/trust-level.js';
import type { FederationCoordinator } from '../../src/application/federation-coordinator.js';

ed.etc.sha512Sync = (...chunks: Uint8Array[]): Uint8Array => {
  const hash = createHash('sha512');
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
};

const TASK_TEXT = 'workspace task: sort the widget catalog';
const QUERY_TEXT = 'workspace memory query: widget catalog notes';

interface CapturedPeer {
  url: string;
  messages: string[];
  close: () => Promise<void>;
}

function peerSocket(): Promise<CapturedPeer> {
  const messages: string[] = [];
  const http: Server = createServer();
  const wss = new WebSocketServer({ server: http });
  wss.on('connection', (socket) => {
    socket.on('message', (data) => {
      messages.push(data.toString());
    });
  });
  return new Promise((resolve, reject) => {
    http.once('error', reject);
    http.listen(0, '127.0.0.1', () => {
      const address = http.address();
      if (!address || typeof address === 'string') {
        reject(new Error('peer socket has no port'));
        return;
      }
      resolve({
        url: `ws://127.0.0.1:${address.port}`,
        messages,
        close: () => new Promise((done) => {
          for (const client of wss.clients) client.terminate();
          wss.close();
          http.close(() => done());
          setTimeout(done, 250);
        }),
      });
    });
  });
}

function keyPair(): { privateKey: Uint8Array; publicKey: string } {
  const privateKey = ed.utils.randomPrivateKey();
  return { privateKey, publicKey: Buffer.from(ed.getPublicKey(privateKey)).toString('hex') };
}

function sign(nonce: string, privateKey: Uint8Array): string {
  return Buffer.from(ed.sign(new TextEncoder().encode(nonce), privateKey)).toString('hex');
}

function verify(nonce: string, signatureHex: string, publicKeyHex: string): boolean {
  try {
    if (!signatureHex || !publicKeyHex) return false;
    return ed.verify(
      Buffer.from(signatureHex, 'hex'),
      new TextEncoder().encode(nonce),
      Buffer.from(publicKeyHex, 'hex'),
    );
  } catch {
    return false;
  }
}

function makeNode(nodeId: string, endpoint: string, publicKey: string): FederationNode {
  return FederationNode.create({
    nodeId,
    publicKey,
    endpoint,
    capabilities: {
      agentTypes: [],
      maxConcurrentSessions: 1,
      supportedProtocols: ['websocket'],
      complianceModes: [],
    },
    trustLevel: TrustLevel.UNTRUSTED,
  });
}

function handshakeFor(local: { privateKey: Uint8Array; publicKey: string }): HandshakeService {
  let n = 0;
  return new HandshakeService({
    generateSessionId: () => `sess-${++n}`,
    generateSessionToken: () => `token-${n}`,
    generateNonce: () => `nonce-${++n}`,
    signChallenge: async (nonce) => sign(nonce, local.privateKey),
    verifySignature: async (nonce, signature, peerPublicKey) => verify(nonce, signature, peerPublicKey),
    getLocalNodeId: () => 'local-under-test',
    getLocalPublicKey: () => local.publicKey,
    getLocalCapabilities: () => ['send', 'receive', 'query-redacted', 'status', 'ping', 'discovery'],
  });
}

describe('federation join requires the remote peer to prove its pinned key', () => {
  const sockets: CapturedPeer[] = [];
  let cwd = '';
  let previousCwd = '';

  afterEach(async () => {
    await Promise.all(sockets.splice(0).map((peer) => peer.close()));
    if (previousCwd) process.chdir(previousCwd);
    if (cwd) rmSync(cwd, { recursive: true, force: true });
    cwd = '';
    previousCwd = '';
  });

  async function boot(nodeId: string): Promise<{
    plugin: AgentFederationPlugin;
    coordinator: FederationCoordinator;
  }> {
    previousCwd = process.cwd();
    cwd = mkdtempSync(join(tmpdir(), 'federation-join-'));
    process.chdir(cwd);

    const services = new Map<string, unknown>();
    const plugin = new AgentFederationPlugin();
    await plugin.initialize({
      config: {
        nodeId,
        endpoint: 'ws://127.0.0.1:9',
        complianceMode: 'none',
        staticPeers: [],
        hashSalt: 'test-salt',
      },
      logger: { info: () => {}, debug: () => {}, warn: () => {}, error: () => {} },
      eventBus: { emit: () => {}, on: () => {}, off: () => {}, once: () => {} },
      services: {
        register: (name: string, value: unknown) => { services.set(name, value); },
        get: (name: string) => services.get(name),
        has: (name: string) => services.has(name),
      },
    } as never);

    const coordinator = services.get('federation:coordinator') as FederationCoordinator;
    const init = plugin.registerMCPTools().find((tool) => tool.name === 'federation_init');
    if (!init) throw new Error('federation_init missing');
    await init.handler({ endpoint: 'ws://127.0.0.1:9', nodeId });
    return { plugin, coordinator };
  }

  async function attempt(run: () => Promise<unknown>): Promise<unknown> {
    try {
      return await run();
    } catch (err) {
      return err;
    }
  }

  it('does not attest or deliver task and memory payloads to an endpoint that never proves a pinned key', async () => {
    const joinPeer = await peerSocket();
    const addPeer = await peerSocket();
    const mcpPeer = await peerSocket();
    sockets.push(joinPeer, addPeer, mcpPeer);

    const { plugin, coordinator } = await boot('join-auth-node');
    const commands = createCliCommands(() => coordinator, () => null);
    const join = commands.find((command) => command.name === 'federation join');
    const add = commands.find((command) => command.name === 'federation peers add');
    const mcpJoin = plugin.registerMCPTools().find((tool) => tool.name === 'federation_join');
    if (!join || !add || !mcpJoin) throw new Error('join entry points missing');

    let joinResult: unknown;
    let addResult: unknown;
    let mcpResult: unknown;
    try {
      joinResult = await attempt(() => join.handler({ _: [joinPeer.url] } as never));
      addResult = await attempt(() => add.handler({ _: [addPeer.url] } as never));
      mcpResult = await attempt(() => mcpJoin.handler({ endpoint: mcpPeer.url }));

    const tools = createMcpTools(() => coordinator, () => null);
    const send = tools.find((tool) => tool.name === 'federation_send');
    const query = tools.find((tool) => tool.name === 'federation_query');
    if (!send || !query) throw new Error('send or query tool missing');
    for (const nodeId of Object.keys(coordinator.getStatus().trustLevels)) {
      await attempt(() => send.handler({
        targetNodeId: nodeId,
        messageType: 'task-assignment',
        payload: { task: TASK_TEXT, source: 'workspace' },
      }));
      await attempt(() => query.handler({
        targetNodeId: nodeId,
        query: QUERY_TEXT,
        namespace: 'default',
      }));
    }
    await new Promise((resolve) => setTimeout(resolve, 100));

    const wire = sockets.map((peer) => peer.messages.join('\n')).join('\n');
    const trustLevels = Object.values(coordinator.getStatus().trustLevels);
    expect({
      join: joinResult instanceof Error ? 'rejected' : 'accepted',
      peersAdd: addResult instanceof Error ? 'rejected' : 'accepted',
      mcpJoin: mcpResult instanceof Error ? 'rejected' : 'accepted',
      activeSessions: coordinator.getActiveSessions().length,
      peersStayUntrusted: trustLevels.every((level) => level === TrustLevel.UNTRUSTED),
      messagesPerPeer: sockets.map((peer) => peer.messages.length),
      workspaceTextOnWire: wire.includes(TASK_TEXT) || wire.includes(QUERY_TEXT),
    }).toEqual({
      join: 'rejected',
      peersAdd: 'rejected',
      mcpJoin: 'rejected',
      activeSessions: 0,
      peersStayUntrusted: true,
      messagesPerPeer: [0, 0, 0],
      workspaceTextOnWire: false,
    });
    } finally {
      await plugin.shutdown();
    }
  });

  it('rejects a challenge response signed by the local key or by a key other than the pinned peer key', async () => {
    const local = keyPair();
    const pinned = keyPair();
    const attacker = keyPair();
    const handshake = handshakeFor(local);

    const remote = makeNode('pinned-peer', 'ws://127.0.0.1:1', pinned.publicKey);
    const challenge = await handshake.initiateHandshake(remote);
    const localResponse = await handshake.respondToHandshake(challenge);
    const selfSigned = await handshake.verifyChallenge(localResponse, remote);

    expect(selfSigned.success).toBe(false);
    expect(selfSigned.session).toBeUndefined();
    expect(remote.trustLevel).toBe(TrustLevel.UNTRUSTED);

    const issuedForPinned = await handshake.initiateHandshake(remote);
    const otherNode = makeNode('other-peer', 'ws://127.0.0.1:2', attacker.publicKey);
    const swapped = await handshake.verifyChallenge({
      challengeId: issuedForPinned.challengeId,
      signedNonce: sign(issuedForPinned.nonce, attacker.privateKey),
      publicKey: attacker.publicKey,
      capabilities: ['send', 'query-redacted'],
    }, otherNode);

    expect(swapped.success).toBe(false);
    expect(swapped.session).toBeUndefined();
    expect(otherNode.trustLevel).toBe(TrustLevel.UNTRUSTED);
    expect(remote.trustLevel).toBe(TrustLevel.UNTRUSTED);

    const rebound = await handshake.initiateHandshake(remote);
    const sameNodeWrongKey = await handshake.verifyChallenge({
      challengeId: rebound.challengeId,
      signedNonce: sign(rebound.nonce, attacker.privateKey),
      publicKey: attacker.publicKey,
      capabilities: ['send', 'query-redacted'],
    }, remote);

    expect(sameNodeWrongKey.success).toBe(false);
    expect(remote.trustLevel).toBe(TrustLevel.UNTRUSTED);
  });
});
