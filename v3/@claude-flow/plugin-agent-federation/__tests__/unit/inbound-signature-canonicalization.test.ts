/**
 * Inbound federation signatures must cover the whole envelope.
 *
 * The sender signs `canonicalizeEnvelopeForVerify(message)` and the
 * receiver verifies those same bytes with Ed25519 (plugin.ts). These
 * tests fail while that canonical form omits nested task, memory, and
 * handoff fields. They pass once every field except the signature is
 * included and a one-byte change fails verification.
 */

import { createHash } from 'node:crypto';
import * as ed from '@noble/ed25519';
import { describe, expect, it } from 'vitest';
import {
  canonicalizeEnvelopeForVerify,
  dispatchInbound,
  type InboundDispatchDeps,
} from '../../src/application/inbound-dispatcher.js';
import { FederationNode } from '../../src/domain/entities/federation-node.js';
import type { AgentMessage } from 'agentic-flow/transport/loader';

ed.etc.sha512Sync = (...m: Uint8Array[]): Uint8Array => {
  const h = createHash('sha512');
  for (const x of m) h.update(x);
  return h.digest();
};

/** Same construction as plugin.ts signBytes. */
function signBytes(msg: string, privateKey: Uint8Array): string {
  const sig = ed.sign(new TextEncoder().encode(msg), privateKey);
  return Buffer.from(sig).toString('hex');
}

/**
 * Same checks as plugin.ts verifyBytes + the verifyEnvelope closure
 * passed to dispatchInbound.
 */
function verifyEnvelope(
  canonicalBytes: string,
  signatureHex: string | null,
  peerPublicKeyHex: string,
): boolean {
  try {
    if (!signatureHex || !peerPublicKeyHex) return false;
    return ed.verify(
      Buffer.from(signatureHex, 'hex'),
      new TextEncoder().encode(canonicalBytes),
      Buffer.from(peerPublicKeyHex, 'hex'),
    );
  } catch {
    return false;
  }
}

interface EnvelopeFields {
  envelopeId: string;
  sourceNodeId: string;
  targetNodeId: string;
  sessionId: string;
  messageType: string;
  payload: unknown;
  timestamp: string;
  nonce: string;
  hmacSignature: string;
  piiScanResult: {
    scanned: boolean;
    piiFound: boolean;
    detections: unknown[];
    actionsApplied: unknown[];
    scanDurationMs: number;
  };
}

function envelope(messageType: string, payload: unknown, overrides: Partial<EnvelopeFields> = {}): EnvelopeFields {
  return {
    envelopeId: 'env-1',
    sourceNodeId: 'peer-signer',
    targetNodeId: 'peer-receiver',
    sessionId: 'session-1',
    messageType,
    payload,
    timestamp: '2026-04-29T00:00:00.000Z',
    nonce: 'nonce-1',
    hmacSignature: 'hmac-session-token',
    piiScanResult: {
      scanned: true,
      piiFound: false,
      detections: [],
      actionsApplied: [],
      scanDurationMs: 1,
    },
    ...overrides,
  };
}

/**
 * Mirrors plugin.ts sendToNode: sign the canonical bytes, then attach
 * the signature. JSON.parse(JSON.stringify(...)) is the WebSocket
 * fallback's send/receive transform (ws.send of JSON.stringify, then
 * JSON.parse of the frame).
 */
function signedOnWire(
  messageType: string,
  payload: unknown,
  privateKey: Uint8Array,
  overrides: Partial<EnvelopeFields> = {},
): AgentMessage {
  const body = envelope(messageType, payload, overrides);
  const baseMessage: AgentMessage = {
    id: body.envelopeId,
    type: body.messageType,
    payload: body,
    metadata: {
      sourceNodeId: body.sourceNodeId,
      targetNodeId: body.targetNodeId,
      sessionId: body.sessionId,
    },
  };
  const canon = canonicalizeEnvelopeForVerify(baseMessage);
  const signature = signBytes(canon, privateKey);
  const signed: AgentMessage = {
    ...baseMessage,
    metadata: {
      ...(baseMessage.metadata as Record<string, unknown>),
      signature,
    },
  };
  return JSON.parse(JSON.stringify(signed)) as AgentMessage;
}

function peerWithKey(publicKeyHex: string, nodeId = 'peer-signer'): FederationNode {
  return FederationNode.create({
    nodeId,
    publicKey: publicKeyHex,
    endpoint: 'ws://peer-signer:9100',
    capabilities: {
      agentTypes: [],
      maxConcurrentSessions: 1,
      supportedProtocols: ['websocket'],
      complianceModes: [],
    },
    metadata: { discoveryMechanism: 'static' },
  });
}

function depsFor(peer: FederationNode): {
  deps: InboundDispatchDeps;
  events: { event: string; data: unknown }[];
} {
  const events: { event: string; data: unknown }[] = [];
  return {
    events,
    deps: {
      discovery: { getPeer: (id: string) => (id === peer.nodeId ? peer : undefined) },
      audit: { log: async () => undefined },
      eventBus: {
        emit: (event, data) => {
          events.push({ event, data });
        },
      },
      logger: { debug: () => undefined, warn: () => undefined },
      verifyEnvelope,
    },
  };
}

async function delivered(
  message: AgentMessage,
  peer: FederationNode,
): Promise<{ accepted: boolean; reason?: string; events: { event: string; data: unknown }[] }> {
  const { deps, events } = depsFor(peer);
  const outcome = await dispatchInbound('203.0.113.8:4242', message, deps);
  if (outcome.accepted) {
    return { accepted: true, events };
  }
  return { accepted: false, reason: outcome.reason, events };
}

describe('federation inbound signature canonicalization', () => {
  const privateKey = ed.utils.randomPrivateKey();
  const publicKeyHex = Buffer.from(ed.getPublicKey(privateKey)).toString('hex');
  const peer = peerWithKey(publicKeyHex);

  const taskPayload = {
    instruction: 'run-backup',
    steps: ['snapshot-db'],
    operatorNote: 'nightly',
  };

  it('accepts an untampered task message and emits it as that peer', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(true);
    expect(result.events).toHaveLength(1);
    expect(result.events[0].event).toBe('federation:inbound:task-assignment');
    const emitted = result.events[0].data as {
      sourceNodeId: string;
      message: AgentMessage;
    };
    expect(emitted.sourceNodeId).toBe('peer-signer');
    expect(emitted.message).toEqual(message);
  });

  it('binds sender, target, session, nonce, and the full task body into the signed bytes', () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const { signature: _sig, ...meta } = (message.metadata ?? {}) as Record<string, unknown>;
    const canon = canonicalizeEnvelopeForVerify({ ...message, metadata: meta });
    expect(canon).toContain('peer-signer');
    expect(canon).toContain('peer-receiver');
    expect(canon).toContain('session-1');
    expect(canon).toContain('nonce-1');
    expect(canon).toContain('run-backup');
    expect(canon).toContain('snapshot-db');
    expect(canon).toContain('nightly');
    expect(canon).toContain('hmac-session-token');
  });

  it('rejects a one-byte change in the task instruction', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const body = message.payload as EnvelopeFields;
    body.payload = { ...taskPayload, instruction: 'run-backuq' };
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in a task step', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const body = message.payload as EnvelopeFields;
    body.payload = { ...taskPayload, steps: ['snapshot-dc'] };
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in the memory query', async () => {
    const message = signedOnWire(
      'memory-query',
      { query: 'user-sessions', namespace: 'default' },
      privateKey,
    );
    const body = message.payload as EnvelopeFields;
    body.payload = { query: 'user-sessiont', namespace: 'default' };
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in an agent-handoff reason', async () => {
    const message = signedOnWire(
      'agent-handoff',
      { claimId: 'claim-1', toAgent: 'coder', reason: 'finish-task' },
      privateKey,
    );
    const body = message.payload as EnvelopeFields;
    body.payload = { claimId: 'claim-1', toAgent: 'coder', reason: 'finish-tasl' };
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in the envelope nonce', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const body = message.payload as EnvelopeFields;
    body.nonce = 'nonce-2';
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in the session id', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const meta = message.metadata as Record<string, unknown>;
    meta.sessionId = 'session-2';
    const body = message.payload as EnvelopeFields;
    body.sessionId = 'session-2';
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a one-byte change in the target node id', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const meta = message.metadata as Record<string, unknown>;
    meta.targetNodeId = 'peer-other';
    const body = message.payload as EnvelopeFields;
    body.targetNodeId = 'peer-other';
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a changed message id, which is already inside the signed bytes', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    message.id = 'env-2';
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('rejects a changed message type, which is already inside the signed bytes', async () => {
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    message.type = 'memory-query';
    const result = await delivered(message, peer);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe('INVALID_SIGNATURE');
    expect(result.events).toEqual([]);
  });

  it('does not attribute a tampered task to the signer when another keyed peer is also registered', async () => {
    const other = peerWithKey(
      Buffer.from(ed.getPublicKey(ed.utils.randomPrivateKey())).toString('hex'),
      'peer-other',
    );
    const message = signedOnWire('task-assignment', taskPayload, privateKey);
    const body = message.payload as EnvelopeFields;
    body.payload = { ...taskPayload, instruction: 'run-backuq' };
    const events: { event: string; data: unknown }[] = [];
    const outcome = await dispatchInbound('203.0.113.8:4242', message, {
      discovery: {
        getPeer: (id: string) => {
          if (id === peer.nodeId) return peer;
          if (id === other.nodeId) return other;
          return undefined;
        },
      },
      audit: { log: async () => undefined },
      eventBus: {
        emit: (event, data) => {
          events.push({ event, data });
        },
      },
      logger: { debug: () => undefined, warn: () => undefined },
      verifyEnvelope,
    });
    expect(outcome).toEqual({ accepted: false, reason: 'INVALID_SIGNATURE' });
    expect(events).toEqual([]);
  });
});
