// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// End-to-End Encrypted Multiplexed Peer Channel (`EncryptedMux`) for Loop Layer 0.
//
// Runs over ANY opaque bidirectional byte carrier (direct TCP/LAN socket OR an untrusted
// stateless relay tunnel). Performs a mutual Ed25519-authenticated X25519 ECDH handshake,
// derives directional AES-256-GCM session keys via HKDF-SHA256, and multiplexes concurrent
// Node.js Duplex streams (`openStream` / `onStream`) with zero plaintext visible to relays.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Duplex } from 'node:stream';
import { deriveDeviceId, ed25519Sign, ed25519Verify } from './grants.mjs';

const MAX_FRAME_BYTES = 4 * 1024 * 1024;
const HANDSHAKE_TIMEOUT_MS = 10_000;
const CHUNK_SIZE = 32 * 1024;

// Multiplexed encrypted frame types
const FRAME_SYN = 0x01;
const FRAME_SYN_ACK = 0x02;
const FRAME_DATA = 0x03;
const FRAME_FIN = 0x04;
const FRAME_RST = 0x05;
const FRAME_PING = 0x06;
const FRAME_PONG = 0x07;

function encodeLengthFrame(buf) {
  const out = Buffer.allocUnsafe(4 + buf.length);
  out.writeUInt32BE(buf.length, 0);
  buf.copy(out, 4);
  return out;
}

/**
 * Stateful length-prefixed frame reader (`uint32be length` + payload).
 * Bounded by `MAX_FRAME_BYTES` to protect against memory exhaustion.
 */
export class FrameDecoder {
  constructor(onFrame, onError, maxBytes = MAX_FRAME_BYTES) {
    this._onFrame = onFrame;
    this._onError = onError;
    this._maxBytes = maxBytes;
    this._buf = Buffer.alloc(0);
  }

  push(chunk) {
    if (!chunk || chunk.length === 0) return;
    this._buf = this._buf.length ? Buffer.concat([this._buf, chunk]) : Buffer.from(chunk);
    while (this._buf.length >= 4) {
      const len = this._buf.readUInt32BE(0);
      if (len > this._maxBytes) {
        this._buf = Buffer.alloc(0);
        this._onError(new Error(`Encrypted channel frame exceeds limit (${len} > ${this._maxBytes}).`));
        return;
      }
      if (this._buf.length < 4 + len) return;
      const frame = this._buf.subarray(4, 4 + len);
      this._buf = this._buf.subarray(4 + len);
      this._onFrame(frame);
    }
  }
}

function makeNonce(counter) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(counter, 4);
  return nonce;
}

/**
 * A single bidirectional logical stream multiplexed over an `EncryptedMux`.
 */
class MuxStream extends Duplex {
  constructor(mux, streamId, meta = {}) {
    super();
    this._mux = mux;
    this.streamId = streamId;
    this.meta = meta;
    this._finSent = false;
    this._finRecv = false;
    this._reset = false;
  }

  _read() {
    // Flow is pushed directly as decrypted frames arrive.
  }

  _write(chunk, encoding, callback) {
    if (this._reset || this._finSent) {
      callback(new Error('Stream is closed.'));
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    try {
      for (let off = 0; off < buf.length; off += CHUNK_SIZE) {
        const slice = buf.subarray(off, Math.min(off + CHUNK_SIZE, buf.length));
        this._mux._sendMuxFrame(this.streamId, FRAME_DATA, slice);
      }
      callback();
    } catch (err) {
      callback(err);
    }
  }

  _final(callback) {
    if (!this._reset && !this._finSent) {
      this._finSent = true;
      try {
        this._mux._sendMuxFrame(this.streamId, FRAME_FIN, Buffer.alloc(0));
      } catch {
        // Channel already closed
      }
    }
    this._maybeCleanup();
    callback();
  }

  _destroy(err, callback) {
    if (!this._reset && !this._finSent && err) {
      this._reset = true;
      try {
        this._mux._sendMuxFrame(this.streamId, FRAME_RST, Buffer.from(String(err.message || 'reset'), 'utf8'));
      } catch {
        // Ignore teardown send errors
      }
    }
    this._mux._streams.delete(this.streamId);
    callback(err);
  }

  _pushData(payload) {
    if (this._reset || this._finRecv) return;
    if (payload.length > 0) this.push(payload);
  }

  _handleFin() {
    if (this._finRecv) return;
    this._finRecv = true;
    this.push(null);
    this._maybeCleanup();
  }

  _handleRst(reason) {
    if (this._reset) return;
    this._reset = true;
    this._mux._streams.delete(this.streamId);
    this.destroy(new Error(reason || 'Remote peer reset stream.'));
  }

  _maybeCleanup() {
    if (this._finSent && this._finRecv) {
      this._mux._streams.delete(this.streamId);
    }
  }
}

/**
 * End-to-End Encrypted Multiplexer running on top of any framed send/receive carrier:
 *   carrier = { send(buf), close(), onData(fn), onClose(fn) }
 *
 * The carrier can be a raw TCP socket OR an untrusted relay tunnel — the handshake proves
 * both peers' Ed25519 identities and encrypts every byte with ephemeral X25519 + AES-256-GCM.
 */
export class EncryptedMux extends EventEmitter {
  constructor({
    role, // 'initiator' | 'responder'
    localDeviceId,
    localPublicKey,
    localPrivateKey,
    expectedRemoteDeviceId = null,
    expectedRemotePublicKey = null,
    carrier,
  }) {
    super();
    if (role !== 'initiator' && role !== 'responder') {
      throw new Error('EncryptedMux role must be "initiator" or "responder".');
    }
    this.role = role;
    this.localDeviceId = localDeviceId;
    this.localPublicKey = localPublicKey;
    this._localPrivateKey = localPrivateKey;
    this._expectedRemoteDeviceId = expectedRemoteDeviceId;
    this._expectedRemotePublicKey = expectedRemotePublicKey;
    this._carrier = carrier;

    this.remoteDeviceId = null;
    this.remotePublicKey = null;
    this.ready = false;
    this.closed = false;

    this._sendKey = null;
    this._recvKey = null;
    this._sendSeq = 0n;
    this._recvSeq = 0n;

    // Initiator uses odd stream IDs (1, 3, 5...); responder uses even (2, 4, 6...)
    this._nextStreamId = role === 'initiator' ? 1 : 2;
    this._streams = new Map();
    this._pendingOpens = new Map();

    // Handshake state
    const eph = generateKeyPairSync('x25519');
    this._ephPriv = eph.privateKey;
    this._ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
    this._localNonce = randomBytes(32);
    this._remoteHello = null;
    this._localHelloRaw = null;
    this._remoteHelloRaw = null;
    this._sentAuth = false;
    this._verifiedRemoteAuth = false;

    this._readyPromise = new Promise((resolve, reject) => {
      this._resolveReady = resolve;
      this._rejectReady = reject;
    });

    this._handshakeTimer = setTimeout(() => {
      if (!this.ready) {
        this._failHandshake(new Error('E2E peer handshake timed out.'));
      }
    }, HANDSHAKE_TIMEOUT_MS);
    this._handshakeTimer.unref?.();

    this._decoder = new FrameDecoder(
      (frame) => this._onRawFrame(frame),
      (err) => this.close(err),
    );

    this._carrier.onData((chunk) => this._decoder.push(chunk));
    this._carrier.onClose((err) => this._handleCarrierClose(err));

    // Send Hello immediately on both ends (symmetric 2-step handshake).
    this._sendHello();
  }

  waitReady() {
    return this._readyPromise;
  }

  _sendRaw(buf) {
    if (this.closed) throw new Error('Encrypted peer channel is closed.');
    this._carrier.send(encodeLengthFrame(buf));
  }

  _sendHello() {
    const msg = {
      type: 'hello',
      v: 1,
      role: this.role,
      deviceId: this.localDeviceId,
      ed25519Pub: this.localPublicKey,
      x25519Pub: this._ephPubDer.toString('base64url'),
      nonce: this._localNonce.toString('base64url'),
    };
    this._localHelloRaw = Buffer.from(JSON.stringify(msg), 'utf8');
    this._sendRaw(this._localHelloRaw);
  }

  _transcriptHash() {
    const first = this.role === 'initiator' ? this._localHelloRaw : this._remoteHelloRaw;
    const second = this.role === 'initiator' ? this._remoteHelloRaw : this._localHelloRaw;
    return createHash('sha256')
      .update('loop-e2e-handshake-v1:')
      .update(first)
      .update(':')
      .update(second)
      .digest();
  }

  _handleHandshakeFrame(frame) {
    let msg;
    try {
      msg = JSON.parse(frame.toString('utf8'));
    } catch {
      this._failHandshake(new Error('Invalid handshake frame JSON.'));
      return;
    }

    if (msg.type === 'hello' && !this._remoteHello) {
      if (msg.v !== 1 || !msg.ed25519Pub || !msg.x25519Pub || !msg.nonce || !msg.deviceId) {
        this._failHandshake(new Error('Incomplete peer hello frame.'));
        return;
      }
      if (msg.role === this.role) {
        this._failHandshake(new Error('Peer handshake role collision.'));
        return;
      }
      let derivedId;
      try {
        derivedId = deriveDeviceId(msg.ed25519Pub);
      } catch {
        this._failHandshake(new Error('Peer sent invalid Ed25519 public key.'));
        return;
      }
      if (derivedId !== msg.deviceId) {
        this._failHandshake(new Error('Peer deviceId does not match its Ed25519 public key.'));
        return;
      }
      if (this._expectedRemoteDeviceId && derivedId !== this._expectedRemoteDeviceId) {
        this._failHandshake(
          new Error(`Unexpected peer "${derivedId}" (expected "${this._expectedRemoteDeviceId}").`),
        );
        return;
      }
      if (this._expectedRemotePublicKey && deriveDeviceId(this._expectedRemotePublicKey) !== derivedId) {
        this._failHandshake(new Error('Peer public key mismatch.'));
        return;
      }

      this._remoteHello = msg;
      this._remoteHelloRaw = Buffer.from(frame);
      this.remoteDeviceId = derivedId;
      this.remotePublicKey = msg.ed25519Pub;

      // Sign transcript hash to prove Ed25519 identity possession.
      const transcript = this._transcriptHash();
      const sig = ed25519Sign(
        this._localPrivateKey,
        Buffer.concat([Buffer.from(`loop-e2e-auth:${this.role}:`, 'utf8'), transcript]),
      );
      this._sentAuth = true;
      this._sendRaw(Buffer.from(JSON.stringify({ type: 'auth', sig }), 'utf8'));
      return;
    }

    if (msg.type === 'auth' && this._remoteHello && !this._verifiedRemoteAuth) {
      const transcript = this._transcriptHash();
      const remoteRole = this.role === 'initiator' ? 'responder' : 'initiator';
      const ok = ed25519Verify(
        this.remotePublicKey,
        Buffer.concat([Buffer.from(`loop-e2e-auth:${remoteRole}:`, 'utf8'), transcript]),
        msg.sig,
      );
      if (!ok) {
        this._failHandshake(new Error('Remote peer failed Ed25519 transcript authentication.'));
        return;
      }
      // Compute X25519 shared secret and derive directional AES-256-GCM keys.
      const remoteX25519Key = createPublicKey({
        key: Buffer.from(this._remoteHello.x25519Pub, 'base64url'),
        format: 'der',
        type: 'spki',
      });
      const sharedSecret = diffieHellman({
        privateKey: this._ephPriv,
        publicKey: remoteX25519Key,
      });
      const i2rKey = Buffer.from(hkdfSync('sha256', sharedSecret, transcript, 'loop-e2e-i2r-v1', 32));
      const r2iKey = Buffer.from(hkdfSync('sha256', sharedSecret, transcript, 'loop-e2e-r2i-v1', 32));
      this._sendKey = this.role === 'initiator' ? i2rKey : r2iKey;
      this._recvKey = this.role === 'initiator' ? r2iKey : i2rKey;
      this._verifiedRemoteAuth = true;
      this.ready = true;
      clearTimeout(this._handshakeTimer);
      this._resolveReady({
        remoteDeviceId: this.remoteDeviceId,
        remotePublicKey: this.remotePublicKey,
      });
      this.emit('ready');
      return;
    }

    this._failHandshake(new Error(`Unexpected handshake message "${msg.type}".`));
  }

  _failHandshake(err) {
    clearTimeout(this._handshakeTimer);
    if (!this.ready) {
      this._rejectReady(err);
    }
    this.close(err);
  }

  _sendMuxFrame(streamId, type, payloadBuf) {
    if (!this.ready || this.closed) {
      throw new Error('Encrypted channel is not ready.');
    }
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
    const header = Buffer.allocUnsafe(5);
    header.writeUInt32BE(streamId, 0);
    header.writeUInt8(type, 4);

    const seq = this._sendSeq;
    this._sendSeq += 1n;
    const nonce = makeNonce(seq);
    const cipher = createCipheriv('aes-256-gcm', this._sendKey, nonce);
    cipher.setAAD(header);
    const enc = Buffer.concat([cipher.update(payload), cipher.final()]);
    const tag = cipher.getAuthTag();
    this._sendRaw(Buffer.concat([header, tag, enc]));
  }

  _onRawFrame(frame) {
    if (this.closed) return;
    if (!this.ready) {
      this._handleHandshakeFrame(frame);
      return;
    }
    if (frame.length < 21) {
      this.close(new Error('Truncated encrypted mux frame.'));
      return;
    }
    const header = frame.subarray(0, 5);
    const streamId = header.readUInt32BE(0);
    const type = header.readUInt8(4);
    const tag = frame.subarray(5, 21);
    const ciphertext = frame.subarray(21);

    const seq = this._recvSeq;
    this._recvSeq += 1n;
    const nonce = makeNonce(seq);
    let payload;
    try {
      const decipher = createDecipheriv('aes-256-gcm', this._recvKey, nonce);
      decipher.setAAD(header);
      decipher.setAuthTag(tag);
      payload = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      this.close(new Error('AES-256-GCM authentication failed on encrypted peer channel.'));
      return;
    }
    this._handleMuxFrame(streamId, type, payload);
  }

  _handleMuxFrame(streamId, type, payload) {
    if (type === FRAME_PING) {
      this._sendMuxFrame(0, FRAME_PONG, payload);
      return;
    }
    if (type === FRAME_PONG) return;

    if (type === FRAME_SYN) {
      let meta;
      try {
        meta = JSON.parse(payload.toString('utf8'));
      } catch {
        this._sendMuxFrame(streamId, FRAME_RST, Buffer.from('Invalid SYN metadata.', 'utf8'));
        return;
      }
      const stream = new MuxStream(this, streamId, {
        ...meta,
        remoteDeviceId: this.remoteDeviceId,
        remotePublicKey: this.remotePublicKey,
      });
      this._streams.set(streamId, stream);
      if (this.listenerCount('stream') === 0) {
        this._streams.delete(streamId);
        this._sendMuxFrame(streamId, FRAME_RST, Buffer.from('No stream handler registered.', 'utf8'));
        return;
      }
      this._sendMuxFrame(streamId, FRAME_SYN_ACK, Buffer.alloc(0));
      this.emit('stream', stream, stream.meta);
      return;
    }

    if (type === FRAME_SYN_ACK) {
      const pending = this._pendingOpens.get(streamId);
      if (pending) {
        this._pendingOpens.delete(streamId);
        pending.resolve(pending.stream);
      }
      return;
    }

    const stream = this._streams.get(streamId);
    if (!stream) {
      const pending = this._pendingOpens.get(streamId);
      if (pending && type === FRAME_RST) {
        this._pendingOpens.delete(streamId);
        pending.reject(new Error(payload.toString('utf8') || 'Stream rejected.'));
      }
      return;
    }

    if (type === FRAME_DATA) {
      stream._pushData(payload);
    } else if (type === FRAME_FIN) {
      stream._handleFin();
    } else if (type === FRAME_RST) {
      const reason = payload.toString('utf8');
      const pending = this._pendingOpens.get(streamId);
      if (pending) {
        this._pendingOpens.delete(streamId);
        pending.reject(new Error(reason || 'Stream rejected by peer.'));
      }
      stream._handleRst(reason);
    }
  }

  /**
   * Opens a new multiplexed bidirectional stream to `serviceId` on the remote peer.
   * Resolves once the peer acknowledges the stream (SYN_ACK) or rejects on RST/timeout.
   */
  async openStream(serviceId, { grant = null, meta = {}, timeoutMs = 10_000 } = {}) {
    await this.waitReady();
    if (this.closed) throw new Error('Encrypted peer channel is closed.');
    const streamId = this._nextStreamId;
    this._nextStreamId += 2;
    const synMeta = {
      serviceId,
      ...(grant ? { grant } : {}),
      ...(meta && typeof meta === 'object' ? { meta } : {}),
    };
    const stream = new MuxStream(this, streamId, {
      ...synMeta,
      remoteDeviceId: this.remoteDeviceId,
      remotePublicKey: this.remotePublicKey,
    });
    this._streams.set(streamId, stream);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pendingOpens.delete(streamId)) {
          this._streams.delete(streamId);
          reject(new Error(`Timed out opening stream to "${serviceId}".`));
        }
      }, timeoutMs);
      timer.unref?.();

      this._pendingOpens.set(streamId, {
        stream,
        resolve: (s) => {
          clearTimeout(timer);
          resolve(s);
        },
        reject: (err) => {
          clearTimeout(timer);
          this._streams.delete(streamId);
          reject(err);
        },
      });

      try {
        this._sendMuxFrame(streamId, FRAME_SYN, Buffer.from(JSON.stringify(synMeta), 'utf8'));
      } catch (err) {
        clearTimeout(timer);
        this._pendingOpens.delete(streamId);
        this._streams.delete(streamId);
        reject(err);
      }
    });
  }

  _handleCarrierClose(err) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this._handshakeTimer);
    const closeErr = err || new Error('Peer channel closed.');
    if (!this.ready) this._rejectReady(closeErr);
    for (const [, pending] of this._pendingOpens) {
      pending.reject(closeErr);
    }
    this._pendingOpens.clear();
    for (const [, stream] of this._streams) {
      stream._handleRst(closeErr.message);
    }
    this._streams.clear();
    this.emit('close', err || null);
  }

  close(err = null) {
    if (this.closed) return;
    this._handleCarrierClose(err);
    try {
      this._carrier.close();
    } catch {
      // Ignore carrier close errors
    }
  }
}

/** Wraps a Node.js net.Socket (or Duplex) as an EncryptedMux carrier. */
export function duplexToCarrier(socket) {
  return {
    send(buf) {
      socket.write(buf);
    },
    close() {
      socket.destroy();
    },
    onData(fn) {
      socket.on('data', fn);
    },
    onClose(fn) {
      socket.once('error', (err) => fn(err));
      socket.once('close', () => fn(null));
    },
  };
}
