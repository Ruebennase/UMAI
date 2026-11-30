/**
 * UMAI 0.2 — JavaScript Unit & Security Test Suite (Browser Wire Version 2)
 * Verifies UmaiRelay (js/umai.js) and createHttpRelayAdapter (js/umai-spool.js):
 *   - Wire discriminator version === 2, origin & source Window pinning
 *   - Explicit per-direction FRAME_CREDIT flow control (1 bounded frame per direction)
 *   - Reverse-direction independence while forward credit is stalled
 *   - Long-poll 204 renewal without consuming credit
 *   - Ambiguous HTTP write close-and-reconnect (no blind TLS byte replay)
 *   - Fail-closed port validation (duplicate in-flight, seq gap, forged credit, oversized ArrayBuffer)
 *   - First-party companion window (peerWindow / window.opener) handover
 *   - Generation isolation across rapid reconnect churn and stop()
 *   - HTTP relay adapter CSRF, redirect:'error', same-origin baseUrl, 401 hook, and media_type checks
 */

'use strict';

const assert = require('node:assert/strict');
const { MessageChannel } = require('node:worker_threads');
const UMAI = require('../js/umai.js');
const SpoolExt = require('../js/umai-spool.js');

Object.assign(UMAI, SpoolExt);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(pred, timeoutMs = 3000, stepMs = 10) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await pred()) return;
    await sleep(stepMs);
  }
  throw new Error('Timed out waiting for condition');
}

function makeBytes(len, seed = 1) {
  const arr = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    arr[i] = (seed + i * 13) & 0xff;
  }
  return arr.buffer;
}

class MockWindow {
  constructor(origin) {
    this.origin = origin;
    this.parent = this;
    this.opener = null;
    this.closed = false;
    this._listeners = new Set();
  }

  addEventListener(type, fn) {
    if (type === 'message') this._listeners.add(fn);
  }

  removeEventListener(type, fn) {
    if (type === 'message') this._listeners.delete(fn);
  }

  _deliverFrom(senderWin, data, transferList) {
    const ports = Array.isArray(transferList) ? transferList : [];
    const ev = {
      origin: senderWin.origin,
      source: senderWin,
      data,
      ports
    };
    setImmediate(() => {
      for (const fn of Array.from(this._listeners)) {
        fn(ev);
      }
    });
  }

  createPostMessageProxyFrom(senderWin) {
    const self = this;
    return {
      get closed() {
        return self.closed;
      },
      postMessage(data, targetOrigin, transfer) {
        if (targetOrigin !== '*' && targetOrigin !== self.origin) {
          return;
        }
        self._deliverFrom(senderWin, data, transfer);
      }
    };
  }
}

/**
 * Linked pair of mock windows where hostWin embeds embWin in an iframe (with exact source identity).
 */
function createLinkedWindows(hostOrigin = 'https://host-app.example', embOrigin = 'https://emb-app.example') {
  const hostListeners = new Set();
  const embListeners = new Set();

  const hostWin = {
    origin: hostOrigin,
    closed: false,
    parent: null,
    opener: null,
    addEventListener(t, fn) { if (t === 'message') hostListeners.add(fn); },
    removeEventListener(t, fn) { if (t === 'message') hostListeners.delete(fn); },
    postMessage(data, targetOrigin, transfer) {
      throw new Error('Use peer reference postMessage');
    }
  };
  hostWin.parent = hostWin;

  const embWin = {
    origin: embOrigin,
    closed: false,
    parent: hostWin,
    opener: null,
    addEventListener(t, fn) { if (t === 'message') embListeners.add(fn); },
    removeEventListener(t, fn) { if (t === 'message') embListeners.delete(fn); }
  };

  hostWin.postMessage = (data, targetOrigin, transfer) => {
    if (targetOrigin !== embOrigin) return;
    setImmediate(() => {
      for (const fn of Array.from(embListeners)) {
        fn({ origin: embOrigin === hostOrigin ? hostOrigin : embWin._lastSenderOrigin, source: embWin._lastSenderWin, data, ports: transfer || [] });
      }
    });
  };

  // Wire symmetric cross-window postMessage preserving exact event.source === senderWin and event.origin === senderWin.origin!
  hostWin.postMessageFrom = (sender, data, targetOrigin, transfer) => {
    if (targetOrigin !== hostOrigin) return;
    setImmediate(() => {
      for (const fn of Array.from(hostListeners)) {
        fn({ origin: sender.origin, source: sender, data, ports: transfer || [] });
      }
    });
  };
  embWin.postMessageFrom = (sender, data, targetOrigin, transfer) => {
    if (targetOrigin !== embOrigin) return;
    setImmediate(() => {
      for (const fn of Array.from(embListeners)) {
        fn({ origin: sender.origin, source: sender, data, ports: transfer || [] });
      }
    });
  };

  // In browser DOM, calling targetWindow.postMessage(...) inside window X sets event.source = X and event.origin = X.origin.
  // Give each side its view of the peer Window handle whose identity matches the Window seen on event.source!
  const embHandleForHost = {
    origin: embOrigin,
    closed: false,
    postMessage(data, targetOrigin, transfer) {
      embWin.postMessageFrom(embWin.parent, data, targetOrigin, transfer);
    }
  };
  embWin.parent = {
    origin: hostOrigin,
    closed: false,
    postMessage(data, targetOrigin, transfer) {
      hostWin.postMessageFrom(embHandleForHost, data, targetOrigin, transfer);
    }
  };

  return {
    hostWin,
    embWin,
    iframe: { contentWindow: embHandleForHost },
    embHandleForHost,
    injectToHost(ev) {
      for (const fn of Array.from(hostListeners)) fn(ev);
    },
    injectToEmb(ev) {
      for (const fn of Array.from(embListeners)) fn(ev);
    }
  };
}

/**
 * Controllable in-memory mock backend relay adapter for testing UmaiRelay mechanics.
 */
class MockBackendRelay {
  constructor(maxFrameBytes = 16384) {
    this.maxFrameBytes = maxFrameBytes;
    this.nextPathNum = 1;
    this.openPaths = new Map();
    this.closedPaths = [];
    this.outboundQueue = [];
    this.readWaiters = [];
    this.receivedWrites = [];
    this.readCallCount = 0;
    this.wakeCalls = 0;
    this.holdNextWrite = false;
    this._heldWriteResolver = null;
    this.failNextWrite = false;
    this.closeOnNextWrite = false;
    this.delayOpenMs = 0;
  }

  pushOutbound(item) {
    if (this.readWaiters.length > 0) {
      const w = this.readWaiters.shift();
      w(item);
    } else {
      this.outboundQueue.push(item);
    }
  }

  releaseHeldWrite() {
    if (this._heldWriteResolver) {
      const r = this._heldWriteResolver;
      this._heldWriteResolver = null;
      r();
    }
  }

  async openPath({ role, signal }) {
    if (this.delayOpenMs > 0) {
      await sleep(this.delayOpenMs);
    }
    if (signal && signal.aborted) {
      throw new Error('aborted');
    }
    const id = `${role}-path-${this.nextPathNum++}`;
    this.openPaths.set(id, { role });
    return { pathId: id, role, maxFrameBytes: this.maxFrameBytes, pollTimeoutMs: 50 };
  }

  _takeSlice(item, maxBytes) {
    if (!item || item.closed || !item.data || item.data.byteLength === 0) {
      return item;
    }
    const limit = Math.min(this.maxFrameBytes, typeof maxBytes === 'number' && maxBytes > 0 ? maxBytes : this.maxFrameBytes);
    if (item.data.byteLength <= limit) {
      return item;
    }
    const view = new Uint8Array(item.data);
    const head = view.slice(0, limit).buffer;
    const tail = view.slice(limit).buffer;
    this.outboundQueue.unshift({ closed: false, data: tail });
    return { closed: false, data: head };
  }

  async readChunk(pathId, { maxBytes, signal } = {}) {
    this.readCallCount += 1;
    if (!this.openPaths.has(pathId)) {
      return { closed: true, data: null };
    }
    if (this.outboundQueue.length > 0) {
      return this._takeSlice(this.outboundQueue.shift(), maxBytes);
    }
    return new Promise((resolve, reject) => {
      const waiter = (val) => resolve(this._takeSlice(val, maxBytes));
      this.readWaiters.push(waiter);
      if (signal) {
        signal.addEventListener('abort', () => {
          const idx = this.readWaiters.indexOf(waiter);
          if (idx !== -1) this.readWaiters.splice(idx, 1);
          reject(new Error('aborted'));
        }, { once: true });
      }
    });
  }

  async writeChunk(pathId, seq, arrayBuffer) {
    if (!this.openPaths.has(pathId)) {
      throw new Error('path closed');
    }
    if (arrayBuffer.byteLength > this.maxFrameBytes) {
      throw new Error(`writeChunk exceeded backend maxFrameBytes (${arrayBuffer.byteLength} > ${this.maxFrameBytes})`);
    }
    if (this.closeOnNextWrite) {
      this.closeOnNextWrite = false;
      this.openPaths.delete(pathId);
      this.closedPaths.push(pathId);
      return { accepted: false, closed: true };
    }
    if (this.failNextWrite) {
      this.failNextWrite = false;
      throw new Error('simulated ambiguous HTTP network timeout during write');
    }
    if (this.holdNextWrite) {
      this.holdNextWrite = false;
      await new Promise((resolve) => {
        this._heldWriteResolver = resolve;
      });
    }
    const copy = new Uint8Array(arrayBuffer.byteLength);
    copy.set(new Uint8Array(arrayBuffer));
    this.receivedWrites.push({ pathId, seq, bytes: copy });
    return { accepted: true, acceptedSeq: seq };
  }

  async notifyWake() {
    this.wakeCalls += 1;
    return true;
  }

  async closePath(pathId) {
    this.openPaths.delete(pathId);
    this.closedPaths.push(pathId);
    while (this.readWaiters.length > 0) {
      const w = this.readWaiters.shift();
      w({ closed: true, data: null });
    }
  }
}

async function runTests() {
  console.log('--- Running UMAI 0.2 JavaScript Wire v2 Relay Tests ---');

  // ---------------------------------------------------------------------------
  // Test 1: Wire v2 discriminator, Message ID grammar, and strict HTTP(S) origins
  // ---------------------------------------------------------------------------
  {
    assert.equal(UMAI.PROTOCOL_VERSION, 2);
    assert.equal(UMAI.isValidMessageId('msg_01-abc.def'), true);
    assert.equal(UMAI.isValidMessageId(''), false);
    assert.equal(UMAI.isValidMessageId('..'), false);
    assert.equal(UMAI.isValidMessageId('a..b'), false);
    assert.equal(UMAI.isValidMessageId('../etc/passwd'), false);

    assert.equal(UMAI.isValidUmaiMessage({ protocol: 'UMAI', version: 2, type: 'READY' }), true);
    assert.equal(UMAI.isValidUmaiMessage({ protocol: 'UMAI', version: 1, type: 'READY' }), false, 'wire v1 must fail closed');
    assert.equal(UMAI.isValidUmaiMessage(null), false);

    assert.equal(UMAI.isAllowedOrigin('https://a.example', 'https://a.example'), true);
    assert.equal(UMAI.isAllowedOrigin('*', 'https://a.example'), false);
    assert.equal(UMAI.isAllowedOrigin('null', 'https://a.example'), false);
    assert.equal(UMAI.isAllowedOrigin('javascript:alert(1)', 'https://a.example'), false);
    assert.equal(UMAI.isAllowedOrigin('https://a.example:8443', 'https://a.example'), false);
    console.log('✓ Test 1: Wire v2 discriminator, ID grammar, and strict HTTP(S) origin checks passed');
  }

  // ---------------------------------------------------------------------------
  // Test 2: Full bidirectional bootstrap and multi-frame relay carriage
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();

    await waitFor(() => host.state === 'connected' && emb.state === 'connected');

    for (let i = 1; i <= 4; i++) {
      relayHost.pushOutbound({ closed: false, data: makeBytes(512, i) });
      relayEmb.pushOutbound({ closed: false, data: makeBytes(768, 100 + i) });
    }

    await waitFor(() => relayEmb.receivedWrites.length === 4 && relayHost.receivedWrites.length === 4);

    for (let i = 0; i < 4; i++) {
      assert.equal(relayEmb.receivedWrites[i].seq, i + 1);
      assert.equal(relayEmb.receivedWrites[i].bytes.byteLength, 512);
      assert.equal(relayEmb.receivedWrites[i].bytes[0], i + 1);

      assert.equal(relayHost.receivedWrites[i].seq, i + 1);
      assert.equal(relayHost.receivedWrites[i].bytes.byteLength, 768);
      assert.equal(relayHost.receivedWrites[i].bytes[0], 101 + i);
    }

    host.stop();
    emb.stop();
    console.log('✓ Test 2: Bidirectional MessagePort bootstrap and multi-frame byte carriage passed');
  }

  // ---------------------------------------------------------------------------
  // Test 3: Explicit FRAME_CREDIT (1 in-flight per direction + reverse independence)
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);

    // Queue 3 outbound frames on Host -> Emb, and hold Emb's first backend write!
    relayHost.pushOutbound({ closed: false, data: makeBytes(256, 0x10) });
    relayHost.pushOutbound({ closed: false, data: makeBytes(256, 0x20) });
    relayHost.pushOutbound({ closed: false, data: makeBytes(256, 0x30) });
    relayEmb.holdNextWrite = true;

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();

    await waitFor(() => host.getSyncStatus().framesSent === 1 && emb.getSyncStatus().isSyncing === true);
    await sleep(40);

    // Host MUST NOT pull frame #2 while waiting for FRAME_CREDIT for frame #1!
    assert.equal(host.getSyncStatus().framesSent, 1);
    assert.equal(host.getSyncStatus().outboundCredit, 0);
    assert.equal(relayHost.outboundQueue.length, 2, 'remaining 2 frames must stay in backend queue until credit arrives');

    // Meanwhile, reverse direction (Emb -> Host) MUST remain completely free to progress (e.g. TLS ServerHello..Finished)!
    relayEmb.pushOutbound({ closed: false, data: makeBytes(300, 0xaa) });
    relayEmb.pushOutbound({ closed: false, data: makeBytes(300, 0xbb) });
    await waitFor(() => relayHost.receivedWrites.length === 2);
    assert.equal(host.getSyncStatus().framesSent, 1, 'forward direction still gated on FRAME_CREDIT');

    // Release Emb's held backend write -> Emb emits FRAME_CREDIT(ackSeq=1) -> Host immediately drains frames #2 and #3!
    relayEmb.releaseHeldWrite();
    await waitFor(() => relayEmb.receivedWrites.length === 3);
    assert.equal(host.getSyncStatus().outboundCredit, 1);

    host.stop();
    emb.stop();
    console.log('✓ Test 3: Explicit FRAME_CREDIT (1 frame per direction) & reverse-direction independence passed');
  }

  // ---------------------------------------------------------------------------
  // Test 4: Long-poll 204 No Content renewal without consuming credit or sequence
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);

    // Queue three 204 empty timeouts followed by a real TLS frame.
    relayHost.pushOutbound({ closed: false, data: null });
    relayHost.pushOutbound({ closed: false, data: null });
    relayHost.pushOutbound({ closed: false, data: new ArrayBuffer(0) });
    relayHost.pushOutbound({ closed: false, data: makeBytes(128, 0x77) });

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();

    await waitFor(() => relayEmb.receivedWrites.length === 1);
    assert.equal(relayEmb.receivedWrites[0].seq, 1, 'empty 204 polls must not advance seq');
    assert.ok(relayHost.readCallCount >= 4);

    host.stop();
    emb.stop();
    console.log('✓ Test 4: Long-poll 204 timeout renewal without consuming credit passed');
  }

  // ---------------------------------------------------------------------------
  // Test 5: Ambiguous HTTP write closes path and reconnects on fresh generation
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);
    const errorsSeen = [];

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      reconnectBaseMs: 30,
      readyIntervalMs: 30,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      reconnectBaseMs: 30,
      readyIntervalMs: 30,
      onError: (e) => errorsSeen.push(e),
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();
    await waitFor(() => host.state === 'connected' && emb.state === 'connected');
    const firstGen = host.getSyncStatus().generation;

    // Trigger an ambiguous write failure on Emb's backend when frame #1 arrives.
    relayEmb.failNextWrite = true;
    relayHost.pushOutbound({ closed: false, data: makeBytes(200, 0x55) });

    // Both sides MUST close generation 1, open fresh backend paths on generation > 1, and NEVER replay old bytes!
    await waitFor(() => host.state === 'connected' && emb.state === 'connected' && host.getSyncStatus().generation > firstGen);
    assert.ok(errorsSeen.some((e) => e.code === 'WRITE_AMBIGUOUS'));
    assert.ok(relayEmb.closedPaths.includes('embedded-path-1'));
    assert.ok(relayHost.closedPaths.includes('host-path-1'));
    assert.equal(relayEmb.receivedWrites.length, 0, 'failed/ambiguous frame must never be replayed');

    // Fresh frame on the new generation succeeds with seq=1.
    relayHost.pushOutbound({ closed: false, data: makeBytes(64, 0x99) });
    await waitFor(() => relayEmb.receivedWrites.length === 1);
    assert.equal(relayEmb.receivedWrites[0].seq, 1);
    assert.equal(relayEmb.receivedWrites[0].pathId, 'embedded-path-2');

    host.stop();
    emb.stop();
    console.log('✓ Test 5: Ambiguous HTTP write teardown and fresh-generation reconnect passed');
  }

  // ---------------------------------------------------------------------------
  // Test 6: Fail-closed port checks (unsolicited credit, oversized frame, seq gap)
  // ---------------------------------------------------------------------------
  {
    for (const violation of ['unsolicited_credit', 'oversized_frame', 'seq_gap', 'non_arraybuffer']) {
      const env = createLinkedWindows();
      const relayHost = new MockBackendRelay(1024);
      const errCodes = [];

      const host = new UMAI.UmaiRelay({
        peerOrigin: 'https://emb-app.example',
        role: 'host',
        iframe: env.iframe,
        relay: relayHost,
        maxRelayFrameBytes: 1024,
        reconnectBaseMs: 5000,
        onError: (e) => errCodes.push(e.code),
        windowImpl: env.hostWin,
        MessageChannelImpl: MessageChannel
      });

      let capturedPort = null;
      let capturedGen = 0;
      env.embWin.addEventListener('message', (ev) => {
        if (ev.data && ev.data.type === 'INIT') {
          capturedPort = ev.ports[0];
          capturedGen = ev.data.generation;
          capturedPort.postMessage({ protocol: 'UMAI', version: 2, type: 'INIT_ACK', generation: capturedGen });
        }
      });

      host.start();
      env.embWin.parent.postMessage({ protocol: 'UMAI', version: 2, type: 'READY', nonce: 'n-' + violation }, 'https://host-app.example');
      await waitFor(() => host.state === 'connected' && capturedPort !== null);

      if (violation === 'unsolicited_credit') {
        capturedPort.postMessage({ protocol: 'UMAI', version: 2, type: 'FRAME_CREDIT', generation: capturedGen, ackSeq: 1 });
        await waitFor(() => host.state === 'disconnected');
        assert.ok(errCodes.includes('CREDIT_VIOLATION'));
      } else if (violation === 'oversized_frame') {
        const big = makeBytes(1025, 1);
        capturedPort.postMessage({ protocol: 'UMAI', version: 2, type: 'RELAY_FRAME', generation: capturedGen, seq: 1, data: big }, [big]);
        await waitFor(() => host.state === 'disconnected');
        assert.ok(errCodes.includes('FRAME_TOO_LARGE'));
      } else if (violation === 'seq_gap') {
        const b = makeBytes(32, 1);
        capturedPort.postMessage({ protocol: 'UMAI', version: 2, type: 'RELAY_FRAME', generation: capturedGen, seq: 2, data: b }, [b]);
        await waitFor(() => host.state === 'disconnected');
        assert.ok(errCodes.includes('SEQUENCE_ERROR'));
      } else if (violation === 'non_arraybuffer') {
        capturedPort.postMessage({ protocol: 'UMAI', version: 2, type: 'RELAY_FRAME', generation: capturedGen, seq: 1, data: 'not-binary' });
        await waitFor(() => host.state === 'disconnected');
        assert.ok(errCodes.includes('FRAME_TOO_LARGE'));
      }
      if (capturedPort) capturedPort.close();
      host.stop();
    }
    console.log('✓ Test 6: Fail-closed MessagePort credit, sequence, and ArrayBuffer bound checks passed');
  }

  // ---------------------------------------------------------------------------
  // Test 7: Origin/Source pinning & Companion Window (peerWindow) handover
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayCompanion = new MockBackendRelay(4096);

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    host.start();

    // Forged READY from attacker origin or unexpected window source must be ignored.
    const rogueSource = { postMessage() { throw new Error('must never reply to rogue source'); } };
    env.injectToHost({ origin: 'https://evil.example', source: env.embHandleForHost, data: { protocol: 'UMAI', version: 2, type: 'READY', nonce: '1' } });
    env.injectToHost({ origin: 'https://emb-app.example', source: rogueSource, data: { protocol: 'UMAI', version: 2, type: 'READY', nonce: '2' } });
    await sleep(30);
    assert.equal(host.getSyncStatus().generation, 0);

    // Switch host to a top-level companion popup window (window.opener on companion side).
    const compListeners = new Set();
    const compWin = {
      origin: 'https://emb-app.example',
      closed: false,
      parent: null,
      opener: null,
      addEventListener(t, fn) { if (t === 'message') compListeners.add(fn); },
      removeEventListener(t, fn) { if (t === 'message') compListeners.delete(fn); }
    };
    compWin.parent = compWin;

    const compHandleForHost = {
      origin: 'https://emb-app.example',
      closed: false,
      postMessage(data, targetOrigin, transfer) {
        if (targetOrigin !== 'https://emb-app.example') return;
        setImmediate(() => {
          for (const fn of Array.from(compListeners)) {
            fn({ origin: 'https://host-app.example', source: compWin.opener, data, ports: transfer || [] });
          }
        });
      }
    };
    compWin.opener = {
      origin: 'https://host-app.example',
      closed: false,
      postMessage(data, targetOrigin, transfer) {
        env.hostWin.postMessageFrom(compHandleForHost, data, targetOrigin, transfer);
      }
    };

    const companion = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      relay: relayCompanion, // role auto-detected as 'embedded' via window.opener!
      windowImpl: compWin,
      MessageChannelImpl: MessageChannel
    });
    assert.equal(companion.role, 'embedded');

    host.setPeerWindow(compHandleForHost);
    companion.start();

    await waitFor(() => host.state === 'connected' && companion.state === 'connected');
    relayCompanion.pushOutbound({ closed: false, data: makeBytes(96, 0x42) });
    await waitFor(() => relayHost.receivedWrites.length === 1);
    assert.equal(relayHost.receivedWrites[0].bytes[0], 0x42);

    host.stop();
    companion.stop();
    console.log('✓ Test 7: Source Window pinning and companion window (peerWindow / opener) handover passed');
  }

  // ---------------------------------------------------------------------------
  // Test 8: Early RELAY_FRAME while peer openPath is still resolving + rapid stop()
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);
    relayEmb.delayOpenMs = 60; // Host opens immediately and sends ClientHello while Emb openPath is still in flight!
    relayHost.pushOutbound({ closed: false, data: makeBytes(180, 0xc3) });

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();

    await waitFor(() => relayEmb.receivedWrites.length === 1);
    assert.equal(relayEmb.receivedWrites[0].seq, 1);
    assert.equal(relayEmb.receivedWrites[0].bytes.byteLength, 180);

    host.stop();
    emb.stop();
    await waitFor(() => relayHost.openPaths.size === 0 && relayEmb.openPaths.size === 0);
    console.log('✓ Test 8: Early RELAY_FRAME queuing during openPath and clean stop() teardown passed');
  }

  // ---------------------------------------------------------------------------
  // Test 9: createHttpRelayAdapter (js/umai-spool.js) HTTP security & contract
  // ---------------------------------------------------------------------------
  {
    // Reject cross-origin, protocol-relative, and traversal baseUrls
    assert.throws(() => UMAI.createHttpRelayAdapter({ baseUrl: '//evil.example/api', fetchImpl: async () => {} }));
    assert.throws(() => UMAI.createHttpRelayAdapter({ baseUrl: '/api/../secret', fetchImpl: async () => {} }));
    assert.throws(() => UMAI.createHttpRelayAdapter({
      baseUrl: 'https://other.example/api',
      expectedOrigin: 'https://own.example',
      fetchImpl: async () => {}
    }));

    assert.equal(UMAI.validateMediaType('Application/PDF'), 'application/pdf');
    assert.equal(UMAI.validateMediaType(''), '');
    assert.throws(() => UMAI.validateMediaType('text/plain; charset=utf-8'));

    let unauthCalled = 0;
    const seenCalls = [];
    const adapter = UMAI.createHttpRelayAdapter({
      baseUrl: '/api/',
      expectedOrigin: 'https://own.example',
      onUnauthorized() {
        unauthCalled += 1;
        throw new Error('hook exception must be isolated');
      },
      fetchImpl: async (url, init) => {
        seenCalls.push({ url, init });
        if (url === '/api/relay/open') {
          assert.equal(init.redirect, 'error');
          assert.equal(init.headers['X-UMAI-CSRF'], '1');
          return {
            ok: true,
            status: 200,
            redirected: false,
            json: async () => ({ path_id: 'p-123', role: 'host', max_frame_bytes: 32768, poll_timeout_ms: 5000 })
          };
        }
        if (url === '/api/relay/p-123/read' || url.startsWith('/api/relay/p-123/read?')) {
          const readCalls = seenCalls.filter(c => c.url === '/api/relay/p-123/read' || c.url.startsWith('/api/relay/p-123/read?')).length;
          if (readCalls === 1) {
            return { ok: true, status: 204, redirected: false };
          }
          if (readCalls === 2) {
            assert.equal(url, '/api/relay/p-123/read?max_bytes=32768');
            return { ok: true, status: 200, redirected: false, arrayBuffer: async () => makeBytes(16, 7) };
          }
          return { ok: false, status: 410, redirected: false };
        }
        if (url === '/api/relay/p-123/write') {
          assert.equal(init.headers['X-UMAI-Seq'], '1');
          assert.equal(init.headers['Content-Type'], 'application/octet-stream');
          assert.equal(init.headers['X-UMAI-CSRF'], '1');
          return { ok: true, status: 200, redirected: false, json: async () => ({ accepted_seq: 1 }) };
        }
        if (url === '/api/relay/p-gone/write') {
          return { ok: false, status: 410, redirected: false };
        }
        if (url === '/api/relay/unauth/read') {
          return { ok: false, status: 401, redirected: false };
        }
        if (url === '/api/relay/redir/read') {
          return { ok: true, status: 200, redirected: true };
        }
        return { ok: true, status: 200, redirected: false, json: async () => ({ closed: true }) };
      }
    });

    const opened = await adapter.openPath({ role: 'host' });
    assert.equal(opened.pathId, 'p-123');
    assert.equal(opened.maxFrameBytes, 32768);

    const r1 = await adapter.readChunk('p-123');
    assert.deepEqual(r1, { closed: false, data: null });

    const r2 = await adapter.readChunk('p-123', { maxBytes: 32768 });
    assert.equal(r2.closed, false);
    assert.equal(r2.data.byteLength, 16);

    const r3 = await adapter.readChunk('p-123');
    assert.deepEqual(r3, { closed: true, data: null });

    const wr = await adapter.writeChunk('p-123', 1, makeBytes(12, 3));
    assert.equal(wr.accepted, true);

    const wrGone = await adapter.writeChunk('p-gone', 1, makeBytes(12, 3));
    assert.deepEqual(wrGone, { accepted: false, closed: true }, '410 Gone on writeChunk must signal clean path close');

    await assert.rejects(() => adapter.readChunk('unauth'), /Unauthorized/);
    assert.equal(unauthCalled, 1);
    await assert.rejects(() => adapter.readChunk('redir'), /redirect/);

    await adapter.closePath('p-123');
    console.log('✓ Test 9: createHttpRelayAdapter CSRF, redirect rejection, 401 hook, and media_type checks passed');
  }

  // ---------------------------------------------------------------------------
  // Test 10 (Finding 3.1): Equal browser defaults + unequal backend limits (bidirectional, no reconnect loop)
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    // Both browsers use DEFAULT_MAX_RELAY_FRAME_BYTES (2 MiB), while Backend Host allows 2 MiB
    // and Backend Embedded only allows 8192 bytes!
    const relayHost = new MockBackendRelay(UMAI.DEFAULT_MAX_RELAY_FRAME_BYTES);
    const relayEmb = new MockBackendRelay(8192);
    const hostErrors = [];
    const embErrors = [];

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      onError: (e) => hostErrors.push(e),
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      onError: (e) => embErrors.push(e),
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    const payloadHostToEmb = makeBytes(30000, 0x11); // > 8192 (4 frames at <= 8192)
    const payloadEmbToHost = makeBytes(25000, 0x77); // > 8192 (4 frames at <= 8192)
    relayHost.pushOutbound({ closed: false, data: payloadHostToEmb.slice(0) });
    relayEmb.pushOutbound({ closed: false, data: payloadEmbToHost.slice(0) });

    host.start();
    emb.start();

    const concatWrites = (writes) => {
      const total = writes.reduce((acc, w) => acc + w.bytes.byteLength, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const w of writes) {
        out.set(w.bytes, off);
        off += w.bytes.byteLength;
      }
      return out;
    };

    await waitFor(() => {
      const gotEmb = relayEmb.receivedWrites.reduce((a, w) => a + w.bytes.byteLength, 0);
      const gotHost = relayHost.receivedWrites.reduce((a, w) => a + w.bytes.byteLength, 0);
      return gotEmb === 30000 && gotHost === 25000;
    }, 4000);

    // Every single frame transferred to the smaller backend MUST fit its 8192-byte ceiling!
    assert.ok(relayEmb.receivedWrites.length >= 4, 'expected multi-frame slicing to smaller backend');
    for (const w of relayEmb.receivedWrites) {
      assert.ok(w.bytes.byteLength <= 8192, `frame exceeded receiving backend ceiling: ${w.bytes.byteLength}`);
    }
    assert.deepEqual(concatWrites(relayEmb.receivedWrites), new Uint8Array(payloadHostToEmb));
    assert.deepEqual(concatWrites(relayHost.receivedWrites), new Uint8Array(payloadEmbToHost));

    // Must complete on generation 1 with zero errors and zero reconnect loops!
    assert.equal(hostErrors.length, 0, 'host errors: ' + hostErrors.map(e => e.message).join('; '));
    assert.equal(embErrors.length, 0, 'emb errors: ' + embErrors.map(e => e.message).join('; '));
    assert.equal(host.getSyncStatus().generation, 1);
    assert.equal(emb.getSyncStatus().generation, 1);

    host.stop();
    emb.stop();
    console.log('✓ Test 10: Equal browser defaults with unequal backend limits (bidirectional, zero reconnect loop) passed');
  }

  // ---------------------------------------------------------------------------
  // Test 11: Clean 410 path close on writeChunk (e.g. HelloAppData changed) reconnects without onError
  // ---------------------------------------------------------------------------
  {
    const env = createLinkedWindows();
    const relayHost = new MockBackendRelay(4096);
    const relayEmb = new MockBackendRelay(4096);
    const hostErrors = [];
    const embErrors = [];

    const host = new UMAI.UmaiRelay({
      peerOrigin: 'https://emb-app.example',
      role: 'host',
      iframe: env.iframe,
      relay: relayHost,
      reconnectBaseMs: 25,
      readyIntervalMs: 25,
      onError: (e) => hostErrors.push(e),
      windowImpl: env.hostWin,
      MessageChannelImpl: MessageChannel
    });
    const emb = new UMAI.UmaiRelay({
      peerOrigin: 'https://host-app.example',
      role: 'embedded',
      relay: relayEmb,
      reconnectBaseMs: 25,
      readyIntervalMs: 25,
      onError: (e) => embErrors.push(e),
      windowImpl: env.embWin,
      MessageChannelImpl: MessageChannel
    });

    host.start();
    emb.start();
    await waitFor(() => host.state === 'connected' && emb.state === 'connected');
    const gen1 = host.getSyncStatus().generation;

    // Simulate backend returning 410 Gone ({ accepted: false, closed: true }) on next writeChunk
    relayEmb.closeOnNextWrite = true;
    relayHost.pushOutbound({ closed: false, data: makeBytes(128, 0x33) });

    await waitFor(() => host.state === 'connected' && emb.state === 'connected' && host.getSyncStatus().generation > gen1);
    assert.equal(hostErrors.length, 0, 'clean 410 path close must not emit onError on host');
    assert.equal(embErrors.length, 0, 'clean 410 path close must not emit onError on embedded');

    host.stop();
    emb.stop();
    console.log('✓ Test 11: Clean 410 path close on writeChunk reconnects on fresh generation with zero onError');
  }

  console.log('--- All UMAI 0.2 JavaScript Wire v2 Tests Passed ---');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
