/**
 * UMAI 0.2 — User-Mediated Application Interoperability (Browser Wire Version 2)
 * Zero-dependency browser/Node MessageChannel & MessagePort byte-stream relay.
 *
 * Carries an opaque, mutually authenticated backend-to-backend TLS 1.3 stream across
 * two authenticated browser contexts (iframe or first-party companion window) with:
 *   - Strict HTTP(S) origin and source Window pinning (rejects '*' and 'null')
 *   - Monotonic connection generations cancelling stale channels on replacement/close
 *   - Explicit per-direction FRAME_CREDIT flow control (1 bounded ArrayBuffer frame in
 *     flight per direction; reverse direction remains free to progress during TLS handshake)
 *   - Fail-closed teardown and fresh-generation reconnect on ambiguous HTTP writes,
 *     sequence mismatches, unexpected credits, or oversized frames
 */

(function (global) {
  'use strict';

  const PROTOCOL_NAME = 'UMAI';
  const PROTOCOL_VERSION = 2;
  const DEFAULT_MAX_RELAY_FRAME_BYTES = 2 * 1024 * 1024;
  const MAX_RELAY_FRAME_BYTES_CAP = 8 * 1024 * 1024;
  const DEFAULT_READY_INTERVAL_MS = 400;
  const DEFAULT_RECONNECT_BASE_MS = 250;
  const DEFAULT_RECONNECT_MAX_MS = 10000;
  const MESSAGE_ID_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;

  /**
   * Validates a message identifier against the SPEC.md normative grammar:
   * 1..128 ASCII characters in [a-zA-Z0-9._-], excluding ".", "..", and any ".." sequence.
   */
  function isValidMessageId(id) {
    return (
      typeof id === 'string' &&
      id.length >= 1 &&
      id.length <= 128 &&
      id !== '.' &&
      id !== '..' &&
      !id.includes('..') &&
      MESSAGE_ID_REGEX.test(id)
    );
  }

  /**
   * Validates whether an incoming object is a valid UMAI browser wire version 2 envelope.
   */
  function isValidUmaiMessage(data) {
    return Boolean(
      data &&
      typeof data === 'object' &&
      data.protocol === PROTOCOL_NAME &&
      data.version === PROTOCOL_VERSION &&
      typeof data.type === 'string'
    );
  }

  /**
   * Parses and validates a concrete HTTP(S) origin string, rejecting wildcards ('*'),
   * opaque ('null') origins, and non-HTTP(S) schemes.
   */
  function parseHttpOrigin(originStr) {
    if (typeof originStr !== 'string' || !originStr || originStr === '*' || originStr === 'null') {
      return null;
    }
    try {
      const u = new URL(originStr);
      if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.host || u.origin === 'null') {
        return null;
      }
      // Reject strings with path, query, or hash beyond bare origin unless '/'? Keep exact URL origin behavior consistent:
      return u;
    } catch (_) {
      return null;
    }
  }

  /**
   * Validates whether incomingOrigin strictly equals expectedOrigin (HTTP/HTTPS only).
   */
  function isAllowedOrigin(incomingOrigin, expectedOrigin) {
    const inc = parseHttpOrigin(incomingOrigin);
    const exp = parseHttpOrigin(expectedOrigin);
    if (!inc || !exp) return false;
    return inc.origin === exp.origin;
  }

  /**
   * Cross-realm safe check for an ArrayBuffer instance (handles cross-window / Node VM ArrayBuffers).
   */
  function isArrayBufferLike(val) {
    if (!val || typeof val !== 'object') return false;
    if (typeof ArrayBuffer !== 'undefined' && val instanceof ArrayBuffer) return true;
    return Object.prototype.toString.call(val) === '[object ArrayBuffer]' && typeof val.byteLength === 'number';
  }

  function isPositiveSafeInt(n) {
    return typeof n === 'number' && Number.isSafeInteger(n) && n >= 1;
  }

  function randomNonce() {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const arr = new Uint8Array(12);
      crypto.getRandomValues(arr);
      let out = '';
      for (let i = 0; i < arr.length; i++) {
        out += arr[i].toString(16).padStart(2, '0');
      }
      return out;
    }
    return Math.random().toString(16).slice(2) + Date.now().toString(16);
  }

  /**
   * UmaiRelay connects an authenticated browser context to its peer window over MessagePort
   * and relays bounded encrypted TLS 1.3 frames to/from its own backend adapter.
   */
  class UmaiRelay {
    constructor(options) {
      if (!options || typeof options !== 'object') {
        throw new Error('UmaiRelay requires an options object');
      }
      const parsedPeer = parseHttpOrigin(options.peerOrigin);
      if (!parsedPeer) {
        throw new Error('UmaiRelay requires a valid concrete http:// or https:// peerOrigin');
      }
      this.peerOrigin = parsedPeer.origin;

      const relayAdapter = options.relay || options.adapter || options.storage;
      if (
        !relayAdapter ||
        typeof relayAdapter.openPath !== 'function' ||
        typeof relayAdapter.readChunk !== 'function' ||
        typeof relayAdapter.writeChunk !== 'function' ||
        typeof relayAdapter.closePath !== 'function'
      ) {
        throw new Error('UmaiRelay requires a relay adapter implementing openPath, readChunk, writeChunk, and closePath');
      }
      this.relay = relayAdapter;

      this._win = options.windowImpl || (typeof window !== 'undefined' ? window : null);
      this._MessageChannel = options.MessageChannelImpl || (typeof MessageChannel !== 'undefined' ? MessageChannel : null);
      if (!this._win || typeof this._win.addEventListener !== 'function') {
        throw new Error('UmaiRelay requires a Window-compatible environment');
      }
      if (!this._MessageChannel) {
        throw new Error('UmaiRelay requires MessageChannel support');
      }

      if (options.role === 'host' || options.role === 'embedded') {
        this.role = options.role;
      } else {
        const hasParent = Boolean(this._win.parent && this._win.parent !== this._win);
        const hasOpener = Boolean(this._win.opener && this._win.opener !== this._win);
        this.role = (hasParent || hasOpener) ? 'embedded' : 'host';
      }

      this.iframe = options.iframe || null;
      this.peerWindow = options.peerWindow || null;

      const reqMaxFrame = options.maxRelayFrameBytes !== undefined
        ? options.maxRelayFrameBytes
        : DEFAULT_MAX_RELAY_FRAME_BYTES;
      if (typeof reqMaxFrame !== 'number' || !Number.isInteger(reqMaxFrame) || reqMaxFrame < 1 || reqMaxFrame > MAX_RELAY_FRAME_BYTES_CAP) {
        throw new Error('maxRelayFrameBytes must be an integer between 1 and ' + MAX_RELAY_FRAME_BYTES_CAP);
      }
      this.maxRelayFrameBytes = reqMaxFrame;

      this.readyIntervalMs = isPositiveSafeInt(options.readyIntervalMs) ? options.readyIntervalMs : DEFAULT_READY_INTERVAL_MS;
      this.reconnectBaseMs = isPositiveSafeInt(options.reconnectBaseMs) ? options.reconnectBaseMs : DEFAULT_RECONNECT_BASE_MS;
      this.reconnectMaxMs = isPositiveSafeInt(options.reconnectMaxMs) ? options.reconnectMaxMs : DEFAULT_RECONNECT_MAX_MS;

      this.onStatusChange = typeof options.onStatusChange === 'function' ? options.onStatusChange : null;
      this.onSyncStatus = typeof options.onSyncStatus === 'function' ? options.onSyncStatus : null;
      this.onTransfer = typeof options.onTransfer === 'function' ? options.onTransfer : null;
      this.onLog = typeof options.onLog === 'function' ? options.onLog : null;
      this.onError = typeof options.onError === 'function' ? options.onError : null;

      this.state = 'disconnected';
      this._running = false;
      this._generationCounter = 0;
      this._activeConn = null;
      this._readyTimer = null;
      this._reconnectTimer = null;
      this._reconnectAttempts = 0;
      this._localNonce = randomNonce();

      this._boundWindowMessage = this._onWindowMessage.bind(this);
      this._boundPageHide = this._onPageHide.bind(this);
    }

    _safeCall(fn, arg) {
      if (typeof fn !== 'function') return;
      try {
        fn(arg);
      } catch (_) {}
    }

    _log(level, message, details) {
      this._safeCall(this.onLog, { level, message, details });
    }

    _emitError(message, code) {
      const err = new Error(message);
      if (code) err.code = code;
      this._safeCall(this.onError, err);
    }

    _setState(nextState, detail) {
      const prev = this.state;
      this.state = nextState;
      const gen = this._activeConn ? this._activeConn.generation : 0;
      if (prev !== nextState || detail) {
        this._safeCall(this.onStatusChange, {
          state: nextState,
          generation: gen,
          detail: detail || ''
        });
      }
      this._emitSyncStatus(detail);
    }

    _emitSyncStatus(detail) {
      this._safeCall(this.onSyncStatus, this.getSyncStatus(detail));
    }

    getSyncStatus(detail) {
      const c = this._activeConn;
      const isSyncing = Boolean(
        c &&
        !c.closed &&
        this.state === 'connected' &&
        (c.outboundCredit === 0 || c.inboundBusy)
      );
      return {
        state: this.state,
        isSyncing,
        generation: c ? c.generation : 0,
        outboundCredit: c ? c.outboundCredit : 0,
        bytesSent: c ? c.bytesSent : 0,
        bytesReceived: c ? c.bytesReceived : 0,
        framesSent: c ? c.framesSent : 0,
        framesReceived: c ? c.framesReceived : 0,
        detail: detail || ''
      };
    }

    _getExpectedPeerWindow() {
      if (this.peerWindow) {
        if (this.peerWindow.closed) {
          return null;
        }
        return this.peerWindow;
      }
      if (this.role === 'host') {
        if (this.iframe && this.iframe.contentWindow) {
          return this.iframe.contentWindow;
        }
        return null;
      }
      if (this._win.parent && this._win.parent !== this._win) {
        return this._win.parent;
      }
      if (this._win.opener && !this._win.opener.closed && this._win.opener !== this._win) {
        return this._win.opener;
      }
      return null;
    }

    start() {
      if (!this._running) {
        this._running = true;
        this._win.addEventListener('message', this._boundWindowMessage);
        if (typeof this._win.addEventListener === 'function') {
          this._win.addEventListener('pagehide', this._boundPageHide);
        }
      }
      this._clearReconnectTimer();
      if (this._activeConn && !this._activeConn.closed && this.state === 'connected') {
        return;
      }
      this._beginHandshake();
    }

    stop() {
      this._running = false;
      this._clearReadyTimer();
      this._clearReconnectTimer();
      this._win.removeEventListener('message', this._boundWindowMessage);
      if (typeof this._win.removeEventListener === 'function') {
        this._win.removeEventListener('pagehide', this._boundPageHide);
      }
      if (this._activeConn) {
        this._closeConnection(this._activeConn, true, 'stopped');
        this._activeConn = null;
      }
      this._reconnectAttempts = 0;
      this._setState('disconnected', 'stopped');
    }

    _onPageHide() {
      const conn = this._activeConn;
      if (!conn || conn.closed || !conn.pathId) return;
      const pid = conn.pathId;
      conn.pathId = null;
      try {
        Promise.resolve(this.relay.closePath(pid, { keepalive: true })).catch(() => {});
      } catch (_) {}
    }

    setPeerWindow(win) {
      this.peerWindow = win || null;
      this._reconnectAttempts = 0;
      this._clearReconnectTimer();
      if (this._activeConn) {
        this._closeConnection(this._activeConn, true, 'peer window changed');
        this._activeConn = null;
      }
      if (this._running) {
        this._beginHandshake();
      }
    }

    reconcile() {
      if (!this._running) return;
      const conn = this._activeConn;
      if (conn && !conn.closed && conn.pathId && this.state === 'connected') {
        if (typeof this.relay.notifyWake === 'function') {
          Promise.resolve(this.relay.notifyWake(conn.pathId)).catch(() => {});
        }
        return;
      }
      this._reconnectAttempts = 0;
      this._clearReconnectTimer();
      this._beginHandshake();
    }

    _clearReadyTimer() {
      if (this._readyTimer !== null) {
        clearInterval(this._readyTimer);
        this._readyTimer = null;
      }
    }

    _clearReconnectTimer() {
      if (this._reconnectTimer !== null) {
        clearTimeout(this._reconnectTimer);
        this._reconnectTimer = null;
      }
    }

    _beginHandshake() {
      if (!this._running) return;
      this._clearReadyTimer();

      if (this._activeConn) {
        this._closeConnection(this._activeConn, true, 'restarting handshake');
        this._activeConn = null;
      }

      this._localNonce = randomNonce();
      this._setState('handshaking', 'waiting for peer context');

      if (this.role === 'embedded') {
        this._sendReady();
        this._readyTimer = setInterval(() => {
          if (!this._running || (this._activeConn && !this._activeConn.closed)) {
            this._clearReadyTimer();
            return;
          }
          this._sendReady();
        }, this.readyIntervalMs);
      } else {
        this._sendHostPing();
      }
    }

    _sendReady() {
      const target = this._getExpectedPeerWindow();
      if (!target) return;
      try {
        target.postMessage(
          {
            protocol: PROTOCOL_NAME,
            version: PROTOCOL_VERSION,
            type: 'READY',
            nonce: this._localNonce
          },
          this.peerOrigin
        );
      } catch (_) {}
    }

    _sendHostPing() {
      const target = this._getExpectedPeerWindow();
      if (!target) return;
      try {
        target.postMessage(
          {
            protocol: PROTOCOL_NAME,
            version: PROTOCOL_VERSION,
            type: 'HOST_READY',
            nonce: this._localNonce
          },
          this.peerOrigin
        );
      } catch (_) {}
    }

    _onWindowMessage(event) {
      if (!this._running || !event) return;
      if (!isAllowedOrigin(event.origin, this.peerOrigin)) {
        return;
      }
      const expectedWin = this._getExpectedPeerWindow();
      if (!expectedWin || event.source !== expectedWin) {
        return;
      }
      const msg = event.data;
      if (!isValidUmaiMessage(msg)) {
        return;
      }

      if (this.role === 'embedded') {
        if (msg.type === 'HOST_READY') {
          if (!this._activeConn || this._activeConn.closed) {
            this._sendReady();
          }
          return;
        }
        if (msg.type === 'INIT') {
          this._handleEmbeddedInit(msg, event.ports);
        }
        return;
      }

      if (this.role === 'host' && msg.type === 'READY') {
        this._handleHostReady(msg, expectedWin);
      }
    }

    _createConnState(generation, port) {
      return {
        generation,
        port,
        closed: false,
        ackConfirmed: false,
        openingBackend: false,
        pathId: null,
        localMaxFrameBytes: this.maxRelayFrameBytes,
        peerBrowserMaxFrameBytes: MAX_RELAY_FRAME_BYTES_CAP,
        peerMaxFrameBytes: null,
        outboundMaxFrameBytes: this.maxRelayFrameBytes,
        outboundCredit: 1,
        awaitingCreditSeq: 0,
        outSeq: 0,
        expectedInSeq: 1,
        inboundBusy: false,
        pendingBeforeOpen: null,
        readLoopRunning: false,
        abortController: typeof AbortController !== 'undefined' ? new AbortController() : null,
        bytesSent: 0,
        bytesReceived: 0,
        framesSent: 0,
        framesReceived: 0
      };
    }

    _handleHostReady(msg, targetWin) {
      if (typeof msg.nonce !== 'string' || msg.nonce.length === 0 || msg.nonce.length > 128) {
        return;
      }
      if (
        this._activeConn &&
        !this._activeConn.closed &&
        this._activeConn.peerNonce === msg.nonce
      ) {
        return;
      }

      this._clearReconnectTimer();
      if (this._activeConn) {
        this._closeConnection(this._activeConn, true, 'superseded by new READY');
        this._activeConn = null;
      }

      const generation = ++this._generationCounter;
      const channel = new this._MessageChannel();
      const conn = this._createConnState(generation, channel.port1);
      conn.peerNonce = msg.nonce;
      this._activeConn = conn;

      channel.port1.onmessage = (ev) => this._onPortMessage(conn, ev);
      if (typeof channel.port1.start === 'function') {
        channel.port1.start();
      }

      this._setState('handshaking', 'sent INIT for generation ' + generation);
      try {
        targetWin.postMessage(
          {
            protocol: PROTOCOL_NAME,
            version: PROTOCOL_VERSION,
            type: 'INIT',
            generation,
            nonce: msg.nonce,
            maxFrameBytes: this.maxRelayFrameBytes
          },
          this.peerOrigin,
          [channel.port2]
        );
      } catch (err) {
        this._teardownAndScheduleReconnect(conn, 'postMessage INIT failed: ' + err.message, false);
      }
    }

    _handleEmbeddedInit(msg, ports) {
      if (!isPositiveSafeInt(msg.generation) || !ports || ports.length !== 1 || !ports[0]) {
        return;
      }
      if (typeof msg.nonce !== 'string' || msg.nonce !== this._localNonce) {
        return;
      }

      this._clearReadyTimer();
      this._clearReconnectTimer();
      if (this._activeConn) {
        this._closeConnection(this._activeConn, true, 'superseded by new INIT');
        this._activeConn = null;
      }

      if (msg.generation > this._generationCounter) {
        this._generationCounter = msg.generation;
      }

      const port = ports[0];
      const conn = this._createConnState(msg.generation, port);
      if (isPositiveSafeInt(msg.maxFrameBytes)) {
        conn.peerBrowserMaxFrameBytes = Math.min(MAX_RELAY_FRAME_BYTES_CAP, msg.maxFrameBytes);
      }
      conn.ackConfirmed = true;
      this._activeConn = conn;

      port.onmessage = (ev) => this._onPortMessage(conn, ev);
      if (typeof port.start === 'function') {
        port.start();
      }

      try {
        port.postMessage({
          protocol: PROTOCOL_NAME,
          version: PROTOCOL_VERSION,
          type: 'INIT_ACK',
          generation: conn.generation,
          maxFrameBytes: this.maxRelayFrameBytes
        });
      } catch (err) {
        this._teardownAndScheduleReconnect(conn, 'INIT_ACK post failed: ' + err.message, false);
        return;
      }

      this._openBackendPath(conn);
    }

    async _openBackendPath(conn) {
      if (conn.closed || this._activeConn !== conn || conn.openingBackend) {
        return;
      }
      conn.openingBackend = true;
      try {
        const signal = conn.abortController ? conn.abortController.signal : undefined;
        const info = await this.relay.openPath({ role: this.role, generation: conn.generation, signal });
        if (conn.closed || this._activeConn !== conn) {
          if (info && typeof info.pathId === 'string' && info.pathId) {
            Promise.resolve(this.relay.closePath(info.pathId)).catch(() => {});
          }
          return;
        }
        if (!info || typeof info.pathId !== 'string' || info.pathId.length === 0) {
          throw new Error('Backend openPath returned invalid pathId');
        }
        conn.pathId = info.pathId;
        if (isPositiveSafeInt(info.maxFrameBytes)) {
          conn.localMaxFrameBytes = Math.min(conn.localMaxFrameBytes, info.maxFrameBytes);
        }
        conn.openingBackend = false;
        this._reconnectAttempts = 0;

        // Advertise this side's effective receiving ceiling (min of browser + backend maxFrameBytes)
        // so the peer sizes outgoing frames to fit this backend's limit before transferring them.
        try {
          conn.port.postMessage({
            protocol: PROTOCOL_NAME,
            version: PROTOCOL_VERSION,
            type: 'PATH_LIMIT',
            generation: conn.generation,
            maxFrameBytes: conn.localMaxFrameBytes
          });
        } catch (postErr) {
          this._teardownAndScheduleReconnect(conn, 'PATH_LIMIT post failed: ' + postErr.message, false);
          return;
        }

        if (conn.peerMaxFrameBytes !== null) {
          conn.outboundMaxFrameBytes = Math.min(conn.localMaxFrameBytes, conn.peerMaxFrameBytes);
        }
        this._setState('connected', 'mTLS relay path open');

        if (conn.pendingBeforeOpen) {
          const pending = conn.pendingBeforeOpen;
          conn.pendingBeforeOpen = null;
          if (pending.data.byteLength > conn.localMaxFrameBytes) {
            this._emitError('Queued RELAY_FRAME exceeds local receiving maxFrameBytes', 'FRAME_TOO_LARGE');
            this._teardownAndScheduleReconnect(conn, 'frame exceeds maxFrameBytes', true);
            return;
          }
          this._writeInboundToBackend(conn, pending.seq, pending.data);
        }

        if (conn.peerMaxFrameBytes !== null) {
          this._pumpOutboundRead(conn);
        }
      } catch (err) {
        if (conn.closed || this._activeConn !== conn) return;
        this._emitError('Failed opening backend relay path: ' + (err && err.message ? err.message : String(err)), 'OPEN_FAILED');
        this._teardownAndScheduleReconnect(conn, 'openPath failed', true);
      }
    }

    _onPortMessage(conn, event) {
      if (conn.closed || this._activeConn !== conn || !event) {
        return;
      }
      const msg = event.data;
      if (!isValidUmaiMessage(msg) || msg.generation !== conn.generation) {
        this._emitError('Invalid or wrong-generation message on MessagePort', 'PROTOCOL_ERROR');
        this._teardownAndScheduleReconnect(conn, 'invalid port message', true);
        return;
      }

      switch (msg.type) {
        case 'INIT_ACK': {
          if (this.role !== 'host' || conn.ackConfirmed) {
            this._emitError('Unexpected INIT_ACK on port', 'PROTOCOL_ERROR');
            this._teardownAndScheduleReconnect(conn, 'unexpected INIT_ACK', true);
            return;
          }
          if (isPositiveSafeInt(msg.maxFrameBytes)) {
            conn.peerBrowserMaxFrameBytes = Math.min(MAX_RELAY_FRAME_BYTES_CAP, msg.maxFrameBytes);
          }
          conn.ackConfirmed = true;
          this._openBackendPath(conn);
          return;
        }

        case 'PATH_LIMIT': {
          if (
            !conn.ackConfirmed ||
            conn.peerMaxFrameBytes !== null ||
            !isPositiveSafeInt(msg.maxFrameBytes) ||
            msg.maxFrameBytes > MAX_RELAY_FRAME_BYTES_CAP
          ) {
            this._emitError('Invalid or duplicate PATH_LIMIT on port', 'PROTOCOL_ERROR');
            this._teardownAndScheduleReconnect(conn, 'invalid PATH_LIMIT', true);
            return;
          }
          conn.peerMaxFrameBytes = Math.min(conn.peerBrowserMaxFrameBytes, msg.maxFrameBytes);
          if (conn.pathId) {
            conn.outboundMaxFrameBytes = Math.min(conn.localMaxFrameBytes, conn.peerMaxFrameBytes);
            this._pumpOutboundRead(conn);
          }
          return;
        }

        case 'FRAME_CREDIT': {
          if (
            !conn.ackConfirmed ||
            conn.outboundCredit !== 0 ||
            !isPositiveSafeInt(msg.ackSeq) ||
            msg.ackSeq !== conn.awaitingCreditSeq
          ) {
            this._emitError('Invalid or unsolicited FRAME_CREDIT on port', 'CREDIT_VIOLATION');
            this._teardownAndScheduleReconnect(conn, 'invalid FRAME_CREDIT', true);
            return;
          }
          conn.outboundCredit = 1;
          conn.awaitingCreditSeq = 0;
          this._emitSyncStatus();
          this._pumpOutboundRead(conn);
          return;
        }

        case 'RELAY_FRAME': {
          if (!conn.ackConfirmed) {
            this._emitError('RELAY_FRAME received before INIT_ACK', 'PROTOCOL_ERROR');
            this._teardownAndScheduleReconnect(conn, 'RELAY_FRAME before INIT_ACK', true);
            return;
          }
          if (conn.inboundBusy || conn.pendingBeforeOpen !== null) {
            this._emitError('Peer sent RELAY_FRAME without available FRAME_CREDIT', 'CREDIT_VIOLATION');
            this._teardownAndScheduleReconnect(conn, 'inbound credit violation', true);
            return;
          }
          if (!isPositiveSafeInt(msg.seq) || msg.seq !== conn.expectedInSeq) {
            this._emitError('Out-of-sequence RELAY_FRAME (got ' + msg.seq + ', expected ' + conn.expectedInSeq + ')', 'SEQUENCE_ERROR');
            this._teardownAndScheduleReconnect(conn, 'sequence mismatch', true);
            return;
          }
          if (
            !isArrayBufferLike(msg.data) ||
            msg.data.byteLength < 1 ||
            msg.data.byteLength > conn.localMaxFrameBytes
          ) {
            this._emitError('RELAY_FRAME payload must be a bounded non-empty ArrayBuffer', 'FRAME_TOO_LARGE');
            this._teardownAndScheduleReconnect(conn, 'invalid or oversized RELAY_FRAME', true);
            return;
          }

          conn.inboundBusy = true;
          conn.expectedInSeq += 1;
          this._emitSyncStatus();

          if (!conn.pathId) {
            conn.pendingBeforeOpen = { seq: msg.seq, data: msg.data };
            return;
          }
          this._writeInboundToBackend(conn, msg.seq, msg.data);
          return;
        }

        case 'PATH_CLOSE': {
          this._teardownAndScheduleReconnect(conn, 'peer closed relay path', false);
          return;
        }

        default: {
          this._emitError('Unknown port message type: ' + msg.type, 'PROTOCOL_ERROR');
          this._teardownAndScheduleReconnect(conn, 'unknown port message', true);
        }
      }
    }

    async _writeInboundToBackend(conn, seq, arrayBuffer) {
      const byteLen = arrayBuffer.byteLength;
      try {
        const signal = conn.abortController ? conn.abortController.signal : undefined;
        const res = await this.relay.writeChunk(conn.pathId, seq, arrayBuffer, { signal });
        if (conn.closed || this._activeConn !== conn) {
          return;
        }
        if (res && typeof res === 'object' && res.closed === true) {
          this._teardownAndScheduleReconnect(conn, 'backend closed TLS stream', true);
          return;
        }
        if (res === false || (res && typeof res === 'object' && res.accepted === false)) {
          throw new Error('Backend rejected relay frame write');
        }

        conn.inboundBusy = false;
        conn.framesReceived += 1;
        conn.bytesReceived += byteLen;

        this._safeCall(this.onTransfer, {
          direction: 'incoming',
          type: 'RELAY_FRAME',
          seq,
          bytes: byteLen,
          generation: conn.generation
        });
        this._emitSyncStatus();

        conn.port.postMessage({
          protocol: PROTOCOL_NAME,
          version: PROTOCOL_VERSION,
          type: 'FRAME_CREDIT',
          generation: conn.generation,
          ackSeq: seq
        });
      } catch (err) {
        if (conn.closed || this._activeConn !== conn) return;
        this._emitError(
          'Backend relay write failed or ambiguous (closing path to preserve TLS continuity): ' +
            (err && err.message ? err.message : String(err)),
          'WRITE_AMBIGUOUS'
        );
        this._teardownAndScheduleReconnect(conn, 'backend write failed', true);
      }
    }

    async _pumpOutboundRead(conn) {
      if (
        conn.closed ||
        this._activeConn !== conn ||
        !conn.pathId ||
        conn.peerMaxFrameBytes === null ||
        conn.readLoopRunning ||
        conn.outboundCredit !== 1
      ) {
        return;
      }
      conn.readLoopRunning = true;
      try {
        while (
          !conn.closed &&
          this._activeConn === conn &&
          conn.pathId &&
          conn.peerMaxFrameBytes !== null &&
          conn.outboundCredit === 1
        ) {
          const maxBytes = conn.outboundMaxFrameBytes;
          const signal = conn.abortController ? conn.abortController.signal : undefined;
          const res = await this.relay.readChunk(conn.pathId, {
            maxBytes,
            signal
          });
          if (conn.closed || this._activeConn !== conn) {
            return;
          }
          if (!res || typeof res !== 'object') {
            throw new Error('Malformed readChunk result');
          }
          if (res.closed === true) {
            this._teardownAndScheduleReconnect(conn, 'backend closed TLS stream', true);
            return;
          }
          if (res.data === null || res.data === undefined || res.data.byteLength === 0) {
            continue;
          }
          if (!isArrayBufferLike(res.data) || res.data.byteLength > maxBytes) {
            throw new Error('Backend readChunk returned invalid or oversized ArrayBuffer');
          }

          const buf = res.data;
          const byteLen = buf.byteLength;
          const seq = ++conn.outSeq;
          conn.outboundCredit = 0;
          conn.awaitingCreditSeq = seq;
          conn.framesSent += 1;
          conn.bytesSent += byteLen;

          conn.port.postMessage(
            {
              protocol: PROTOCOL_NAME,
              version: PROTOCOL_VERSION,
              type: 'RELAY_FRAME',
              generation: conn.generation,
              seq,
              data: buf
            },
            [buf]
          );

          this._safeCall(this.onTransfer, {
            direction: 'outgoing',
            type: 'RELAY_FRAME',
            seq,
            bytes: byteLen,
            generation: conn.generation
          });
          this._emitSyncStatus();
          break;
        }
      } catch (err) {
        if (conn.closed || this._activeConn !== conn) return;
        this._emitError('Backend relay read failed: ' + (err && err.message ? err.message : String(err)), 'READ_FAILED');
        this._teardownAndScheduleReconnect(conn, 'backend read failed', true);
      } finally {
        conn.readLoopRunning = false;
      }
    }

    _closeConnection(conn, notifyPeer, reason) {
      if (!conn || conn.closed) return;
      conn.closed = true;
      conn.pendingBeforeOpen = null;
      conn.inboundBusy = false;

      if (conn.abortController) {
        try {
          conn.abortController.abort();
        } catch (_) {}
      }
      if (notifyPeer && conn.port) {
        try {
          conn.port.postMessage({
            protocol: PROTOCOL_NAME,
            version: PROTOCOL_VERSION,
            type: 'PATH_CLOSE',
            generation: conn.generation
          });
        } catch (_) {}
      }
      if (conn.port) {
        conn.port.onmessage = null;
        if (typeof conn.port.close === 'function') {
          try {
            conn.port.close();
          } catch (_) {}
        }
      }
      if (conn.pathId) {
        const pid = conn.pathId;
        conn.pathId = null;
        Promise.resolve(this.relay.closePath(pid)).catch(() => {});
      }
      this._log('info', 'Closed relay generation ' + conn.generation, reason || '');
    }

    _teardownAndScheduleReconnect(conn, reason, notifyPeer) {
      if (!conn || conn.closed) return;
      const wasActive = this._activeConn === conn;
      this._closeConnection(conn, notifyPeer, reason);
      if (!wasActive) return;

      this._activeConn = null;
      if (!this._running) {
        this._setState('disconnected', reason);
        return;
      }

      this._setState('disconnected', reason);
      this._clearReconnectTimer();
      const exp = Math.min(this._reconnectAttempts, 8);
      const delay = Math.min(this.reconnectBaseMs * Math.pow(2, exp), this.reconnectMaxMs);
      this._reconnectAttempts += 1;
      this._reconnectTimer = setTimeout(() => {
        this._reconnectTimer = null;
        if (this._running) {
          this._beginHandshake();
        }
      }, delay);
    }
  }

  const exported = {
    PROTOCOL_NAME,
    PROTOCOL_VERSION,
    DEFAULT_MAX_RELAY_FRAME_BYTES,
    MAX_RELAY_FRAME_BYTES_CAP,
    isValidMessageId,
    isValidUmaiMessage,
    parseHttpOrigin,
    isAllowedOrigin,
    UmaiRelay,
    UmaiSession: UmaiRelay
  };

  if (typeof module === 'object' && module.exports) {
    module.exports = exported;
  }
  global.UMAI = Object.assign(global.UMAI || {}, exported);
})(typeof self !== 'undefined' ? self : this);
