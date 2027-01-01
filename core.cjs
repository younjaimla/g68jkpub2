"use strict";

const crypto = require("crypto");
const net = require("net");
const path = require("path");
const tls = require("tls");
const { EventEmitter } = require("events");
const { Worker } = require("worker_threads");

const ALGO_IDS = Object.freeze({
    yespowertide: 0,
    yespowersugar: 1,
    yespowerr16: 2,
    yespoweradvc: 3
});

const ALGO_LABELS = Object.freeze({
    yespowertide: "YespowerTIDE (Tidecoin / TDC, N=2048, r=8)",
    yespowersugar: "YespowerSUGAR (Sugarchain / SUGAR)",
    yespowerr16: "YespowerR16 (Yenten / YTN)",
    yespoweradvc: "YespowerADVC (AdventureCoin / ADVC)"
});

const ALGO_ALIASES = Object.freeze({
    yespowertide: "yespowertide",
    yespower_tide: "yespowertide",
    "yespower-tide": "yespowertide",
    tide: "yespowertide",
    tidecoin: "yespowertide",
    tdc: "yespowertide",
    cwm_yespowertide: "yespowertide",

    yespowersugar: "yespowersugar",
    yespower_sugar: "yespowersugar",
    "yespower-sugar": "yespowersugar",
    sugar: "yespowersugar",
    sugarchain: "yespowersugar",
    cwm_yespowersugar: "yespowersugar",

    yespowerr16: "yespowerr16",
    yespower_r16: "yespowerr16",
    "yespower-r16": "yespowerr16",
    r16: "yespowerr16",
    cwm_yespowerr16: "yespowerr16",

    yespoweradvc: "yespoweradvc",
    yespower_advc: "yespoweradvc",
    "yespower-advc": "yespoweradvc",
    advc: "yespoweradvc",
    adventurecoin: "yespoweradvc",
    cwm_yespoweradvc: "yespoweradvc"
});

const SUPPORTED_ALGOS = Object.freeze(Object.keys(ALGO_IDS));

// Bitcoin diff1 target: 0x00000000ffff0000000000000000000000000000000000000000000000000000
const DIFF1_BIGINT = 0x00000000ffff0000000000000000000000000000000000000000000000000000n;
const MAX_TARGET_BIGINT = (1n << 256n) - 1n;
const DEFAULT_DIFF_FACTOR = 65536;

function normalizeAlgo(input) {
    const raw = String(input || "yespowertide").trim().toLowerCase();
    const normalized = ALGO_ALIASES[raw];
    if (!normalized) {
        throw new Error(
            `Unsupported algo "${input}". Supported values: ${SUPPORTED_ALGOS.join(", ")}`
        );
    }
    return normalized;
}

function getAlgoId(algo) {
    return ALGO_IDS[normalizeAlgo(algo)];
}

function resolveWebSocketImpl() {
    if (typeof globalThis.WebSocket === "function") {
        return globalThis.WebSocket;
    }
    try {
        // eslint-disable-next-line global-require
        return require("ws");
    } catch (_) {
        throw new Error(
            "WebSocket is not available. Use Node 22+ or install ws: npm install ws"
        );
    }
}

function toUtf8(data) {
    if (typeof data === "string") return data;
    if (Buffer.isBuffer(data)) return data.toString("utf8");
    if (data instanceof ArrayBuffer) return Buffer.from(data).toString("utf8");
    if (ArrayBuffer.isView(data)) {
        return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString("utf8");
    }
    return String(data);
}

/**
 * Parse endpoint config into either:
 *   { mode: "ws", url: "ws(s)://..." }
 *   { mode: "tcp", host: "...", port: 8445, tls: false }
 */
function parseEndpoint(config) {
    const rawHost = String(config.host || "").trim();
    const rawProxy = String(config.proxy || "").trim();
    const fallbackPort = Number(config.port);
    const explicitTls = config.tls === true || config.ssl === true;

    if (!rawHost) {
        throw new Error("Missing required config field: host");
    }

    // Full WebSocket URL (e.g. wss://proxy.example.com/<base64(host:port)>)
    if (/^wss?:\/\//i.test(rawHost)) {
        return { mode: "ws", url: rawHost };
    }

    // Check URL scheme on host (stratum+tcp://, stratum+tls://, stratum+ssl://, tcp://, tcps://, tls://, ssl://)
    let host = rawHost;
    let port = Number.isFinite(fallbackPort) && fallbackPort > 0 ? Math.floor(fallbackPort) : 0;
    let useTls = explicitTls;

    const schemeMatch = rawHost.match(/^(stratum\+)?(tcp|tcps|tls|ssl):\/\/(.+)$/i);
    if (schemeMatch) {
        const proto = schemeMatch[2].toLowerCase();
        if (proto === "tcps" || proto === "tls" || proto === "ssl") {
            useTls = true;
        }
        host = schemeMatch[3].replace(/\/+$/, "");
    }

    // Handle host:port syntax (avoid breaking bracketed IPv6 like [::1]:8445)
    if (host.startsWith("[")) {
        const ipv6Match = host.match(/^\[([^\]]+)\](?::(\d+))?$/);
        if (ipv6Match) {
            host = ipv6Match[1];
            if (ipv6Match[2]) port = Number(ipv6Match[2]);
        }
    } else {
        const colonIdx = host.lastIndexOf(":");
        if (colonIdx > 0 && host.indexOf(":") === colonIdx) {
            const portPart = host.slice(colonIdx + 1);
            if (/^\d+$/.test(portPart)) {
                host = host.slice(0, colonIdx);
                port = Number(portPart);
            }
        }
    }

    if (!host) {
        throw new Error("Invalid pool host.");
    }
    if (!Number.isFinite(port) || port <= 0 || port > 65535) {
        throw new Error(`Missing or invalid pool port for host "${host}".`);
    }

    // If a WS proxy base URL is configured, tunnel host:port as base64 path segment.
    if (rawProxy) {
        if (!/^wss?:\/\//i.test(rawProxy)) {
            throw new Error(`Invalid proxy URL "${rawProxy}". Expected ws:// or wss://`);
        }
        const proxyBase = rawProxy.replace(/\/+$/, "");
        const encoded = Buffer.from(`${host}:${port}`, "utf8").toString("base64");
        return { mode: "ws", url: `${proxyBase}/${encoded}` };
    }

    return { mode: "tcp", host, port, tls: useTls };
}

/**
 * Extract complete JSON object strings from a buffer that may have
 * concatenated JSON objects with stripped newlines (e.g. WS proxies).
 * Returns { objects: string[], rest: string }.
 */
function extractJsonObjects(text) {
    const objects = [];
    let start = -1;
    let depth = 0;
    let inString = false;
    let escaped = false;
    let lastEnd = 0;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i];

        if (start === -1) {
            if (ch === "{") {
                start = i;
                depth = 1;
                inString = false;
                escaped = false;
            }
            continue;
        }

        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (ch === "\\") {
                escaped = true;
            } else if (ch === "\"") {
                inString = false;
            }
            continue;
        }

        if (ch === "\"") {
            inString = true;
        } else if (ch === "{") {
            depth++;
        } else if (ch === "}") {
            depth--;
            if (depth === 0) {
                objects.push(text.slice(start, i + 1));
                lastEnd = i + 1;
                start = -1;
            }
        }
    }

    const rest = start !== -1 ? text.slice(start) : text.slice(lastEnd).trimStart();
    return { objects, rest };
}

function sha256d(buf) {
    const first = crypto.createHash("sha256").update(buf).digest();
    return crypto.createHash("sha256").update(first).digest();
}

/**
 * Convert Stratum difficulty to 32-byte little-endian target (uint32[8] LE order,
 * matching cpuminer fulltest and yespower_binary_t).
 *
 * For yespower / yescrypt family, pools use diffFactor = 65536 (effectiveDiff = diff / 65536),
 * i.e. target = (DIFF1 * diffFactor) / stratumDiff.
 * Uses exact IEEE-754 mantissa/exponent BigInt arithmetic to avoid precision loss.
 */
function diffToTargetLE(stratumDiff, diffFactor = DEFAULT_DIFF_FACTOR) {
    const d = Number(stratumDiff);
    const f = Number(diffFactor);
    const effectiveFactor = Number.isFinite(f) && f > 0 ? f : DEFAULT_DIFF_FACTOR;

    let target;
    if (!Number.isFinite(d) || d <= 0) {
        target = MAX_TARGET_BIGINT;
    } else {
        const buf = Buffer.allocUnsafe(8);
        buf.writeDoubleBE(d, 0);
        const dBits = buf.readBigUInt64BE(0);
        const dExpBits = Number((dBits >> 52n) & 0x7ffn);
        const dFracBits = dBits & ((1n << 52n) - 1n);

        let dMant;
        let dExp;
        if (dExpBits === 0) {
            dMant = dFracBits;
            dExp = -1022 - 52;
        } else {
            dMant = (1n << 52n) | dFracBits;
            dExp = dExpBits - 1023 - 52;
        }

        buf.writeDoubleBE(effectiveFactor, 0);
        const fBits = buf.readBigUInt64BE(0);
        const fExpBits = Number((fBits >> 52n) & 0x7ffn);
        const fFracBits = fBits & ((1n << 52n) - 1n);

        let fMant;
        let fExp;
        if (fExpBits === 0) {
            fMant = fFracBits;
            fExp = -1022 - 52;
        } else {
            fMant = (1n << 52n) | fFracBits;
            fExp = fExpBits - 1023 - 52;
        }

        // target = DIFF1 * (fMant * 2^fExp) / (dMant * 2^dExp)
        const netExp = fExp - dExp;
        let num = DIFF1_BIGINT * fMant;
        let den = dMant;

        if (netExp > 0) {
            num <<= BigInt(netExp);
        } else if (netExp < 0) {
            den <<= BigInt(-netExp);
        }

        target = den === 0n ? MAX_TARGET_BIGINT : num / den;
        if (target > MAX_TARGET_BIGINT) target = MAX_TARGET_BIGINT;
    }

    const out = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) {
        out[i] = Number((target >> BigInt(i * 8)) & 0xffn);
    }
    return out;
}

/**
 * Serialize a Stratum v1 job into the exact 80-byte Tidecoin/Bitcoin block header
 * expected by cpuminer-opt / sugarmaker / yespower_tls.
 *
 * Byte order rules:
 *   0..3   version:     4-byte big-endian hex -> swapped to LE uint32
 *   4..35  prevhash:    8 x 4-byte words -> each 4-byte word byte-swapped (word order 0..7 kept)
 *   36..67 merkle_root: sha256d(coinbase) folded with merkle_branch -> raw internal LE bytes
 *   68..71 ntime:       4-byte big-endian hex -> swapped to LE uint32
 *   72..75 nbits:       4-byte big-endian hex -> swapped to LE uint32
 *   76..79 nonce:       0 (filled as LE uint32 during mining)
 */
function buildHeader80(job, extraNonce2Hex) {
    const versionHex = String(job.version || "");
    const prevhashHex = String(job.prevhash || "");
    const ntimeHex = String(job.ntime || "");
    const nbitsHex = String(job.nbits || "");

    if (versionHex.length !== 8) {
        throw new Error(`Invalid version hex length: ${versionHex.length} (expected 8)`);
    }
    if (prevhashHex.length !== 64) {
        throw new Error(`Invalid prevhash hex length: ${prevhashHex.length} (expected 64)`);
    }
    if (ntimeHex.length !== 8) {
        throw new Error(`Invalid ntime hex length: ${ntimeHex.length} (expected 8)`);
    }
    if (nbitsHex.length !== 8) {
        throw new Error(`Invalid nbits hex length: ${nbitsHex.length} (expected 8)`);
    }

    const coinbaseHex = `${job.coinb1}${job.extraNonce1}${extraNonce2Hex}${job.coinb2}`;
    const coinbaseBuf = Buffer.from(coinbaseHex, "hex");
    let merkle = sha256d(coinbaseBuf);

    const branches = Array.isArray(job.merkleBranch) ? job.merkleBranch : [];
    for (let i = 0; i < branches.length; i++) {
        const branchBuf = Buffer.from(branches[i], "hex");
        merkle = sha256d(Buffer.concat([merkle, branchBuf]));
    }

    const header = Buffer.alloc(80);
    // version (bytes 0..3): BE hex -> LE uint32
    header.writeUInt32LE(parseInt(versionHex, 16) >>> 0, 0);

    // prevhash (bytes 4..35): 8 words, each 4-byte word swapped
    for (let i = 0; i < 8; i++) {
        const word = parseInt(prevhashHex.slice(i * 8, i * 8 + 8), 16) >>> 0;
        header.writeUInt32LE(word, 4 + i * 4);
    }

    // merkle_root (bytes 36..67): raw internal byte order
    merkle.copy(header, 36);

    // ntime (bytes 68..71): BE hex -> LE uint32
    header.writeUInt32LE(parseInt(ntimeHex, 16) >>> 0, 68);

    // nbits (bytes 72..75): BE hex -> LE uint32
    header.writeUInt32LE(parseInt(nbitsHex, 16) >>> 0, 72);

    // nonce (bytes 76..79): initialized to 0
    header.writeUInt32LE(0, 76);

    return header;
}

class YespowerMiner extends EventEmitter {
    constructor(config = {}) {
        super();

        this.config = { ...config };
        this.algo = normalizeAlgo(this.config.algo || this.config.algorithm || "yespowertide");
        this.algoId = ALGO_IDS[this.algo];
        this.endpoint = parseEndpoint(this.config);

        this.user = String(this.config.user || this.config.wallet || this.config.worker || "").trim();
        this.pass = this.config.pass != null ? String(this.config.pass) : (this.config.password != null ? String(this.config.password) : "x");
        this.clientVersion = String(this.config.clientVersion || this.config.version || "yespower-terminal/1.0").trim();

        const diffFactorRaw = Number(this.config.diffFactor);
        this.diffFactor = Number.isFinite(diffFactorRaw) && diffFactorRaw > 0
            ? diffFactorRaw
            : DEFAULT_DIFF_FACTOR;

        const threadsRaw = Number(this.config.threads ?? this.config.workers ?? 1);
        this.threads = Number.isFinite(threadsRaw) && threadsRaw > 0 ? Math.floor(threadsRaw) : 1;

        const chunkMsRaw = Number(this.config.chunkMs);
        this.chunkMs = Number.isFinite(chunkMsRaw) && chunkMsRaw >= 10 && chunkMsRaw <= 2000
            ? Math.floor(chunkMsRaw)
            : 75;

        const wasmRaw = this.config.wasmPath || path.resolve(__dirname, "wasm", "yespower.wasm");
        this.wasmPath = path.isAbsolute(wasmRaw) ? wasmRaw : path.resolve(__dirname, wasmRaw);
        this.workerPath = path.resolve(__dirname, "worker.cjs");

        this.debugStratum = Boolean(this.config.debugStratum);

        const maxRetriesRaw = Number(
            this.config.reconnectMaxAttempts ?? this.config.maxReconnectAttempts ?? 5
        );
        this.reconnectMaxAttempts = Number.isFinite(maxRetriesRaw)
            ? Math.floor(maxRetriesRaw)
            : 5;

        const delayRaw = Number(this.config.reconnectDelayMs ?? 5000);
        this.reconnectDelayMs = Number.isFinite(delayRaw) && delayRaw >= 0
            ? Math.floor(delayRaw)
            : 5000;

        // Generous timeout for WS proxies (e.g. Koyeb cold-start >10s)
        const connectTimeoutRaw = Number(this.config.connectTimeoutMs ?? 25000);
        this.connectTimeoutMs = Number.isFinite(connectTimeoutRaw) && connectTimeoutRaw > 0
            ? Math.floor(connectTimeoutRaw)
            : 25000;

        this.running = false;
        this.connected = false;
        this.subscribed = false;
        this.authorized = false;
        this.status = "Idle";

        this.transport = null;
        this.connectTimer = null;
        this.rxBuffer = "";
        this.msgId = 1;
        this.pendingRequests = new Map();
        this.reconnectTimer = null;
        this.reconnectAttempts = 0;

        this.extraNonce1 = "";
        this.extraNonce2Size = 4;
        this.difficulty = null;
        this.nextDifficulty = null;

        this.jobSeqBuffer = new SharedArrayBuffer(4);
        this.jobSeqView = new Int32Array(this.jobSeqBuffer);
        this.jobSeq = 0;
        this.currentJob = null;
        this.pendingNotifyParams = null;
        this.validJobIds = new Set();

        this.workers = [];
        this.workersReady = new Set();
        this.workerHashrates = new Array(this.threads).fill(0);
        this.hashrate = 0;

        this.accepted = 0;
        this.rejected = 0;
        this.stale = 0;
        this.sharesSubmitted = 0;
        this.startedAt = 0;
    }

    setStatus(status) {
        this.status = status;
        this.emit("status", status);
    }

    debug(direction, payload) {
        if (!this.debugStratum) return;
        this.emit("debug", `${direction} ${payload}`);
    }

    getStats() {
        return {
            status: this.status,
            hashrate: this.hashrate,
            difficulty: this.difficulty,
            accepted: this.accepted,
            rejected: this.rejected,
            stale: this.stale,
            sharesSubmitted: this.sharesSubmitted,
            uptimeMs: this.startedAt > 0 ? Math.max(0, Date.now() - this.startedAt) : 0
        };
    }

    emitStats() {
        this.emit("stats", this.getStats());
    }

    start() {
        if (this.running) return;
        this.running = true;
        this.startedAt = Date.now();
        this.accepted = 0;
        this.rejected = 0;
        this.stale = 0;
        this.sharesSubmitted = 0;
        this.hashrate = 0;
        this.workerHashrates = new Array(this.threads).fill(0);
        this.reconnectAttempts = 0;

        this.spawnWorkers();
        this.emitStats();
        this.connect();
    }

    stop() {
        this.running = false;
        this.connected = false;
        this.subscribed = false;
        this.authorized = false;
        this.clearReconnectTimer();
        this.bumpJobSeq();
        this.closeTransport();
        this.terminateWorkers();
        this.pendingRequests.clear();
        this.hashrate = 0;
        this.setStatus("Stopped");
        this.emitStats();
    }

    bumpJobSeq() {
        this.jobSeq = (this.jobSeq + 1) | 0;
        if (this.jobSeq <= 0) this.jobSeq = 1;
        Atomics.store(this.jobSeqView, 0, this.jobSeq);
        return this.jobSeq;
    }

    spawnWorkers() {
        if (this.workers.length > 0) return;

        for (let i = 0; i < this.threads; i++) {
            const worker = new Worker(this.workerPath, {
                workerData: {
                    workerIndex: i,
                    threads: this.threads,
                    algoId: this.algoId,
                    wasmPath: this.wasmPath,
                    chunkMs: this.chunkMs,
                    jobSeqBuffer: this.jobSeqBuffer
                }
            });

            worker.on("message", (msg) => this.handleWorkerMessage(i, msg));
            worker.on("error", (err) => {
                this.emit("error", new Error(`Worker #${i}: ${err && err.message ? err.message : err}`));
            });
            worker.on("exit", (code) => {
                this.workersReady.delete(i);
                this.workerHashrates[i] = 0;
                this.recomputeHashrate();
                if (this.running && code !== 0) {
                    this.emit("error", new Error(`Worker #${i} exited unexpectedly with code ${code}`));
                }
            });

            this.workers.push(worker);
        }
    }

    terminateWorkers() {
        const list = this.workers;
        this.workers = [];
        this.workersReady.clear();
        for (const worker of list) {
            try {
                worker.postMessage({ type: "stop" });
            } catch (_) {
                // Ignore message error on shutdown.
            }
            worker.terminate().catch(() => {});
        }
        this.workerHashrates = new Array(this.threads).fill(0);
    }

    pauseWorkers() {
        this.bumpJobSeq();
        for (const worker of this.workers) {
            try {
                worker.postMessage({ type: "pause" });
            } catch (_) {
                // Ignore.
            }
        }
        this.workerHashrates = new Array(this.threads).fill(0);
        this.hashrate = 0;
        this.emitStats();
    }

    recomputeHashrate() {
        let total = 0;
        for (let i = 0; i < this.workerHashrates.length; i++) {
            total += Number(this.workerHashrates[i]) || 0;
        }
        this.hashrate = total;
    }

    handleWorkerMessage(workerIndex, msg) {
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "ready") {
            this.workersReady.add(workerIndex);
            this.emit("worker_ready", {
                workerIndex,
                info: msg.info || null
            });
            // If a job is already active when this worker finishes loading Wasm, dispatch it now.
            if (this.running && this.currentJob && this.connected) {
                this.dispatchJobToWorker(this.workers[workerIndex], this.currentJob, this.jobSeq);
            }
            return;
        }

        if (msg.type === "hashrate") {
            this.workerHashrates[workerIndex] = Number(msg.value) || 0;
            this.recomputeHashrate();
            this.emit("hashrate", this.hashrate);
            this.emitStats();
            return;
        }

        if (msg.type === "share") {
            const jobId = String(msg.jobId || "");
            const isCurrentSeq = msg.jobSeq === this.jobSeq;
            const isStillValid = isCurrentSeq || this.validJobIds.has(jobId);

            if (!this.connected || !this.running || !isStillValid) {
                this.stale += 1;
                this.debug("[stale]", `dropped stale share job=${jobId} seq=${msg.jobSeq}/${this.jobSeq}`);
                this.emit("share_stale", { jobId, nonce: msg.nonce });
                return;
            }

            this.sendJson("mining.submit", [
                this.user,
                jobId,
                msg.extraNonce2,
                msg.ntime,
                msg.nonce
            ], "submit", { jobId, nonce: msg.nonce, extraNonce2: msg.extraNonce2 });
            this.sharesSubmitted += 1;
            this.emit("share_submitted", {
                jobId,
                extraNonce2: msg.extraNonce2,
                ntime: msg.ntime,
                nonce: msg.nonce
            });
            return;
        }

        if (msg.type === "error") {
            this.emit("error", new Error(`Worker #${workerIndex}: ${msg.message || "Unknown worker error"}`));
        }
    }

    dispatchJobToWorker(worker, job, jobSeq) {
        if (!worker || !job) return;
        const target = diffToTargetLE(job.difficulty, this.diffFactor);
        worker.postMessage({
            type: "job",
            jobSeq,
            job: {
                jobId: job.jobId,
                prevhash: job.prevhash,
                coinb1: job.coinb1,
                coinb2: job.coinb2,
                merkleBranch: job.merkleBranch,
                version: job.version,
                nbits: job.nbits,
                ntime: job.ntime,
                cleanJobs: job.cleanJobs,
                extraNonce1: job.extraNonce1,
                extraNonce2Size: job.extraNonce2Size,
                difficulty: job.difficulty
            },
            target: target
        });
    }

    broadcastJob(job) {
        const jobSeq = this.bumpJobSeq();
        for (let i = 0; i < this.workers.length; i++) {
            this.dispatchJobToWorker(this.workers[i], job, jobSeq);
        }
    }

    clearConnectTimer() {
        if (!this.connectTimer) return;
        clearTimeout(this.connectTimer);
        this.connectTimer = null;
    }

    clearReconnectTimer() {
        if (!this.reconnectTimer) return;
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
    }

    closeTransport() {
        this.clearConnectTimer();
        const t = this.transport;
        this.transport = null;
        if (!t) return;
        try {
            if (t.kind === "tcp") {
                t.socket.removeAllListeners();
                t.socket.destroy();
            } else if (t.kind === "ws") {
                t.socket.onopen = null;
                t.socket.onmessage = null;
                t.socket.onerror = null;
                t.socket.onclose = null;
                t.socket.close();
            }
        } catch (_) {
            // Ignore close errors.
        }
    }

    connect() {
        if (!this.running) return;
        this.closeTransport();
        this.rxBuffer = "";
        this.pendingRequests.clear();
        this.connected = false;
        this.subscribed = false;
        this.authorized = false;
        this.extraNonce1 = "";
        this.extraNonce2Size = 4;
        this.currentJob = null;
        this.pendingNotifyParams = null;
        this.validJobIds.clear();

        if (this.endpoint.mode === "ws") {
            this.connectWebSocket();
        } else {
            this.connectTcp();
        }
    }

    armConnectTimeout(socketLabel) {
        this.clearConnectTimer();
        this.connectTimer = setTimeout(() => {
            this.connectTimer = null;
            if (!this.running || this.connected) return;
            this.setStatus("Connect Timeout");
            this.emit("error", new Error(`Connection timed out after ${this.connectTimeoutMs}ms (${socketLabel})`));
            this.closeTransport();
            this.scheduleReconnect();
        }, this.connectTimeoutMs);
    }

    connectTcp() {
        const { host, port, tls: useTls } = this.endpoint;
        const label = `${useTls ? "stratum+tls" : "stratum+tcp"}://${host}:${port}`;
        this.setStatus(`Connecting (${host}:${port})...`);
        this.debug("[net]", `dialing ${label}`);

        const socket = useTls
            ? tls.connect({ host, port, servername: host, rejectUnauthorized: true })
            : net.createConnection({ host, port });

        socket.setNoDelay(true);
        socket.setKeepAlive(true, 30000);
        this.transport = { kind: "tcp", socket };

        let closed = false;
        const onConnect = () => {
            if (!this.transport || this.transport.socket !== socket || !this.running) return;
            this.clearConnectTimer();
            this.connected = true;
            this.reconnectAttempts = 0;
            this.setStatus("Subscribing...");
            this.emit("connect", { mode: useTls ? "tls" : "tcp", host, port });
            this.sendSubscribe();
        };

        const onDisconnect = (reason) => {
            if (closed) return;
            closed = true;
            this.clearConnectTimer();
            if (!this.transport || this.transport.socket !== socket) return;
            this.transport = null;
            this.connected = false;
            this.subscribed = false;
            this.authorized = false;
            this.pendingRequests.clear();
            this.pauseWorkers();
            if (this.running) {
                this.emit("close", reason);
                this.scheduleReconnect();
            }
        };

        this.armConnectTimeout(label);

        socket.once(useTls ? "secureConnect" : "connect", onConnect);
        socket.on("data", (chunk) => {
            if (!this.transport || this.transport.socket !== socket) return;
            this.handleIncomingData(chunk);
        });
        socket.on("error", (err) => {
            if (!this.transport || this.transport.socket !== socket) return;
            this.setStatus("Error");
            this.emit("error", err);
        });
        socket.on("close", (hadError) => {
            onDisconnect({ hadError });
        });
    }

    connectWebSocket() {
        const WebSocketImpl = resolveWebSocketImpl();
        const url = this.endpoint.url;
        this.setStatus("Connecting (WS)...");
        this.debug("[net]", `dialing ${url}`);

        const socket = new WebSocketImpl(url);
        socket.binaryType = "arraybuffer";
        this.transport = { kind: "ws", socket };

        let closed = false;
        const onDisconnect = (event) => {
            if (closed) return;
            closed = true;
            this.clearConnectTimer();
            if (!this.transport || this.transport.socket !== socket) return;
            this.transport = null;
            this.connected = false;
            this.subscribed = false;
            this.authorized = false;
            this.pendingRequests.clear();
            this.pauseWorkers();
            if (this.running) {
                this.emit("close", event);
                this.scheduleReconnect();
            }
        };

        this.armConnectTimeout(url);

        socket.onopen = () => {
            if (!this.transport || this.transport.socket !== socket || !this.running) return;
            this.clearConnectTimer();
            this.connected = true;
            this.reconnectAttempts = 0;
            this.setStatus("Subscribing...");
            this.emit("connect", { mode: "ws", url });
            this.sendSubscribe();
        };

        socket.onmessage = (event) => {
            if (!this.transport || this.transport.socket !== socket) return;
            this.handleIncomingData(event.data);
        };

        socket.onerror = (event) => {
            if (!this.transport || this.transport.socket !== socket) return;
            const err = event && event.error ? event.error : new Error("WebSocket error");
            this.setStatus("Error");
            this.emit("error", err);
        };

        socket.onclose = onDisconnect;
    }

    scheduleReconnect() {
        if (!this.running) return;
        this.clearReconnectTimer();

        const unlimited = this.reconnectMaxAttempts < 0;
        if (!unlimited && this.reconnectAttempts >= this.reconnectMaxAttempts) {
            this.setStatus("Disconnected (max reconnects)");
            this.emit("reconnect_failed", {
                attempts: this.reconnectAttempts,
                maxAttempts: this.reconnectMaxAttempts
            });
            return;
        }

        const nextAttempt = this.reconnectAttempts + 1;
        const waitSec = Math.max(1, Math.round(this.reconnectDelayMs / 1000));
        const maxLabel = unlimited ? "inf" : String(this.reconnectMaxAttempts);
        this.setStatus(`Reconnecting in ${waitSec}s (${nextAttempt}/${maxLabel})`);
        this.emit("reconnect_scheduled", {
            attempt: nextAttempt,
            maxAttempts: this.reconnectMaxAttempts,
            delayMs: this.reconnectDelayMs
        });

        this.reconnectTimer = setTimeout(() => {
            this.reconnectTimer = null;
            if (!this.running) return;
            this.reconnectAttempts = nextAttempt;
            this.connect();
        }, this.reconnectDelayMs);
    }

    handleIncomingData(rawData) {
        const text = toUtf8(rawData);
        if (!text) return;

        this.rxBuffer += text;

        // Guard against unbounded garbage from misbehaving proxies.
        if (this.rxBuffer.length > 2 * 1024 * 1024) {
            this.emit("error", new Error("Stratum receive buffer exceeded 2MB; resetting buffer."));
            this.rxBuffer = "";
            return;
        }

        // First drain all newline-delimited frames.
        const lines = this.rxBuffer.split(/\r?\n/);
        this.rxBuffer = lines.pop() || "";

        for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line) continue;
            this.parseAndProcessLine(line);
        }

        // Fallback for WS proxies that strip trailing newlines between JSON messages.
        if (this.rxBuffer.trim().startsWith("{")) {
            const { objects, rest } = extractJsonObjects(this.rxBuffer);
            if (objects.length > 0) {
                for (const objStr of objects) {
                    this.parseAndProcessLine(objStr);
                }
                this.rxBuffer = rest;
            }
        }
    }

    parseAndProcessLine(line) {
        this.debug("<-", line);
        let msg;
        try {
            msg = JSON.parse(line);
        } catch (err) {
            this.debug("[parse-err]", `${err.message} | raw=${line.slice(0, 160)}`);
            return;
        }
        if (!msg || typeof msg !== "object") return;

        // Ignore WS proxy control envelopes such as {"type":"status","msg":"tcp_connected"}
        if (typeof msg.type === "string" && msg.jsonrpc === undefined && msg.method === undefined && msg.id === undefined) {
            this.debug("[proxy]", `${msg.type}: ${msg.msg || ""}`);
            this.emit("proxy_control", msg);
            return;
        }

        this.processStratumMessage(msg);
    }

    processStratumMessage(msg) {
        // Handle pool-initiated pings cleanly
        if (msg.method === "mining.ping") {
            this.sendRaw({ id: msg.id ?? null, result: "pong", error: null });
            return;
        }

        // Handle responses matched by request ID
        if (msg.id !== null && msg.id !== undefined && this.pendingRequests.has(msg.id)) {
            const req = this.pendingRequests.get(msg.id);
            this.pendingRequests.delete(msg.id);

            if (req.type === "subscribe") {
                if (msg.error || !Array.isArray(msg.result) || msg.result.length < 2) {
                    const reason = msg.error ? JSON.stringify(msg.error) : "Invalid subscribe response";
                    this.emit("error", new Error(`mining.subscribe failed: ${reason}`));
                    return;
                }

                this.extraNonce1 = String(msg.result[1] || "");
                const en2Size = Number(msg.result[2]);
                this.extraNonce2Size = Number.isInteger(en2Size) && en2Size > 0 && en2Size <= 16 ? en2Size : 4;
                this.subscribed = true;
                this.emit("subscribe", {
                    extraNonce1: this.extraNonce1,
                    extraNonce2Size: this.extraNonce2Size
                });

                // Only send mining.authorize AFTER receiving valid mining.subscribe reply.
                this.setStatus("Authorizing...");
                this.sendAuthorize();

                // Some pools (e.g. poolab.org) send mining.notify before/alongside subscribe reply.
                // Dispatch it now that extraNonce1 and extraNonce2Size are known.
                if (this.pendingNotifyParams) {
                    const queued = this.pendingNotifyParams;
                    this.pendingNotifyParams = null;
                    this.applyNotify(queued);
                }
                return;
            }

            if (req.type === "authorize") {
                if (msg.error || msg.result !== true) {
                    const reason = msg.error ? JSON.stringify(msg.error) : String(msg.result);
                    this.authorized = false;
                    this.setStatus("Auth Failed");
                    this.emit("auth_failed", reason);
                    this.emit("error", new Error(`mining.authorize failed: ${reason}`));
                } else {
                    this.authorized = true;
                    this.setStatus(this.currentJob ? "Mining" : "Waiting for job...");
                    this.emit("authorize", { user: this.user });
                }
                return;
            }

            if (req.type === "submit") {
                const ok = msg.result === true && !msg.error;
                if (ok) {
                    this.accepted += 1;
                    this.emit("accepted", { count: this.accepted, share: req.meta });
                } else {
                    this.rejected += 1;
                    const reason = msg.error ? JSON.stringify(msg.error) : String(msg.result);
                    this.emit("rejected", { count: this.rejected, reason, share: req.meta });
                }
                this.emitStats();
                return;
            }
        }

        // Server notifications
        if (msg.method === "mining.set_extranonce") {
            const params = Array.isArray(msg.params) ? msg.params : [];
            if (typeof params[0] === "string") {
                this.extraNonce1 = params[0];
            }
            const nextSize = Number(params[1]);
            if (Number.isInteger(nextSize) && nextSize > 0 && nextSize <= 16) {
                this.extraNonce2Size = nextSize;
            }
            this.emit("extranonce", {
                extraNonce1: this.extraNonce1,
                extraNonce2Size: this.extraNonce2Size
            });
            return;
        }

        if (msg.method === "mining.set_difficulty") {
            const diff = Number(Array.isArray(msg.params) ? msg.params[0] : NaN);
            if (Number.isFinite(diff) && diff > 0) {
                this.nextDifficulty = diff;
                if (this.difficulty === null) {
                    this.difficulty = diff;
                }
                this.emit("difficulty", diff);
                this.emitStats();
            }
            return;
        }

        if (msg.method === "mining.notify") {
            const params = Array.isArray(msg.params) ? msg.params : [];
            if (params.length < 9) {
                this.debug("[notify]", `ignored short mining.notify (${params.length} params)`);
                return;
            }

            if (!this.subscribed) {
                // Queue until mining.subscribe reply provides extraNonce1 / extraNonce2Size.
                this.debug("[notify]", `queued job=${params[0]} until subscribe reply`);
                this.pendingNotifyParams = params;
                return;
            }

            this.applyNotify(params);
            return;
        }

        if (msg.method === "client.reconnect") {
            this.debug("[net]", `pool requested reconnect: ${JSON.stringify(msg.params || [])}`);
            this.closeTransport();
            if (this.running) {
                this.scheduleReconnect();
            }
            return;
        }

        if (msg.method === "client.show_message" && Array.isArray(msg.params) && msg.params[0]) {
            this.emit("pool_message", String(msg.params[0]));
        }
    }

    applyNotify(params) {
        // Apply queued difficulty on new job per Stratum v1 specification.
        if (this.nextDifficulty !== null) {
            this.difficulty = this.nextDifficulty;
        }
        const activeDiff = this.difficulty != null && this.difficulty > 0 ? this.difficulty : 0.01;
        const cleanJobs = Boolean(params[8]);
        const jobId = String(params[0]);

        if (cleanJobs) {
            this.validJobIds.clear();
        }
        this.validJobIds.add(jobId);

        // Prevent unbounded growth if pool sends many dirty jobs
        if (this.validJobIds.size > 64) {
            const first = this.validJobIds.values().next().value;
            this.validJobIds.delete(first);
        }

        const job = {
            jobId,
            prevhash: String(params[1]),
            coinb1: String(params[2]),
            coinb2: String(params[3]),
            merkleBranch: Array.isArray(params[4]) ? params[4].map(String) : [],
            version: String(params[5]),
            nbits: String(params[6]),
            ntime: String(params[7]),
            cleanJobs,
            extraNonce1: this.extraNonce1,
            extraNonce2Size: this.extraNonce2Size || 4,
            difficulty: activeDiff
        };

        this.currentJob = job;
        this.setStatus("Mining");
        this.emit("job", job);
        this.broadcastJob(job);
        this.emitStats();
    }

    sendRaw(obj) {
        if (!this.transport || !this.connected) return false;
        const line = `${JSON.stringify(obj)}\n`;
        this.debug("->", line.trim());
        try {
            if (this.transport.kind === "tcp") {
                if (this.transport.socket.destroyed || !this.transport.socket.writable) return false;
                this.transport.socket.write(line);
                return true;
            }
            if (this.transport.kind === "ws") {
                if (this.transport.socket.readyState !== 1) return false;
                this.transport.socket.send(line);
                return true;
            }
        } catch (err) {
            this.emit("error", err);
        }
        return false;
    }

    sendJson(method, params, type = "generic", meta = null) {
        const id = this.msgId++;
        this.pendingRequests.set(id, { type, meta });
        const sent = this.sendRaw({ id, method, params });
        if (!sent) {
            this.pendingRequests.delete(id);
            return null;
        }
        return id;
    }

    sendSubscribe() {
        this.sendJson("mining.subscribe", [this.clientVersion], "subscribe");
    }

    sendAuthorize() {
        this.sendJson("mining.authorize", [this.user, this.pass], "authorize");
    }
}

module.exports = {
    YespowerMiner,
    ALGO_IDS,
    ALGO_LABELS,
    SUPPORTED_ALGOS,
    DEFAULT_DIFF_FACTOR,
    normalizeAlgo,
    getAlgoId,
    parseEndpoint,
    extractJsonObjects,
    sha256d,
    diffToTargetLE,
    buildHeader80
};
