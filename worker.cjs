"use strict";

const crypto = require("crypto");
const fs = require("fs");
const { parentPort, workerData } = require("worker_threads");
const { performance } = require("perf_hooks");

const {
    workerIndex = 0,
    threads = 1,
    algoId = 0,
    wasmPath,
    chunkMs = 75,
    jobSeqBuffer
} = workerData || {};

const jobSeqView = jobSeqBuffer ? new Int32Array(jobSeqBuffer) : null;

let wasmExports = null;
let wasmMemory = null;
let headerPtr = 0;
let hashPtr = 0;
let targetPtr = 0;
let outNoncePtr = 0;

let activeJob = null;
let activeJobSeq = 0;
let activeTarget = null;
let stopped = false;
let loopScheduled = false;

let extraNonce2Counter = BigInt(workerIndex);
let currentExtraNonce2Hex = "";
let nextNonce = 0;
let batchSize = 8;

let reportStartMs = 0;
let reportHashes = 0;
const REPORT_INTERVAL_MS = 500;

function sha256d(buf) {
    const first = crypto.createHash("sha256").update(buf).digest();
    return crypto.createHash("sha256").update(first).digest();
}

function formatExtraNonce2(counter, sizeBytes) {
    const mask = (1n << BigInt(sizeBytes * 8)) - 1n;
    const masked = counter & mask;
    const buf = Buffer.alloc(sizeBytes);
    let val = masked;
    for (let i = 0; i < sizeBytes; i++) {
        buf[i] = Number(val & 0xffn);
        val >>= 8n;
    }
    return buf.toString("hex");
}

function buildHeader80(job, extraNonce2Hex) {
    const coinbaseHex = `${job.coinb1}${job.extraNonce1}${extraNonce2Hex}${job.coinb2}`;
    let merkle = sha256d(Buffer.from(coinbaseHex, "hex"));

    const branches = Array.isArray(job.merkleBranch) ? job.merkleBranch : [];
    for (let i = 0; i < branches.length; i++) {
        merkle = sha256d(Buffer.concat([merkle, Buffer.from(branches[i], "hex")]));
    }

    const header = Buffer.alloc(80);
    header.writeUInt32LE(parseInt(job.version, 16) >>> 0, 0);
    for (let i = 0; i < 8; i++) {
        const word = parseInt(job.prevhash.slice(i * 8, i * 8 + 8), 16) >>> 0;
        header.writeUInt32LE(word, 4 + i * 4);
    }
    merkle.copy(header, 36);
    header.writeUInt32LE(parseInt(job.ntime, 16) >>> 0, 68);
    header.writeUInt32LE(parseInt(job.nbits, 16) >>> 0, 72);
    header.writeUInt32LE(0, 76);
    return header;
}

function buildFallbackImports(module) {
    const imports = {};
    for (const desc of WebAssembly.Module.imports(module)) {
        if (!imports[desc.module]) {
            imports[desc.module] = {};
        }
        if (desc.kind === "function") {
            imports[desc.module][desc.name] = () => 0;
        } else if (desc.kind === "memory") {
            imports[desc.module][desc.name] = new WebAssembly.Memory({ initial: 16, maximum: 512 });
        } else if (desc.kind === "global") {
            imports[desc.module][desc.name] = new WebAssembly.Global({ value: "i32", mutable: true }, 0);
        } else if (desc.kind === "table") {
            imports[desc.module][desc.name] = new WebAssembly.Table({ initial: 0, element: "anyfunc" });
        }
    }
    return imports;
}

function resolveOutNoncePtr(exports, memory, hPtr, digestPtr, tPtr) {
    if (typeof exports.yp_get_out_nonce_ptr === "function") {
        return exports.yp_get_out_nonce_ptr() >>> 0;
    }
    if (typeof exports.malloc === "function") {
        const ptr = exports.malloc(4) >>> 0;
        if (ptr > 0) return ptr;
    }
    if (typeof exports._malloc === "function") {
        const ptr = exports._malloc(4) >>> 0;
        if (ptr > 0) return ptr;
    }

    // Fallback: allocate 4 aligned bytes strictly outside [header, hash, target] buffers.
    const minEnd = Math.max(hPtr + 80, digestPtr + 32, tPtr + 32);
    const aligned = (minEnd + 3) & ~3;
    const memLen = memory.buffer.byteLength;
    if (memLen >= 16 && memLen - 16 >= aligned) {
        // Prefer end of linear memory to avoid colliding with static BSS buffers right after targetPtr.
        return (memLen - 16) & ~3;
    }
    return aligned;
}

async function initWasm() {
    if (!wasmPath || !fs.existsSync(wasmPath)) {
        throw new Error(`yespower.wasm not found at: ${wasmPath}`);
    }

    const bytes = fs.readFileSync(wasmPath);
    const mod = await WebAssembly.compile(bytes);
    const imports = buildFallbackImports(mod);
    const instance = await WebAssembly.instantiate(mod, imports);
    const exports = instance.exports;

    wasmExports = exports;
    wasmMemory = exports.memory || (imports.env && imports.env.memory);
    if (!(wasmMemory instanceof WebAssembly.Memory)) {
        throw new Error("yespower.wasm does not export WebAssembly memory.");
    }

    const requiredFns = ["yp_init", "yp_get_header_ptr", "yp_get_hash_ptr", "yp_get_target_ptr", "yp_mine_range"];
    for (const name of requiredFns) {
        if (typeof exports[name] !== "function") {
            throw new Error(`yespower.wasm is missing required export: ${name}`);
        }
    }

    if (typeof exports._initialize === "function") {
        exports._initialize();
    }

    const initResult = exports.yp_init(algoId);
    headerPtr = exports.yp_get_header_ptr() >>> 0;
    hashPtr = exports.yp_get_hash_ptr() >>> 0;
    targetPtr = exports.yp_get_target_ptr() >>> 0;
    outNoncePtr = resolveOutNoncePtr(exports, wasmMemory, headerPtr, hashPtr, targetPtr);

    parentPort.postMessage({
        type: "ready",
        info: {
            algoId,
            initResult,
            headerPtr,
            hashPtr,
            targetPtr,
            outNoncePtr,
            memoryBytes: wasmMemory.buffer.byteLength
        }
    });
}

function isJobStale() {
    if (stopped || !activeJob) return true;
    if (jobSeqView && Atomics.load(jobSeqView, 0) !== activeJobSeq) return true;
    return false;
}

function loadJobHeaderAndTarget() {
    const en2Size = activeJob.extraNonce2Size || 4;
    currentExtraNonce2Hex = formatExtraNonce2(extraNonce2Counter, en2Size);
    const header = buildHeader80(activeJob, currentExtraNonce2Hex);
    const mem = new Uint8Array(wasmMemory.buffer);
    mem.set(header, headerPtr);
    mem.set(activeTarget, targetPtr);
    nextNonce = 0;
}

function scheduleLoop() {
    if (loopScheduled || stopped || !activeJob || !wasmExports) return;
    loopScheduled = true;
    setImmediate(mineStep);
}

function reportHashrate(nowMs, force = false) {
    if (reportStartMs === 0) {
        reportStartMs = nowMs;
        return;
    }
    const elapsed = nowMs - reportStartMs;
    if (!force && elapsed < REPORT_INTERVAL_MS) return;
    if (elapsed > 0 && reportHashes > 0) {
        parentPort.postMessage({
            type: "hashrate",
            workerIndex,
            value: (reportHashes * 1000) / elapsed,
            hashes: reportHashes,
            elapsedMs: elapsed
        });
    }
    reportStartMs = nowMs;
    reportHashes = 0;
}

function mineStep() {
    loopScheduled = false;
    if (isJobStale()) return;

    // Avoid overflowing uint32 nonce space within one yp_mine_range call.
    const remaining = 0x100000000 - nextNonce;
    const count = Math.max(1, Math.min(batchSize, remaining));
    const startNonce = nextNonce >>> 0;

    // Zero out_nonce scratch slot before calling Wasm.
    new DataView(wasmMemory.buffer).setUint32(outNoncePtr, 0, true);

    const t0 = performance.now();
    let found = 0;
    try {
        found = wasmExports.yp_mine_range(startNonce, count, outNoncePtr);
    } catch (err) {
        parentPort.postMessage({
            type: "error",
            message: err && err.message ? err.message : String(err)
        });
        return;
    }
    const t1 = performance.now();
    const elapsedMs = Math.max(0.05, t1 - t0);

    let hashesDone = count;
    if (typeof wasmExports.yp_get_last_hashes === "function") {
        const reported = wasmExports.yp_get_last_hashes() >>> 0;
        if (reported > 0 && reported <= count) {
            hashesDone = reported;
        }
    }

    reportHashes += hashesDone;

    // Adapt batch size smoothly toward target chunkMs so job switches & SIGINT stay responsive.
    const instantRate = hashesDone / elapsedMs; // hashes per ms
    const desired = Math.round(instantRate * chunkMs);
    if (Number.isFinite(desired) && desired >= 1) {
        batchSize = Math.max(1, Math.min(4096, Math.round(batchSize * 0.6 + desired * 0.4)));
    }

    // Check if superseded before submitting anything.
    if (isJobStale()) {
        reportHashrate(t1, true);
        return;
    }

    if (found) {
        const view = new DataView(wasmMemory.buffer);
        const winningNonce = view.getUint32(outNoncePtr, true) >>> 0;
        const nonceHex = winningNonce.toString(16).padStart(8, "0");

        parentPort.postMessage({
            type: "share",
            workerIndex,
            jobSeq: activeJobSeq,
            jobId: activeJob.jobId,
            extraNonce2: currentExtraNonce2Hex,
            ntime: activeJob.ntime,
            nonce: nonceHex
        });

        const advance = winningNonce + 1;
        if (advance >= 0x100000000) {
            extraNonce2Counter += BigInt(threads);
            loadJobHeaderAndTarget();
        } else {
            nextNonce = advance >>> 0;
        }
    } else {
        const advance = startNonce + count;
        if (advance >= 0x100000000) {
            extraNonce2Counter += BigInt(threads);
            loadJobHeaderAndTarget();
        } else {
            nextNonce = advance >>> 0;
        }
    }

    reportHashrate(t1, false);
    scheduleLoop();
}

parentPort.on("message", (msg) => {
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "stop") {
        stopped = true;
        activeJob = null;
        return;
    }

    if (msg.type === "pause") {
        activeJob = null;
        reportHashrate(performance.now(), true);
        return;
    }

    if (msg.type === "job") {
        if (!wasmExports) return;
        activeJobSeq = msg.jobSeq | 0;
        activeJob = msg.job;
        activeTarget = msg.target instanceof Uint8Array
            ? msg.target
            : Buffer.from(msg.target);

        if (jobSeqView && Atomics.load(jobSeqView, 0) !== activeJobSeq) {
            return;
        }

        // Advance extraNonce2 on every new job so repeated jobIds (e.g. set_extranonce) stay unique.
        extraNonce2Counter += BigInt(threads);
        try {
            loadJobHeaderAndTarget();
        } catch (err) {
            parentPort.postMessage({
                type: "error",
                message: `Header build failed: ${err && err.message ? err.message : err}`
            });
            activeJob = null;
            return;
        }

        reportStartMs = performance.now();
        reportHashes = 0;
        scheduleLoop();
    }
});

initWasm().catch((err) => {
    parentPort.postMessage({
        type: "error",
        message: err && err.message ? err.message : String(err)
    });
    process.exit(1);
});
