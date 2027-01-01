#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const {
    YespowerMiner,
    ALGO_LABELS,
    SUPPORTED_ALGOS,
    DEFAULT_DIFF_FACTOR,
    normalizeAlgo,
    parseEndpoint
} = require("./core.cjs");

const DEFAULT_CONFIG_PATH = path.resolve(__dirname, "config.json");

function printHelp() {
    console.log("Usage: node cli.cjs [options]");
    console.log("");
    console.log("Options:");
    console.log(`  --config, -c <path>   Path to JSON config file (default: ${DEFAULT_CONFIG_PATH})`);
    console.log("  --pool, -o <url>      Pool URL (stratum+tcp://host:port, stratum+tls://host:port, wss://..., or host:port)");
    console.log("  --user, -u <wallet>   Wallet address or wallet.worker");
    console.log("  --pass, -p <pass>     Pool password (default: x)");
    console.log("  --threads, -t <n>     Number of CPU worker threads");
    console.log("  --algo, -a <algo>     Algorithm (default: yespowertide)");
    console.log(`  --diff-factor <n>     Share difficulty scaling factor (default: ${DEFAULT_DIFF_FACTOR})`);
    console.log("  --wasm <path>         Path to yespower.wasm");
    console.log("  --tls                 Enable TLS for direct Stratum TCP connection");
    console.log("  --debug-stratum       Log raw Stratum TX/RX JSON messages");
    console.log("  --list-algos          List supported algorithms");
    console.log("  --help, -h            Show this help");
}

function parseArgs(argv) {
    const opts = {
        configPath: DEFAULT_CONFIG_PATH,
        configExplicit: false,
        pool: null,
        user: null,
        pass: null,
        threads: null,
        algo: null,
        diffFactor: null,
        wasmPath: null,
        tls: null,
        debugStratum: false,
        listAlgos: false,
        help: false
    };

    const requireValue = (flag, idx) => {
        const val = argv[idx + 1];
        if (val === undefined) {
            throw new Error(`${flag} requires a value.`);
        }
        return val;
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === "--help" || arg === "-h") {
            opts.help = true;
        } else if (arg === "--list-algos") {
            opts.listAlgos = true;
        } else if (arg === "--debug-stratum") {
            opts.debugStratum = true;
        } else if (arg === "--tls" || arg === "--ssl") {
            opts.tls = true;
        } else if (arg === "--config" || arg === "-c") {
            opts.configPath = path.resolve(process.cwd(), requireValue(arg, i));
            opts.configExplicit = true;
            i++;
        } else if (arg === "--pool" || arg === "-o") {
            opts.pool = requireValue(arg, i);
            i++;
        } else if (arg === "--user" || arg === "-u") {
            opts.user = requireValue(arg, i);
            i++;
        } else if (arg === "--pass" || arg === "-p") {
            opts.pass = requireValue(arg, i);
            i++;
        } else if (arg === "--threads" || arg === "-t") {
            opts.threads = Number(requireValue(arg, i));
            i++;
        } else if (arg === "--algo" || arg === "-a") {
            opts.algo = requireValue(arg, i);
            i++;
        } else if (arg === "--diff-factor") {
            opts.diffFactor = Number(requireValue(arg, i));
            i++;
        } else if (arg === "--wasm") {
            opts.wasmPath = path.resolve(process.cwd(), requireValue(arg, i));
            i++;
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    return opts;
}

function readConfig(opts) {
    let config = {};
    if (fs.existsSync(opts.configPath)) {
        const raw = fs.readFileSync(opts.configPath, "utf8");
        config = JSON.parse(raw);
    } else if (opts.configExplicit) {
        throw new Error(`Config file not found: ${opts.configPath}`);
    }

    // Apply config aliases
    if (!config.user && config.wallet) config.user = config.wallet;
    if (!config.user && config.worker) config.user = config.worker;
    if (config.pass == null && config.password != null) config.pass = config.password;
    if (config.pass == null) config.pass = "x";
    if (config.threads == null && config.workers != null) config.threads = config.workers;
    if (config.threads == null) config.threads = 1;
    if (!config.algo && config.algorithm) config.algo = config.algorithm;
    if (!config.algo) config.algo = "yespowertide";

    // Apply CLI overrides
    if (opts.pool !== null) {
        config.host = opts.pool;
        config.proxy = "";
    }
    if (opts.user !== null) config.user = opts.user;
    if (opts.pass !== null) config.pass = opts.pass;
    if (opts.threads !== null) config.threads = opts.threads;
    if (opts.algo !== null) config.algo = opts.algo;
    if (opts.diffFactor !== null) config.diffFactor = opts.diffFactor;
    if (opts.wasmPath !== null) config.wasmPath = opts.wasmPath;
    if (opts.tls !== null) config.tls = opts.tls;
    if (opts.debugStratum) config.debugStratum = true;

    config.algo = normalizeAlgo(config.algo);
    return config;
}

function validateConfig(config) {
    const missing = [];
    if (!config.host) missing.push("host (or --pool)");
    if (!config.user) missing.push("user (or --user)");
    if (!Number.isFinite(Number(config.threads)) || Number(config.threads) < 1) {
        missing.push("threads (must be >= 1)");
    }
    if (config.diffFactor != null && (!Number.isFinite(Number(config.diffFactor)) || Number(config.diffFactor) <= 0)) {
        missing.push("diffFactor (must be > 0)");
    }

    if (missing.length > 0) {
        throw new Error(`Missing/invalid config fields: ${missing.join(", ")}`);
    }

    // Validate endpoint format early for friendly error messages.
    parseEndpoint(config);
}

function formatHashrate(value) {
    const h = Number(value) || 0;
    if (h >= 1_000_000) return `${(h / 1_000_000).toFixed(2)} MH/s`;
    if (h >= 1_000) return `${(h / 1_000).toFixed(2)} kH/s`;
    return `${h.toFixed(1)} H/s`;
}

function formatDifficulty(value) {
    const d = Number(value);
    if (!Number.isFinite(d) || d <= 0) return "--";
    if (d >= 100) return d.toFixed(1);
    if (d >= 1) return d.toFixed(2);
    if (d >= 0.001) return d.toFixed(4);
    return d.toExponential(2);
}

function formatUptime(ms) {
    const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    return [hrs, mins, secs].map((n) => String(n).padStart(2, "0")).join(":");
}

function formatStatusLine(state) {
    return `${state.status} | ${formatHashrate(state.hashrate)} | Diff: ${formatDifficulty(state.difficulty)} | A: ${state.accepted} | R: ${state.rejected} | Up: ${formatUptime(state.uptimeMs)}`;
}

function checkTidecoinAddressWarning(algo, user) {
    if (algo !== "yespowertide") return null;
    const addr = String(user || "").split(".")[0].trim();
    if (!addr) return null;
    if (/YOUR_TIDECOIN_WALLET/i.test(addr)) {
        return "Config uses placeholder wallet address. Replace config.user with your Tidecoin (tbc1q... or E...) address before real mining.";
    }
    if (!/^tbc1[0-9a-z]+$/i.test(addr) && !/^[ET][1-9A-HJ-NP-Za-km-z]{25,35}$/.test(addr)) {
        return `Address "${addr}" does not match Tidecoin formats (Bech32 "tbc1q...", legacy "E...", or script "T..."). Pools reject "tdc1..." addresses.`;
    }
    return null;
}

function main() {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
        printHelp();
        return;
    }
    if (opts.listAlgos) {
        console.log("Supported algorithms:");
        for (const algo of SUPPORTED_ALGOS) {
            console.log(`- ${algo}: ${ALGO_LABELS[algo]}`);
        }
        return;
    }

    const config = readConfig(opts);
    validateConfig(config);

    const alphaRaw = Number(config.hashrateSmoothing);
    const hashrateSmoothing = Number.isFinite(alphaRaw)
        ? Math.max(0, Math.min(1, alphaRaw))
        : 0.25;
    const holdRaw = Number(config.hashrateHoldMs);
    const hashrateHoldMs = Number.isFinite(holdRaw) && holdRaw >= 0 ? holdRaw : 10000;
    const statsIntervalMs = Math.max(250, Number(config.statsIntervalMs) || 1000);

    const state = {
        status: "Idle",
        hashrate: 0,
        difficulty: null,
        accepted: 0,
        rejected: 0,
        uptimeMs: 0
    };

    const miner = new YespowerMiner(config);
    let lastLineLength = 0;
    let isShuttingDown = false;
    let outputBroken = false;
    let smoothedHashrate = 0;
    let lastNonZeroAt = 0;
    let lastHashrateUpdateAt = 0;

    function updateHashrate(rawVal) {
        const now = Date.now();
        const raw = Number(rawVal) || 0;
        lastHashrateUpdateAt = now;

        if (raw > 0) {
            lastNonZeroAt = now;
        } else if (lastNonZeroAt > 0 && (now - lastNonZeroAt) <= hashrateHoldMs) {
            return;
        }

        if (smoothedHashrate <= 0 || hashrateSmoothing >= 1) {
            smoothedHashrate = raw;
        } else {
            smoothedHashrate = (hashrateSmoothing * raw) + ((1 - hashrateSmoothing) * smoothedHashrate);
        }

        if (raw === 0 && smoothedHashrate < 0.5) {
            smoothedHashrate = 0;
        }
        state.hashrate = smoothedHashrate;
    }

    function safeWrite(text) {
        if (outputBroken) return;
        if (!process.stdout || process.stdout.destroyed || !process.stdout.writable) {
            outputBroken = true;
            return;
        }
        try {
            process.stdout.write(text);
        } catch (err) {
            if (err && err.code === "EPIPE") {
                outputBroken = true;
                clearInterval(renderTimer);
                return;
            }
            throw err;
        }
    }

    function render() {
        if (outputBroken) return;
        state.uptimeMs = miner.startedAt > 0 ? Math.max(0, Date.now() - miner.startedAt) : 0;

        if (smoothedHashrate > 0 && (Date.now() - lastHashrateUpdateAt) > hashrateHoldMs) {
            smoothedHashrate *= 0.96;
            if (smoothedHashrate < 0.5) smoothedHashrate = 0;
            state.hashrate = smoothedHashrate;
        }

        const line = formatStatusLine(state);
        const padded = line.padEnd(Math.max(lastLineLength, line.length), " ");
        safeWrite(`\r${padded}`);
        lastLineLength = line.length;
    }

    function log(message) {
        if (outputBroken) {
            console.log(message);
            return;
        }
        const clear = " ".repeat(lastLineLength);
        safeWrite(`\r${clear}\r`);
        console.log(message);
    }

    function shutdown(code = 0) {
        if (isShuttingDown) return;
        isShuttingDown = true;
        clearInterval(renderTimer);
        try {
            miner.stop();
        } catch (_) {
            // Ignore shutdown errors.
        }
        render();
        safeWrite("\n");
        process.exit(code);
    }

    miner.on("status", (status) => {
        state.status = status;
    });

    miner.on("stats", (stats) => {
        state.accepted = stats.accepted;
        state.rejected = stats.rejected;
        state.difficulty = stats.difficulty;
        state.uptimeMs = stats.uptimeMs;
        updateHashrate(stats.hashrate);
    });

    miner.on("accepted", ({ count, share }) => {
        log(`[share] Accepted (#${count}) job=${share && share.jobId} nonce=${share && share.nonce}`);
    });

    miner.on("rejected", ({ count, reason, share }) => {
        log(`[share] Rejected (#${count}) job=${share && share.jobId} nonce=${share && share.nonce} reason=${reason}`);
    });

    miner.on("worker_ready", ({ workerIndex, info }) => {
        if (config.debugStratum) {
            log(`[wasm] Worker #${workerIndex} ready ${JSON.stringify(info)}`);
        }
    });

    miner.on("subscribe", ({ extraNonce1, extraNonce2Size }) => {
        log(`[stratum] Subscribed (extranonce1=${extraNonce1}, extranonce2Size=${extraNonce2Size})`);
    });

    miner.on("authorize", ({ user }) => {
        log(`[stratum] Authorized as ${user}`);
    });

    miner.on("pool_message", (text) => {
        log(`[pool] ${text}`);
    });

    miner.on("debug", (line) => {
        log(`[debug] ${line}`);
    });

    miner.on("error", (err) => {
        log(`[error] ${err && err.message ? err.message : String(err)}`);
    });

    miner.on("close", () => {
        log("[info] Connection closed.");
    });

    const renderTimer = setInterval(render, statsIntervalMs);
    process.stdout.on("error", (err) => {
        if (err && err.code === "EPIPE") {
            outputBroken = true;
            clearInterval(renderTimer);
        }
    });

    const ep = miner.endpoint;
    const targetDesc = ep.mode === "ws"
        ? ep.url
        : `${ep.tls ? "stratum+tls" : "stratum+tcp"}://${ep.host}:${ep.port}`;
    log(`[info] Yespower Terminal Miner | algo=${config.algo} | threads=${miner.threads} | diffFactor=${miner.diffFactor}`);
    log(`[info] Pool: ${targetDesc}`);
    log(`[info] Wasm: ${miner.wasmPath}`);

    const addrWarning = checkTidecoinAddressWarning(config.algo, miner.user);
    if (addrWarning) {
        log(`[warn] ${addrWarning}`);
    }

    miner.start();
    render();

    process.on("SIGINT", () => shutdown(0));
    process.on("SIGTERM", () => shutdown(0));
}

try {
    main();
} catch (err) {
    console.error(`[fatal] ${err && err.message ? err.message : String(err)}`);
    process.exit(1);
}
