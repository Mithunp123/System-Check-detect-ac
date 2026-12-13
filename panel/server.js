const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { spawn } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT_DIR = path.resolve(__dirname, '..');
const BUILD_DIR = path.join(ROOT_DIR, 'build', 'detect');
const BINARIES_DIR = path.join(__dirname, 'binaries');
const RELEASE_BASE_URL = (process.env.RELEASE_BASE_URL || '').replace(/\/+$/, '');
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'sessions.json');
const STRINGS_FILE = path.join(DATA_DIR, 'strings.json');
const YARA_FILE = path.join(DATA_DIR, 'yara.json');
const THEME_FILE = path.join(DATA_DIR, 'theme.json');

app.use(cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── Persistent in-memory store ────────────────────────────────────────────
const sessions = new Map(); // pin -> session object

function loadSessions() {
    try {
        if (!fs.existsSync(DATA_FILE)) return;
        const raw = fs.readFileSync(DATA_FILE, 'utf8');
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) {
            for (const s of arr) {
                if (s && s.pin) sessions.set(s.pin, s);
            }
            console.log(`[Panel] Loaded ${sessions.size} persisted session(s)`);
        }
    } catch (err) {
        console.warn('[Panel] Failed to load persisted sessions:', err.message);
    }
}

let saveTimer = null;
function scheduleSave() {
    if (saveTimer) return;
    saveTimer = setTimeout(() => {
        saveTimer = null;
        try {
            fs.mkdirSync(DATA_DIR, { recursive: true });
            const arr = Array.from(sessions.values()).slice(0, 200);
            fs.writeFileSync(DATA_FILE, JSON.stringify(arr, null, 2), 'utf8');
        } catch (err) {
            console.warn('[Panel] Failed to persist sessions:', err.message);
        }
    }, 250);
}

let customStrings = [];
let yaraRules = [];
let scannerTheme = {
    accent: '#23ee75',
    bg: '#0a0c0b',
    bg_soft: '#101312',
    bg_card: '#151918',
    line: '#1e2422',
    line_strong: '#2c3531',
    fg: '#e6ebe8',
    fg_dim: '#a3ada8',
    fg_mute: '#6f7a75',
    danger: '#f4525c',
    title: 'Detect Scanner'
};

function readJsonSafe(file, fallback) {
    try {
        if (!fs.existsSync(file)) return fallback;
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch { return fallback; }
}

function writeJsonSafe(file, data) {
    try {
        fs.mkdirSync(DATA_DIR, { recursive: true });
        fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8');
    } catch (err) {
        console.warn(`[Panel] Failed to write ${path.basename(file)}:`, err.message);
    }
}

function loadExtras() {
    const s = readJsonSafe(STRINGS_FILE, null);
    if (Array.isArray(s)) customStrings = s;

    const y = readJsonSafe(YARA_FILE, null);
    if (Array.isArray(y) && y.length) {
        yaraRules = y;
    } else {
        yaraRules = [{
            id: 'rule_sample_loader',
            name: 'Detect_Sample_Loader',
            updatedAt: new Date().toISOString(),
            content: 'rule Detect_Sample_Loader {\n    meta:\n        description = "Example YARA signature for local testing"\n        severity = "critical"\n    strings:\n        $s1 = "kdmapper" ascii wide nocase\n        $s2 = "iqvw64e.sys" ascii wide nocase\n    condition:\n        any of them\n}'
        }];
    }

    const t = readJsonSafe(THEME_FILE, null);
    if (t && typeof t === 'object') scannerTheme = { ...scannerTheme, ...t };
}

loadSessions();
loadExtras();

function generatePin() {
    let pin;
    do {
        pin = Math.floor(10000000 + Math.random() * 90000000).toString();
    } while (sessions.has(pin));
    return pin;
}

function createSession(pin, label = '', game = 'fivem') {
    return {
        pin,
        label,
        game,
        status: 'waiting',   // waiting | scanning | completed | failed
        stage: 0,
        stageMessage: 'Waiting for scanner...',
        progress: 0,
        createdAt: new Date().toISOString(),
        startedAt: null,
        completedAt: null,
        results: [],
        meta: null,
        detectionCount: 0,
        logCount: 0,
        log: []
    };
}

// ─── Report helpers ────────────────────────────────────────────────────────
// The scanner posts findings as JSON objects ({timestamp,type,message,sha1,ct})
// and uploads the raw log batch AES-256-CBC encrypted with the PIN as key
// material (key = pin, right-padded with zero bytes to 32, IV prefixed as b64).

function cleanTimestamp(v) {
    if (!v) return null;
    const d = new Date(v);
    return isNaN(d.getTime()) ? null : d.toISOString();
}

function normalizeResults(list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const item of list) {
        if (item == null) continue;
        if (typeof item === 'string') {
            if (item.trim()) out.push({ type: 'DETECTION', message: item, timestamp: null, sha1: null });
            continue;
        }
        if (typeof item !== 'object') continue;
        const type = String(item.type || 'DETECTION').toUpperCase();
        const message = String(item.message || item.detail || '').trim();
        if (!message) continue;
        out.push({
            type,
            category: item.category ? String(item.category) : null,
            message,
            timestamp: cleanTimestamp(item.timestamp),
            sha1: item.sha1 || null,
            seq: typeof item.seq === 'number' ? item.seq : null
        });
    }
    return out;
}

function decryptUpload(payload, pin) {
    try {
        const raw = String(payload);
        const sep = raw.indexOf(':');
        if (sep <= 0) return null;
        const iv = Buffer.from(raw.slice(0, sep), 'base64');
        const ct = Buffer.from(raw.slice(sep + 1), 'base64');
        if (iv.length !== 16 || ct.length === 0 || ct.length % 16 !== 0) return null;

        const key = Buffer.alloc(32, 0);
        Buffer.from(String(pin), 'utf8').copy(key, 0, 0, Math.min(32, String(pin).length));

        const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
        return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    } catch (e) {
        return null;
    }
}

const STAGE_MESSAGES = [
    'Initializing scan...',
    'Scanning file paths, Windows Artifacts...',
    'Analysing data for cheat traces...',
    'Checking Windows Artifacts for bypass method traces...',
    'Checking accessible memory for cheat traces...',
    'Scanning for custom strings...',
    'Authenticating devices in Windows Artifacts...',
    'Checking system safety...',
    'Checking Windows Artifacts for application usage traces...',
    'Performing game specific checks...',
    'Analysing all gathered data for cheats, bypasses... This may take a while...',
    'Completing scan, generating & uploading results',
    'Uploading logs, please wait...'
];

// ─── Panel API ──────────────────────────────────────────────────────────────

// GET /panel/sessions – list all sessions
app.get('/panel/sessions', (req, res) => {
    const list = Array.from(sessions.values())
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .map(s => {
            const { logs, ...rest } = s;   // raw log batch stays out of the list payload
            return rest;
        });
    res.json(list);
});

// POST /panel/generate – create new PIN session
app.post('/panel/generate', (req, res) => {
    const { label, customPin, game } = req.body || {};
    let pin = customPin ? String(customPin).trim() : null;

    if (pin) {
        if (!/^\d{8}$/.test(pin)) {
            return res.status(400).json({ error: 'PIN must be exactly 8 digits' });
        }
        if (sessions.has(pin)) {
            return res.status(400).json({ error: 'This PIN already exists' });
        }
    } else {
        pin = generatePin();
    }

    const session = createSession(pin, label || '', game || 'fivem');
    sessions.set(pin, session);
    scheduleSave();

    console.log(`[Panel] New session: PIN=${pin} game=${session.game} label="${label || ''}"`);
    res.json(session);
});

// DELETE /panel/session/:pin – remove session
app.delete('/panel/session/:pin', (req, res) => {
    const { pin } = req.params;
    if (!sessions.has(pin)) return res.status(404).json({ error: 'Session not found' });
    sessions.delete(pin);
    scheduleSave();
    res.json({ ok: true });
});

// GET /panel/session/:pin – get single session (with logs)
app.get('/panel/session/:pin', (req, res) => {
    const s = sessions.get(req.params.pin);
    if (!s) return res.status(404).json({ error: 'Session not found' });
    res.json(s);
});

// POST /panel/session/:pin/simulate – run a simulated 13-stage scan for testing
app.post('/panel/session/:pin/simulate', (req, res) => {
    const { pin } = req.params;
    const { clean = false } = req.body || {};
    const s = sessions.get(pin);
    if (!s) return res.status(404).json({ error: 'Session not found' });
    if (s.status === 'scanning') return res.status(409).json({ error: 'Scan already in progress' });

    s.status = 'scanning';
    s.startedAt = new Date().toISOString();
    s.completedAt = null;
    s.stage = 1;
    s.progress = 5;
    s.stageMessage = STAGE_MESSAGES[0];
    s.results = [];
    s.detectionCount = 0;
    s.log.push({ time: new Date().toISOString(), msg: 'Simulated scan started' });
    scheduleSave();

    res.json({ ok: true, pin });

    let step = 1;
    const timer = setInterval(() => {
        const cur = sessions.get(pin);
        if (!cur) { clearInterval(timer); return; }
        step += 1;
        if (step <= 13) {
            cur.stage = step;
            cur.stageMessage = STAGE_MESSAGES[step - 1] || 'Scanning...';
            cur.progress = Math.min(Math.round((step / 13) * 95), 95);
            cur.log.push({ time: new Date().toISOString(), msg: `Stage ${step}/13: ${cur.stageMessage}` });
            scheduleSave();
        } else {
            clearInterval(timer);
            const now = new Date().toISOString();
            const logs = clean ? [
                { timestamp: now, type: 'INFO', category: 'System Information', message: 'Windows 11 Pro 23H2 (Build 22631) · Secure Boot Enabled' },
                { timestamp: now, type: 'INFO', category: 'System Information', message: 'Prefetch integrity verified (142 entries intact)' },
                { timestamp: now, type: 'INFO', category: 'System Information', message: 'USN Journal continuity check passed (no gaps)' },
                { timestamp: now, type: 'INFO', category: 'System Information', message: 'No unsigned kernel drivers or DMA devices found' }
            ] : [
                { timestamp: now, type: 'DETECTION', category: 'Cheats Found', message: 'FiveM Injector Found — Deleted Off PC: C:\\Users\\Player\\Downloads\\launcher_update.exe', sha1: '9f8e7d6c5b4a3210fedcba9876543210aabbccdd' },
                { timestamp: now, type: 'DETECTION', category: 'Cheats Found', message: 'Cheat Driver Running Or Found — \\Device\\kdmapper (C:\\Windows\\Temp\\kdrv64.sys)', sha1: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678' },
                { timestamp: now, type: 'CRITICAL', category: 'Key Indications', message: 'Test Signing Mode Enabled (bcdedit testsigning on)' },
                { timestamp: now, type: 'WARNING', category: 'Suspicious Files', message: 'Prefetch entry for loader_x64.exe missing timestamp metadata' },
                { timestamp: now, type: 'WARNING', category: 'Devices Removed', message: 'USB Mass Storage device removed 4m before scan (VID_0951&PID_1666)' },
                { timestamp: now, type: 'INFO', category: 'System Information', message: 'Windows 11 Pro 23H2 · Uptime 01:37:19 · Defender Real-Time Active' }
            ];
            const findings = normalizeResults(logs.filter(l => l.type === 'DETECTION' || l.type === 'CRITICAL' || l.type === 'WARNING'));
            cur.status = 'completed';
            cur.completedAt = now;
            cur.progress = 100;
            cur.logs = logs;
            cur.logCount = logs.length;
            cur.results = clean ? [] : findings;
            cur.detectionCount = cur.results.length;
            cur.meta = { game: `detect-${cur.game || 'fivem'}`, detection_count: cur.detectionCount, log_count: logs.length, elapsed_ms: 6500 };
            cur.stageMessage = cur.detectionCount
                ? `Detected ${cur.detectionCount} flag(s)`
                : 'No detections — system clean';
            cur.log.push({ time: now, msg: 'Scan completed' });
            scheduleSave();
        }
    }, 450);
});

// ─── Scanner Binary Builds & Per-PIN .exe Download ─────────────────────────
const SUPPORTED_GAMES = ['fivem', 'minecraft', 'roblox', 'cs', 'rust', 'fortnite', 'cod', 'dayz', 'siege', 'gmod', 'freefire'];
const activeBuilds = new Map(); // game -> { status, startedAt, error, tail }

function getExePath(game) {
    const clean = SUPPORTED_GAMES.includes(game) ? game : 'fivem';
    const fileName = `detect-${clean}.exe`;
    const buildPath = path.join(BUILD_DIR, fileName);
    if (fs.existsSync(buildPath)) return buildPath;
    const bundledPath = path.join(BINARIES_DIR, fileName);
    if (fs.existsSync(bundledPath)) return bundledPath;
    return buildPath;
}

function getRemoteExeUrl(game) {
    if (!RELEASE_BASE_URL) return null;
    const clean = SUPPORTED_GAMES.includes(game) ? game : 'fivem';
    return `${RELEASE_BASE_URL}/detect-${clean}.exe`;
}

app.get('/panel/builds', (req, res) => {
    const list = SUPPORTED_GAMES.map(game => {
        const exePath = getExePath(game);
        const exists = fs.existsSync(exePath);
        const remoteUrl = !exists ? getRemoteExeUrl(game) : null;
        const stat = exists ? fs.statSync(exePath) : null;
        const job = activeBuilds.get(game) || null;
        return {
            game,
            ready: exists || Boolean(remoteUrl),
            remote: Boolean(remoteUrl),
            sizeBytes: stat ? stat.size : 0,
            updatedAt: stat ? stat.mtime.toISOString() : null,
            building: job ? job.status === 'building' : false,
            lastError: job ? job.error : null,
            tail: job ? job.tail : null
        };
    });
    res.json(list);
});

app.post('/panel/builds/:game', (req, res) => {
    if (process.platform !== 'win32') {
        return res.status(400).json({
            error: 'In-panel xmake builds require Windows + MSVC. Pre-build on Windows and place in panel/binaries/ or set RELEASE_BASE_URL.'
        });
    }
    const game = String(req.params.game || '').toLowerCase();
    if (!SUPPORTED_GAMES.includes(game)) {
        return res.status(400).json({ error: `Unsupported game variant: ${game}` });
    }
    for (const [g, job] of activeBuilds.entries()) {
        if (job.status === 'building') {
            return res.status(409).json({ error: `Already building ${g}. Wait for it to finish.` });
        }
    }

    const job = { status: 'building', startedAt: new Date().toISOString(), error: null, tail: '' };
    activeBuilds.set(game, job);
    console.log(`[Build] Starting xmake release build for --game=${game}`);

    const buildDir = path.join(ROOT_DIR, 'build', 'intermediate', game);
    const outExe = path.join(buildDir, 'windows', 'x64', 'release', 'detect.exe');
    const appendTail = chunk => {
        job.tail = (job.tail + chunk.toString('utf8')).slice(-2500);
    };

    const cfg = spawn('xmake', ['config', '-m', 'release', '-p', 'windows', '-a', 'x64', `--game=${game}`, `--builddir=${buildDir}`, '-y'], {
        cwd: ROOT_DIR,
        windowsHide: true
    });
    cfg.stdout.on('data', appendTail);
    cfg.stderr.on('data', appendTail);

    cfg.on('close', cfgCode => {
        if (cfgCode !== 0) {
            job.status = 'failed';
            job.error = `xmake config exited with code ${cfgCode}`;
            console.warn(`[Build] Config failed for ${game} (code ${cfgCode})`);
            return;
        }
        const mk = spawn('xmake', ['-y'], { cwd: ROOT_DIR, windowsHide: true });
        mk.stdout.on('data', appendTail);
        mk.stderr.on('data', appendTail);
        mk.on('close', mkCode => {
            if (mkCode === 0 && fs.existsSync(outExe)) {
                fs.mkdirSync(BUILD_DIR, { recursive: true });
                fs.copyFileSync(outExe, getExePath(game));
                job.status = 'ready';
                console.log(`[Build] Finished ${game} -> detect-${game}.exe`);
            } else {
                job.status = 'failed';
                job.error = `xmake build exited with code ${mkCode}`;
                console.warn(`[Build] Failed ${game} (code ${mkCode})`);
            }
        });
    });

    res.json({ ok: true, game, status: 'building' });
});

app.get('/panel/session/:pin/download', (req, res) => {
    const s = sessions.get(req.params.pin);
    if (!s) return res.status(404).json({ error: 'Session not found' });

    const game = SUPPORTED_GAMES.includes(s.game) ? s.game : 'fivem';
    const exePath = getExePath(game);
    if (fs.existsSync(exePath)) {
        const outName = `detect-${s.pin}.exe`;
        console.log(`[Panel] Serving ${outName} from ${exePath}`);
        return res.download(exePath, outName);
    }

    const remoteUrl = getRemoteExeUrl(game);
    if (remoteUrl) {
        console.log(`[Panel] Redirecting PIN=${s.pin} download to ${remoteUrl}`);
        return res.redirect(302, remoteUrl);
    }

    return res.status(404).json({
        error: `Scanner binary detect-${game}.exe is not built yet`,
        needsBuild: true,
        game
    });
});

// ─── Custom Strings, YARA & Theme Designer APIs ────────────────────────────

app.get('/panel/strings', (req, res) => res.json(customStrings));
app.post('/panel/strings', (req, res) => {
    const { process: proc, value, kind } = req.body || {};
    if (!proc || !value || !String(value).trim()) {
        return res.status(400).json({ error: 'Process and string/hash value are required' });
    }
    const item = {
        id: crypto.randomBytes(6).toString('hex'),
        process: String(proc).trim(),
        value: String(value).trim(),
        kind: kind === 'sha1' || kind === 'sha256' ? kind : 'string',
        createdAt: new Date().toISOString()
    };
    customStrings.unshift(item);
    writeJsonSafe(STRINGS_FILE, customStrings);
    res.json(item);
});
app.delete('/panel/strings/:id', (req, res) => {
    customStrings = customStrings.filter(s => s.id !== req.params.id);
    writeJsonSafe(STRINGS_FILE, customStrings);
    res.json({ ok: true });
});

app.get('/panel/yara', (req, res) => res.json(yaraRules));
app.post('/panel/yara', (req, res) => {
    const { id, name, content } = req.body || {};
    if (!name || !content) return res.status(400).json({ error: 'Rule name and content are required' });
    const now = new Date().toISOString();
    let rule = id ? yaraRules.find(r => r.id === id) : null;
    if (rule) {
        rule.name = String(name).trim();
        rule.content = String(content);
        rule.updatedAt = now;
    } else {
        rule = {
            id: 'rule_' + crypto.randomBytes(5).toString('hex'),
            name: String(name).trim(),
            content: String(content),
            updatedAt: now
        };
        yaraRules.unshift(rule);
    }
    writeJsonSafe(YARA_FILE, yaraRules);
    res.json(rule);
});
app.delete('/panel/yara/:id', (req, res) => {
    yaraRules = yaraRules.filter(r => r.id !== req.params.id);
    writeJsonSafe(YARA_FILE, yaraRules);
    res.json({ ok: true });
});

app.get('/panel/theme', (req, res) => res.json(scannerTheme));
app.post('/panel/theme', (req, res) => {
    const allowed = ['accent', 'bg', 'bg_soft', 'bg_card', 'line', 'line_strong', 'fg', 'fg_dim', 'fg_mute', 'danger', 'title'];
    for (const k of allowed) {
        if (req.body && typeof req.body[k] === 'string' && req.body[k].trim()) {
            scannerTheme[k] = req.body[k].trim();
        }
    }
    writeJsonSafe(THEME_FILE, scannerTheme);
    res.json(scannerTheme);
});

app.post('/panel/tools/smoke-test', (req, res) => {
    const script = path.join(ROOT_DIR, 'tools', 'panel_smoke_test.js');
    const child = spawn('node', [script, `http://127.0.0.1:${PORT}`], { cwd: ROOT_DIR, windowsHide: true });
    let output = '';
    child.stdout.on('data', d => { output += d.toString('utf8'); });
    child.stderr.on('data', d => { output += d.toString('utf8'); });
    child.on('close', code => {
        res.json({ ok: code === 0, code, output: output.trim() });
    });
});

// ─── Scanner API (compatible with detect.ac scanner & local localhost) ──────

// Server status endpoint (returns required token string)
const SERVER_STATUS_TOKEN = '9rmIoOxb4BkQ33wm3PGp2A3YRm7EN4UmUGuOlHQRCfMOlm5WRIrlJBvYsOc1SeK1rOkJ75WgMzWlF1uOvpD98SQmywoTOiImNGF0y60OhwoCKna6x31Su0pDoh48lE6a';
app.get(['/auth/api/server-status', '/api/server-status'], (req, res) => {
    console.log('[Scanner] server-status check');
    res.type('text/plain').send(SERVER_STATUS_TOKEN);
});

// Check if PIN / session exists
app.get(['/auth/api/exists/:pin', '/api/exists/:pin'], (req, res) => {
    const { pin } = req.params;
    console.log(`[Scanner] check_session_exists: PIN=${pin}`);
    if (sessions.has(pin)) {
        return res.json({ status: 'EXISTS' });
    }
    console.log(`[Scanner] PIN=${pin} nie istnieje - wygeneruj go w panelu`);
    res.status(404).json({ status: 'NOT_FOUND' });
});

// Security detection endpoints
app.get(['/auth/security/detection/vpn', '/security/detection/vpn'], (req, res) => {
    res.type('text/plain').send('false');
});

app.get(['/auth/security/detection/self', '/security/detection/self'], (req, res) => {
    res.type('text/plain').send('false');
});

// Style / theme endpoint (serves saved Theme Designer configuration)
app.get(['/auth/api/style/:pin/:game', '/api/style/:pin/:game'], (req, res) => {
    res.json(scannerTheme);
});

// Custom strings endpoint
app.get(['/auth/user/strings/getstrings/:pin', '/user/strings/getstrings/:pin'], (req, res) => {
    res.json(customStrings.map(s => ({ process: s.process, value: s.value, kind: s.kind })));
});

// POST start-scan/:pin
app.post(['/auth/api/scanning/start-scan/:pin', '/api/scanning/start-scan/:pin'], (req, res) => {
    const { pin } = req.params;
    let session = sessions.get(pin);

    if (!session) {
        session = createSession(pin, 'Skaner FiveM');
        sessions.set(pin, session);
        console.log(`[Scanner] Auto-utworzono sesję PIN=${pin}`);
    }

    session.status = 'scanning';
    session.startedAt = new Date().toISOString();
    session.stage = 1;
    session.stageMessage = STAGE_MESSAGES[0];
    session.progress = 5;
    session.log.push({ time: new Date().toISOString(), msg: 'Scan started' });
    scheduleSave();

    console.log(`[Scanner] START PIN=${pin}`);
    res.json({ success: true, message: 'Scan started', pin });
});

// POST update-stage
app.post(['/auth/api/scanning/update-stage', '/api/scanning/update-stage'], (req, res) => {
    const { pin, stage, message } = req.body;
    let session = sessions.get(pin);
    if (!session && pin) {
        session = createSession(pin, 'Scanner');
        sessions.set(pin, session);
    }

    if (session) {
        session.stage = stage;
        session.stageMessage = message || STAGE_MESSAGES[stage - 1] || 'Scanning...';
        session.progress = Math.min(Math.round((stage / 13) * 95), 95);
        session.status = 'scanning';
        session.log.push({ time: new Date().toISOString(), msg: `Stage ${stage}: ${session.stageMessage}` });
        scheduleSave();
        console.log(`[Scanner] UPDATE PIN=${pin} stage=${stage} msg="${session.stageMessage}"`);
    }
    res.json({ success: true });
});

// POST complete
app.post(['/auth/api/scanning/complete', '/api/scanning/complete'], (req, res) => {
    const { pin, results, meta } = req.body;
    const session = sessions.get(pin);
    if (session) {
        const findings = normalizeResults(results);
        session.status = 'completed';
        session.completedAt = new Date().toISOString();
        session.progress = 100;
        session.results = findings;
        session.detectionCount = findings.length;
        if (meta && typeof meta === 'object') {
            session.meta = meta;
            if (typeof meta.log_count === 'number') session.logCount = meta.log_count;
            if (meta.game) session.game = String(meta.game).replace(/^detect-/, '');
        }
        session.stageMessage = findings.length
            ? `Detected ${findings.length} flag(s)`
            : 'No detections — system clean';
        session.log.push({ time: new Date().toISOString(), msg: 'Scan completed' });
        scheduleSave();
        console.log(`[Scanner] COMPLETE PIN=${pin} detections=${findings.length}`);
    }
    res.json({ success: true });
});

// POST ping/:pin (heartbeat)
app.post(['/auth/api/scanning/ping/:pin', '/api/scanning/ping/:pin'], (req, res) => {
    const s = sessions.get(req.params.pin);
    if (s) s.log.push({ time: new Date().toISOString(), msg: 'Heartbeat ping' });
    res.json({ ok: true });
});

// POST upload/:pin (logger upload data)
app.post(['/auth/api/sessions/upload/:pin', '/api/sessions/upload/:pin'], (req, res) => {
    const { pin } = req.params;
    let session = sessions.get(pin);
    if (!session) {
        session = createSession(pin, 'Skaner (upload)');
        sessions.set(pin, session);
    }

    console.log(`[Scanner] UPLOAD odebrany dla PIN=${pin}`);

    let parsed = null;
    const raw = req.body && req.body.data ? String(req.body.data) : '';

    if (raw.startsWith('{')) {
        // legacy plaintext JSON
        try { parsed = JSON.parse(raw); } catch (e) { parsed = null; }
    } else if (raw) {
        // AES-256-CBC, key = PIN zero-padded to 32 bytes, payload = b64(iv):b64(ct)
        const plain = decryptUpload(raw, pin);
        if (plain) {
            try { parsed = JSON.parse(plain); } catch (e) { parsed = null; }
        }
        if (!plain) console.log(`[Scanner] UPLOAD: nie udalo sie odszyfrowac (PIN=${pin})`);
    }

    if (parsed && Array.isArray(parsed.logs)) {
        session.logCount = parsed.logs.length;
        session.logs = parsed.logs.slice(-2000);

        const findings = normalizeResults(
            parsed.logs.filter(l => l && (l.type === 'DETECTION' || l.type === 'CRITICAL'))
        );

        if (findings.length) {
            session.results = findings;
            session.detectionCount = findings.length;
        }
        session.log.push({
            time: new Date().toISOString(),
            msg: `Received ${parsed.logs.length} log entries (${findings.length} detections)`
        });
        console.log(`[Scanner] UPLOAD PIN=${pin} logs=${parsed.logs.length} detections=${findings.length}`);
    }

    session.status = 'completed';
    session.progress = 100;
    scheduleSave();
    res.json({ status: 'success' });
});

// Catch-all → index.html
app.get('/{*splat}', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`\n╔══════════════════════════════════════════╗`);
    console.log(`║  🛡  Detect Scanner – Panel Lokalny      ║`);
    console.log(`║  http://localhost:${PORT}                   ║`);
    console.log(`╚══════════════════════════════════════════╝\n`);
});
