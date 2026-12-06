#!/usr/bin/env node
// End-to-end smoke test for the local panel + scanner report pipeline.
//
// Mirrors exactly what detect-fivem.exe does over HTTP:
//   1. operator generates a PIN in the panel            POST /panel/generate
//   2. scanner validates the PIN                        GET  /auth/api/exists/:pin
//   3. scanner announces the scan                       POST /auth/api/scanning/start-scan/:pin
//   4. stage updates                                    POST /auth/api/scanning/update-stage
//   5. log batch upload (AES-256-CBC, key = PIN padded)  POST /auth/api/sessions/upload/:pin
//   6. completion report with findings                  POST /auth/api/scanning/complete
//   7. panel renders the report                         GET  /panel/session/:pin
//
// Usage: node tools/panel_smoke_test.js [baseUrl]

const crypto = require('crypto');

const BASE = process.argv[2] || 'http://127.0.0.1:3000';

async function json(path, opts) {
    const res = await fetch(BASE + path, opts);
    const text = await res.text();
    let body = text;
    try { body = JSON.parse(text); } catch {}
    return { status: res.status, body };
}

function post(path, payload) {
    return json(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
}

// Same scheme as Logger::send_legacy_payload: AES-256-CBC, key = pin + zero bytes,
// random IV, payload = base64(iv) + ":" + base64(ciphertext).
function encryptUpload(plaintext, pin) {
    const key = Buffer.alloc(32, 0);
    Buffer.from(pin, 'utf8').copy(key, 0, 0, Math.min(32, pin.length));
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return iv.toString('base64') + ':' + ct.toString('base64');
}

(async () => {
    console.log(`panel: ${BASE}`);

    const health = await json('/auth/api/server-status');
    console.log(`server-status      -> ${health.status} ${String(health.body).slice(0, 12)}...`);

    const gen = await post('/panel/generate', { label: 'Smoke test' });
    if (gen.status !== 200) throw new Error('generate failed: ' + JSON.stringify(gen.body));
    const pin = gen.body.pin;
    console.log(`generate PIN       -> ${pin}`);

    const bogus = await json('/auth/api/exists/00000001');
    console.log(`exists(unknown)    -> ${bogus.status} ${JSON.stringify(bogus.body)}`);

    const exists = await json(`/auth/api/exists/${pin}`);
    console.log(`exists(generated)  -> ${exists.status} ${JSON.stringify(exists.body)}`);

    const start = await post(`/auth/api/scanning/start-scan/${pin}`, {});
    console.log(`start-scan         -> ${start.status} ${JSON.stringify(start.body)}`);

    for (const [stage, msg] of [
        [1, 'Initializing scan...'],
        [4, 'Checking accessible memory for cheat traces...'],
        [10, 'Performing game specific checks...']
    ]) {
        const r = await post('/auth/api/scanning/update-stage', { pin, stage, message: msg });
        console.log(`update-stage ${String(stage).padStart(2)}    -> ${r.status}`);
    }

    const now = new Date().toISOString();
    const logs = [
        { timestamp: now, type: 'INFO',      message: 'Scan started' },
        { timestamp: now, type: 'DETECTION', message: 'Suspicious driver mapped: \\Device\\kdmapper', sha1: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678' },
        { timestamp: now, type: 'CRITICAL',  message: 'Test Signing Is Enabled' },
        { timestamp: now, type: 'WARNING',   message: 'Prefetch entry for cheat loader removed' }
    ];
    const payload = encryptUpload(JSON.stringify({ logs }), pin);
    const up = await post(`/auth/api/sessions/upload/${pin}`, {
        GetCurrentProcess: crypto.randomBytes(16).toString('base64'),
        data: payload
    });
    console.log(`upload (encrypted) -> ${up.status} ${JSON.stringify(up.body)}`);

    const findings = logs.filter(l => l.type === 'DETECTION' || l.type === 'CRITICAL');
    const done = await post('/auth/api/scanning/complete', {
        pin,
        results: findings,
        meta: { game: 'detect-fm', detection_count: findings.length, log_count: logs.length, elapsed_ms: 184000 }
    });
    console.log(`complete           -> ${done.status} ${JSON.stringify(done.body)}`);

    const session = await json(`/panel/session/${pin}`);
    const s = session.body;
    console.log('\n--- panel view ---');
    console.log(`status   : ${s.status}`);
    console.log(`stageMsg : ${s.stageMessage}`);
    console.log(`results  : ${s.results.length}`);
    for (const r of s.results) console.log(`  [${r.type}] ${r.message}`);
    console.log(`logCount : ${s.logCount}`);
    console.log(`meta     : ${JSON.stringify(s.meta)}`);

    if (s.results.length !== findings.length || s.meta.log_count !== logs.length) {
        console.error('\nMISMATCH - report did not round-trip');
        process.exit(1);
    }
    console.log('\nOK - PIN, scan progress, decrypted logs and findings all reached the panel.');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
