#!/usr/bin/env node
// Re-encrypts the WebView2 HTML blob embedded in detect/UI/webview_ui.cpp.
//
// Pipeline:
//   HTML_ENC[] (XOR'ed with HTML_XOR_KEY)  ->  plain HTML  ->  replacements  ->  HTML_ENC[]
//
// Usage:
//   node tools/patch_ui_html.js             # decode, apply REPLACEMENTS, re-encode
//   node tools/patch_ui_html.js --extract   # dump plain html to detect/UI/unpacked/index.html
//   node tools/patch_ui_html.js --from-file # re-encode the hand-edited unpacked/index.html
//
// Add/replace entries in REPLACEMENTS to rebrand or retarget the embedded page.

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const CPP  = path.join(ROOT, 'detect', 'UI', 'webview_ui.cpp');
const OUT  = path.join(ROOT, 'detect', 'UI', 'unpacked', 'index.html');

// Local-panel rebranding. Order matters: longest/most specific first.
const REPLACEMENTS = [
  ['<title>detect.ac</title>',
   '<title>Detect | Local Panel</title>'],

  ['<div class="brand"><span class="brand-dot"></span>detect.ac</div>',
   '<div class="brand"><span class="brand-dot"></span>detect.local</div>'],

  ['https://detect.ac/privacy', 'http://127.0.0.1:3000/privacy'],
  ['https://detect.ac/tos',     'http://127.0.0.1:3000/tos'],
  ['https://detect.ac/discord', 'http://127.0.0.1:3000/panel'],

  ['>detect.ac/privacy<', '>127.0.0.1:3000/privacy<'],
  ['>detect.ac/tos<',     '>127.0.0.1:3000/tos<'],
  ['>detect.ac/discord<', '>local panel<'],

  ['Results have been submitted to detect.ac. You\'re good to go.',
   'Results have been submitted to the local panel. You\'re good to go.'],

  ['Could not reach detect.ac',
   'Could not reach the local panel'],

  ['The server is either offline or being blocked by your network / firewall. Disable any VPN or proxy and try again.',
   'The local panel is not running. Start panel/server.js on 127.0.0.1:3000 and try again.'],
];

function readSource() {
  return fs.readFileSync(CPP, 'utf8');
}

function parseKey(src) {
  const m = src.match(/HTML_XOR_KEY\[8\]\s*=\s*\{([^}]*)\}/);
  if (!m) throw new Error('HTML_XOR_KEY not found');
  const bytes = [...m[1].matchAll(/0x([0-9A-Fa-f]{2})/g)].map(x => parseInt(x[1], 16));
  if (bytes.length !== 8) throw new Error('HTML_XOR_KEY must hold 8 bytes');
  return Buffer.from(bytes);
}

function parseBlob(src) {
  const marker = 'unsigned char HTML_ENC[] = {';
  const start = src.indexOf(marker);
  if (start < 0) throw new Error('HTML_ENC not found');
  const end = src.indexOf('\n};', start);
  if (end < 0) throw new Error('HTML_ENC terminator not found');
  const block = src.slice(start, end);
  const bytes = [...block.matchAll(/0x([0-9A-Fa-f]{2})/g)].map(x => parseInt(x[1], 16));
  return { start, end: end + 3, bytes: Buffer.from(bytes) };
}

function xor(buf, key) {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; ++i) out[i] = buf[i] ^ key[i % key.length];
  return out;
}

function formatBlob(buf) {
  const lines = [];
  for (let i = 0; i < buf.length; i += 16) {
    const row = [...buf.slice(i, i + 16)]
      .map(b => '0x' + b.toString(16).toUpperCase().padStart(2, '0'))
      .join(', ');
    lines.push('    ' + row + ',');
  }
  return 'unsigned char HTML_ENC[] = {\n' + lines.join('\n') + '\n};';
}

const src   = readSource();
const key   = parseKey(src);
const blob  = parseBlob(src);
const plain = xor(blob.bytes, key).toString('latin1');

fs.mkdirSync(path.dirname(OUT), { recursive: true });
if (!process.argv.includes('--from-file')) {
  fs.writeFileSync(OUT, Buffer.from(plain, 'latin1'));
  console.log(`decoded ${blob.bytes.length} bytes -> ${path.relative(ROOT, OUT)}`);
}

if (process.argv.includes('--extract')) process.exit(0);

let page = plain;

if (process.argv.includes('--from-file')) {
  // Re-encode whatever is currently in detect/UI/unpacked/index.html.
  // Use this after hand-editing the decoded page.
  page = fs.readFileSync(OUT, 'latin1');
  console.log(`re-encoding ${Buffer.byteLength(page, 'latin1')} bytes from ${path.relative(ROOT, OUT)}`);
} else {
  for (const [from, to] of REPLACEMENTS) {
    const hits = page.split(from).length - 1;
    if (hits === 0) {
      console.warn(`  [skip] no match: ${from.slice(0, 60)}`);
      continue;
    }
    page = page.split(from).join(to);
    console.log(`  [${hits}x] ${from.slice(0, 60)}  ->  ${to.slice(0, 60)}`);
  }
}

const remaining = [...page.matchAll(/detect\.ac/g)];
console.log(`remaining "detect.ac" occurrences: ${remaining.length}`);

const reenc = xor(Buffer.from(page, 'latin1'), key);

let out = src.slice(0, blob.start) + formatBlob(reenc) + src.slice(blob.end);
out = out.replace(/inline constexpr size_t HTML_ENC_LEN = \d+;/,
                  `inline constexpr size_t HTML_ENC_LEN = ${reenc.length};`);
fs.writeFileSync(CPP, out);
fs.writeFileSync(OUT, Buffer.from(page, 'latin1'));
console.log(`wrote ${reenc.length} bytes back into ${path.relative(ROOT, CPP)}`);
