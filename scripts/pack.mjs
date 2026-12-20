import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');
const releaseDir = path.join(rootDir, 'release');

// 1. Validate Chrome Web Store MV3 Bundle Structure & Strict Store Field Limits
const manifestPath = path.join(distDir, 'manifest.json');
if (!fs.existsSync(manifestPath)) {
  throw new Error('dist/manifest.json not found. Run `npm run build` first.');
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}
if (!manifest.minimum_chrome_version) {
  throw new Error('CWS validation failed: manifest.minimum_chrome_version must be specified.');
}
const csp = manifest.content_security_policy?.extension_pages || '';
for (const requiredDirective of [
  "default-src 'none'",
  "script-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'"
]) {
  if (!csp.includes(requiredDirective)) {
    throw new Error(`Security gate failed: manifest CSP missing required directive "${requiredDirective}".`);
  }
}

// Least-privilege permission gate: prevent accidental scope creep into sensitive browser APIs
const ALLOWED_PERMISSIONS = new Set(['downloads', 'storage']);
for (const perm of manifest.permissions || []) {
  if (!ALLOWED_PERMISSIONS.has(perm)) {
    throw new Error(`Security gate failed: unexpected manifest permission "${perm}".`);
  }
}
for (const cs of manifest.content_scripts || []) {
  if (cs.match_about_blank || cs.match_origin_as_fallback) {
    throw new Error('Security gate failed: content_scripts must not enable match_about_blank or match_origin_as_fallback.');
  }
}

const requiredPaths = [
  'manifest.json',
  '_locales/zh_TW/messages.json',
  '_locales/en/messages.json',
  manifest.action?.default_popup,
  manifest.options_ui?.page,
  manifest.background?.service_worker,
  ...Object.values(manifest.icons || {}),
  ...Object.values(manifest.action?.default_icon || {}),
  ...(manifest.content_scripts || []).flatMap((cs) => cs.js || [])
].filter(Boolean);

for (const rel of new Set(requiredPaths)) {
  const abs = path.join(distDir, rel);
  if (!fs.existsSync(abs) || fs.statSync(abs).size === 0) {
    throw new Error(`CWS structure check failed: missing or empty required file dist/${rel}`);
  }
}

// Enforce Chrome Web Store strict character limits across all locales:
// - extName <= 45 chars
// - extShortName <= 12 chars
// - extDescription <= 132 chars
for (const locale of ['zh_TW', 'en']) {
  const msgPath = path.join(distDir, `_locales/${locale}/messages.json`);
  const msgs = JSON.parse(fs.readFileSync(msgPath, 'utf8'));
  const extName = msgs.extName?.message || '';
  const extShortName = msgs.extShortName?.message || '';
  const extDesc = msgs.extDescription?.message || '';

  if (!extName || [...extName].length > 45) {
    throw new Error(`CWS limit exceeded in ${locale} extName (${[...extName].length} > 45): "${extName}"`);
  }
  if (!extShortName || [...extShortName].length > 12) {
    throw new Error(`CWS limit exceeded in ${locale} extShortName (${[...extShortName].length} > 12): "${extShortName}"`);
  }
  if (!extDesc || [...extDesc].length > 132) {
    throw new Error(`CWS limit exceeded in ${locale} extDescription (${[...extDesc].length} > 132): "${extDesc}"`);
  }
}

function collectFiles(dir, prefix = '') {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  const out = [];
  for (const ent of entries) {
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    if (/(\.map|\.ts|\.DS_Store|^\.env)$/i.test(ent.name)) {
      throw new Error(`Forbidden development/source file found inside dist/: ${rel}`);
    }
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      out.push(...collectFiles(full, rel));
    } else if (ent.isFile()) {
      out.push({ rel, full });
    }
  }
  return out;
}

const files = collectFiles(distDir);

// Static code-hygiene gate on production JS bundles: forbid dynamic code execution sinks
for (const file of files) {
  if (file.rel.endsWith('.js')) {
    const src = fs.readFileSync(file.full, 'utf8');
    if (/\b(?:eval\s*\(|new\s+Function\s*\()/.test(src)) {
      throw new Error(`Security gate failed: forbidden dynamic code sink found in dist/${file.rel}`);
    }
  }
}

// 2. Pure Node.js Standard PKZIP (Deflate + CRC32) Builder — zero external binary dependencies
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function dosDateTime(date) {
  const d =
    date ||
    (process.env.SOURCE_DATE_EPOCH
      ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000)
      : new Date('2026-01-01T00:00:00Z'));
  const dosTime =
    ((d.getUTCHours() & 0x1f) << 11) | ((d.getUTCMinutes() & 0x3f) << 5) | ((d.getUTCSeconds() >> 1) & 0x1f);
  const dosDate =
    (((Math.max(1980, d.getUTCFullYear()) - 1980) & 0x7f) << 9) |
    (((d.getUTCMonth() + 1) & 0x0f) << 5) |
    (d.getUTCDate() & 0x1f);
  return { dosTime, dosDate };
}

const localChunks = [];
const centralChunks = [];
let offset = 0;
const { dosTime, dosDate } = dosDateTime();

for (const file of files) {
  const raw = fs.readFileSync(file.full);
  const compressed = zlib.deflateRawSync(raw, { level: 9 });
  const useStore = compressed.length >= raw.length;
  const payload = useStore ? raw : compressed;
  const method = useStore ? 0 : 8;
  const crc = crc32(raw);
  const nameBuf = Buffer.from(file.rel, 'utf8');

  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0);
  lh.writeUInt16LE(20, 4);
  lh.writeUInt16LE(0x0800, 6);
  lh.writeUInt16LE(method, 8);
  lh.writeUInt16LE(dosTime, 10);
  lh.writeUInt16LE(dosDate, 12);
  lh.writeUInt32LE(crc, 14);
  lh.writeUInt32LE(payload.length, 18);
  lh.writeUInt32LE(raw.length, 22);
  lh.writeUInt16LE(nameBuf.length, 26);
  lh.writeUInt16LE(0, 28);

  const cd = Buffer.alloc(46);
  cd.writeUInt32LE(0x02014b50, 0);
  cd.writeUInt16LE(0x0314, 4);
  cd.writeUInt16LE(20, 6);
  cd.writeUInt16LE(0x0800, 8);
  cd.writeUInt16LE(method, 10);
  cd.writeUInt16LE(dosTime, 12);
  cd.writeUInt16LE(dosDate, 14);
  cd.writeUInt32LE(crc, 16);
  cd.writeUInt32LE(payload.length, 20);
  cd.writeUInt32LE(raw.length, 24);
  cd.writeUInt16LE(nameBuf.length, 28);
  cd.writeUInt16LE(0, 30);
  cd.writeUInt16LE(0, 32);
  cd.writeUInt16LE(0, 34);
  cd.writeUInt16LE(0, 36);
  cd.writeUInt32LE((0o100644 << 16) >>> 0, 38);
  cd.writeUInt32LE(offset, 42);

  localChunks.push(lh, nameBuf, payload);
  centralChunks.push(cd, nameBuf);
  offset += lh.length + nameBuf.length + payload.length;
}

const centralBuf = Buffer.concat(centralChunks);
const eocd = Buffer.alloc(22);
eocd.writeUInt32LE(0x06054b50, 0);
eocd.writeUInt16LE(0, 4);
eocd.writeUInt16LE(0, 6);
eocd.writeUInt16LE(files.length, 8);
eocd.writeUInt16LE(files.length, 10);
eocd.writeUInt32LE(centralBuf.length, 12);
eocd.writeUInt32LE(offset, 16);
eocd.writeUInt16LE(0, 20);

fs.mkdirSync(releaseDir, { recursive: true });
const zipFilename = `basalt-v${manifest.version}.zip`;
const zipPath = path.join(releaseDir, zipFilename);
const finalZip = Buffer.concat([...localChunks, centralBuf, eocd]);
fs.writeFileSync(zipPath, finalZip);

const sha256 = crypto.createHash('sha256').update(finalZip).digest('hex');
console.log(`[Basalt CWS Pack] Verified ${files.length} files & CWS limits -> release/${zipFilename}`);
console.log(`[Basalt CWS Pack] Size: ${(finalZip.length / 1024).toFixed(2)} KB | SHA-256: ${sha256}`);
