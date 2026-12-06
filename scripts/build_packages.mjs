#!/usr/bin/env node
/**
 * ProtocolLens v0.5.0 — Dual-Store $0 Packager (Zero External Dependencies)
 * 1. Ensures extension icons + 6 store screenshots exist (via scripts/generate_assets.py)
 * 2. Builds dist/protocollens-v0.5.0-chrome-edge.zip (Chrome Web Store / Edge Add-ons MV3)
 * 3. Builds dist/protocollens-v0.5.0-firefox-amo.zip (Firefox AMO MV3 with sidebar_action + gecko metadata)
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT, 'extension');
const DIST_DIR = path.join(ROOT, 'dist');
const VERSION = '0.5.0';

// --- Zero-dependency standard ZIP writer (deflate level 9, forward-slash POSIX paths) ---
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function createZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name.replace(/\\/g, '/'), 'utf8');
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const compBuf = zlib.deflateRawSync(rawBuf, { level: 9 });
    const useDeflate = compBuf.length < rawBuf.length;
    const payload = useDeflate ? compBuf : rawBuf;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(rawBuf);

    // Local file header (30 bytes)
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed
    lh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0, 10); // mod time
    lh.writeUInt16LE(0x5986, 12); // mod date
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(payload.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);

    localParts.push(lh, nameBuf, payload);

    // Central directory header (46 bytes)
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); // version made by
    ch.writeUInt16LE(20, 6); // version needed
    ch.writeUInt16LE(0x0800, 8); // UTF-8
    ch.writeUInt16LE(method, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x5986, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(payload.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);

    centralParts.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function walkExtensionFiles(dir, base = '') {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    const rel = base ? `${base}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      out.push(...walkExtensionFiles(full, rel));
    } else if (ent.isFile()) {
      out.push({ name: rel, fullPath: full });
    }
  }
  return out;
}

function buildFirefoxManifest(chromeManifest) {
  const ff = JSON.parse(JSON.stringify(chromeManifest));
  delete ff.side_panel;
  ff.permissions = (ff.permissions || []).filter((p) => p !== 'sidePanel');
  ff.sidebar_action = {
    default_title: 'ProtocolLens',
    default_panel: 'sidepanel.html',
    default_icon: {
      16: 'icons/icon16.png',
      48: 'icons/icon48.png',
      128: 'icons/icon128.png',
    },
  };
  ff.background = {
    scripts: ['background.js'],
    type: 'module',
  };
  ff.browser_specific_settings = {
    gecko: {
      id: 'protocollens@zhiqiangli.dev',
      strict_min_version: '121.0',
      data_collection_permissions: {
        required: ['none'],
      },
    },
  };
  return ff;
}

function ensureAssets() {
  const pyScript = path.join(ROOT, 'scripts', 'generate_assets.py');
  const pythonCmd = process.platform === 'win32' ? 'python' : 'python3';
  try {
    execFileSync(pythonCmd, [pyScript], { stdio: 'inherit' });
  } catch (err) {
    console.warn(`Warning: ${pythonCmd} asset generation failed (${err.message})`);
  }
}

function main() {
  fs.mkdirSync(DIST_DIR, { recursive: true });
  ensureAssets();

  const chromeManifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, 'manifest.json'), 'utf8'));
  if (chromeManifest.description.length > 132) {
    throw new Error(`Manifest description exceeds 132 chars (${chromeManifest.description.length})`);
  }
  const firefoxManifest = buildFirefoxManifest(chromeManifest);

  const files = walkExtensionFiles(EXT_DIR);
  const chromeEntries = files.map((f) => ({
    name: f.name,
    data: fs.readFileSync(f.fullPath),
  }));

  const firefoxEntries = files.map((f) => ({
    name: f.name,
    data: f.name === 'manifest.json'
      ? Buffer.from(JSON.stringify(firefoxManifest, null, 2) + '\n', 'utf8')
      : fs.readFileSync(f.fullPath),
  }));

  const chromeZipPath = path.join(DIST_DIR, `protocollens-v${VERSION}-chrome-edge.zip`);
  const firefoxZipPath = path.join(DIST_DIR, `protocollens-v${VERSION}-firefox-amo.zip`);

  const chromeZipBuf = createZipBuffer(chromeEntries);
  const firefoxZipBuf = createZipBuffer(firefoxEntries);

  fs.writeFileSync(chromeZipPath, chromeZipBuf);
  fs.writeFileSync(firefoxZipPath, firefoxZipBuf);

  console.log(`Built ${chromeZipPath} (${chromeZipBuf.length} bytes, ${chromeEntries.length} files)`);
  console.log(`Built ${firefoxZipPath} (${firefoxZipBuf.length} bytes, ${firefoxEntries.length} files)`);
}

main();
