import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, '../release/store-assets');
const icon128Path = path.resolve(__dirname, '../public/icons/icon128.png');

fs.mkdirSync(outDir, { recursive: true });

// Copy 128x128 store icon
fs.copyFileSync(icon128Path, path.join(outDir, '1-store-icon-128x128.png'));

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

// Strict 24-bit RGB PNG encoder (Color Type = 2, ZERO alpha channel — required by Chrome Web Store!)
function encodeRgb24Png(width, height, rgb) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8 bits per channel
  ihdr[9] = 2; // Color Type 2 = Truecolor 24-bit RGB (NO ALPHA!)
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 3;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // Filter type 0 (None)
    rgb.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function decodePngToRgba(filePath) {
  const buf = fs.readFileSync(filePath);
  let offset = 8;
  let width = 0;
  let height = 0;
  let colorType = 6;
  const idatChunks = [];

  while (offset < buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.slice(offset + 4, offset + 8).toString('ascii');
    const data = buf.slice(offset + 8, offset + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset += 12 + len;
  }

  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : 4;
  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const stride = width * bpp;
  const recon = Buffer.alloc(height * stride);

  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const rowIn = y * (stride + 1) + 1;
    const rowOut = y * stride;
    for (let i = 0; i < stride; i++) {
      const x = raw[rowIn + i];
      const a = i >= bpp ? recon[rowOut + i - bpp] : 0;
      const b = y > 0 ? recon[rowOut - stride + i] : 0;
      const c = y > 0 && i >= bpp ? recon[rowOut - stride + i - bpp] : 0;
      let val = x;
      if (filter === 1) val = (x + a) & 0xff;
      else if (filter === 2) val = (x + b) & 0xff;
      else if (filter === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (x + paethPredictor(a, b, c)) & 0xff;
      recon[rowOut + i] = val;
    }
  }

  if (bpp === 4) return { width, height, rgba: recon };
  const rgba = Buffer.alloc(width * height * 4);
  for (let p = 0; p < width * height; p++) {
    rgba[p * 4] = recon[p * 3];
    rgba[p * 4 + 1] = recon[p * 3 + 1];
    rgba[p * 4 + 2] = recon[p * 3 + 2];
    rgba[p * 4 + 3] = 255;
  }
  return { width, height, rgba };
}

function createSolidCanvasRgb(W, H, topRgb, botRgb) {
  const out = Buffer.alloc(W * H * 3);
  for (let y = 0; y < H; y++) {
    const t = y / Math.max(1, H - 1);
    const r = Math.round(topRgb[0] * (1 - t) + botRgb[0] * t);
    const g = Math.round(topRgb[1] * (1 - t) + botRgb[1] * t);
    const b = Math.round(topRgb[2] * (1 - t) + botRgb[2] * t);
    for (let x = 0; x < W; x++) {
      const idx = (y * W + x) * 3;
      out[idx] = r;
      out[idx + 1] = g;
      out[idx + 2] = b;
    }
  }
  return out;
}

function blitCropRgbaOntoRgb(dstRgb, dstW, dstH, src, sx, sy, sw, sh, dx, dy) {
  for (let y = 0; y < sh; y++) {
    const ty = dy + y;
    const py = sy + y;
    if (ty < 0 || ty >= dstH || py < 0 || py >= src.height) continue;
    for (let x = 0; x < sw; x++) {
      const tx = dx + x;
      const px = sx + x;
      if (tx < 0 || tx >= dstW || px < 0 || px >= src.width) continue;
      const sIdx = (py * src.width + px) * 4;
      const dIdx = (ty * dstW + tx) * 3;
      const a = src.rgba[sIdx + 3] / 255;
      dstRgb[dIdx] = Math.round(dstRgb[dIdx] * (1 - a) + src.rgba[sIdx] * a);
      dstRgb[dIdx + 1] = Math.round(dstRgb[dIdx + 1] * (1 - a) + src.rgba[sIdx + 1] * a);
      dstRgb[dIdx + 2] = Math.round(dstRgb[dIdx + 2] * (1 - a) + src.rgba[sIdx + 2] * a);
    }
  }
}

// 1. Screenshot 1: Options & 6 Protection Modules (1280x800, 24-bit RGB)
const optShotPath = process.argv[2] || path.resolve(__dirname, '../release/raw-screenshots/options.png');
if (fs.existsSync(optShotPath)) {
  const src = decodePngToRgba(optShotPath);
  const canvas = createSolidCanvasRgb(1280, 800, [28, 29, 32], [28, 29, 32]);
  const cropW = Math.min(src.width - 18, 1200);
  const cropH = Math.min(src.height, 760);
  const dx = Math.round((1280 - cropW) / 2);
  const dy = 20;
  blitCropRgbaOntoRgb(canvas, 1280, 800, src, 0, 0, cropW, cropH, dx, dy);
  fs.writeFileSync(path.join(outDir, '2-screenshot-options-1280x800.png'), encodeRgb24Png(1280, 800, canvas));
}

// 2. Screenshot 2: Popup Shield Status & Per-Tab Controls (1280x800, 24-bit RGB)
const popShotPath = process.argv[3] || path.resolve(__dirname, '../release/raw-screenshots/popup.png');
if (fs.existsSync(popShotPath)) {
  const src = decodePngToRgba(popShotPath);
  const canvas = createSolidCanvasRgb(1280, 800, [25, 27, 31], [20, 22, 26]);
  // Popup panel occupies top-left 340x520 of step_57_shot_1.png; frame it cleanly centered on 1280x800!
  const popW = 336;
  const popH = 485;
  const dx = Math.round((1280 - popW) / 2);
  const dy = Math.round((800 - popH) / 2);
  // Subtle card border frame behind popup
  for (let y = dy - 2; y < dy + popH + 2; y++) {
    for (let x = dx - 2; x < dx + popW + 2; x++) {
      const idx = (y * 1280 + x) * 3;
      canvas[idx] = 52;
      canvas[idx + 1] = 57;
      canvas[idx + 2] = 66;
    }
  }
  blitCropRgbaOntoRgb(canvas, 1280, 800, src, 0, 0, popW, popH, dx, dy);
  fs.writeFileSync(path.join(outDir, '3-screenshot-popup-1280x800.png'), encodeRgb24Png(1280, 800, canvas));
}

// 3. Promo Tiles (440x280 Small Promo Tile & 1400x560 Marquee Promo Tile — strict 24-bit RGB!)
function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}
function lerp(a, b, t) {
  return a + (b - a) * t;
}
function sdSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const h = clamp01((pax * bax + pay * bay) / (bax * bax + bay * bay));
  return Math.hypot(pax - bax * h, pay - bay * h);
}
function pointInPoly(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const [xi, yi] = pts[i];
    const [xj, yj] = pts[j];
    const intersect = yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}
function sdPoly(px, py, pts) {
  let minD = Infinity;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const d = sdSegment(px, py, pts[j][0], pts[j][1], pts[i][0], pts[i][1]);
    if (d < minD) minD = d;
  }
  return pointInPoly(px, py, pts) ? -minD : minD;
}

const COLUMNS = [
  {
    cx: 0.50, topY: 0.245, botY: 0.66, hw: 0.142, hasSeam: false,
    palette: { topA: [214, 230, 244], topB: [182, 205, 224], leftA: [130, 161, 187], leftB: [96, 124, 148], rightA: [82, 108, 130], rightB: [60, 81, 99] }
  },
  {
    cx: 0.335, topY: 0.355, botY: 0.725, hw: 0.136, hasSeam: true,
    palette: { topA: [179, 202, 221], topB: [152, 178, 200], leftA: [112, 141, 166], leftB: [78, 103, 125], rightA: [66, 88, 107], rightB: [47, 64, 79] }
  },
  {
    cx: 0.665, topY: 0.385, botY: 0.725, hw: 0.136, hasSeam: true,
    palette: { topA: [168, 193, 213], topB: [142, 168, 191], leftA: [104, 132, 156], leftB: [73, 97, 118], rightA: [59, 80, 98], rightB: [42, 57, 72] }
  },
  {
    cx: 0.50, topY: 0.475, botY: 0.825, hw: 0.142, hasSeam: true,
    palette: { topA: [195, 215, 232], topB: [164, 189, 210], leftA: [120, 151, 177], leftB: [84, 111, 135], rightA: [71, 95, 116], rightB: [49, 67, 84] }
  }
];

function evalIsoPrism(px, py, col, seamWidth) {
  const { cx, topY, botY, hw, palette } = col;
  const iso = hw * 0.56;
  const T = [cx, topY - iso];
  const TR = [cx + hw, topY];
  const TC = [cx, topY + iso];
  const TL = [cx - hw, topY];
  const BR = [cx + hw, botY - iso];
  const BC = [cx, botY];
  const BL = [cx - hw, botY - iso];
  const dOuter = sdPoly(px, py, [T, TR, BR, BC, BL, TL]);
  if (dOuter > seamWidth) return null;
  if (dOuter > 0) return { isSeam: true, seamAlpha: 1 - dOuter / seamWidth };
  if (pointInPoly(px, py, [T, TR, TC, TL])) {
    const t = clamp01(((px - (cx - hw)) / (2 * hw)) * 0.5 + ((py - (topY - iso)) / (2 * iso)) * 0.5);
    return {
      isSeam: false,
      rgb: [lerp(palette.topA[0], palette.topB[0], t), lerp(palette.topA[1], palette.topB[1], t), lerp(palette.topA[2], palette.topB[2], t)]
    };
  }
  const vGrad = clamp01((py - topY) / Math.max(0.05, botY - topY));
  if (px <= cx) {
    return {
      isSeam: false,
      rgb: [lerp(palette.leftA[0], palette.leftB[0], vGrad), lerp(palette.leftA[1], palette.leftB[1], vGrad), lerp(palette.leftA[2], palette.leftB[2], vGrad)]
    };
  }
  return {
    isSeam: false,
    rgb: [lerp(palette.rightA[0], palette.rightB[0], vGrad), lerp(palette.rightA[1], palette.rightB[1], vGrad), lerp(palette.rightA[2], palette.rightB[2], vGrad)]
  };
}

function renderPromoTileRgb24(W, H) {
  const SS = 4;
  const rgb = Buffer.alloc(W * H * 3);
  const emblemSize = Math.min(W, H) * 0.68;
  const ox = (W - emblemSize) * 0.5;
  const oy = (H - emblemSize) * 0.5;

  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      let sr = 0;
      let sg = 0;
      let sb = 0;
      for (let sy = 0; sy < SS; sy++) {
        const py = y + (sy + 0.5) / SS;
        const gy = py / H;
        for (let sx = 0; sx < SS; sx++) {
          const px = x + (sx + 0.5) / SS;
          const dist = Math.hypot((px - W * 0.5) / (H * 0.7), (py - H * 0.5) / (H * 0.7));
          const glow = Math.max(0, 1 - dist) * 0.22;
          let r = lerp(33, 20, gy) + glow * 34;
          let g = lerp(37, 23, gy) + glow * 46;
          let b = lerp(44, 28, gy) + glow * 60;

          // Subtle architectural grid lines
          const gxMod = px % 40;
          const gyMod = py % 40;
          if (gxMod < 0.8 || gyMod < 0.8) {
            r = lerp(r, 56, 0.14);
            g = lerp(g, 64, 0.14);
            b = lerp(b, 76, 0.14);
          }

          const nx = (px - ox) / emblemSize;
          const ny = (py - oy) / emblemSize;
          if (nx >= 0.1 && nx <= 0.9 && ny >= 0.1 && ny <= 0.9) {
            for (let i = 0; i < COLUMNS.length; i++) {
              const hit = evalIsoPrism(nx, ny, COLUMNS[i], COLUMNS[i].hasSeam ? 0.015 : 0);
              if (!hit) continue;
              if (hit.isSeam) {
                r = lerp(r, 22, hit.seamAlpha * 0.92);
                g = lerp(g, 25, hit.seamAlpha * 0.92);
                b = lerp(b, 30, hit.seamAlpha * 0.92);
              } else {
                r = hit.rgb[0];
                g = hit.rgb[1];
                b = hit.rgb[2];
              }
            }
          }
          sr += r;
          sg += g;
          sb += b;
        }
      }
      const n = SS * SS;
      const idx = (y * W + x) * 3;
      rgb[idx] = Math.round(clamp01(sr / n / 255) * 255);
      rgb[idx + 1] = Math.round(clamp01(sg / n / 255) * 255);
      rgb[idx + 2] = Math.round(clamp01(sb / n / 255) * 255);
    }
  }
  return encodeRgb24Png(W, H, rgb);
}

fs.writeFileSync(path.join(outDir, '4-small-promo-tile-440x280.png'), renderPromoTileRgb24(440, 280));
fs.writeFileSync(path.join(outDir, '5-marquee-promo-tile-1400x560.png'), renderPromoTileRgb24(1400, 560));

for (const f of fs.readdirSync(outDir).sort()) {
  const b = fs.readFileSync(path.join(outDir, f));
  console.log(`[CWS Asset] ${f}: ${b.readUInt32BE(16)}x${b.readUInt32BE(20)}, colorType=${b[25]} (${b[25] === 2 ? '24-bit RGB NO ALPHA' : '32-bit RGBA'}), ${(b.length / 1024).toFixed(1)} KB`);
}
