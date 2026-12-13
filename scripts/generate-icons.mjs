import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const iconsDir = path.resolve(__dirname, '../public/icons');

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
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

function encodeRgbaPng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function sdRoundedBox(px, py, cx, cy, hw, hh, r) {
  const qx = Math.abs(px - cx) - hw + r;
  const qy = Math.abs(py - cy) - hh + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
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

/**
 * Evaluates a single 3D Isometric Columnar Basalt Prism:
 * - `cx`: horizontal center
 * - `topY`: vertical center of the top isometric rhombic crown
 * - `botY`: lowest front vertex of the prism
 * - `hw`: half-width of the prism
 * - `iso`: isometric vertical rise (`hw * 0.56`)
 */
function evalIsoPrism(px, py, col, seamWidth) {
  const { cx, topY, botY, hw, palette } = col;
  const iso = hw * 0.56;

  // Outer 6-vertex silhouette of the isometric prism (with dark seam margin around it)
  const T = [cx, topY - iso];
  const TR = [cx + hw, topY];
  const TC = [cx, topY + iso];
  const TL = [cx - hw, topY];
  const BR = [cx + hw, botY - iso];
  const BC = [cx, botY];
  const BL = [cx - hw, botY - iso];

  const outerPoly = [T, TR, BR, BC, BL, TL];
  const dOuter = sdPoly(px, py, outerPoly);
  if (dOuter > seamWidth) return null;
  if (dOuter > 0) {
    // Dark architectural basalt joint seam around foreground column
    return { isSeam: true, seamAlpha: 1 - dOuter / seamWidth };
  }

  // Determine which of the 3 isometric crystal facets contains (px, py)
  const topFacet = [T, TR, TC, TL];
  if (pointInPoly(px, py, topFacet)) {
    const t = clamp01((px - (cx - hw)) / (2 * hw) * 0.5 + (py - (topY - iso)) / (2 * iso) * 0.5);
    let r = lerp(palette.topA[0], palette.topB[0], t);
    let g = lerp(palette.topA[1], palette.topB[1], t);
    let b = lerp(palette.topA[2], palette.topB[2], t);

    // Subtle crisp specular ridge along top-left & front crown edges
    const dRidge = Math.min(sdSegment(px, py, TL[0], TL[1], TC[0], TC[1]), sdSegment(px, py, TC[0], TC[1], TR[0], TR[1]));
    if (dRidge < 0.009) {
      const k = (1 - dRidge / 0.009) * 0.25;
      r = lerp(r, 238, k);
      g = lerp(g, 245, k);
      b = lerp(b, 252, k);
    }
    return { isSeam: false, rgb: [r, g, b] };
  }

  const vGrad = clamp01((py - topY) / Math.max(0.05, botY - topY));
  if (px <= cx) {
    // Sunlit left vertical basalt facet
    let r = lerp(palette.leftA[0], palette.leftB[0], vGrad);
    let g = lerp(palette.leftA[1], palette.leftB[1], vGrad);
    let b = lerp(palette.leftA[2], palette.leftB[2], vGrad);
    // Center vertical crystal edge highlight
    const dCenterEdge = Math.abs(px - cx);
    if (dCenterEdge < 0.007) {
      const k = (1 - dCenterEdge / 0.007) * 0.18;
      r = lerp(r, 210, k);
      g = lerp(g, 226, k);
      b = lerp(b, 240, k);
    }
    return { isSeam: false, rgb: [r, g, b] };
  } else {
    // Shaded right vertical basalt facet
    const r = lerp(palette.rightA[0], palette.rightB[0], vGrad);
    const g = lerp(palette.rightA[1], palette.rightB[1], vGrad);
    const b = lerp(palette.rightA[2], palette.rightB[2], vGrad);
    return { isSeam: false, rgb: [r, g, b] };
  }
}

// Back-to-front isometric painter's order:
// 1-2-1 Hexagonal Basalt Crystal Cluster (Rear Tall Monolith -> Left & Right Shoulders -> Front Keystone Prism)
// Forms a natural hexagonal shield outer silhouette with authentic interlocking columnar basalt geometry!
const COLUMNS = [
  {
    // 1. Rear-Center Tallest Basalt Column (highest crown)
    cx: 0.50,
    topY: 0.245,
    botY: 0.66,
    hw: 0.142,
    hasSeam: false,
    palette: {
      topA: [214, 230, 244],
      topB: [182, 205, 224],
      leftA: [130, 161, 187],
      leftB: [96, 124, 148],
      rightA: [82, 108, 130],
      rightB: [60, 81, 99]
    }
  },
  {
    // 2. Mid-Left Shoulder Basalt Column
    cx: 0.335,
    topY: 0.355,
    botY: 0.725,
    hw: 0.136,
    hasSeam: true,
    palette: {
      topA: [179, 202, 221],
      topB: [152, 178, 200],
      leftA: [112, 141, 166],
      leftB: [78, 103, 125],
      rightA: [66, 88, 107],
      rightB: [47, 64, 79]
    }
  },
  {
    // 3. Mid-Right Shoulder Basalt Column (subtle natural crystal step)
    cx: 0.665,
    topY: 0.385,
    botY: 0.725,
    hw: 0.136,
    hasSeam: true,
    palette: {
      topA: [168, 193, 213],
      topB: [142, 168, 191],
      leftA: [104, 132, 156],
      leftB: [73, 97, 118],
      rightA: [59, 80, 98],
      rightB: [42, 57, 72]
    }
  },
  {
    // 4. Front-Center Keystone Basalt Column (anchors the shield base apex)
    cx: 0.50,
    topY: 0.475,
    botY: 0.825,
    hw: 0.142,
    hasSeam: true,
    palette: {
      topA: [195, 215, 232],
      topB: [164, 189, 210],
      leftA: [120, 151, 177],
      leftB: [84, 111, 135],
      rightA: [71, 95, 116],
      rightB: [49, 67, 84]
    }
  }
];

function sampleColor(nx, ny, size) {
  const margin = size <= 16 ? 0.025 : 0.055;
  const half = 0.5 - margin;
  const cornerR = size <= 16 ? 0.21 : 0.225;
  const dBg = sdRoundedBox(nx, ny, 0.5, 0.5, half, half, cornerR);
  if (dBg > 0.008) return [0, 0, 0, 0];

  // Rich matte dark volcanic basalt squircle (#252930 -> #16181D) with subtle radial ambient glow behind monolith
  const grad = clamp01(ny);
  const distCenter = Math.hypot(nx - 0.5, ny - 0.48);
  const glow = Math.max(0, 1 - distCenter / 0.46) * 0.16;

  let r = lerp(37, 21, grad) + glow * 34;
  let g = lerp(41, 24, grad) + glow * 46;
  let b = lerp(49, 29, grad) + glow * 58;
  let a = 1;

  const seamR = 22;
  const seamG = 25;
  const seamB = 30;
  const seamWidth = size <= 16 ? 0.024 : size <= 32 ? 0.018 : 0.015;

  // Render 4 interlocking isometric basalt columns back-to-front
  for (let i = 0; i < COLUMNS.length; i++) {
    const hit = evalIsoPrism(nx, ny, COLUMNS[i], COLUMNS[i].hasSeam ? seamWidth : 0);
    if (!hit) continue;
    if (hit.isSeam) {
      r = lerp(r, seamR, hit.seamAlpha * 0.92);
      g = lerp(g, seamG, hit.seamAlpha * 0.92);
      b = lerp(b, seamB, hit.seamAlpha * 0.92);
    } else {
      r = hit.rgb[0];
      g = hit.rgb[1];
      b = hit.rgb[2];
    }
  }

  // Refined architectural squircle rim (subtle top light catch #434B58 -> bottom #282D35)
  const borderWidth = Math.max(0.014, 1.05 / size);
  if (dBg > -borderWidth && dBg <= 0) {
    const t = (1 - Math.abs(dBg) / borderWidth) * 0.72;
    const rimR = lerp(72, 42, grad);
    const rimG = lerp(81, 47, grad);
    const rimB = lerp(95, 56, grad);
    r = lerp(r, rimR, t);
    g = lerp(g, rimG, t);
    b = lerp(b, rimB, t);
  }

  if (dBg > 0) {
    a = clamp01(1 - dBg / 0.008);
  }
  return [r, g, b, a];
}

function renderIcon(size) {
  const SS = 10;
  const out = Buffer.alloc(size * size * 4);

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let sr = 0;
      let sg = 0;
      let sb = 0;
      let sa = 0;

      for (let sy = 0; sy < SS; sy++) {
        const ny = (y + (sy + 0.5) / SS) / size;
        for (let sx = 0; sx < SS; sx++) {
          const nx = (x + (sx + 0.5) / SS) / size;
          const [r, g, b, a] = sampleColor(nx, ny, size);
          sr += r * a;
          sg += g * a;
          sb += b * a;
          sa += a;
        }
      }

      const samples = SS * SS;
      const finalA = sa / samples;
      const idx = (y * size + x) * 4;
      if (finalA <= 0.001) {
        out[idx] = 0;
        out[idx + 1] = 0;
        out[idx + 2] = 0;
        out[idx + 3] = 0;
      } else {
        out[idx] = Math.round(Math.min(255, sr / sa));
        out[idx + 1] = Math.round(Math.min(255, sg / sa));
        out[idx + 2] = Math.round(Math.min(255, sb / sa));
        out[idx + 3] = Math.round(Math.min(255, finalA * 255));
      }
    }
  }
  return encodeRgbaPng(size, size, out);
}

fs.mkdirSync(iconsDir, { recursive: true });
for (const sz of [16, 32, 48, 128]) {
  const png = renderIcon(sz);
  const target = path.join(iconsDir, `icon${sz}.png`);
  fs.writeFileSync(target, png);
  console.log(`[Basalt Icons] Generated icon${sz}.png (${png.length} bytes)`);
}
