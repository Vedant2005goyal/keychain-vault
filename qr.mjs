// Minimal ISO 18004 QR Code encoder (Byte mode, Versions 1-9, ECC-L).

const VERSION_SPECS = [
  null,
  { size: 21, data: 19, ec: 7, blocks: 1, align: [] },
  { size: 25, data: 34, ec: 10, blocks: 1, align: [6, 18] },
  { size: 29, data: 55, ec: 15, blocks: 1, align: [6, 22] },
  { size: 33, data: 80, ec: 20, blocks: 1, align: [6, 26] },
  { size: 37, data: 108, ec: 26, blocks: 1, align: [6, 30] },
  { size: 41, data: 136, ec: 18, blocks: 2, align: [6, 34] },
  { size: 45, data: 156, ec: 20, blocks: 2, align: [6, 22, 38] },
  { size: 49, data: 194, ec: 24, blocks: 2, align: [6, 24, 42] },
  { size: 53, data: 232, ec: 30, blocks: 2, align: [6, 26, 46] },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const res = new Uint8Array(ecLen);
  for (const byte of data) {
    const factor = byte ^ res[0];
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) {
      res[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return res;
}

function encodeDataBytes(bytes, spec) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, 8); // Char count (8 bits for Versions 1-9)
  for (const b of bytes) pushBits(b, 8);

  const maxBits = spec.data * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    codewords.push(byte);
  }

  const pads = [0xec, 0x11];
  for (let i = 0; codewords.length < spec.data; i++) {
    codewords.push(pads[i & 1]);
  }

  const blockSize = spec.data / spec.blocks;
  const dataBlocks = [];
  const ecBlocks = [];
  for (let b = 0; b < spec.blocks; b++) {
    const slice = codewords.slice(b * blockSize, (b + 1) * blockSize);
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, spec.ec));
  }

  const out = [];
  for (let i = 0; i < blockSize; i++) {
    for (const blk of dataBlocks) out.push(blk[i]);
  }
  for (let i = 0; i < spec.ec; i++) {
    for (const blk of ecBlocks) out.push(blk[i]);
  }
  return out;
}

function bchFormatBits(mask) {
  const data = (0b01 << 3) | mask; // ECC-L = 01
  let d = data << 10;
  while (d >= 1 << 10) {
    d ^= 0x537 << (Math.floor(Math.log2(d)) - 10);
  }
  return ((data << 10) | d) ^ 0x5412;
}

function bchVersionBits(version) {
  let d = version << 12;
  while (d >= 1 << 12) {
    d ^= 0x1f25 << (Math.floor(Math.log2(d)) - 12);
  }
  return (version << 12) | d;
}

function buildBaseMatrix(version, spec) {
  const n = spec.size;
  const grid = Array.from({ length: n }, () => new Int8Array(n).fill(-1));
  const fixed = Array.from({ length: n }, () => new Uint8Array(n));

  const setFixed = (r, c, val) => {
    grid[r][c] = val;
    fixed[r][c] = 1;
  };

  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= n || c < 0 || c >= n) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inOuter &&
          (dr === 0 ||
            dr === 6 ||
            dc === 0 ||
            dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFixed(r, c, dark ? 1 : 0);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  for (const r of spec.align) {
    for (const c of spec.align) {
      if (fixed[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark =
            Math.max(Math.abs(dr), Math.abs(dc)) === 2 || (dr === 0 && dc === 0);
          setFixed(r + dr, c + dc, dark ? 1 : 0);
        }
      }
    }
  }

  for (let i = 8; i < n - 8; i++) {
    if (!fixed[6][i]) setFixed(6, i, i % 2 === 0 ? 1 : 0);
    if (!fixed[i][6]) setFixed(i, 6, i % 2 === 0 ? 1 : 0);
  }

  setFixed(n - 8, 8, 1); // Dark module

  // Reserve format info cells
  for (let i = 0; i < 9; i++) {
    if (!fixed[8][i]) setFixed(8, i, 0);
    if (!fixed[i][8]) setFixed(i, 8, 0);
  }
  for (let i = 0; i < 8; i++) {
    setFixed(8, n - 1 - i, 0);
    if (i < 7) setFixed(n - 1 - i, 8, 0);
  }

  if (version >= 7) {
    const vBits = bchVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = (vBits >>> i) & 1;
      const r = Math.floor(i / 3);
      const c = n - 11 + (i % 3);
      setFixed(r, c, bit);
      setFixed(c, r, bit);
    }
  }

  return { grid, fixed };
}

function applyMaskAndFormat(baseGrid, fixed, codewords, mask) {
  const n = baseGrid.length;
  const grid = baseGrid.map((row) => Int8Array.from(row));

  const maskFn = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (_, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ][mask];

  let bitIdx = 0;
  let dir = -1;
  for (let col = n - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < n; step++) {
      const r = dir === -1 ? n - 1 - step : step;
      for (const c of [col, col - 1]) {
        if (fixed[r][c]) continue;
        const cwIdx = bitIdx >>> 3;
        const rawBit =
          cwIdx < codewords.length
            ? (codewords[cwIdx] >>> (7 - (bitIdx & 7))) & 1
            : 0;
        bitIdx++;
        grid[r][c] = rawBit ^ (maskFn(r, c) ? 1 : 0);
      }
    }
    dir = -dir;
  }

  const fmt = bchFormatBits(mask);
  for (let i = 0; i <= 5; i++) {
    grid[8][i] = (fmt >>> (14 - i)) & 1;
    grid[i][8] = (fmt >>> i) & 1;
  }
  grid[8][7] = (fmt >>> 8) & 1;
  grid[8][8] = (fmt >>> 7) & 1;
  grid[7][8] = (fmt >>> 6) & 1;

  for (let i = 0; i < 7; i++) grid[n - 1 - i][8] = (fmt >>> (14 - i)) & 1;
  for (let i = 0; i < 8; i++) grid[8][n - 8 + i] = (fmt >>> (7 - i)) & 1;

  return grid;
}

function penaltyScore(grid) {
  const n = grid.length;
  let score = 0;

  for (let r = 0; r < n; r++) {
    let runR = 1;
    let runC = 1;
    for (let i = 1; i < n; i++) {
      if (grid[r][i] === grid[r][i - 1]) {
        runR++;
      } else {
        if (runR >= 5) score += 3 + (runR - 5);
        runR = 1;
      }
      if (grid[i][r] === grid[i - 1][r]) {
        runC++;
      } else {
        if (runC >= 5) score += 3 + (runC - 5);
        runC = 1;
      }
    }
    if (runR >= 5) score += 3 + (runR - 5);
    if (runC >= 5) score += 3 + (runC - 5);
  }

  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }

  return score;
}

/**
 * Encodes UTF-8 text as an ECC-L QR code matrix (0 = white, 1 = black).
 */
export function encodeQr(text) {
  const bytes = new TextEncoder().encode(text);
  let version = -1;
  for (let v = 1; v < VERSION_SPECS.length; v++) {
    // Byte mode header takes 12 bits + 4-bit terminator -> fits if bytes + 2 <= data
    if (bytes.length + 2 <= VERSION_SPECS[v].data) {
      version = v;
      break;
    }
  }
  if (version === -1) {
    throw new Error(`QR payload too long (${bytes.length} bytes; max 230).`);
  }

  const spec = VERSION_SPECS[version];
  const codewords = encodeDataBytes(bytes, spec);
  const { grid: baseGrid, fixed } = buildBaseMatrix(version, spec);

  let bestGrid = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = applyMaskAndFormat(baseGrid, fixed, codewords, mask);
    const score = penaltyScore(candidate);
    if (score < bestScore) {
      bestScore = score;
      bestGrid = candidate;
    }
  }
  return bestGrid;
}

/**
 * Renders a QR matrix to ANSI terminal half-blocks (black modules on white).
 */
export function renderQrTerminal(text) {
  const matrix = encodeQr(text);
  const n = matrix.length;
  const q = 2; // Quiet zone
  const total = n + q * 2;
  const at = (r, c) =>
    r >= q && r < n + q && c >= q && c < n + q ? matrix[r - q][c - q] : 0;

  const lines = [];
  for (let r = 0; r < total; r += 2) {
    let row = "\x1b[30;47m";
    for (let c = 0; c < total; c++) {
      const top = at(r, c);
      const bot = r + 1 < total ? at(r + 1, c) : 0;
      if (top && bot) row += "█";
      else if (top && !bot) row += "▀";
      else if (!top && bot) row += "▄";
      else row += " ";
    }
    row += "\x1b[0m";
    lines.push(row);
  }
  return lines.join("\n");
}
