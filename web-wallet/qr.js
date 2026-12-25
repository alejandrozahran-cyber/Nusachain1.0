// ZaraX web wallet — local QR encoder (batch 82).
//
// Zero dependencies, no network, no external service: the receive
// address never leaves the device to be rendered as a QR code.
// Byte mode, error-correction level M, versions 1-6 (payload up to
// 106 bytes — a 43-char nusa1 address fits in version 4). Anything
// longer throws instead of silently truncating, and the UI falls
// back to copy-only.
//
// The mask is chosen with a simple penalty approximation (runs,
// 2x2 blocks, dark-module ratio). Any mask is valid QR as long as
// the format information declares it, which it does; the penalty
// score only affects scan robustness, never correctness.

// version -> { total codewords, EC codewords per block,
//              data blocks as [count, data codewords each] groups,
//              alignment pattern centers, remainder bits }
const VERSIONS_M = [
  null,
  { total: 26, ecPerBlock: 10, groups: [[1, 16]], align: [], remainder: 0 },
  { total: 44, ecPerBlock: 16, groups: [[1, 28]], align: [6, 18], remainder: 7 },
  { total: 70, ecPerBlock: 26, groups: [[1, 44]], align: [6, 22], remainder: 7 },
  { total: 100, ecPerBlock: 18, groups: [[2, 32]], align: [6, 26], remainder: 7 },
  { total: 134, ecPerBlock: 24, groups: [[2, 43]], align: [6, 30], remainder: 7 },
  { total: 172, ecPerBlock: 16, groups: [[4, 27]], align: [6, 34], remainder: 7 },
];

export const QR_MAX_PAYLOAD_BYTES = 106;

// ---- GF(256) arithmetic, primitive polynomial 0x11D ----
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

/** Reed-Solomon generator polynomial coefficients for `degree` EC codewords. */
function rsDivisor(degree) {
  const result = new Array(degree - 1).fill(0);
  result.push(1);
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = gfMul(result[j], root) ^ (j + 1 < result.length ? result[j + 1] : 0);
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsRemainder(data, divisor) {
  const result = new Array(divisor.length).fill(0);
  for (const b of data) {
    const factor = b ^ result.shift();
    result.push(0);
    for (let i = 0; i < result.length; i++) {
      result[i] ^= gfMul(divisor[i], factor);
    }
  }
  return result;
}

function dataCapacityBytes(version) {
  const dataCw = VERSIONS_M[version].groups.reduce((n, [count, len]) => n + count * len, 0);
  // 4 mode bits + 8 length bits (versions 1-9, byte mode).
  return Math.floor((dataCw * 8 - 12) / 8);
}

/** Encode payload bytes into interleaved data+EC codewords for a version. */
function encodeCodewords(bytes, version) {
  const spec = VERSIONS_M[version];
  const dataCwTotal = spec.groups.reduce((n, [count, len]) => n + count * len, 0);

  const bits = [];
  const pushBits = (value, length) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  pushBits(0b0100, 4); // byte mode
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);
  const capacityBits = dataCwTotal * 8;
  pushBits(0, Math.min(4, capacityBits - bits.length)); // terminator
  while (bits.length % 8 !== 0) bits.push(0);
  for (let pad = 0xec; bits.length < capacityBits; pad ^= 0xec ^ 0x11) {
    pushBits(pad, 8);
  }

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }

  // Split into blocks, compute EC per block, interleave.
  const divisor = rsDivisor(spec.ecPerBlock);
  const blocks = [];
  let offset = 0;
  for (const [count, len] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const block = data.slice(offset, offset + len);
      offset += len;
      blocks.push({ data: block, ec: rsRemainder(block, divisor) });
    }
  }
  const out = [];
  const maxDataLen = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const block of blocks) if (i < block.data.length) out.push(block.data[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const block of blocks) out.push(block.ec[i]);
  }
  return out;
}

const MASK_FORMULAS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

/** Format information bits for EC level M (indicator 0b00) and a mask. */
function formatBits(mask) {
  const data = (0b00 << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function buildMatrix(version, codewords, mask) {
  const size = 17 + 4 * version;
  const modules = Array.from({ length: size }, () => new Array(size).fill(false));
  const isFunction = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFn = (x, y, dark) => {
    if (x >= 0 && x < size && y >= 0 && y < size) {
      modules[y][x] = dark;
      isFunction[y][x] = true;
    }
  };

  // Timing patterns.
  for (let i = 0; i < size; i++) {
    setFn(i, 6, i % 2 === 0);
    setFn(6, i, i % 2 === 0);
  }
  // Finder patterns with separators.
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFn(cx + dx, cy + dy, dist !== 2 && dist !== 4);
      }
    }
  };
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);
  // Alignment patterns (skip the three finder corners).
  const centers = VERSIONS_M[version].align;
  for (const cy of centers) {
    for (const cx of centers) {
      const corner =
        (cx === centers[0] && cy === centers[0]) ||
        (cx === centers[centers.length - 1] && cy === centers[0]) ||
        (cx === centers[0] && cy === centers[centers.length - 1]);
      if (corner) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }
  // Reserve format information cells (values written after masking).
  const drawFormat = (bits) => {
    const bit = (i) => ((bits >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) setFn(8, i, bit(i));
    setFn(8, 7, bit(6));
    setFn(8, 8, bit(7));
    setFn(7, 8, bit(8));
    for (let i = 9; i < 15; i++) setFn(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, bit(i));
    setFn(8, size - 8, true); // dark module
  };
  drawFormat(0);

  // Place data bits in the standard two-column zigzag, applying the mask.
  let bitIndex = 0;
  const nextBit = () => {
    if (bitIndex >= codewords.length * 8) return false; // remainder bits are 0
    const bit = ((codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1) === 1;
    bitIndex++;
    return bit;
  };
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // skip the vertical timing column
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunction[y][x]) {
          let dark = nextBit();
          if (MASK_FORMULAS[mask](y, x)) dark = !dark;
          modules[y][x] = dark;
        }
      }
    }
  }
  drawFormat(formatBits(mask));
  return modules;
}

/** Simple scan-robustness penalty: long runs, 2x2 blocks, dark ratio. */
function penaltyScore(modules) {
  const size = modules.length;
  let score = 0;
  const runPenalty = (line) => {
    let run = 1;
    let s = 0;
    for (let i = 1; i <= line.length; i++) {
      if (i < line.length && line[i] === line[i - 1]) {
        run++;
      } else {
        if (run >= 5) s += 3 + (run - 5);
        run = 1;
      }
    }
    return s;
  };
  for (let y = 0; y < size; y++) {
    score += runPenalty(modules[y]);
    score += runPenalty(modules.map((row) => row[y]));
  }
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const v = modules[y][x];
      if (v === modules[y][x + 1] && v === modules[y + 1][x] && v === modules[y + 1][x + 1]) {
        score += 3;
      }
    }
  }
  const dark = modules.flat().filter(Boolean).length;
  const ratio = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(ratio - 50) / 5) * 10;
  return score;
}

/**
 * Encode text as a QR module matrix.
 * Returns { version, size, modules } with modules[y][x] === true for dark.
 * Throws on empty input or payloads over QR_MAX_PAYLOAD_BYTES bytes.
 */
export function qrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text ?? ""));
  if (bytes.length === 0) throw new Error("QR payload kosong");
  let version = 0;
  for (let v = 1; v < VERSIONS_M.length; v++) {
    if (bytes.length <= dataCapacityBytes(v)) {
      version = v;
      break;
    }
  }
  if (version === 0) {
    throw new Error(`QR payload ${bytes.length} byte melebihi kapasitas ${QR_MAX_PAYLOAD_BYTES} byte`);
  }
  const codewords = encodeCodewords(bytes, version);
  let best = null;
  for (let mask = 0; mask < 8; mask++) {
    const modules = buildMatrix(version, codewords, mask);
    const score = penaltyScore(modules);
    if (best === null || score < best.score) best = { mask, modules, score };
  }
  return { version, size: best.modules.length, mask: best.mask, modules: best.modules };
}
