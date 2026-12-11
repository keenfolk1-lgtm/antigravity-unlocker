export type PrismMode = 'connected' | 'connecting' | 'idle';

export interface PrismRenderState {
  mode: PrismMode;
  dark: boolean;
  simSeconds: number;
  nowMs: number;
  reducedMotion: boolean;
  pointerActive: boolean;
  ptrX: number;
  ptrY: number;
  rippleActive: boolean;
  rippleX: number;
  rippleY: number;
  rippleStartMs: number;
}

const PRISM_COLS = 45;
const PRISM_ROWS = 13;
const PRISM_CELL_W = 9.0;
const PRISM_CELL_H = 14.0;
const PRISM_VIRT_W = PRISM_COLS * PRISM_CELL_W;
const PRISM_VIRT_H = PRISM_ROWS * PRISM_CELL_H;
const PRISM_RAMP = ' .,:;~-+*rvcxznuwqpbd0OQWD8%$#@';

const DARK_STOPS: ReadonlyArray<[number, number, number]> = [
  [56, 189, 248],
  [96, 165, 250],
  [16, 185, 129],
  [251, 191, 36],
  [248, 113, 113],
  [56, 189, 248],
];

const LIGHT_STOPS: ReadonlyArray<[number, number, number]> = [
  [29, 78, 216],
  [2, 132, 199],
  [4, 120, 87],
  [180, 83, 9],
  [220, 38, 38],
  [29, 78, 216],
];

function buildAntigravityPolygon(): Array<[number, number]> {
  let curX = 21.751;
  let curY = 22.607;
  const segs = [
    { rel: true, x1: 1.34, y1: 1.005, x2: 3.35, y2: 0.335, x: 1.508, y: -1.508 },
    { rel: false, x1: 17.73, y1: 15.74, x2: 18.904, y2: 1.0, x: 12.037, y: 1.0 },
    { rel: false, x1: 5.17, y1: 1.0, x2: 6.342, y2: 15.74, x: 0.815, y: 21.1 },
    { rel: true, x1: -2.01, y1: 2.009, x2: 0.167, y2: 2.511, x: 1.507, y: 1.506 },
    { rel: true, x1: 5.192, y1: -3.517, x2: 4.857, y2: -9.714, x: 9.715, y: -9.714 },
    { rel: true, x1: 4.857, y1: 0.0, x2: 4.522, y2: 6.197, x: 9.714, y: 9.715 },
  ];
  const steps = 28;
  const poly: Array<[number, number]> = [[curX, curY]];
  for (const sg of segs) {
    const cx1 = sg.rel ? curX + sg.x1 : sg.x1;
    const cy1 = sg.rel ? curY + sg.y1 : sg.y1;
    const cx2 = sg.rel ? curX + sg.x2 : sg.x2;
    const cy2 = sg.rel ? curY + sg.y2 : sg.y2;
    const ex = sg.rel ? curX + sg.x : sg.x;
    const ey = sg.rel ? curY + sg.y : sg.y;
    for (let i = 1; i <= steps; i++) {
      const u = i / steps;
      const mt = 1.0 - u;
      const mt2 = mt * mt;
      const t2 = u * u;
      poly.push([
        mt2 * mt * curX + 3.0 * mt2 * u * cx1 + 3.0 * mt * t2 * cx2 + t2 * u * ex,
        mt2 * mt * curY + 3.0 * mt2 * u * cy1 + 3.0 * mt * t2 * cy2 + t2 * u * ey,
      ]);
    }
    curX = ex;
    curY = ey;
  }
  return poly;
}

function pointInPolygon(px: number, py: number, poly: Array<[number, number]>): boolean {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi + 1e-12) + xi) {
      inside = !inside;
    }
  }
  return inside;
}

let cachedMask: Float64Array | null = null;

function getPrismMask(): Float64Array {
  if (cachedMask) return cachedMask;
  const mask = new Float64Array(PRISM_COLS * PRISM_ROWS);
  const poly = buildAntigravityPolygon();
  const fitSize = Math.min(PRISM_VIRT_W * 0.66, PRISM_VIRT_H * 0.72);
  const scale = fitSize / 24.0;
  const offX = (PRISM_VIRT_W - 24.0 * scale) * 0.5;
  const offY = (PRISM_VIRT_H - 24.0 * scale) * 0.22;
  for (let r = 0; r < PRISM_ROWS; r++) {
    for (let c = 0; c < PRISM_COLS; c++) {
      let sum = 0.0;
      for (let sy = 0; sy < 2; sy++) {
        const py = r * PRISM_CELL_H + (sy + 0.5) * (PRISM_CELL_H * 0.5);
        const svgY = (py - offY) / scale;
        for (let sx = 0; sx < 2; sx++) {
          const px = c * PRISM_CELL_W + (sx + 0.5) * (PRISM_CELL_W * 0.5);
          const svgX = (px - offX) / scale;
          if (pointInPolygon(svgX, svgY, poly)) sum += 1.0;
        }
      }
      mask[r * PRISM_COLS + c] = sum * 0.25;
    }
  }
  cachedMask = mask;
  return mask;
}

function prismHash2(ix: number, iy: number): number {
  let n = (Math.imul(ix, 374761393) + Math.imul(iy, 668265263)) | 0;
  n = Math.imul(n ^ (n >>> 13), 1274126177) | 0;
  const u = (n ^ (n >>> 16)) >>> 0;
  return u / 4294967295.0;
}

function prismNoise2(x: number, y: number): number {
  const ix = Math.floor(x) | 0;
  const iy = Math.floor(y) | 0;
  const fx = x - ix;
  const fy = y - iy;
  const ux = fx * fx * (3.0 - 2.0 * fx);
  const uy = fy * fy * (3.0 - 2.0 * fy);
  const a = prismHash2(ix, iy);
  const b = prismHash2((ix + 1) | 0, iy);
  const c = prismHash2(ix, (iy + 1) | 0);
  const d = prismHash2((ix + 1) | 0, (iy + 1) | 0);
  return a + (b - a) * ux + (c - a) * uy + (a - b - c + d) * ux * uy;
}

function sampleRamp(stops: ReadonlyArray<[number, number, number]>, phase: number): string {
  const wrapped = phase - Math.floor(phase);
  const count = stops.length;
  const u = wrapped * (count - 1);
  const idx = Math.max(0, Math.min(count - 2, Math.floor(u)));
  const f = u - idx;
  const s0 = stops[idx];
  const s1 = stops[idx + 1];
  const r = Math.round(s0[0] + (s1[0] - s0[0]) * f);
  const g = Math.round(s0[1] + (s1[1] - s0[1]) * f);
  const b = Math.round(s0[2] + (s1[2] - s0[2]) * f);
  return `rgb(${r},${g},${b})`;
}

/**
 * Renders one frame of the exact ASCII-Prism from src/internal/ui/prism.go.
 * Returns { rippleFinished, tiltReadout } so callers can update transient refs cleanly.
 */
export function renderPrismCanvas(
  canvas: HTMLCanvasElement,
  state: PrismRenderState,
): { rippleFinished: boolean; readout: string } {
  const ctx = canvas.getContext('2d');
  if (!ctx) return { rippleFinished: false, readout: 't=0.85s' };

  const rect = canvas.getBoundingClientRect();
  const cssW = rect.width || 405;
  const cssH = rect.height || 182;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const targetW = Math.round(cssW * dpr);
  const targetH = Math.round(cssH * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cssW, cssH);

  const prismMask = getPrismMask();
  const stops = state.dark ? DARK_STOPS : LIGHT_STOPS;
  const specColor = state.dark ? '#F4F8FA' : '#111111';

  const drawScale = Math.min(cssH / PRISM_VIRT_H, cssW / PRISM_VIRT_W);
  const cellW = PRISM_CELL_W * drawScale;
  const cellH = PRISM_CELL_H * drawScale;
  const originX = (cssW - PRISM_VIRT_W * drawScale) * 0.5;
  const originY = (cssH - PRISM_VIRT_H * drawScale) * 0.5;

  const isConnected = state.mode === 'connected';
  const isConnecting = state.mode === 'connecting';
  const simT = !isConnected && !isConnecting ? 1.15 : state.simSeconds;
  const tiltX = state.pointerActive ? (state.ptrX - 0.5) * 1.4 : 0.0;
  const tiltY = state.pointerActive ? (state.ptrY - 0.5) * 1.4 : 0.0;

  let rippleAge = -1;
  let rippleFinished = false;
  if (state.rippleActive) {
    rippleAge = (state.nowMs - state.rippleStartMs) / 1000;
    if (rippleAge >= 0.95 || state.reducedMotion) {
      rippleFinished = true;
      rippleAge = -1;
    }
  }
  const rippleRadius = rippleAge >= 0 ? rippleAge * 1.45 : 0;
  const rippleFade = rippleAge >= 0 ? Math.max(0, 1 - rippleAge / 0.95) : 0;

  const fontPx = Math.max(10, Math.round(12.2 * drawScale));
  ctx.font = `700 ${fontPx}px "JetBrains Mono", "Cascadia Mono", Consolas, monospace`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';

  const rampLen = PRISM_RAMP.length;

  for (let r = 0; r < PRISM_ROWS; r++) {
    const ny = r / (PRISM_ROWS - 1);
    const cy = originY + (r + 0.5) * cellH;
    for (let c = 0; c < PRISM_COLS; c++) {
      const cov = prismMask[r * PRISM_COLS + c];
      if (cov <= 0.08) continue;

      const nx = c / (PRISM_COLS - 1);
      const cx = originX + (c + 0.5) * cellW;
      const flowN = prismNoise2(c * 0.24 - simT * 0.65, r * 0.34 + simT * 0.9);

      let rippleBand = 0;
      if (rippleAge >= 0) {
        const dist = Math.hypot((nx - state.rippleX) * 1.65, ny - state.rippleY);
        rippleBand = Math.exp(-Math.pow((dist - rippleRadius) * 7.5, 2)) * rippleFade;
      }

      const wave = Math.sin(
        (nx * 4.4 + ny * 2.8 + tiltX + tiltY) * 1.6 - simT * 2.1 + flowN * 1.4 + rippleBand * 1.6,
      );
      const crest = Math.min(1.0, (wave > 0 ? wave * wave * wave : 0.0) + rippleBand * 0.55);

      let ch = ' ';
      let col = specColor;

      if (!isConnected && !isConnecting) {
        const idleLum = Math.max(0.26, Math.min(0.86, cov * (0.42 + flowN * 0.22 + crest * 0.24)));
        const idx = Math.floor(idleLum * (rampLen - 1));
        ch = PRISM_RAMP[idx];
        if (rippleBand > 0.25) {
          col = sampleRamp(stops, nx + rippleBand * 0.6);
        } else if (state.dark) {
          const sh = Math.round(74.0 + idleLum * 54.0);
          col = `rgb(${sh},${sh},${sh + 4})`;
        } else {
          const sh = Math.round(145.0 - idleLum * 56.0);
          col = `rgb(${sh},${sh},${sh - 4})`;
        }
      } else if (isConnecting) {
        const scanY = 1.0 - ((simT * 1.35) % 1.25);
        const scanBand = Math.max(0.0, 1.0 - Math.abs(ny - scanY) * 5.2);
        const lum = Math.min(1.0, cov * (0.35 + scanBand * 0.65 + flowN * 0.15 + rippleBand * 0.35));
        const idx = Math.min(rampLen - 1, Math.floor(lum * (rampLen - 1)));
        ch = PRISM_RAMP[idx];
        col =
          scanBand > 0.55 || rippleBand > 0.55
            ? specColor
            : sampleRamp(stops, nx + ny + simT * 0.6 + rippleBand * 0.5);
      } else {
        const oLum = Math.min(1.0, cov * (0.5 + flowN * 0.28 + crest * 0.34));
        const rIdx = Math.min(rampLen - 1, Math.max(2, Math.floor(oLum * (rampLen - 1))));
        ch = PRISM_RAMP[rIdx];
        if ((crest > 0.72 && cov > 0.75) || rippleBand > 0.62) {
          col = specColor;
        } else {
          const phase =
            nx * 0.85 + ny * 0.45 + tiltX * 0.25 - simT * 0.28 + flowN * 0.22 + rippleBand * 0.65;
          col = sampleRamp(stops, phase);
        }
      }

      if (ch === ' ') continue;
      ctx.fillStyle = col;
      ctx.fillText(ch, cx, cy);
    }
  }

  const sx = tiltX >= 0 ? `+${tiltX.toFixed(2)}` : tiltX.toFixed(2);
  const sy = tiltY >= 0 ? `+${tiltY.toFixed(2)}` : tiltY.toFixed(2);
  return {
    rippleFinished,
    readout: `t=${simT.toFixed(2)}s · Δ(${sx}, ${sy})`,
  };
}
