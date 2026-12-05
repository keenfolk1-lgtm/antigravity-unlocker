// @ts-nocheck
/* PixelTunnel v4 — Faithful v3.1 PRISM, ASCII Logo, Winter Snow & Diag Scanner Engines */

const AG_SVG_PATH =
  "M21.751 22.607c1.34 1.005 3.35.335 1.508-1.508C17.73 15.74 18.904 1 12.037 1 5.17 1 6.342 15.74.815 21.1c-2.01 2.009.167 2.511 1.507 1.506 5.192-3.517 4.857-9.714 9.715-9.714 4.857 0 4.522 6.197 9.714 9.715z";
const BODY_RAMP = " .,:;~-+*rvcxznuwqpbd0OQWD8%$#@";
const SPARK_GLYPHS = ["·", ":", ";", "+", "*", "°", "^", "~"];
const BRAILLE = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const MIN_FRAME_MS = 42;

function isPageIdle() {
  return (
    typeof document !== "undefined" &&
    (document.hidden || (typeof document.hasFocus === "function" && !document.hasFocus()))
  );
}

const PRISM_STOPS_DARK = [
  [49, 134, 255],
  [116, 155, 255],
  [0, 185, 92],
  [251, 188, 4],
  [252, 65, 61],
  [116, 155, 255],
];
const PRISM_STOPS_LIGHT = [
  [29, 78, 216],
  [2, 132, 199],
  [4, 120, 87],
  [217, 119, 6],
  [220, 38, 38],
  [29, 78, 216],
];
const FROST_STOPS_DARK = [
  [224, 242, 254],
  [125, 211, 252],
  [56, 189, 248],
  [165, 180, 252],
  [240, 249, 255],
  [125, 211, 252],
];
const FROST_STOPS_LIGHT = [
  [3, 105, 161],
  [2, 132, 199],
  [14, 116, 144],
  [67, 56, 202],
  [30, 64, 175],
  [3, 105, 161],
];
const MONO_STOPS_DARK = [
  [82, 82, 91],
  [161, 161, 170],
  [228, 228, 231],
  [250, 250, 250],
  [212, 212, 216],
  [161, 161, 170],
];

const ATLAS_CHARS = Array.from(
  new Set(
    (
      BODY_RAMP +
      SPARK_GLYPHS.join("") +
      "█▓▒░▸─!~o•✻❄ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.- "
    ).split("")
  )
);
const CHAR_IDX = new Map();
ATLAS_CHARS.forEach((ch, idx) => {
  CHAR_IDX.set(ch, idx);
});

const themeListeners = [];
function onTheme(cb) {
  if (typeof cb === "function") themeListeners.push(cb);
  return () => {
    const idx = themeListeners.indexOf(cb);
    if (idx !== -1) themeListeners.splice(idx, 1);
  };
}
function notifyThemeChange() {
  for (let i = 0; i < themeListeners.length; i++) {
    try {
      themeListeners[i]();
    } catch {}
  }
}

function isDark() {
  return document.documentElement.getAttribute("data-theme") !== "light";
}

function hash2(ix, iy) {
  let n = (Math.imul(ix, 374761393) + Math.imul(iy, 668265263)) | 0;
  n = Math.imul(n ^ (n >>> 13), 1274126177) | 0;
  return ((n ^ (n >>> 16)) >>> 0) / 4294967295;
}

function noise2(x, y) {
  const ix = Math.floor(x);
  const iy = Math.floor(y);
  const fx = x - ix;
  const fy = y - iy;
  const ux = fx * fx * (3 - 2 * fx);
  const uy = fy * fy * (3 - 2 * fy);
  const a = hash2(ix, iy);
  const b = hash2(ix + 1, iy);
  const c = hash2(ix, iy + 1);
  const d = hash2(ix + 1, iy + 1);
  return a + (b - a) * ux + (c - a) * uy + (a - b - c + d) * ux * uy;
}

function buildGradient(stops, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const u = (i / Math.max(1, n)) * (stops.length - 1);
    const idx = Math.floor(u);
    const f = u - idx;
    const a = stops[idx];
    const b = stops[Math.min(stops.length - 1, idx + 1)];
    const r = Math.round(a[0] + (b[0] - a[0]) * f);
    const g = Math.round(a[1] + (b[1] - a[1]) * f);
    const bl = Math.round(a[2] + (b[2] - a[2]) * f);
    out.push(`rgb(${r},${g},${bl})`);
  }
  return out;
}

function rasterizeArchMask(cols, rows, cellW, cellH, fitMul, yFrac) {
  const ss = 2;
  const mW = Math.max(1, Math.ceil(cols * cellW * ss));
  const mH = Math.max(1, Math.ceil(rows * cellH * ss));
  const mc = document.createElement("canvas");
  mc.width = mW;
  mc.height = mH;
  const mctx = mc.getContext("2d");
  const path = new Path2D(AG_SVG_PATH);
  const fit = Math.min(mW * fitMul.x, mH * fitMul.y);
  const sc = fit / 24;
  const offX = (mW - 24 * sc) * 0.5;
  const offY = (mH - 24 * sc) * yFrac;

  mctx.clearRect(0, 0, mW, mH);
  mctx.save();
  mctx.translate(offX, offY);
  mctx.scale(sc, sc);
  mctx.fillStyle = "#fff";
  mctx.fill(path);
  mctx.restore();

  const data = mctx.getImageData(0, 0, mW, mH).data;
  const total = cols * rows;
  const inside = new Float32Array(total);
  const edge = new Float32Array(total);
  const snowTop = new Uint8Array(total);

  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const x0 = Math.floor(c * cellW * ss);
      const y0 = Math.floor(r * cellH * ss);
      const x1 = Math.min(mW - 1, Math.floor((c + 1) * cellW * ss));
      const y1 = Math.min(mH - 1, Math.floor((r + 1) * cellH * ss));
      let sum = 0;
      let cnt = 0;
      for (let py = y0; py <= y1; py += 2) {
        for (let px = x0; px <= x1; px += 2) {
          sum += data[(py * mW + px) * 4 + 3] / 255;
          cnt++;
        }
      }
      inside[r * cols + c] = cnt > 0 ? sum / cnt : 0;
    }
  }

  for (let r2 = 0; r2 < rows; r2++) {
    for (let c2 = 0; c2 < cols; c2++) {
      const cov = inside[r2 * cols + c2];
      if (cov > 0.08 && (r2 === 0 || inside[(r2 - 1) * cols + c2] <= 0.08)) {
        snowTop[r2 * cols + c2] = 1;
      }
      if (cov > 0.12) continue;
      let best = 0;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -3; dc <= 3; dc++) {
          const nr = r2 + dr;
          const nc = c2 + dc;
          if (nr >= 0 && nr < rows && nc >= 0 && nc < cols) {
            const ncov = inside[nr * cols + nc];
            if (ncov > 0.2) {
              const d = Math.hypot(dc * 0.72, dr * 1.15);
              const fall = Math.max(0, 1 - d / 3.2) * ncov;
              if (fall > best) best = fall;
            }
          }
        }
      }
      edge[r2 * cols + c2] = best;
    }
  }

  return { inside, edge, snowTop };
}

function PrismEngine(canvas, opts) {
  opts = opts || {};
  const ctx = canvas.getContext("2d", { alpha: false });
  const atlas = document.createElement("canvas");
  const actx = atlas.getContext("2d");

  const Cols = 68;
  const Rows = 21;
  const CellW = 6;
  const CellH = 9;
  const gridW = Cols * CellW; // 408
  const gridH = Rows * CellH; // 189
  const mask = rasterizeArchMask(Cols, Rows, CellW, CellH, { x: 0.72, y: 0.80 }, 0.22);

  let state = opts.state || "offline";
  let winter =
    opts.winter !== undefined
      ? !!opts.winter
      : document.documentElement.getAttribute("data-winter") !== "off";
  let palette = opts.palette || "prism";
  const pointer = { active: false, nx: 0.5, ny: 0.5, curX: 0.5, curY: 0.5 };
  let t = 0;
  let energy = 0.25;
  let onlineMix = state === "online" ? 1 : 0;
  let connectMix = state === "connecting" ? 1 : 0;
  let S = 1;
  let chW = 420;
  let chH = 196;
  let lastTs = performance.now();
  let rafId = 0;
  let destroyed = false;

  function rebuildAtlas() {
    S = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    const dark = isDark();
    const stops =
      palette === "frost"
        ? dark
          ? FROST_STOPS_DARK
          : FROST_STOPS_LIGHT
        : dark
        ? PRISM_STOPS_DARK
        : PRISM_STOPS_LIGHT;
    const tiers = buildGradient(stops, 16);
    tiers.push(dark ? "#4B5563" : "#94A3B8"); // 16: aura slate
    tiers.push(dark ? "#F4F8FA" : "#111113"); // 17: specular glint
    tiers.push(dark ? "#F8FAFC" : "#FFFFFF"); // 18: crisp snow cap

    const pxW = CellW * S;
    const pxH = CellH * S;
    atlas.width = ATLAS_CHARS.length * pxW;
    atlas.height = tiers.length * pxH;
    actx.setTransform(1, 0, 0, 1, 0, 0);
    actx.clearRect(0, 0, atlas.width, atlas.height);
    actx.font = `700 ${Math.round(7.4 * S)}px "Cascadia Mono","JetBrains Mono",Consolas,monospace`;
    actx.textAlign = "center";
    actx.textBaseline = "middle";
    for (let r = 0; r < tiers.length; r++) {
      actx.fillStyle = tiers[r];
      const cy = r * pxH + pxH * 0.54;
      for (let c = 0; c < ATLAS_CHARS.length; c++) {
        actx.fillText(ATLAS_CHARS[c], c * pxW + pxW * 0.5, cy);
      }
    }
  }

  function syncSize() {
    const parent = canvas.parentElement || canvas;
    const rect = parent.getBoundingClientRect();
    chW = Math.max(240, Math.round(rect.width) || 420);
    chH = Math.max(196, Math.round(rect.height) || 196);
    const ns = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    if (ns !== S) rebuildAtlas();
    canvas.width = chW * S;
    canvas.height = chH * S;
  }

  function drawGlyph(c, r, ch, tier, offX, offY) {
    const ci = CHAR_IDX.get(ch);
    if (ci === undefined) return;
    const pxW = CellW * S;
    const pxH = CellH * S;
    ctx.drawImage(atlas, ci * pxW, tier * pxH, pxW, pxH, offX + c * pxW, offY + r * pxH, pxW, pxH);
  }

  function render(now) {
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
    lastTs = now;
    t += dt * 1.0;

    const tgtEnergy = state === "online" ? 1.0 : state === "connecting" ? 0.65 : 0.25;
    const k = 1 - Math.exp(-dt * 4);
    energy += (tgtEnergy - energy) * k;
    onlineMix += ((state === "online" ? 1 : 0) - onlineMix) * k;
    connectMix += ((state === "connecting" ? 1 : 0) - connectMix) * k;

    const pk = 1 - Math.exp(-dt * 8);
    const tx = pointer.active ? pointer.nx : 0.5;
    const ty = pointer.active ? pointer.ny : 0.5;
    pointer.curX += (tx - pointer.curX) * pk;
    pointer.curY += (ty - pointer.curY) * pk;
    const tiltX = (pointer.curX - 0.5) * 1.4;
    const tiltY = (pointer.curY - 0.5) * 1.4;

    const dark = isDark();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = dark ? "#08090D" : "#FAFBFD";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const offX = Math.floor((canvas.width - gridW * S) * 0.5);
    const offY = Math.floor((canvas.height - gridH * S) * 0.5);
    const rampLen = BODY_RAMP.length;
    const specCutoff = 0.72;

    for (let r = 0; r < Rows; r++) {
      const ny = r / (Rows - 1);
      for (let c = 0; c < Cols; c++) {
        const nx = c / (Cols - 1);
        const idx = r * Cols + c;
        const cov = mask.inside[idx];
        const aura = mask.edge[idx];

        if (cov > 0.08) {
          if (winter && mask.snowTop[idx]) {
            const capCh = (c + Math.floor(t * 0.5)) % 3 === 0 ? "#" : "@";
            drawGlyph(c, r, capCh, 18, offX, offY);
            continue;
          }

          const flowN = noise2(c * 0.16 - t * 0.65, r * 0.22 + t * 0.9);
          const wave = Math.sin((nx * 4.4 + ny * 2.8 + tiltX + tiltY) * 1.6 - t * 2.1 + flowN * 1.4);
          const crest = Math.pow(Math.max(0, wave), 3.0);

          if (connectMix > 0.35) {
            const scanY = 1.0 - ((t * 0.95) % 1.25);
            const scanBand = Math.max(0, 1 - Math.abs(ny - scanY) * 5.2);
            const lumC = Math.min(1, cov * (0.35 + scanBand * 0.65 + flowN * 0.15));
            const chC = BODY_RAMP[Math.min(rampLen - 1, Math.floor(lumC * (rampLen - 1)))];
            if (chC !== " ") {
              const tierC =
                scanBand > 0.55 ? 17 : Math.floor(((((nx + ny + t * 0.6) % 1) + 1) % 1) * 16);
              drawGlyph(c, r, chC, tierC, offX, offY);
            }
            continue;
          }

          const idleLum = Math.max(0.28, Math.min(0.76, cov * (0.42 + flowN * 0.24 + crest * 0.22)));
          const onlineLum = Math.min(1.0, cov * (0.50 + flowN * 0.28 + crest * 0.34));
          const lum = idleLum + (onlineLum - idleLum) * onlineMix;
          const rIdx = Math.min(rampLen - 1, Math.max(2, Math.floor(lum * (rampLen - 1))));
          const ch = BODY_RAMP[rIdx];
          if (ch !== " ") {
            let phase =
              nx * (0.8 + 0.05 * onlineMix) +
              ny * (0.4 + 0.05 * onlineMix) +
              tiltX * 0.22 -
              t * (0.16 + 0.12 * onlineMix) +
              flowN * 0.21;
            phase = ((phase % 1) + 1) % 1;
            const tier =
              onlineMix > 0.5 && crest > specCutoff && cov > 0.75
                ? 17
                : Math.floor(phase * 16);
            drawGlyph(c, r, ch, tier, offX, offY);
          }
        } else {
          if (winter) {
            const colSeed = hash2(c, 91);
            if (colSeed > 0.32) {
              const colSpd = 1.6 + hash2(c, 137) * 1.8;
              const flakeRow = Math.floor((t * colSpd + colSeed * Rows * 2) % Rows);
              if (flakeRow === r && hash2(c + r * 7, 19) > 0.35) {
                drawGlyph(c, r, colSeed > 0.75 ? "*" : "·", colSeed > 0.8 ? 18 : 16, offX, offY);
                continue;
              }
            }
          }

          const driftR = r + Math.floor(t * 2.2);
          const spark = hash2(c, driftR);
          if (aura > 0.15 && (onlineMix > 0.15 || connectMix > 0.15)) {
            if (spark > 0.84) {
              const sCh = SPARK_GLYPHS[((c + driftR) % 5 + 5) % 5];
              const ph = (((nx + ny - t * 0.25) % 1) + 1) % 1;
              drawGlyph(c, r, sCh, Math.floor(ph * 16), offX, offY);
            } else if (aura > 0.45 && spark > 0.52) {
              drawGlyph(c, r, "·", 16, offX, offY);
            }
          } else if (onlineMix > 0.5 && spark > 0.978) {
            drawGlyph(c, r, c % 2 === 0 ? "·" : "+", 16, offX, offY);
          }
        }
      }
    }
  }

  const parentEl = canvas.parentElement || canvas;
  const onPointerMove = (e) => {
    const rect = parentEl.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      pointer.active = true;
      pointer.nx = (e.clientX - rect.left) / rect.width;
      pointer.ny = (e.clientY - rect.top) / rect.height;
    }
  };
  const onPointerLeave = () => {
    pointer.active = false;
  };
  parentEl.addEventListener("pointermove", onPointerMove);
  parentEl.addEventListener("pointerleave", onPointerLeave);

  const ro = new ResizeObserver(() => {
    syncSize();
  });
  ro.observe(parentEl);

  const unsubTheme = onTheme(() => {
    rebuildAtlas();
  });

  rebuildAtlas();
  syncSize();

  let lastDraw = 0;
  function loop(now) {
    if (destroyed) return;
    if (isPageIdle()) {
      lastTs = now;
    } else if (now - lastDraw >= MIN_FRAME_MS) {
      lastDraw = now;
      render(now);
    }
    rafId = requestAnimationFrame(loop);
  }
  render(performance.now());
  rafId = requestAnimationFrame(loop);

  return {
    setState: (s) => {
      state = s;
    },
    setWinter: (b) => {
      winter = !!b;
    },
    setPalette: (p) => {
      palette = p;
      rebuildAtlas();
    },
    destroy: () => {
      destroyed = true;
      cancelAnimationFrame(rafId);
      ro.disconnect();
      unsubTheme();
      parentEl.removeEventListener("pointermove", onPointerMove);
      parentEl.removeEventListener("pointerleave", onPointerLeave);
    },
  };
}

function AsciiLogo(canvas, opts) {
  opts = opts || {};
  const size = opts.size || 42;
  const variant = opts.variant || "prism";
  const ctx = canvas.getContext("2d", { alpha: false });
  const atlas = document.createElement("canvas");
  const actx = atlas.getContext("2d");

  const cellW = size >= 96 ? 5 : size >= 56 ? 4 : 3;
  const cellH = size >= 96 ? 7 : size >= 56 ? 5.5 : 4;
  const cols = Math.max(8, Math.floor(size / cellW));
  const rows = Math.max(6, Math.floor(size / cellH));
  const offGridX = (size - cols * cellW) * 0.5;
  const offGridY = (size - rows * cellH) * 0.5;
  const mask = rasterizeArchMask(cols, rows, cellW, cellH, { x: 0.80, y: 0.80 }, 0.54);

  let state = opts.state || "offline";
  let winter =
    opts.winter !== undefined
      ? !!opts.winter
      : document.documentElement.getAttribute("data-winter") !== "off";
  let S = 1;
  let t = 0;
  let lastTs = performance.now();
  let rafId = 0;
  let destroyed = false;

  function rebuildAtlas() {
    S = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    canvas.width = Math.round(size * S);
    canvas.height = Math.round(size * S);

    const stops =
      variant === "frost"
        ? FROST_STOPS_DARK
        : variant === "mono"
        ? MONO_STOPS_DARK
        : PRISM_STOPS_DARK;
    const tiers = buildGradient(stops, 16);
    tiers.push("#3B82F6");
    tiers.push("#34D399");
    tiers.push("#F8FAFC");
    tiers.push("#52525B");

    const pxW = Math.max(1, Math.ceil(cellW * S));
    const pxH = Math.max(1, Math.ceil(cellH * S));
    atlas.width = ATLAS_CHARS.length * pxW;
    atlas.height = tiers.length * pxH;
    actx.setTransform(1, 0, 0, 1, 0, 0);
    actx.clearRect(0, 0, atlas.width, atlas.height);
    actx.font = `700 ${Math.max(4, cellH * 0.92 * S).toFixed(1)}px "Cascadia Mono","JetBrains Mono",Consolas,monospace`;
    actx.textAlign = "center";
    actx.textBaseline = "middle";
    for (let r = 0; r < tiers.length; r++) {
      actx.fillStyle = tiers[r];
      const cy = r * pxH + pxH * 0.54;
      for (let c = 0; c < ATLAS_CHARS.length; c++) {
        actx.fillText(ATLAS_CHARS[c], c * pxW + pxW * 0.5, cy);
      }
    }
  }

  function drawChar(c, r, ch, tier) {
    const ci = CHAR_IDX.get(ch);
    if (ci === undefined) return;
    const pxW = Math.max(1, Math.ceil(cellW * S));
    const pxH = Math.max(1, Math.ceil(cellH * S));
    ctx.drawImage(
      atlas,
      ci * pxW,
      tier * pxH,
      pxW,
      pxH,
      Math.round((offGridX + c * cellW) * S),
      Math.round((offGridY + r * cellH) * S),
      pxW,
      pxH
    );
  }

  function render(now) {
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
    lastTs = now;
    t += dt * (state === "connecting" ? 1.7 : state === "online" ? 1.15 : 0.75);

    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = "#08090D";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const midC = Math.floor(cols / 2);
    const coreR = Math.min(rows - 2, Math.floor(rows * 0.72));
    const rampLen = BODY_RAMP.length;

    for (let r = 0; r < rows; r++) {
      const ny = r / Math.max(1, rows - 1);
      for (let c = 0; c < cols; c++) {
        const nx = c / Math.max(1, cols - 1);
        const idx = r * cols + c;
        const cov = mask.inside[idx];

        if (variant === "mono" && c >= midC - 1 && c <= midC && r >= coreR - 1 && r <= coreR) {
          if (state === "connecting" && Math.sin(t * 7) < 0) {
            drawChar(c, r, "▓", 16);
          } else {
            drawChar(c, r, "█", state === "online" ? 17 : 16);
          }
          continue;
        }

        if (cov > 0.08) {
          if (winter && variant === "frost" && mask.snowTop[idx]) {
            drawChar(c, r, c % 2 === 0 ? "#" : "@", 18);
            continue;
          }
          const flowN = noise2(c * 0.35 - t * 0.7, r * 0.4 + t * 0.8);
          const wave = Math.sin((nx * 3.6 + ny * 2.2) * 1.4 - t * 2.0 + flowN * 1.2);
          const lum = Math.max(
            0.32,
            Math.min(1, cov * (0.48 + flowN * 0.25 + Math.max(0, wave) * 0.28))
          );
          const ch = BODY_RAMP[Math.min(rampLen - 1, Math.max(3, Math.floor(lum * (rampLen - 1))))];
          if (state === "connecting") {
            const scanY = 1.0 - ((t * 0.9) % 1.25);
            const band = Math.max(0, 1 - Math.abs(ny - scanY) * 4.5);
            const tierC =
              band > 0.55 ? 18 : Math.floor(((((nx + ny + t * 0.5) % 1) + 1) % 1) * 16);
            drawChar(c, r, band > 0.55 ? "@" : ch, tierC);
          } else {
            const ph = (((nx * 0.85 + ny * 0.4 - t * 0.25 + flowN * 0.2) % 1) + 1) % 1;
            drawChar(c, r, ch, Math.floor(ph * 16));
          }
        } else if (mask.edge[idx] > 0.28 && state !== "offline") {
          const sp = hash2(c, r + Math.floor(t * 2));
          if (sp > 0.85) {
            drawChar(c, r, "·", variant === "frost" ? 6 : variant === "mono" ? 19 : 2);
          }
        }
      }
    }
  }

  const unsubTheme = onTheme(() => {
    rebuildAtlas();
  });
  rebuildAtlas();

  let lastLogoDraw = 0;
  function loop(now) {
    if (destroyed) return;
    if (isPageIdle()) {
      lastTs = now;
    } else if (now - lastLogoDraw >= MIN_FRAME_MS) {
      lastLogoDraw = now;
      render(now);
    }
    rafId = requestAnimationFrame(loop);
  }
  render(performance.now());
  rafId = requestAnimationFrame(loop);

  return {
    setState: (s) => {
      state = s;
    },
    setWinter: (b) => {
      winter = !!b;
    },
    destroy: () => {
      destroyed = true;
      cancelAnimationFrame(rafId);
      unsubTheme();
    },
  };
}

function Snowfall(canvas, opts) {
  opts = opts || {};
  const density = opts.density || 0.6;
  const ctx = canvas.getContext("2d");
  const GLYPHS = ["·", "•", "*", "✻", "❄"];
  const flakes = [];
  let w = window.innerWidth;
  let h = window.innerHeight;
  let S = 1;
  let t = 0;
  let windX = 0;
  let targetWindX = 0;
  let active =
    opts.active !== undefined
      ? !!opts.active
      : document.documentElement.getAttribute("data-winter") !== "off";
  let lastTs = performance.now();
  let rafId = 0;
  let destroyed = false;

  function syncFlakeCount() {
    const area = w * h;
    const target = Math.max(40, Math.min(140, Math.round((area / 14000) * density)));
    while (flakes.length < target) {
      const z = 0.3 + Math.random() * 0.7;
      flakes.push({
        x: Math.random() * w,
        y: Math.random() * h,
        z,
        seed: Math.random() * 100,
        speed: 14 + Math.random() * 32,
        glyph: GLYPHS[Math.min(GLYPHS.length - 1, Math.floor(z * GLYPHS.length))],
        alpha: 0.35 + (z - 0.3) * 0.75,
      });
    }
    if (flakes.length > target) flakes.length = target;
  }

  function resize() {
    S = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    w = Math.max(320, window.innerWidth);
    h = Math.max(320, window.innerHeight);
    canvas.width = w * S;
    canvas.height = h * S;
    syncFlakeCount();
  }

  const onPointerMove = (e) => {
    targetWindX = (e.clientX / Math.max(1, window.innerWidth) - 0.5) * 18;
  };
  window.addEventListener("pointermove", onPointerMove);
  window.addEventListener("resize", resize);

  function render(now) {
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
    lastTs = now;
    if (!active) return;

    t += dt;
    windX += (targetWindX - windX) * (1 - Math.exp(-dt * 2.5));

    ctx.setTransform(S, 0, 0, S, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const dark = isDark();
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (let i = 0; i < flakes.length; i++) {
      const f = flakes[i];
      f.y += f.speed * f.z * dt;
      f.x += (Math.sin(t * 0.8 + f.seed) * 12 * f.z + windX * f.z) * dt;
      if (f.y > h + 16) {
        f.y = -12;
        f.x = Math.random() * w;
      }
      if (f.x > w + 16) f.x = -12;
      if (f.x < -16) f.x = w + 12;

      const fontPx = Math.round(10 + f.z * 5);
      ctx.font = `600 ${fontPx}px "Cascadia Mono","JetBrains Mono",Consolas,monospace`;
      const a = dark ? f.alpha : f.alpha * 0.72;
      ctx.fillStyle = dark ? `rgba(255,255,255,${a.toFixed(2)})` : `rgba(100,116,139,${a.toFixed(2)})`;
      ctx.fillText(f.glyph, f.x, f.y);
    }
  }

  canvas.style.transition = "opacity 300ms ease";
  canvas.style.opacity = active ? "1" : "0";
  resize();

  function loop(now) {
    if (destroyed) return;
    if (!document.hidden && active) render(now);
    else lastTs = now;
    rafId = requestAnimationFrame(loop);
  }
  if (active) render(performance.now());
  rafId = requestAnimationFrame(loop);

  return {
    start: () => {
      active = true;
      canvas.style.opacity = "1";
      lastTs = performance.now();
    },
    stop: () => {
      active = false;
      canvas.style.opacity = "0";
    },
    setWinter: (b) => {
      if (b) {
        active = true;
        canvas.style.opacity = "1";
        lastTs = performance.now();
      } else {
        active = false;
        canvas.style.opacity = "0";
      }
    },
    destroy: () => {
      destroyed = true;
      cancelAnimationFrame(rafId);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("resize", resize);
    },
  };
}

function DiagScanner(canvas) {
  const ctx = canvas.getContext("2d", { alpha: false });
  const atlas = document.createElement("canvas");
  const actx = atlas.getContext("2d");

  const NODE_X = [0.1, 0.3, 0.5, 0.7, 0.9];
  const NODE_LABELS = ["NET", "PWP-5", "PAC", "OS", "AI"];
  const CELL_W = 6.5;
  const CELL_H = 10.5;
  let S = 1;
  let w = 520;
  let h = 112;
  let cols = 72;
  let rows = 10;

  let nodeStates = [0, 0, 0, 0, 0];
  let busy = false;
  let t = 0;
  let lastTs = performance.now();
  let rafId = 0;
  let destroyed = false;

  function rebuildAtlas() {
    S = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    const dark = isDark();
    const banks = dark
      ? [
          [[30, 58, 138], [29, 78, 216], [59, 130, 246], [96, 165, 250], [186, 230, 253]],
          [[69, 10, 10], [153, 27, 27], [220, 38, 38], [248, 113, 113], [254, 205, 211]],
          [[6, 78, 59], [4, 120, 87], [16, 185, 129], [52, 211, 153], [209, 250, 229]],
          [[69, 26, 3], [146, 64, 14], [217, 119, 6], [251, 191, 36], [254, 243, 199]],
        ]
      : [
          [[30, 58, 138], [29, 78, 216], [37, 99, 235], [2, 132, 199], [14, 116, 144]],
          [[127, 29, 29], [153, 27, 27], [185, 28, 28], [220, 38, 38], [234, 88, 12]],
          [[6, 78, 59], [20, 83, 45], [4, 120, 87], [5, 150, 105], [13, 148, 136]],
          [[120, 53, 15], [146, 64, 14], [180, 83, 9], [217, 119, 6], [234, 88, 12]],
        ];
    const tiers = [];
    for (let b = 0; b < banks.length; b++) {
      const g = buildGradient(banks[b], 8);
      for (let k = 0; k < g.length; k++) tiers.push(g[k]);
    }
    tiers.push(dark ? "#4B5563" : "#94A3B8");
    tiers.push(dark ? "#F8FAFC" : "#09090B");

    const pxW = Math.ceil(CELL_W * S);
    const pxH = Math.ceil(CELL_H * S);
    atlas.width = ATLAS_CHARS.length * pxW;
    atlas.height = tiers.length * pxH;
    actx.setTransform(1, 0, 0, 1, 0, 0);
    actx.clearRect(0, 0, atlas.width, atlas.height);
    actx.font = `700 ${Math.round(9.0 * S)}px "Cascadia Mono","JetBrains Mono",Consolas,monospace`;
    actx.textAlign = "center";
    actx.textBaseline = "middle";
    for (let r = 0; r < tiers.length; r++) {
      actx.fillStyle = tiers[r];
      const cy = r * pxH + pxH * 0.54;
      for (let c = 0; c < ATLAS_CHARS.length; c++) {
        actx.fillText(ATLAS_CHARS[c], c * pxW + pxW * 0.5, cy);
      }
    }
  }

  function syncSize() {
    const parent = canvas.parentElement || canvas;
    const rect = parent.getBoundingClientRect();
    w = Math.max(240, Math.round(rect.width) || 520);
    h = Math.max(108, Math.round(rect.height) || 112);
    const ns = Math.round(Math.min(window.devicePixelRatio || 1, 2));
    if (ns !== S) rebuildAtlas();
    canvas.width = w * S;
    canvas.height = h * S;
    cols = Math.max(34, Math.floor((w - 10) / CELL_W));
    rows = Math.max(8, Math.floor((h - 6) / CELL_H));
  }

  function drawGlyph(c, r, ch, tier, offX, offY) {
    const idx = CHAR_IDX.get(ch);
    if (idx === undefined || c < 0 || r < 0 || c >= cols || r >= rows) return;
    const pxW = Math.ceil(CELL_W * S);
    const pxH = Math.ceil(CELL_H * S);
    ctx.drawImage(
      atlas,
      idx * pxW,
      tier * pxH,
      pxW,
      pxH,
      Math.round(offX + c * CELL_W * S),
      Math.round(offY + r * CELL_H * S),
      pxW,
      pxH
    );
  }

  function render(now) {
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
    lastTs = now;
    t += dt;

    const dark = isDark();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = dark ? "#08090D" : "#FAFBFD";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const offX = Math.floor((canvas.width - cols * CELL_W * S) * 0.5);
    const offY = Math.floor((canvas.height - rows * CELL_H * S) * 0.5);
    const cy = 0.43;
    const aspectScaleX = Math.max(2.6, (w / Math.max(1, h)) * 0.56);
    const rampLen = BODY_RAMP.length;

    for (let r = 0; r < rows - 1; r++) {
      const ny = r / Math.max(1, rows - 2);
      for (let c = 0; c < cols; c++) {
        const nx = c / Math.max(1, cols - 1);
        const flowN = noise2(c * 0.25 - t * 0.9, r * 0.4 + t * 0.4);

        let bestDist = 99;
        let bestIdx = 0;
        for (let i = 0; i < 5; i++) {
          const d = Math.hypot((nx - NODE_X[i]) * aspectScaleX, ny - cy);
          if (d < bestDist) {
            bestDist = d;
            bestIdx = i;
          }
        }

        if (bestDist < 0.175) {
          const st = nodeStates[bestIdx] || 0;
          let tier = 32;
          let lum = 0.34 + flowN * 0.22;
          if (st === 4) {
            const p4 = 0.55 + 0.45 * Math.sin(t * 5.0);
            tier = 8 + Math.min(7, Math.floor((0.35 + p4 * 0.55) * 8));
            lum = 0.55 + p4 * 0.38;
          } else if (st === 3) {
            const p3 = 0.55 + 0.45 * Math.sin(t * 4.5);
            tier = 24 + Math.min(7, Math.floor((0.35 + p3 * 0.55) * 8));
            lum = 0.55 + p3 * 0.35;
          } else if (st === 2) {
            const sh = Math.sin(nx * 14 - t * 2.6 + flowN * 2) * 0.5 + 0.5;
            tier = 16 + Math.min(7, Math.floor((0.3 + sh * 0.65) * 8));
            lum = 0.50 + sh * 0.45;
          } else if (st === 1 || busy) {
            const sw = Math.sin((ny - ((t * 1.4) % 1)) * 10) * 0.5 + 0.5;
            tier = sw > 0.8 ? 33 : Math.min(7, Math.floor((0.35 + sw * 0.6) * 8));
            lum = 0.45 + sw * 0.5;
          }
          const rIdx = Math.min(
            rampLen - 1,
            Math.max(2, Math.floor((1 - bestDist / 0.175) * lum * (rampLen - 1)))
          );
          const ch = BODY_RAMP[rIdx];
          if (ch !== " ") drawGlyph(c, r, ch, tier, offX, offY);
          continue;
        }

        if (Math.abs(ny - cy) < 0.095 && nx > NODE_X[0] && nx < NODE_X[4]) {
          const segIdx = Math.min(3, Math.max(0, Math.floor((nx - 0.1) / 0.2)));
          const leftSt = nodeStates[segIdx] || 0;
          const rightSt = nodeStates[segIdx + 1] || 0;
          const pkt = (((c - Math.floor(t * 14)) % 5) + 5) % 5 === 0;
          if (leftSt >= 3 || rightSt >= 3) {
            drawGlyph(
              c,
              r,
              pkt ? "!" : "~",
              leftSt === 4 || rightSt === 4 ? 13 : 29,
              offX,
              offY
            );
          } else if (leftSt === 2 && rightSt >= 1) {
            drawGlyph(c, r, pkt ? "▸" : "─", pkt ? 22 : 18, offX, offY);
          } else if (busy) {
            drawGlyph(c, r, pkt ? "▸" : "─", pkt ? 6 : 2, offX, offY);
          } else {
            drawGlyph(c, r, "·", 32, offX, offY);
          }
          continue;
        }

        const waveY = cy + Math.sin(nx * 12 - t * 2.2) * 0.26;
        if (Math.abs(ny - waveY) < 0.06 && flowN > 0.55) {
          drawGlyph(c, r, flowN > 0.72 ? ":" : "·", 32, offX, offY);
        }
      }
    }

    const labelRow = rows - 1;
    for (let k = 0; k < 5; k++) {
      const lbl = NODE_LABELS[k];
      const cc = Math.round(NODE_X[k] * (cols - 1));
      const c0 = Math.max(0, cc - Math.floor(lbl.length / 2));
      const nst = nodeStates[k] || 0;
      const lTier = nst === 4 ? 13 : nst === 3 ? 29 : nst === 2 ? 21 : nst === 1 || busy ? 5 : 32;
      for (let j = 0; j < lbl.length; j++) {
        drawGlyph(c0 + j, labelRow, lbl[j], lTier, offX, offY);
      }
    }
  }

  const ro = new ResizeObserver(syncSize);
  ro.observe(canvas.parentElement || canvas);
  const unsubTheme = onTheme(rebuildAtlas);
  rebuildAtlas();
  syncSize();

  let lastDiagDraw = 0;
  function loop(now) {
    if (destroyed) return;
    if (isPageIdle()) {
      lastTs = now;
    } else if (now - lastDiagDraw >= MIN_FRAME_MS) {
      lastDiagDraw = now;
      render(now);
    }
    rafId = requestAnimationFrame(loop);
  }
  render(performance.now());
  rafId = requestAnimationFrame(loop);

  return {
    setNodes: (arr) => {
      nodeStates = arr ? arr.slice(0, 5) : [0, 0, 0, 0, 0];
    },
    setBusy: (b) => {
      busy = !!b;
    },
    destroy: () => {
      destroyed = true;
      cancelAnimationFrame(rafId);
      ro.disconnect();
      unsubTheme();
    },
  };
}

function snowBurst(el) {
  if (!el || document.documentElement.getAttribute("data-winter") !== "on") return;
  el.classList.remove("is-shaken");
  void el.offsetWidth;
  el.classList.add("is-shaken");
  window.setTimeout(() => {
    el.classList.remove("is-shaken");
  }, 1600);

  const rect = el.getBoundingClientRect();
  if (!rect.width) return;
  const count = 14;
  const glyphs = ["*", "·", "✻", "•"];
  for (let i = 0; i < count; i++) {
    const sp = document.createElement("span");
    sp.className = "snow-burst-particle";
    sp.textContent = glyphs[i % glyphs.length];
    const startX = rect.left + 8 + Math.random() * Math.max(12, rect.width - 16);
    const startY = rect.top - 2 + Math.random() * 6;
    sp.style.position = "fixed";
    sp.style.left = startX + "px";
    sp.style.top = startY + "px";
    sp.style.pointerEvents = "none";
    sp.style.zIndex = "900";
    sp.style.fontFamily = '"Cascadia Mono","JetBrains Mono",Consolas,monospace';
    sp.style.fontSize = 9 + Math.floor(Math.random() * 5) + "px";
    sp.style.fontWeight = "700";
    sp.style.color = isDark() ? "#F8FAFC" : "#475569";
    document.body.appendChild(sp);

    const dx = (Math.random() - 0.5) * 40;
    const dy = 30 + Math.random() * 40;
    const dur = 700 + Math.random() * 200;
    if (sp.animate) {
      const anim = sp.animate(
        [
          { transform: "translate3d(0,0,0) scale(1)", opacity: 0.95 },
          { transform: `translate3d(${dx.toFixed(1)}px,${dy.toFixed(1)}px,0) scale(0.5)`, opacity: 0 },
        ],
        { duration: dur, easing: "cubic-bezier(0.23, 1, 0.32, 1)", fill: "forwards" }
      );
      anim.onfinish = () => {
        if (sp.parentNode) sp.parentNode.removeChild(sp);
      };
    } else {
      window.setTimeout(() => {
        if (sp.parentNode) sp.parentNode.removeChild(sp);
      }, dur);
    }
  }
}

export {
  PrismEngine,
  AsciiLogo,
  Snowfall,
  DiagScanner,
  snowBurst,
  onTheme,
  notifyThemeChange,
  BRAILLE,
};
