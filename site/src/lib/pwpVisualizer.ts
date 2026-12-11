export type PwpMode = 'phantom' | 'hydra';

export interface PwpRenderOptions {
  mode: PwpMode;
  dark: boolean;
  simSeconds: number;
  boundaryLabel: string;
  exitLabel: string;
}

export function renderPwpCanvas(
  canvas: HTMLCanvasElement,
  opts: PwpRenderOptions,
): void {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const rect = canvas.getBoundingClientRect();
  const cssW = rect.width || 580;
  const cssH = 104;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const targetW = Math.round(cssW * dpr);
  const targetH = Math.round(cssH * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cssW, cssH);

  const { dark, mode, simSeconds, boundaryLabel, exitLabel } = opts;

  const borderCol = dark ? '#262629' : '#DFDFD8';
  const borderStrong = dark ? '#3F3F46' : '#BEBEB5';
  const surfaceCol = dark ? '#121214' : '#FFFFFF';
  const mutedCol = dark ? '#A1A1AA' : '#52524E';
  const inkCol = dark ? '#FAFAFA' : '#111111';
  const okCol = dark ? '#10B981' : '#047857';
  const okSoft = dark ? 'rgba(16, 185, 129, 0.16)' : 'rgba(4, 120, 87, 0.11)';
  const accentCol = dark ? '#38BDF8' : '#1D4ED8';
  const accentSoft = dark ? 'rgba(56, 189, 248, 0.16)' : 'rgba(29, 78, 216, 0.11)';
  const warnCol = dark ? '#FBBF24' : '#B45309';

  const leftPad = 14;
  const rightPad = 14;
  const splitX = Math.round(cssW * 0.22);
  const tspuX = Math.round(cssW * 0.58);
  const endX = cssW - rightPad - 76;
  const midY = cssH * 0.56;

  // 16 KB TSPU boundary dashed vertical line
  ctx.save();
  ctx.strokeStyle = mode === 'hydra' ? accentCol : warnCol;
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 3]);
  ctx.beginPath();
  ctx.moveTo(tspuX, 20);
  ctx.lineTo(tspuX, cssH - 8);
  ctx.stroke();
  ctx.restore();

  ctx.font = '600 10px "JetBrains Mono", "Cascadia Mono", Consolas, monospace';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillStyle = mode === 'hydra' ? accentCol : warnCol;
  ctx.fillText(boundaryLabel, tspuX, 11);

  ctx.textAlign = 'left';
  ctx.fillStyle = mutedCol;
  ctx.fillText('CLIENT', leftPad, 14);
  ctx.textAlign = 'right';
  ctx.fillText(exitLabel, cssW - rightPad, 14);

  if (mode === 'phantom') {
    ctx.strokeStyle = borderStrong;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(leftPad, midY);
    ctx.lineTo(cssW - rightPad, midY);
    ctx.stroke();

    const blockW = Math.min(122, Math.max(86, cssW * 0.18));
    const blockH = 26;
    const span = Math.max(40, cssW - rightPad - leftPad - blockW);

    for (let i = 0; i < 3; i++) {
      const phase = (simSeconds * 0.24 + i / 3) % 1;
      const bx = leftPad + phase * span;
      const by = midY - blockH * 0.5;
      ctx.fillStyle = surfaceCol;
      ctx.fillRect(bx, by, blockW, blockH);
      ctx.fillStyle = okSoft;
      ctx.fillRect(bx, by, blockW, blockH);
      ctx.strokeStyle = okCol;
      ctx.lineWidth = 1;
      ctx.strokeRect(bx + 0.5, by + 0.5, blockW - 1, blockH - 1);

      ctx.fillStyle = inkCol;
      ctx.textAlign = 'center';
      ctx.fillText('uTLS · Chrome', bx + blockW * 0.5, midY + 0.5);
    }
  } else {
    const laneOffsets = [-24, -8, 8, 24];
    ctx.strokeStyle = borderStrong;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(leftPad, midY);
    ctx.lineTo(splitX, midY);
    ctx.stroke();

    for (const dy of laneOffsets) {
      ctx.strokeStyle = borderCol;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(splitX, midY);
      ctx.lineTo(splitX + 24, midY + dy);
      ctx.lineTo(endX, midY + dy);
      ctx.lineTo(cssW - rightPad, midY);
      ctx.stroke();
    }

    const inPhase = (simSeconds * 0.55) % 1;
    const inX = leftPad + inPhase * Math.max(16, splitX - leftPad - 44);
    ctx.fillStyle = surfaceCol;
    ctx.fillRect(inX, midY - 10, 40, 20);
    ctx.strokeStyle = inkCol;
    ctx.lineWidth = 1;
    ctx.strokeRect(inX + 0.5, midY - 9.5, 39, 19);
    ctx.fillStyle = inkCol;
    ctx.textAlign = 'center';
    ctx.fillText('TLS', inX + 20, midY + 0.5);

    const shardW = 48;
    const shardH = 13;
    const laneStart = splitX + 24;
    const laneSpan = Math.max(50, endX - laneStart - shardW);

    laneOffsets.forEach((dy, laneIdx) => {
      for (let k = 0; k < 2; k++) {
        const p = (simSeconds * 0.34 + k * 0.5 + laneIdx * 0.11) % 1;
        const sx = laneStart + p * laneSpan;
        const sy = midY + dy - shardH * 0.5;
        ctx.fillStyle = surfaceCol;
        ctx.fillRect(sx, sy, shardW, shardH);
        ctx.fillStyle = accentSoft;
        ctx.fillRect(sx, sy, shardW, shardH);
        ctx.strokeStyle = accentCol;
        ctx.lineWidth = 1;
        ctx.strokeRect(sx + 0.5, sy + 0.5, shardW - 1, shardH - 1);

        ctx.fillStyle = inkCol;
        ctx.font = '600 9px "JetBrains Mono", "Cascadia Mono", Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.fillText('2400 B', sx + shardW * 0.5, midY + dy + 0.5);
      }
    });

    ctx.fillStyle = accentCol;
    ctx.fillRect(endX + 6, midY - 4, 8, 8);
  }
}
