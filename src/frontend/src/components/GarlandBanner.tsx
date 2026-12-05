import { useEffect, useRef } from "react";

interface GarlandBannerProps {
  state: "disconnected" | "connecting" | "connected";
}

interface Bulb {
  x: number;
  y: number;
  phase: number;
  angle: number;
  vel: number;
  hueIndex: number;
}

const PRISM_COLORS = [
  { core: "#E0F2FE", glow: [56, 189, 248] },  // Cyan
  { core: "#D1FAE5", glow: [52, 211, 153] },  // Emerald
  { core: "#FEF3C7", glow: [251, 191, 36] },  // Amber
  { core: "#FCE7F3", glow: [244, 114, 182] }, // Rose
  { core: "#E0E7FF", glow: [129, 140, 248] }, // Indigo
];

export function GarlandBanner({ state }: GarlandBannerProps) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const stateRef = useRef(state);
  stateRef.current = state;

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = 0;
    let height = 36;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let bulbs: Bulb[] = [];
    let pointerX = -9999;
    let pointerY = -9999;
    let prevPointerX = -9999;
    let rafId = 0;
    let lastTs = performance.now();
    let lastDraw = 0;
    let t = 0;

    // Pre-render 5 radial glow sprites once per theme instead of allocating gradients per bulb every frame.
    const spriteSize = 40;
    const halfSprite = spriteSize / 2;
    let spriteTheme = "";
    const sprites: HTMLCanvasElement[] = PRISM_COLORS.map(() => document.createElement("canvas"));

    const ensureSprites = (isDark: boolean) => {
      const tag = isDark ? "dark" : "light";
      if (spriteTheme === tag) return;
      spriteTheme = tag;
      const alphaBase = isDark ? 0.45 : 0.34;
      PRISM_COLORS.forEach((pal, idx) => {
        const sp = sprites[idx];
        sp.width = spriteSize;
        sp.height = spriteSize;
        const sctx = sp.getContext("2d");
        if (!sctx) return;
        sctx.clearRect(0, 0, spriteSize, spriteSize);
        const [r, g, bl] = pal.glow;
        const grad = sctx.createRadialGradient(halfSprite, halfSprite, 0.5, halfSprite, halfSprite, halfSprite - 2);
        grad.addColorStop(0, `rgba(${r}, ${g}, ${bl}, ${alphaBase})`);
        grad.addColorStop(0.55, `rgba(${r}, ${g}, ${bl}, ${(alphaBase * 0.35).toFixed(3)})`);
        grad.addColorStop(1, `rgba(${r}, ${g}, ${bl}, 0)`);
        sctx.fillStyle = grad;
        sctx.beginPath();
        sctx.arc(halfSprite, halfSprite, halfSprite - 2, 0, Math.PI * 2);
        sctx.fill();
      });
    };

    const buildBulbs = (w: number) => {
      const count = Math.max(10, Math.min(22, Math.floor(w / 58)));
      const next: Bulb[] = [];
      const pad = 18;
      const span = Math.max(60, w - pad * 2);
      const segments = 3;
      for (let i = 0; i < count; i++) {
        const u = i / Math.max(1, count - 1);
        const x = pad + u * span;
        // Scalloped catenary curve across 3 gentle drapes
        const segU = (u * segments) % 1;
        const sag = Math.sin(segU * Math.PI) * 10;
        const y = 4 + sag;
        next.push({
          x,
          y,
          phase: i * 0.65,
          angle: 0,
          vel: 0,
          hueIndex: i % PRISM_COLORS.length,
        });
      }
      bulbs = next;
    };

    const resize = () => {
      const rect = wrap.getBoundingClientRect();
      width = Math.max(120, Math.floor(rect.width));
      height = 36;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      buildBulbs(width);
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(wrap);

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const nx = e.clientX - rect.left;
      const ny = e.clientY - rect.top;
      const dx = prevPointerX > -1000 ? nx - prevPointerX : 0;
      prevPointerX = nx;
      pointerX = nx;
      pointerY = ny;

      if (ny >= -24 && ny <= height + 40) {
        for (const b of bulbs) {
          const dist = Math.hypot(b.x - nx, b.y + 8 - ny);
          if (dist < 56) {
            const force = (1 - dist / 56) * Math.max(-0.35, Math.min(0.35, dx * 0.022));
            b.vel += force;
          }
        }
      }
    };

    const onPointerLeave = () => {
      pointerX = -9999;
      pointerY = -9999;
      prevPointerX = -9999;
    };

    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("pointerleave", onPointerLeave);

    const frame = (now: number) => {
      if (document.hidden || (typeof document.hasFocus === "function" && !document.hasFocus())) {
        lastTs = now;
        rafId = requestAnimationFrame(frame);
        return;
      }
      if (lastDraw !== 0 && now - lastDraw < 42) {
        rafId = requestAnimationFrame(frame);
        return;
      }
      lastDraw = now;

      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      const st = stateRef.current;
      const speed = st === "connected" ? 2.4 : st === "connecting" ? 4.2 : 1.35;
      t += dt * speed;

      const isDark = document.documentElement.dataset.theme !== "light";
      ensureSprites(isDark);
      ctx.clearRect(0, 0, width, height);

      // Draw scalloped dark wire across top
      ctx.beginPath();
      const steps = Math.max(48, Math.floor(width / 10));
      for (let i = 0; i <= steps; i++) {
        const u = i / steps;
        const x = u * width;
        const segU = (u * 3) % 1;
        const y = 3.5 + Math.sin(segU * Math.PI) * 10;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = isDark ? "rgba(148, 163, 184, 0.28)" : "rgba(15, 23, 42, 0.22)";
      ctx.lineWidth = 1.25;
      ctx.stroke();

      // Update physics & draw each prism bulb using pre-rendered glow sprite
      for (let i = 0; i < bulbs.length; i++) {
        const b = bulbs[i];
        const breeze = Math.sin(t * 0.55 + b.phase) * 0.035;
        const accel = -18 * (b.angle - breeze) - 3.6 * b.vel;
        b.vel += accel * dt;
        b.angle = Math.max(-0.55, Math.min(0.55, b.angle + b.vel * dt));

        const wave = 0.5 + 0.5 * Math.sin(t + b.phase);
        const proximity =
          pointerY >= -20 && pointerY <= height + 40
            ? Math.max(0, 1 - Math.hypot(b.x - pointerX, b.y + 8 - pointerY) / 64)
            : 0;
        const intensity = Math.min(1, (st === "connected" ? 0.58 : 0.44) + wave * 0.42 + proximity * 0.32);

        const pal = PRISM_COLORS[b.hueIndex];
        const [r, g, bl] = pal.glow;

        ctx.save();
        ctx.translate(b.x, b.y);
        ctx.rotate(b.angle);

        // Socket cap
        ctx.fillStyle = isDark ? "#334155" : "#475569";
        ctx.fillRect(-2, 0, 4, 3.5);

        // Glow halo from cached sprite
        const drawSize = (11 + intensity * 7) * 2;
        ctx.globalAlpha = intensity;
        ctx.drawImage(sprites[b.hueIndex], -drawSize * 0.5, 8 - drawSize * 0.5, drawSize, drawSize);
        ctx.globalAlpha = 1;

        // Glass bulb body
        ctx.beginPath();
        ctx.ellipse(0, 7.2, 2.7, 3.8, 0, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${r}, ${g}, ${bl}, ${(0.48 + 0.52 * intensity).toFixed(3)})`;
        ctx.fill();

        // Bright filament core
        ctx.beginPath();
        ctx.arc(0, 6.8, 1.3, 0, Math.PI * 2);
        ctx.fillStyle = pal.core;
        ctx.globalAlpha = 0.45 + 0.55 * intensity;
        ctx.fill();

        ctx.restore();
      }

      rafId = requestAnimationFrame(frame);
    };

    rafId = requestAnimationFrame(frame);

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerleave", onPointerLeave);
    };
  }, []);

  return (
    <div ref={wrapRef} className="garland-banner" aria-hidden="true">
      <canvas ref={canvasRef} className="garland-canvas" />
    </div>
  );
}
