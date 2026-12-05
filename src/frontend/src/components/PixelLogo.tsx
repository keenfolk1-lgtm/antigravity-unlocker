import { useEffect, useRef } from "react";
import { AsciiLogo } from "../lib/asciiEngines";
import type { EngineConn, LogoHandle } from "../lib/asciiEngineTypes";

interface PixelLogoProps {
  state: "disconnected" | "connecting" | "connected";
  size?: number;
}

function mapConn(s: PixelLogoProps["state"]): EngineConn {
  if (s === "connected") return "online";
  if (s === "connecting") return "connecting";
  return "offline";
}

export function PixelLogo({ state, size = 42 }: PixelLogoProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const instRef = useRef<LogoHandle | null>(null);
  const initStateRef = useRef(state);
  initStateRef.current = state;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const inst = AsciiLogo(canvas, {
      variant: "prism",
      size,
      state: mapConn(initStateRef.current),
      winter: false,
    }) as LogoHandle;
    instRef.current = inst;
    return () => {
      inst.destroy();
      instRef.current = null;
    };
  }, [size]);

  useEffect(() => {
    instRef.current?.setState(mapConn(state));
  }, [state]);

  return (
    <span className="logo-tile" aria-hidden="true">
      <canvas
        ref={canvasRef}
        className="logo-canvas"
        style={{ width: size, height: size }}
        aria-hidden="true"
      />
    </span>
  );
}
