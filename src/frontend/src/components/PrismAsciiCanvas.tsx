import { useEffect, useRef } from "react";
import { PrismEngine } from "../lib/asciiEngines";
import type { EngineConn, PrismHandle } from "../lib/asciiEngineTypes";

interface PrismAsciiCanvasProps {
  state: "disconnected" | "connecting" | "connected";
}

function mapConn(s: PrismAsciiCanvasProps["state"]): EngineConn {
  if (s === "connected") return "online";
  if (s === "connecting") return "connecting";
  return "offline";
}

export function PrismAsciiCanvas({ state }: PrismAsciiCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const instRef = useRef<PrismHandle | null>(null);
  const initStateRef = useRef(state);
  initStateRef.current = state;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const inst = PrismEngine(canvas, {
      palette: "prism",
      state: mapConn(initStateRef.current),
      winter: false,
    }) as PrismHandle;
    instRef.current = inst;
    return () => {
      inst.destroy();
      instRef.current = null;
    };
  }, []);

  useEffect(() => {
    instRef.current?.setState(mapConn(state));
  }, [state]);

  return (
    <div className="ag-chamber">
      <canvas ref={canvasRef} className="prism-canvas" aria-hidden="true" />
      <span className="chamber-badge">ANTIGRAVITY · PRISM</span>
    </div>
  );
}
