import { useEffect, useRef } from "react";
import { DiagScanner } from "../lib/asciiEngines";
import type { DiagHandle } from "../lib/asciiEngineTypes";
import type { NodeStatus } from "../lib/bridge";

interface AsciiDiagCanvasProps {
  nodes: NodeStatus[];
  busy: boolean;
}

function mapNodeState(st?: NodeStatus["state"]): number {
  if (st === "ok") return 2;
  if (st === "warn") return 3;
  if (st === "fail") return 4;
  return 0;
}

export function AsciiDiagCanvas({ nodes, busy }: AsciiDiagCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const instRef = useRef<DiagHandle | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const inst = DiagScanner(canvas) as DiagHandle;
    instRef.current = inst;
    return () => {
      inst.destroy();
      instRef.current = null;
    };
  }, []);

  useEffect(() => {
    instRef.current?.setNodes(nodes.slice(0, 5).map((n) => mapNodeState(n.state)));
  }, [nodes]);

  useEffect(() => {
    instRef.current?.setBusy(busy);
  }, [busy]);

  return (
    <div className="diag-chamber">
      <canvas ref={canvasRef} className="diag-canvas" aria-hidden="true" />
    </div>
  );
}
