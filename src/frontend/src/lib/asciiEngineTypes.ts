export type EngineConn = "offline" | "connecting" | "online";

export interface PrismHandle {
  setState: (s: EngineConn) => void;
  setWinter: (b: boolean) => void;
  setPalette: (p: "prism" | "frost") => void;
  destroy: () => void;
}

export interface LogoHandle {
  setState: (s: EngineConn) => void;
  setWinter: (b: boolean) => void;
  destroy: () => void;
}

export interface SnowHandle {
  start: () => void;
  stop: () => void;
  setWinter: (b: boolean) => void;
  destroy: () => void;
}

export interface DiagHandle {
  setNodes: (n: number[]) => void;
  setBusy: (b: boolean) => void;
  destroy: () => void;
}
