import { useCallback, useEffect, useRef, useState } from 'react';

function legacyCopy(text: string): boolean {
  const previousFocus = document.activeElement as HTMLElement | null;
  const field = document.createElement('textarea');
  field.value = text;
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none';
  document.body.appendChild(field);
  field.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    field.remove();
    if (previousFocus && typeof previousFocus.focus === 'function') {
      previousFocus.focus({ preventScroll: true });
    }
  }
}

export function useCopy() {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const timerRef = useRef<number>(0);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  const copy = useCallback(async (id: string, text: string): Promise<boolean> => {
    const clean = text.trim();
    if (!clean) return false;
    let ok = false;
    try {
      await navigator.clipboard.writeText(clean);
      ok = true;
    } catch {
      ok = legacyCopy(clean);
    }
    if (ok) {
      if (timerRef.current) window.clearTimeout(timerRef.current);
      setCopiedId(id);
      timerRef.current = window.setTimeout(() => {
        setCopiedId(null);
      }, 2000);
    }
    return ok;
  }, []);

  return { copiedId, copy };
}
