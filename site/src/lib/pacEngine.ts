import { PAC_CONFIG, type SiteContent } from '../data/content';

export type PacAction = 'proxy' | 'direct';
export type PacReasonKey = keyof SiteContent['routing']['reasons'];

export interface PacEvalResult {
  host: string;
  action: PacAction;
  step: 1 | 2 | 3 | 4 | 5 | 6;
  pacReturn: string;
  reasonKey: PacReasonKey;
  rule: string;
}

const RE_PRIVATE_V4 = /^(127\.|10\.|192\.168\.|169\.254\.)/;
const RE_172 = /^172\.(\d+)\./;
const RE_100 = /^100\.(\d+)\./;
const RE_PRIVATE_V6 = /^(fc|fd|fe80)/i;

export function normalizeHostInput(raw: string): string {
  let s = (raw || '').trim().toLowerCase();
  const schemeIdx = s.indexOf('://');
  if (schemeIdx >= 0) s = s.slice(schemeIdx + 3);
  const cutIdx = s.search(/[/?#]/);
  if (cutIdx >= 0) s = s.slice(0, cutIdx);
  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) s = s.slice(atIdx + 1);
  if (s.includes(':') && !s.startsWith('[')) {
    s = s.split(':')[0];
  }
  return s.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
}

function matchRule(host: string, rule: string): boolean {
  if (rule.startsWith('.')) {
    return host.endsWith(rule) || host === rule.slice(1);
  }
  return host === rule || host.endsWith('.' + rule);
}

export function isPrivateIPLiteral(h: string): boolean {
  if (h === 'localhost' || h === '::1' || h === '[::1]' || h === '0.0.0.0') return true;
  if (RE_PRIVATE_V4.test(h)) return true;
  const m172 = RE_172.exec(h);
  if (m172) {
    const sec = parseInt(m172[1], 10);
    if (sec >= 16 && sec <= 31) return true;
  }
  const m100 = RE_100.exec(h);
  if (m100) {
    const sec100 = parseInt(m100[1], 10);
    if (sec100 >= 64 && sec100 <= 127) return true;
  }
  const raw6 = h.replace(/^\[|\]$/g, '');
  return raw6.includes(':') && RE_PRIVATE_V6.test(raw6);
}

export function looksLikeHostQuery(raw: string): boolean {
  const s = (raw || '').trim().toLowerCase();
  if (!s || /\s/.test(s)) return false;
  const h = normalizeHostInput(s);
  if (!h) return false;
  return h.includes('.') || h === 'localhost' || isPrivateIPLiteral(h);
}

/**
 * Exact 6-step Zero-DNS Smart PAC evaluator matching src/internal/pac/pac.go + domains.go.
 */
export function evaluateSmartPAC(rawInput: string): PacEvalResult {
  const h = normalizeHostInput(rawInput);
  if (!h) {
    return {
      host: '—',
      action: 'direct',
      step: 1,
      pacReturn: 'DIRECT',
      reasonKey: 'empty',
      rule: '',
    };
  }

  // Step 1: Private / Plain
  if (!h.includes('.') || isPrivateIPLiteral(h)) {
    return {
      host: h,
      action: 'direct',
      step: 1,
      pacReturn: 'DIRECT',
      reasonKey: 'privateIp',
      rule: h,
    };
  }

  // Step 2: BuiltinSelfBypassDomains
  for (const rule of PAC_CONFIG.selfBypassDomains) {
    if (matchRule(h, rule)) {
      return {
        host: h,
        action: 'direct',
        step: 2,
        pacReturn: 'DIRECT',
        reasonKey: 'selfBypass',
        rule,
      };
    }
  }

  // Step 3: TempOAuth / CustomDomains (empty in public default profile)

  // Step 4: Domestic ccTLDs + RUDirectDomains
  for (const suf of PAC_CONFIG.ruDirectSuffixes) {
    if (h.endsWith(suf)) {
      return {
        host: h,
        action: 'direct',
        step: 4,
        pacReturn: 'DIRECT',
        reasonKey: 'ccTld',
        rule: `*${suf}`,
      };
    }
  }
  for (const rule of PAC_CONFIG.ruDirectDomains) {
    if (matchRule(h, rule)) {
      return {
        host: h,
        action: 'direct',
        step: 4,
        pacReturn: 'DIRECT',
        reasonKey: 'ruDirect',
        rule,
      };
    }
  }

  // Step 5: AIAndIDEDomains
  for (const rule of PAC_CONFIG.aiAndIdeDomains) {
    if (matchRule(h, rule)) {
      return {
        host: h,
        action: 'proxy',
        step: 5,
        pacReturn: PAC_CONFIG.proxyChain,
        reasonKey: 'aiAndIde',
        rule,
      };
    }
  }

  // Step 6: Default fallthrough
  return {
    host: h,
    action: 'direct',
    step: 6,
    pacReturn: 'DIRECT',
    reasonKey: 'defaultDirect',
    rule: '',
  };
}
