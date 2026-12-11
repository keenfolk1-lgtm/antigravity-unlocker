import React from 'react';
import { GitBranch, ShieldCheck } from 'lucide-react';
import { Badge, Bar, Roll, Stage, Window } from '../kit';
import type { Act } from '../kit';
import type { DemoProps } from './HeroDemo';
import '../look.css';
import './SplitTunnelDemo.css';

interface SplitScene extends Record<string, unknown> {
  directLive: boolean;
  proxyLive: boolean;
  ruleIndex: number;
}

const INITIAL_SPLIT: SplitScene = {
  directLive: false,
  proxyLive: false,
  ruleIndex: 0,
};

const POSTER_SPLIT: SplitScene = {
  directLive: true,
  proxyLive: true,
  ruleIndex: 3,
};

const COPY = {
  en: {
    aria: 'PixelTunnel Smart PAC zero-DNS split tunneling: Russian banks flow DIRECT via ISP while AI IDEs flow via PROXY :17890 PWP-5',
    title: 'Smart PAC',
    pill: 'Zero-DNS',
    directBadge: 'DIRECT · ISP',
    directMeta: '11 ms · untouched',
    proxyBadge: 'PROXY · :17890 PWP-5',
    proxyMeta: '42 ms · tunneled',
    satTitle: 'PAC Router',
    dnsBadge: '0 DNS leaks',
    rules: [
      'Idle · PAC script loaded',
      '*.ru → DIRECT (ISP)',
      'AI hosts → :17890 PWP-5',
      'Split active · 2 routes',
    ],
  },
  ru: {
    aria: 'Точечный Smart PAC без DNS-утечек: банки РФ идут напрямую через провайдера, а AI IDE — через прокси :17890 PWP-5',
    title: 'Smart PAC',
    pill: 'Zero-DNS',
    directBadge: 'DIRECT · ISP',
    directMeta: '11 мс · напрямую',
    proxyBadge: 'PROXY · :17890 PWP-5',
    proxyMeta: '42 мс · туннель',
    satTitle: 'Маршрут PAC',
    dnsBadge: '0 DNS-утечек',
    rules: [
      'Ожидание · PAC активен',
      '*.ru → DIRECT (провайдер)',
      'AI-хосты → :17890 PWP-5',
      'Сплит активен · 2 канала',
    ],
  },
} as const;

async function splitScript(a: Act<SplitScene>): Promise<void> {
  // Beat 1: Calm opening
  a.put(INITIAL_SPLIT);
  await a.wait(1100);

  // Beat 2: Russian banking & gov flow DIRECT via ISP
  a.set({ directLive: true, ruleIndex: 1 });
  await a.wait(1900);

  // Beat 3: AI IDE & Anthropic API flow simultaneously via PROXY :17890 PWP-5
  a.set({ proxyLive: true, ruleIndex: 2 });
  await a.wait(1500);

  // Beat 4: Both routes hold simultaneously active
  a.set({ ruleIndex: 3 });
  await a.wait(3200);

  // Clean reverse stagger reset
  a.set({ proxyLive: false });
  await a.wait(180);
  a.set({ directLive: false, ruleIndex: 0 });
  await a.wait(650);
}

export function SplitTunnelDemo({ theme, lang }: DemoProps): React.JSX.Element {
  const t = COPY[lang];

  return (
    <Stage<SplitScene>
      width={520}
      height={320}
      compact={{ below: 440, width: 358, height: 286 }}
      theme={theme}
      className="look-pixeltunnel pt-split-demo"
      initial={INITIAL_SPLIT}
      poster={POSTER_SPLIT}
      play="loop"
      fill
      script={splitScript}
      ariaLabel={t.aria}
    >
      {(s, _rect, layout) => {
        const isCompact = layout === 'compact';

        return (
          <>
            {/* Primary Surface: Smart PAC Routing Table */}
            <Window
              chrome="win32"
              className="pt-split-win"
              title={t.title}
              compactBar={isCompact}
              lead={<GitBranch size={13} strokeWidth={2} color="var(--ss-icon)" />}
              toolbar={<span className="pt-split-pill">{t.pill}</span>}
            >
              <div className="pt-split-body">
                {/* Lane 1: Local Russian Services -> DIRECT · ISP */}
                <div
                  className="pt-lane"
                  data-kind="direct"
                  data-active={s.directLive ? 'true' : 'false'}
                >
                  <div className="pt-lane__domains">
                    <span className="pt-domain">
                      <span className="pt-domain__dot" />
                      sberbank.ru
                    </span>
                    <span className="pt-domain">
                      <span className="pt-domain__dot" />
                      gosuslugi.ru
                    </span>
                  </div>

                  <div className="pt-conduit" aria-hidden="true">
                    <svg className="pt-conduit__svg" viewBox="0 0 110 18" preserveAspectRatio="none">
                      <line className="pt-conduit__track" x1="2" y1="9" x2="100" y2="9" />
                      <line
                        className="pt-conduit__flow"
                        data-kind="direct"
                        data-live={s.directLive ? 'true' : 'false'}
                        x1="2"
                        y1="9"
                        x2="98"
                        y2="9"
                      />
                      <polygon className="pt-conduit__arrow" points="98,5 107,9 98,13" />
                    </svg>
                  </div>

                  <div className="pt-lane__dest">
                    <Badge tone={s.directLive ? 'success' : 'neutral'} dot>
                      {t.directBadge}
                    </Badge>
                    <span className="pt-lane__meta">{t.directMeta}</span>
                  </div>
                </div>

                {/* Lane 2: AI Dev Tools -> PROXY · :17890 PWP-5 */}
                <div
                  className="pt-lane"
                  data-kind="proxy"
                  data-active={s.proxyLive ? 'true' : 'false'}
                >
                  <div className="pt-lane__domains">
                    <span className="pt-domain">
                      <span className="pt-domain__dot" />
                      antigravity.google
                    </span>
                    <span className="pt-domain">
                      <span className="pt-domain__dot" />
                      api.anthropic.com
                    </span>
                  </div>

                  <div className="pt-conduit" aria-hidden="true">
                    <svg className="pt-conduit__svg" viewBox="0 0 110 18" preserveAspectRatio="none">
                      <line className="pt-conduit__track" x1="2" y1="9" x2="100" y2="9" />
                      <line
                        className="pt-conduit__flow"
                        data-kind="proxy"
                        data-live={s.proxyLive ? 'true' : 'false'}
                        x1="2"
                        y1="9"
                        x2="98"
                        y2="9"
                      />
                      <polygon className="pt-conduit__arrow" points="98,5 107,9 98,13" />
                    </svg>
                  </div>

                  <div className="pt-lane__dest">
                    <Badge tone={s.proxyLive ? 'accent' : 'neutral'} dot>
                      {t.proxyBadge}
                    </Badge>
                    <span className="pt-lane__meta">{t.proxyMeta}</span>
                  </div>
                </div>

                {/* Quiet filler bars under bottom-left so lower-right satellite covers only margin */}
                <div className="pt-split-filler">
                  <Bar w={132} h={5} tone={1} />
                  <Bar w={96} h={5} tone={1} />
                </div>
              </div>
            </Window>

            {/* Overlapping Compact Satellite Surface: Live Zero-DNS PAC Match */}
            <div className="pt-pac-sat">
              <div className="pt-pac-sat__head">
                <span className="pt-pac-sat__title">
                  <ShieldCheck size={13} strokeWidth={2} color="var(--ss-success)" />
                  {t.satTitle}
                </span>
                <span className="pt-pac-sat__dns">{t.dnsBadge}</span>
              </div>
              <div className="pt-pac-sat__rule">
                <Roll active={s.ruleIndex} items={t.rules} />
              </div>
            </div>
          </>
        );
      }}
    </Stage>
  );
}
