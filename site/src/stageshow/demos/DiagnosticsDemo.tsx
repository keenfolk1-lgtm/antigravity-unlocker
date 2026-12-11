import React from 'react';
import { Activity, AlertTriangle, Check, Wrench } from 'lucide-react';
import {
  Badge,
  Button,
  Roll,
  Spinner,
  Stage,
  States,
  Text,
  Window,
} from '../kit';
import type { Act, BadgeTone } from '../kit';
import type { DemoProps } from './HeroDemo';
import '../look.css';
import './DiagnosticsDemo.css';

type DiagPhase = 'fault' | 'patching' | 'fixed';

interface DiagScene extends Record<string, unknown> {
  phase: DiagPhase;
  transportFixed: boolean;
  latencyFixed: boolean;
  servicesFixed: boolean;
}

const INITIAL_DIAG: DiagScene = {
  phase: 'fault',
  transportFixed: false,
  latencyFixed: false,
  servicesFixed: false,
};

const POSTER_DIAG: DiagScene = {
  phase: 'fixed',
  transportFixed: true,
  latencyFixed: true,
  servicesFixed: true,
};

const COPY = {
  en: {
    aria: 'PixelTunnel Diagnostics 3.0 detecting 16KB TLS stall DPI block and resolving to Hydra-16 2400 B shards via AutoFix',
    title: 'Diagnostics 3.0',
    nodes: ['Net', 'Tunnel', 'Route', 'AI API'],
    faultBadge: '16KB TLS stall · DPI block',
    patchingBadge: 'Switching to Hydra-16…',
    fixedBadge: 'Verified · DPI bypassed',
    transportLabel: 'Transport',
    transportOld: 'Phantom-TLS',
    transportNew: 'Hydra-16 · 2400 B shards',
    latencyLabel: 'Latency',
    latencyOld: 'timeout',
    latencyNew: '42 ms · OK',
    hintFault: 'ISP resets TLS stream at 16 KB',
    hintPatch: 'Applying shard framing…',
    hintFixed: 'Zero packet stall detected',
    btnFix: 'AutoFix',
    btnPatch: 'Patching…',
    btnFixed: 'Verified',
    svc1Bad: '16KB stall',
    svc1Ok: '42 ms · OK',
    svc2Bad: 'TLS reset',
    svc2Ok: '64 ms · OK',
  },
  ru: {
    aria: 'Диагностика 3.0 PixelTunnel находит 16KB TLS stall и переключает транспорт на Hydra-16 2400 Б через AutoFix',
    title: 'Диагностика 3.0',
    nodes: ['Сеть', 'Туннель', 'Маршрут', 'AI API'],
    faultBadge: '16KB TLS stall · блок DPI',
    patchingBadge: 'Переключение на Hydra-16…',
    fixedBadge: 'Проверено · DPI обойдён',
    transportLabel: 'Транспорт',
    transportOld: 'Phantom-TLS',
    transportNew: 'Hydra-16 · 2400 Б шарды',
    latencyLabel: 'Отклик',
    latencyOld: 'таймаут',
    latencyNew: '42 мс · OK',
    hintFault: 'Обрыв TLS-потока на 16 КБ',
    hintPatch: 'Включаем фрагментацию…',
    hintFixed: 'Поток стабилен без обрывов',
    btnFix: 'AutoFix',
    btnPatch: 'Исправление…',
    btnFixed: 'Готово',
    svc1Bad: '16KB stall',
    svc1Ok: '42 мс · OK',
    svc2Bad: 'сброс TLS',
    svc2Ok: '64 мс · OK',
  },
} as const;

async function diagScript(a: Act<DiagScene>): Promise<void> {
  const restPt = a.layout === 'compact' ? { x: 256, y: 274 } : { x: 318, y: 248 };

  // Beat 1: Fault detected (16KB TLS stall · DPI block)
  a.put(INITIAL_DIAG);
  await a.wait(1650);

  // Beat 2: Cursor moves to AutoFix and clicks
  await a.click({ at: 'autofix-btn', x: 0.78, y: 0.58 });
  a.set({ phase: 'patching' });
  void a.move(restPt, { duration: 460 });
  await a.wait(820);

  // Beat 3: Transport switches Phantom-TLS -> Hydra-16 · 2400 B shards
  a.set({ transportFixed: true });
  await a.wait(380);

  // Latency resolves to 42 ms · OK & green verification holds
  a.set({ latencyFixed: true, phase: 'fixed' });
  await a.wait(280);
  a.set({ servicesFixed: true });

  // Hold payoff cleanly for ~2.9s
  await a.wait(2900);

  // Clean reverse stagger to begin next live X-Ray cycle
  a.set({ servicesFixed: false });
  await a.wait(160);
  a.set({ latencyFixed: false, transportFixed: false, phase: 'fault' });
  await a.wait(650);
}

export function DiagnosticsDemo({ theme, lang }: DemoProps): React.JSX.Element {
  const t = COPY[lang];

  return (
    <Stage<DiagScene>
      width={520}
      height={320}
      compact={{ below: 440, width: 358, height: 312 }}
      theme={theme}
      className="look-pixeltunnel pt-diag-demo"
      initial={INITIAL_DIAG}
      poster={POSTER_DIAG}
      play="loop"
      fill
      cursor={{
        at: { wide: { x: 318, y: 248 }, compact: { x: 256, y: 274 } },
        ripple: true,
      }}
      script={diagScript}
      ariaLabel={t.aria}
    >
      {(s, _rect, layout) => {
        const isCompact = layout === 'compact';
        const phaseIndex = s.phase === 'fault' ? 0 : s.phase === 'patching' ? 1 : 2;
        const badgeTone: BadgeTone =
          s.phase === 'fixed' ? 'success' : s.phase === 'patching' ? 'accent' : 'danger';

        return (
          <Window
            chrome="win32"
            className="pt-diag-win"
            title={t.title}
            compactBar={isCompact}
            lead={<Activity size={13} strokeWidth={2} color="var(--ss-icon)" />}
            toolbar={<span className="pt-diag-tag">X-Ray</span>}
          >
            <div className="pt-diag-body">
              {/* 4-node health strip */}
              <div className="pt-nodes">
                {t.nodes.map((node, i) => {
                  const dotState =
                    i === 0 || i === 2
                      ? 'ok'
                      : s.phase === 'fixed'
                        ? 'ok'
                        : s.phase === 'patching'
                          ? 'warning'
                          : 'danger';
                  return (
                    <div key={node} className="pt-node">
                      <span className="pt-node__dot" data-state={dotState} />
                      <Text>{node}</Text>
                    </div>
                  );
                })}
              </div>

              {/* Focal X-Ray fault -> AutoFix card */}
              <div className="pt-xray" data-state={s.phase}>
                <div className="pt-xray__top">
                  <Badge
                    tone={badgeTone}
                    icon={
                      s.phase === 'fault' ? (
                        <AlertTriangle size={11} strokeWidth={2.2} />
                      ) : s.phase === 'patching' ? (
                        <Spinner />
                      ) : (
                        <Check size={11} strokeWidth={2.5} />
                      )
                    }
                  >
                    <Roll
                      active={phaseIndex}
                      items={[t.faultBadge, t.patchingBadge, t.fixedBadge]}
                    />
                  </Badge>
                </div>

                <div className="pt-xray__metrics">
                  <div className="pt-xray__kv">
                    <span className="pt-xray__label">{t.transportLabel}</span>
                    <span
                      className="pt-xray__val"
                      data-tone={s.transportFixed ? 'accent' : undefined}
                    >
                      <Roll
                        active={s.transportFixed ? 1 : 0}
                        items={[t.transportOld, t.transportNew]}
                      />
                    </span>
                  </div>

                  <div className="pt-xray__kv">
                    <span className="pt-xray__label">{t.latencyLabel}</span>
                    <span
                      className="pt-xray__val"
                      data-tone={s.latencyFixed ? 'success' : 'danger'}
                    >
                      <Roll
                        active={s.latencyFixed ? 1 : 0}
                        items={[t.latencyOld, t.latencyNew]}
                      />
                    </span>
                  </div>
                </div>

                <div className="pt-xray__actions">
                  <span className="pt-xray__hint">
                    <Roll
                      active={phaseIndex}
                      items={[t.hintFault, t.hintPatch, t.hintFixed]}
                    />
                  </span>

                  <Button
                    target="autofix-btn"
                    variant={s.phase === 'fixed' ? 'secondary' : 'primary'}
                    size="sm"
                  >
                    <States
                      active={phaseIndex}
                      panes={[
                        <>
                          <Wrench size={11} strokeWidth={2.2} />
                          <span>{t.btnFix}</span>
                        </>,
                        <>
                          <Spinner />
                          <span>{t.btnPatch}</span>
                        </>,
                        <>
                          <Check size={12} strokeWidth={2.4} color="var(--ss-success)" />
                          <span>{t.btnFixed}</span>
                        </>,
                      ]}
                    />
                  </Button>
                </div>
              </div>

              {/* Service check rows + bottom filler bleed */}
              <div className="pt-checks">
                <div className="pt-check-row">
                  <span className="pt-check-name">Antigravity API</span>
                  <span
                    className="pt-check-val"
                    data-ok={s.servicesFixed ? 'true' : 'false'}
                  >
                    <Roll
                      active={s.servicesFixed ? 1 : 0}
                      items={[t.svc1Bad, t.svc1Ok]}
                    />
                  </span>
                </div>

                <div className="pt-check-row">
                  <span className="pt-check-name">Claude API</span>
                  <span
                    className="pt-check-val"
                    data-ok={s.servicesFixed ? 'true' : 'false'}
                  >
                    <Roll
                      active={s.servicesFixed ? 1 : 0}
                      items={[t.svc2Bad, t.svc2Ok]}
                    />
                  </span>
                </div>
              </div>
            </div>
          </Window>
        );
      }}
    </Stage>
  );
}
