import React from 'react';
import { AlertCircle, Check, FileCode2, Power, Radio } from 'lucide-react';
import {
  Badge,
  Bar,
  Button,
  Collapse,
  Roll,
  Spinner,
  Stage,
  States,
  Stream,
  Text,
  Window,
} from '../kit';
import type { Act, BadgeTone } from '../kit';
import '../look.css';
import './HeroDemo.css';

export type DemoProps = { theme: 'dark' | 'light'; lang: 'ru' | 'en' };

type TunnelPhase = 'idle' | 'probing' | 'connected';

interface HeroScene extends Record<string, unknown> {
  phase: TunnelPhase;
  synced: boolean;
  errorOpen: boolean;
  answerOpen: boolean;
  words: number;
  applied: boolean;
}

const CODE_LINES = [
  {
    num: 1,
    tokens: [
      { text: 'const ', kind: 'kw' as const },
      { text: 'wait', kind: 'fn' as const },
      { text: ' = ' },
      { text: 'Math.min', kind: 'fn' as const },
      { text: '(ms * ' },
      { text: '2', kind: 'num' as const },
      { text: ', ' },
      { text: '4000', kind: 'num' as const },
      { text: ');' },
    ],
  },
  {
    num: 2,
    tokens: [
      { text: 'await ', kind: 'kw' as const },
      { text: 'sleep', kind: 'fn' as const },
      { text: '(wait + ' },
      { text: 'jitter', kind: 'fn' as const },
      { text: '(' },
      { text: '120', kind: 'num' as const },
      { text: '));' },
    ],
  },
  {
    num: 3,
    tokens: [
      { text: 'return ', kind: 'kw' as const },
      { text: 'stream', kind: 'fn' as const },
      { text: '.resume(lastId);' },
    ],
  },
] as const;

const TOTAL_TOKENS = CODE_LINES.reduce((acc, l) => acc + l.tokens.length, 0);

const INITIAL_SCENE: HeroScene = {
  phase: 'idle',
  synced: false,
  errorOpen: true,
  answerOpen: false,
  words: 0,
  applied: false,
};

const POSTER_SCENE: HeroScene = {
  phase: 'connected',
  synced: true,
  errorOpen: false,
  answerOpen: true,
  words: TOTAL_TOKENS,
  applied: true,
};

const COPY = {
  en: {
    aria: 'Antigravity IDE HTTP 403 error resolved live via PixelTunnel without restarting the IDE',
    ideTitle: 'Antigravity IDE',
    promptTag: 'Agent',
    prompt: 'Fix retry backoff in stream.ts',
    errTitle: 'Region blocked',
    errMsg: 'User location is not supported for the API use',
    answerTitle: 'stream.ts · patch ready',
    applied: 'Applied · 0 restarts',
    idle: 'Idle',
    probing: 'Probing…',
    connected: 'Connected · PWP-5',
    pacReady: 'Smart PAC · :17890',
    synced: 'AG_LS_PROXY synced',
    connect: 'Connect',
    connecting: 'Connecting…',
    disconnect: 'Disconnect',
    pingIdle: '— ms',
    pingLive: '42 ms',
  },
  ru: {
    aria: 'Ошибка HTTP 403 в Antigravity IDE исправляется через PixelTunnel без перезапуска IDE',
    ideTitle: 'Antigravity IDE',
    promptTag: 'Агент',
    prompt: 'Исправь retry-бэкофф в stream.ts',
    errTitle: 'Регион заблокирован',
    errMsg: 'User location is not supported for the API use',
    answerTitle: 'stream.ts · патч готов',
    applied: 'Применено · без перезапуска',
    idle: 'Отключён',
    probing: 'Подбор узла…',
    connected: 'Подключён · PWP-5',
    pacReady: 'Smart PAC · :17890',
    synced: 'AG_LS_PROXY синхр.',
    connect: 'Включить',
    connecting: 'Подключение…',
    disconnect: 'Остановить',
    pingIdle: '— мс',
    pingLive: '42 мс',
  },
} as const;

async function heroScript(a: Act<HeroScene>): Promise<void> {
  const restPt = a.layout === 'compact' ? { x: 292, y: 274 } : { x: 382, y: 318 };

  // Beat 1: Calm opening — IDE shows HTTP 403, PixelTunnel is Idle
  a.put(INITIAL_SCENE);
  await a.wait(1450);

  // Beat 2: Cursor moves to PixelTunnel Connect button and presses it
  await a.click({ at: 'connect-btn', x: 0.78, y: 0.58 });
  a.set({ phase: 'probing' });

  // Move cursor slightly off the button so label stays completely clear
  void a.move(restPt, { duration: 480 });
  await a.wait(980);

  // Beat 3: Status morphs to Connected · PWP-5, AG_LS_PROXY syncs without IDE restart
  a.set({ phase: 'connected' });
  await a.wait(280);
  a.set({ synced: true });
  await a.wait(520);

  // Beat 4: IDE error dismisses cleanly and AI agent streams live code fix
  a.set({ errorOpen: false });
  await a.wait(260);
  a.set({ answerOpen: true, words: 0 });
  await a.wait(160);

  for (let w = 2; w <= TOTAL_TOKENS; w += 2) {
    a.set({ words: Math.min(TOTAL_TOKENS, w) });
    await a.wait(115);
  }
  a.set({ words: TOTAL_TOKENS });
  await a.wait(260);
  a.set({ applied: true });

  // Hold payoff cleanly for ~2.6s
  await a.wait(2600);

  // Visible cause reset: cursor clicks Disconnect to return cleanly to Beat 1
  await a.click({ at: 'connect-btn', x: 0.78, y: 0.58 });
  a.set({ phase: 'idle', synced: false, applied: false });
  void a.move(restPt, { duration: 440 });
  await a.wait(240);
  a.set({ answerOpen: false });
  await a.wait(280);
  a.set({ words: 0, errorOpen: true });
  await a.wait(700);
}

export function HeroDemo({ theme, lang }: DemoProps): React.JSX.Element {
  const t = COPY[lang];

  return (
    <Stage<HeroScene>
      width={680}
      height={400}
      compact={{ below: 540, width: 358, height: 372 }}
      theme={theme}
      className="look-pixeltunnel pt-hero-demo"
      initial={INITIAL_SCENE}
      poster={POSTER_SCENE}
      play="loop"
      fill
      cursor={{
        at: { wide: { x: 382, y: 318 }, compact: { x: 292, y: 274 } },
        ripple: true,
      }}
      script={heroScript}
      ariaLabel={t.aria}
    >
      {(s, _rect, layout) => {
        const isCompact = layout === 'compact';
        const phaseIndex = s.phase === 'idle' ? 0 : s.phase === 'probing' ? 1 : 2;
        const badgeTone: BadgeTone =
          s.phase === 'connected' ? 'success' : s.phase === 'probing' ? 'accent' : 'neutral';

        return (
          <>
            {/* Hero Object: Antigravity IDE Window */}
            <Window
              chrome="ide"
              className="pt-ide"
              title={t.ideTitle}
              compactBar={isCompact}
              toolbar={
                <div className="pt-ide__tabs">
                  <span className="pt-ide__tab" data-active="true">
                    <FileCode2 size={11} strokeWidth={1.8} />
                    stream.ts
                  </span>
                  {!isCompact && <span className="pt-ide__tab">agent.ts</span>}
                </div>
              }
              sidebar={
                !isCompact ? (
                  <>
                    <div className="pt-ide__file-row" data-active="true">
                      <FileCode2 size={12} strokeWidth={1.8} color="var(--ss-accent)" />
                      <span className="pt-ide__file-name">stream.ts</span>
                    </div>
                    <div className="pt-ide__file-row">
                      <Bar w={58} h={5} tone={2} />
                    </div>
                    <div className="pt-ide__file-row">
                      <Bar w={44} h={5} tone={2} />
                    </div>
                    <div className="pt-ide__file-row">
                      <Bar w={66} h={5} tone={2} />
                    </div>
                    <div className="pt-ide__file-row">
                      <Bar w={50} h={5} tone={1} />
                    </div>
                    <div className="pt-ide__file-row">
                      <Bar w={60} h={5} tone={1} />
                    </div>
                  </>
                ) : undefined
              }
              sidebarWidth={112}
            >
              <div className="pt-ide__pane">
                {/* Real focal user prompt */}
                <div className="pt-prompt">
                  <span className="pt-prompt__tag">{t.promptTag}</span>
                  <Text>{t.prompt}</Text>
                </div>

                {/* Beat 1–2: Region block HTTP 403 error banner */}
                <Collapse open={s.errorOpen}>
                  <div className="pt-error-box">
                    <div className="pt-error-head">
                      <span className="pt-error-title">
                        <AlertCircle size={13} strokeWidth={2} />
                        {t.errTitle}
                      </span>
                      <span className="pt-error-code">HTTP 403</span>
                    </div>
                    <div className="pt-error-msg">{t.errMsg}</div>
                  </div>
                </Collapse>

                {/* Beat 4: Live streamed code fix (no IDE restart) */}
                <Collapse open={s.answerOpen}>
                  <div className="pt-answer">
                    <div className="pt-answer-head">
                      <span className="pt-answer-dot" />
                      <Text>{t.answerTitle}</Text>
                    </div>
                    <div className="pt-code-card">
                      <Stream lines={CODE_LINES} visibleWords={s.words} />
                    </div>
                    <div
                      className="pt-answer-foot"
                      style={{ opacity: s.applied ? 1 : 0 }}
                    >
                      <Check size={12} strokeWidth={2.4} />
                      <span>{t.applied}</span>
                    </div>
                  </div>
                </Collapse>

                {/* Calm filler lines at bottom of IDE so bottom bleed crops only filler */}
                {!isCompact && (
                  <div className="pt-filler-stack">
                    <Bar w={164} h={5} tone={1} />
                    <Bar w={118} h={5} tone={1} />
                    <Bar w={142} h={5} tone={1} />
                  </div>
                )}
              </div>
            </Window>

            {/* Satellite Object: Native Win32 PixelTunnel Window */}
            <Window
              chrome="win32"
              className="pt-sat"
              title="PixelTunnel"
              compactBar
              toolbar={<span className="pt-sat__ver">v4.2</span>}
            >
              <div className="pt-sat__body">
                {isCompact ? (
                  <div className="pt-sat__compact-row">
                    <Badge
                      tone={badgeTone}
                      dot={s.phase !== 'probing'}
                      icon={s.phase === 'probing' ? <Spinner /> : undefined}
                      className="pt-sat__status-badge"
                    >
                      <Roll
                        active={phaseIndex}
                        items={[t.idle, t.probing, t.connected]}
                      />
                    </Badge>
                    <span
                      className="pt-sat__ping"
                      data-live={s.phase === 'connected' ? 'true' : 'false'}
                    >
                      {s.phase === 'connected' ? t.pingLive : t.pingIdle}
                    </span>
                  </div>
                ) : (
                  <>
                    <div className="pt-sat__status-row">
                      <Badge
                        tone={badgeTone}
                        dot={s.phase !== 'probing'}
                        icon={s.phase === 'probing' ? <Spinner /> : undefined}
                        className="pt-sat__status-badge"
                      >
                        <Roll
                          active={phaseIndex}
                          items={[t.idle, t.probing, t.connected]}
                        />
                      </Badge>
                    </div>

                    <div className="pt-sat__spark">
                      <svg
                        className="pt-sat__spark-svg"
                        viewBox="0 0 118 20"
                        aria-hidden="true"
                      >
                        <polyline
                          className="pt-sat__spark-line"
                          data-live={s.phase === 'connected' ? 'true' : 'false'}
                          points={
                            s.phase === 'connected'
                              ? '2,15 18,12 34,14 52,7 70,10 88,5 104,8 116,6'
                              : '2,15 116,15'
                          }
                        />
                      </svg>
                      <span
                        className="pt-sat__ping"
                        data-live={s.phase === 'connected' ? 'true' : 'false'}
                      >
                        {s.phase === 'connected' ? t.pingLive : t.pingIdle}
                      </span>
                    </div>
                  </>
                )}

                {/* Zero-restart AG_LS_PROXY sync strip */}
                <div
                  className="pt-sat__sync"
                  data-synced={s.synced ? 'true' : 'false'}
                >
                  <Radio size={11} strokeWidth={2} />
                  <Roll active={s.synced ? 1 : 0} items={[t.pacReady, t.synced]} />
                </div>

                {/* Single in-place Connect / Disconnect button */}
                <Button
                  target="connect-btn"
                  variant={s.phase === 'connected' ? 'secondary' : 'primary'}
                  className="pt-sat__btn"
                >
                  <States
                    active={phaseIndex}
                    panes={[
                      <>
                        <Power size={12} strokeWidth={2.2} />
                        <span>{t.connect}</span>
                      </>,
                      <>
                        <Spinner />
                        <span>{t.connecting}</span>
                      </>,
                      <>
                        <span className="pt-sat__btn-dot" />
                        <span>{t.disconnect}</span>
                      </>,
                    ]}
                  />
                </Button>
              </div>
            </Window>
          </>
        );
      }}
    </Stage>
  );
}
