import { useEffect, useMemo, useState } from 'react';
import {
  interpolateTemplate,
  PAC_CONFIG,
  type SiteContent,
} from '../data/content';
import { evaluateSmartPAC } from '../lib/pacEngine';

export interface SmartPacInspectorProps {
  content: SiteContent;
  externalHost?: string;
  externalTrigger?: number;
}

export function SmartPacInspector({
  content,
  externalHost,
  externalTrigger,
}: SmartPacInspectorProps) {
  const [inputValue, setInputValue] = useState<string>(PAC_CONFIG.defaultHost);
  const [evaluatedInput, setEvaluatedInput] = useState<string>(PAC_CONFIG.defaultHost);

  useEffect(() => {
    if (externalHost) {
      setInputValue(externalHost);
      setEvaluatedInput(externalHost);
    }
  }, [externalHost, externalTrigger]);

  const result = useMemo(() => evaluateSmartPAC(evaluatedInput), [evaluatedInput]);

  const { routing, a11y } = content;
  const reasonText = interpolateTemplate(routing.reasons[result.reasonKey], {
    rule: result.rule,
  });
  const verdictLabel = result.action === 'proxy' ? routing.verdictProxy : routing.verdictDirect;

  const traceRows = [
    { step: 1, name: routing.traceSteps.step1, out: 'DIRECT' },
    { step: 2, name: routing.traceSteps.step2, out: 'DIRECT' },
    { step: 3, name: routing.traceSteps.step3, out: 'PROXY' },
    { step: 4, name: routing.traceSteps.step4, out: 'DIRECT' },
    { step: 5, name: routing.traceSteps.step5, out: 'PROXY' },
    { step: 6, name: routing.traceSteps.step6, out: 'DIRECT' },
  ] as const;

  return (
    <section className="band band-routing" id="routing" aria-labelledby="routing-heading">
      <div className="container">
        <div className="section-head">
          <h2 id="routing-heading">{routing.sectionTitle}</h2>
          <p className="section-sub">{routing.sectionLead}</p>
        </div>

        <div className="grid-12 routing-grid">
          <div className="col-7 pac-workbench">
            <div className="pac-bar">
              <label htmlFor="pac-input">{routing.inputLabel}</label>
              <span className="mono pac-endpoint">{PAC_CONFIG.endpoint}</span>
            </div>

            <form
              className="pac-input-row"
              onSubmit={(e) => {
                e.preventDefault();
                setEvaluatedInput(inputValue);
              }}
            >
              <input
                id="pac-input"
                type="text"
                value={inputValue}
                placeholder={routing.inputPlaceholder}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="off"
                onChange={(e) => {
                  const next = e.target.value;
                  setInputValue(next);
                  setEvaluatedInput(next);
                }}
              />
              <button
                type="submit"
                className="btn-secondary pac-check-btn"
                id="pac-check-btn"
              >
                {routing.evaluateBtn}
              </button>
            </form>

            <div className="pac-presets" role="group" aria-label={a11y.pacPresetsLabel}>
              {PAC_CONFIG.presetChips.map((chip) => (
                <button
                  key={chip.host}
                  type="button"
                  className="preset-chip mono"
                  data-host={chip.host}
                  aria-pressed={result.host === chip.host}
                  onClick={() => {
                    setInputValue(chip.host);
                    setEvaluatedInput(chip.host);
                  }}
                >
                  {chip.label}
                </button>
              ))}
            </div>

            <div
              className="pac-result"
              id="pac-result"
              data-route={result.action}
              aria-live="polite"
            >
              <svg
                className="pac-conduit"
                id="pac-conduit"
                viewBox="0 0 560 72"
                width="100%"
                aria-hidden="true"
              >
                <rect className="conduit-box" x="4" y="21" width="66" height="30" rx="6" />
                <text className="conduit-label" x="37" y="40" textAnchor="middle">
                  CLIENT
                </text>

                <rect
                  className="conduit-box conduit-box-pac"
                  x="142"
                  y="21"
                  width="118"
                  height="30"
                  rx="6"
                />
                <text className="conduit-label" x="201" y="40" textAnchor="middle">
                  PAC :17890
                </text>

                <rect
                  className="conduit-box conduit-box-proxy"
                  x="382"
                  y="4"
                  width="174"
                  height="28"
                  rx="6"
                />
                <text
                  className="conduit-label conduit-label-proxy"
                  x="469"
                  y="22"
                  textAnchor="middle"
                >
                  PROXY / PWP-5
                </text>

                <rect
                  className="conduit-box conduit-box-direct"
                  x="382"
                  y="40"
                  width="174"
                  height="28"
                  rx="6"
                />
                <text
                  className="conduit-label conduit-label-direct"
                  x="469"
                  y="58"
                  textAnchor="middle"
                >
                  DIRECT / ISP
                </text>

                <path className="conduit-track conduit-track-in" d="M 70 36 L 142 36" />
                <path
                  className="conduit-track conduit-track-proxy"
                  d="M 260 31 C 318 31, 324 18, 382 18"
                />
                <path
                  className="conduit-track conduit-track-direct"
                  d="M 260 41 C 318 41, 324 54, 382 54"
                />

                <path className="conduit-pulse conduit-pulse-in" d="M 70 36 L 142 36" />
                <path
                  className="conduit-pulse conduit-pulse-proxy"
                  d="M 260 31 C 318 31, 324 18, 382 18"
                />
                <path
                  className="conduit-pulse conduit-pulse-direct"
                  d="M 260 41 C 318 41, 324 54, 382 54"
                />
              </svg>

              <div className="pac-verdict-row">
                <span className="flow-verdict mono" id="pac-flow-verdict">
                  {verdictLabel}
                </span>
                <code className="pac-return mono" id="pac-return-str">
                  &quot;{result.pacReturn}&quot;
                </code>
              </div>

              <ol className="pac-trace mono" id="pac-trace" aria-label={a11y.pacTraceLabel}>
                {traceRows.map((row) => (
                  <li
                    key={row.step}
                    data-step={row.step}
                    data-matched={result.step === row.step ? 'true' : undefined}
                  >
                    <span className="trace-idx">{row.step}</span>
                    <span className="trace-name">{row.name}</span>
                    <span className="trace-out">{row.out}</span>
                  </li>
                ))}
              </ol>

              <p className="pac-reason" id="pac-reason">
                {reasonText}
              </p>
            </div>

            <p className="pac-note">{routing.zeroDnsNote}</p>
          </div>

          <div className="col-5 modes-ledger">
            {routing.modes.map((mode) => (
              <article
                key={mode.id}
                className={`mode-row${mode.isDefault ? ' is-default' : ''}`}
              >
                <div className="mode-head">
                  <h3>{mode.title}</h3>
                  <span className="mode-tag mono">{mode.badge}</span>
                </div>
                <p>{mode.description}</p>
                <dl className="mode-specs mono">
                  {mode.specs.map((spec) => (
                    <div key={spec.label}>
                      <dt>{spec.label}</dt>
                      <dd>{spec.value}</dd>
                    </div>
                  ))}
                </dl>
              </article>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
