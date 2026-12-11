import { Check, Copy, ExternalLink, ShieldCheck } from 'lucide-react';
import {
  CLI_COMMANDS,
  interpolateTemplate,
  RELEASE_CONFIG,
  type InstallTabId,
  type ReleaseInfo,
  type SiteContent,
} from '../data/content';
import { useCopy } from '../lib/useCopy';

export interface InstallSectionProps {
  content: SiteContent;
  release: ReleaseInfo;
  activeTab: InstallTabId;
  onSelectTab: (tab: InstallTabId) => void;
}

function CopyableCode({
  id,
  label,
  code,
  copyAria,
  copiedId,
  copiedLabel,
  onCopy,
}: {
  id: string;
  label: string;
  code: string;
  copyAria: string;
  copiedId: string | null;
  copiedLabel: string;
  onCopy: (id: string, text: string) => void;
}) {
  const isCopied = copiedId === id;
  return (
    <div className="code-block-group">
      <div className="code-block-label">{label}</div>
      <div className="copyable">
        <pre tabIndex={0}>
          <code id={id}>{code}</code>
        </pre>
        <span className="copy-wrap">
          <button
            type="button"
            className={`copy-button${isCopied ? ' is-copied' : ''}`}
            aria-label={copyAria}
            onClick={() => onCopy(id, code)}
          >
            {isCopied ? (
              <Check size={15} strokeWidth={2.2} aria-hidden="true" />
            ) : (
              <Copy size={15} strokeWidth={2} aria-hidden="true" />
            )}
          </button>
          <span className="copy-tip mono" role="status" aria-live="polite">
            {isCopied ? copiedLabel : ''}
          </span>
        </span>
      </div>
    </div>
  );
}

export function InstallSection({
  content,
  release,
  activeTab,
  onSelectTab,
}: InstallSectionProps) {
  const { copiedId, copy } = useCopy();
  const { install, a11y } = content;
  const tabOrder: InstallTabId[] = ['win', 'unix', 'wsl', 'src'];

  const expectedHashLabel = interpolateTemplate(install.win.expectedHashLabel, {
    version: release.version,
  });

  return (
    <section className="band band-install" id="install" aria-labelledby="install-heading">
      <div className="container">
        <div className="grid-12 install-matrix">
          <div className="col-5 install-rail">
            <h2 id="install-heading">{install.sectionTitle}</h2>
            <p className="rail-sub">{install.sectionLead}</p>

            <div className="vertical-tablist" role="tablist" aria-label={a11y.installTabsLabel}>
              {tabOrder.map((id) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  id={`tab-os-${id}`}
                  aria-selected={activeTab === id}
                  className={`tab-btn${activeTab === id ? ' is-active' : ''}`}
                  onClick={() => onSelectTab(id)}
                >
                  <span className="tab-btn-title">{install.tabs[id]}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="col-7 install-stage">
            {activeTab === 'win' ? (
              <div className="terminal-plate" role="tabpanel" aria-labelledby="tab-os-win">
                <ol className="step-list">
                  <li>
                    {install.win.steps[0]}{' '}
                    <a
                      href={RELEASE_CONFIG.links.releases}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      {install.win.releasesLinkLabel}
                    </a>
                  </li>
                  <li>{install.win.steps[1]}</li>
                  <li>{install.win.steps[2]}</li>
                </ol>

                <CopyableCode
                  id="code-win-hash"
                  label={install.win.hashCommandLabel}
                  code={CLI_COMMANDS.winHash}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />

                <div className="sha-ledger">
                  <span className="sha-label mono" id="sha-release-label">
                    {expectedHashLabel}
                  </span>
                  <div className="sha-row">
                    <code className="sha-value mono" id="sha-expected-value">
                      {release.sha256}
                    </code>
                    <button
                      type="button"
                      className={`copy-button compact${copiedId === 'sha256-val' ? ' is-copied' : ''}`}
                      aria-label={a11y.copyShaLabel}
                      onClick={() => copy('sha256-val', release.sha256)}
                    >
                      {copiedId === 'sha256-val' ? (
                        <Check size={14} strokeWidth={2.2} aria-hidden="true" />
                      ) : (
                        <Copy size={14} strokeWidth={2} aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="trust-card" id="install-verify">
                  <div className="trust-card-head">
                    <ShieldCheck
                      size={18}
                      strokeWidth={2}
                      aria-hidden="true"
                      className="trust-icon"
                    />
                    <h3>{install.win.verifyCard.title}</h3>
                  </div>
                  <p>{install.win.verifyCard.body}</p>
                  <div className="trust-actions">
                    <a
                      className="btn-secondary btn-compact"
                      href={RELEASE_CONFIG.links.shaSums}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span>{install.win.verifyCard.actionSha}</span>
                      <ExternalLink size={13} strokeWidth={2} aria-hidden="true" />
                    </a>
                    <a
                      className="btn-secondary btn-compact"
                      href={RELEASE_CONFIG.links.sourceDir}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span>{install.win.verifyCard.actionSource}</span>
                      <ExternalLink size={13} strokeWidth={2} aria-hidden="true" />
                    </a>
                    <button
                      type="button"
                      className="btn-secondary btn-compact"
                      onClick={() => onSelectTab('src')}
                    >
                      <span>{install.win.verifyCard.actionBuild}</span>
                    </button>
                  </div>
                </div>
              </div>
            ) : null}

            {activeTab === 'unix' ? (
              <div className="terminal-plate" role="tabpanel" aria-labelledby="tab-os-unix">
                <p>{install.unix.description}</p>
                <CopyableCode
                  id="code-unix-install"
                  label={install.unix.installCmdLabel}
                  code={CLI_COMMANDS.unixInstall}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />
                <CopyableCode
                  id="code-unix-cmds"
                  label={install.unix.cliCmdsLabel}
                  code={install.unix.cliBlock}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />
              </div>
            ) : null}

            {activeTab === 'wsl' ? (
              <div className="terminal-plate" role="tabpanel" aria-labelledby="tab-os-wsl">
                <p>{install.wsl.description}</p>
                <CopyableCode
                  id="code-ps-proxy"
                  label={install.wsl.psCmdLabel}
                  code={CLI_COMMANDS.psProxyEnv}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />
                <p className="muted-note">{install.wsl.securityNote}</p>
              </div>
            ) : null}

            {activeTab === 'src' ? (
              <div className="terminal-plate" role="tabpanel" aria-labelledby="tab-os-src">
                <p>{install.src.description}</p>
                <CopyableCode
                  id="code-build-win"
                  label={install.src.buildCmdLabel}
                  code={CLI_COMMANDS.buildWin}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />
                <CopyableCode
                  id="code-go-test"
                  label={install.src.testCmdLabel}
                  code={CLI_COMMANDS.goTest}
                  copyAria={a11y.copyCommandLabel}
                  copiedId={copiedId}
                  copiedLabel={install.copied}
                  onCopy={copy}
                />
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </section>
  );
}
