import { useRef, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';
import { Reveal } from './Reveal.tsx';

interface SampleDomainOption {
  domain: string;
  scope: string;
}

const SAMPLE_DOMAINS: SampleDomainOption[] = [
  {
    domain: 'example.com',
    scope: 'Homoglyph, typosquat, bit-flip & TLD-swap preview',
  },
  {
    domain: 'pashabank.az',
    scope: 'IDN confusables & regional TLD permutation vectors',
  },
  {
    domain: 'acmecorp.com',
    scope: 'Lexical lookalike surface · Unverified preview',
  },
];

interface ScannerCenterpieceProps {
  children: ReactNode;
  target: string;
  onSelectTarget: (domain: string) => void;
  hasActivePreview?: boolean;
  previewContent?: ReactNode;
}

export function ScannerCenterpiece({
  children,
  target,
  onSelectTarget,
  hasActivePreview = false,
  previewContent = null,
}: ScannerCenterpieceProps): ReactNode {
  const sampleRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const normalizedTarget = target.trim().toLowerCase();
  const selectedSample =
    SAMPLE_DOMAINS.find((s) => s.domain === normalizedTarget)?.domain ?? '';

  const handleSampleKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % SAMPLE_DOMAINS.length;
    else if (e.key === 'ArrowLeft')
      nextIdx = (idx - 1 + SAMPLE_DOMAINS.length) % SAMPLE_DOMAINS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = SAMPLE_DOMAINS.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    sampleRefs.current[nextIdx]?.focus();
  };

  const activeMeta =
    SAMPLE_DOMAINS.find((s) => s.domain === selectedSample)?.scope ??
    'Prefill domain target for client permutation preview or live scan';

  return (
    <div className={`scanner-centerpiece${hasActivePreview ? ' has-preview-scan' : ''}`}>
      <div className="scanner-calm-stage" aria-hidden="true" />

      <div className="scanner-centerpiece-inner">
        <Reveal delayMs={40} direction="scale" className="scanner-workbench-col">
          <div className={`scanner-workbench-slot${hasActivePreview ? ' has-preview-scan' : ''}`}>
            {children}
            {hasActivePreview && previewContent ? (
              <div className="scanner-preview-portal">{previewContent}</div>
            ) : null}
          </div>
        </Reveal>
        <Reveal delayMs={90} className="scanner-stream-col">
          <div
            className="sample-selector-stage"
            role="region"
            aria-label="Interactive sample domains"
          >
            <div className="sample-selector-row">
              <span className="sample-selector-kicker">SAMPLE TARGETS</span>
              <div
                className="sample-selector-list"
                role="group"
                aria-label="Choose a sample domain"
              >
                {SAMPLE_DOMAINS.map((sample, idx) => {
                  const isActive = selectedSample === sample.domain;
                  return (
                    <button
                      key={sample.domain}
                      ref={(el) => {
                        sampleRefs.current[idx] = el;
                      }}
                      type="button"
                      className={`sample-selector-btn ${isActive ? 'is-active' : ''}`}
                      aria-pressed={isActive}
                      onClick={() => onSelectTarget(sample.domain)}
                      onKeyDown={(e) => handleSampleKeyDown(e, idx)}
                    >
                      {sample.domain}
                    </button>
                  );
                })}
              </div>
            </div>
            <p className="sample-selector-meta">{activeMeta}</p>
          </div>
        </Reveal>
      </div>
    </div>
  );
}
