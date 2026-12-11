import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';
import { Reveal } from './Reveal.tsx';

interface SampleDomainOption {
  domain: string;
  scope: string;
}

const SAMPLE_DOMAINS: SampleDomainOption[] = [
  {
    domain: 'example.com',
    scope: '18 permutation vectors · Baseline probe',
  },
  {
    domain: 'pashabank.az',
    scope: 'Homoglyph & credential surface',
  },
  {
    domain: 'acmecorp.com',
    scope: 'Shared ASN & CT certificate cluster',
  },
];

interface ScannerCenterpieceProps {
  children: ReactNode;
}

function setControlledInputValue(input: HTMLInputElement, value: string): void {
  const nativeSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    'value'
  )?.set;
  if (nativeSetter) {
    nativeSetter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

export function ScannerCenterpiece({ children }: ScannerCenterpieceProps): ReactNode {
  const bandRef = useRef<HTMLDivElement | null>(null);
  const sampleRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [selectedSample, setSelectedSample] = useState<string>('');

  useEffect(() => {
    const band = bandRef.current;
    if (!band) return;

    const inputEl = band.querySelector('#brand-input') as HTMLInputElement | null;
    if (!inputEl) return;

    const syncFromInput = () => {
      const val = inputEl.value.trim().toLowerCase();
      const matched = SAMPLE_DOMAINS.find((s) => s.domain === val);
      setSelectedSample(matched ? matched.domain : '');
    };

    syncFromInput();
    inputEl.addEventListener('input', syncFromInput);
    return () => inputEl.removeEventListener('input', syncFromInput);
  }, []);

  const handleSelectSample = (domain: string) => {
    const band = bandRef.current;
    const inputEl = band?.querySelector('#brand-input') as HTMLInputElement | null;
    setSelectedSample(domain);
    if (inputEl) {
      setControlledInputValue(inputEl, domain);
      inputEl.focus();
    }
  };

  const handleSampleKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % SAMPLE_DOMAINS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + SAMPLE_DOMAINS.length) % SAMPLE_DOMAINS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = SAMPLE_DOMAINS.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    sampleRefs.current[nextIdx]?.focus();
  };

  const activeMeta =
    SAMPLE_DOMAINS.find((s) => s.domain === selectedSample)?.scope ??
    'Prefill CT, DNS & RDAP scan target';

  return (
    <div ref={bandRef} className="scanner-centerpiece">
      <div className="scanner-calm-stage" aria-hidden="true" />

      <div className="scanner-centerpiece-inner">
        <Reveal delayMs={40} direction="scale" className="scanner-workbench-col">
          <div className="scanner-workbench-slot">{children}</div>
        </Reveal>
        <Reveal delayMs={90} className="scanner-stream-col">
          <div className="sample-selector-stage">
            <div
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
                      onClick={() => handleSelectSample(sample.domain)}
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
          </div>
        </Reveal>
      </div>
    </div>
  );
}
