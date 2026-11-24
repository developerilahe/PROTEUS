import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Reveal } from './Reveal.tsx';

interface ScannerCenterpieceProps {
  children: ReactNode;
}

const PRESET_DOMAINS = ['example.com', 'pashabank.az', 'acmecorp.com'] as const;

interface LiveMutation {
  family: string;
  domain: string;
}

function deriveLiveMutations(raw: string): LiveMutation[] {
  const cleaned =
    raw.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0] || 'example.com';
  const dotIdx = cleaned.indexOf('.');
  const stem = dotIdx > 0 ? cleaned.slice(0, dotIdx) : cleaned;
  const tld = dotIdx > 0 ? cleaned.slice(dotIdx) : '.com';

  const homoglyph = stem
    .replace(/l/i, 'I')
    .replace(/o/i, '0')
    .replace(/a/i, 'а');
  const mutatedGlyph = homoglyph === stem ? `${stem}i` : homoglyph;

  const swapStem =
    stem.length > 3
      ? `${stem.slice(0, 2)}${stem[3]}${stem[2]}${stem.slice(4)}`
      : `${stem}${stem.slice(-1)}`;

  return [
    {
      family: 'Combosquatting',
      domain: `${stem}-login${tld}`,
    },
    {
      family: 'Homoglyph',
      domain: `${mutatedGlyph}${tld}`,
    },
    {
      family: 'Transposition',
      domain: `${swapStem}${tld}`,
    },
    {
      family: 'TLD Swap',
      domain: `${stem}${tld === '.io' ? '.co' : '.io'}`,
    },
  ];
}

export function ScannerCenterpiece({ children }: ScannerCenterpieceProps): ReactNode {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const [typedDomain, setTypedDomain] = useState<string>('');
  const [inputFocused, setInputFocused] = useState<boolean>(false);

  useEffect(() => {
    const root = hostRef.current;
    if (!root) return;

    const syncFromDom = () => {
      const brandEl = root.querySelector('#brand-input') as HTMLInputElement | null;
      if (brandEl) setTypedDomain(brandEl.value);
    };

    const onFocusIn = (e: FocusEvent) => {
      if ((e.target as HTMLElement | null)?.id === 'brand-input') {
        setInputFocused(true);
      }
    };
    const onFocusOut = (e: FocusEvent) => {
      if ((e.target as HTMLElement | null)?.id === 'brand-input') {
        setInputFocused(false);
      }
    };

    syncFromDom();
    root.addEventListener('input', syncFromDom);
    root.addEventListener('change', syncFromDom);
    root.addEventListener('focusin', onFocusIn);
    root.addEventListener('focusout', onFocusOut);
    return () => {
      root.removeEventListener('input', syncFromDom);
      root.removeEventListener('change', syncFromDom);
      root.removeEventListener('focusin', onFocusIn);
      root.removeEventListener('focusout', onFocusOut);
    };
  }, []);

  const applyPreset = (preset: string) => {
    const root = hostRef.current;
    if (!root) return;
    const input = root.querySelector('#brand-input') as HTMLInputElement | null;
    if (!input) return;

    const nativeSetter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      'value'
    )?.set;
    if (nativeSetter) {
      nativeSetter.call(input, preset);
    } else {
      input.value = preset;
    }
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.focus();
  };

  const trimmed = typedDomain.trim();
  const mutations = useMemo(() => deriveLiveMutations(trimmed), [trimmed]);

  return (
    <div ref={hostRef} className="scanner-centerpiece">
      <div className="scanner-centerpiece-inner">
        <Reveal direction="scale" className="scanner-stage-col">
          <div
            className={`scanner-mutation-stage ${inputFocused ? 'is-focused' : ''} ${trimmed ? 'has-target' : ''}`}
          >
            <div className="scanner-mutation-head">
              <span className="scanner-mutation-label">Permutation preview</span>
              <span className="scanner-mutation-target">
                {trimmed || 'example.com'}
              </span>
            </div>

            <div className="scanner-mutation-list" aria-live="polite">
              {mutations.map((m, idx) => (
                <div
                  key={m.family}
                  className="scanner-mutation-row"
                  data-family-tone={
                    m.family === 'Combosquatting' || m.family === 'Homoglyph'
                      ? 'amber'
                      : 'cyan'
                  }
                  style={{ transitionDelay: `${idx * 35}ms` }}
                >
                  <span className="scanner-mutation-domain">{m.domain}</span>
                  <span className="scanner-mutation-family">{m.family}</span>
                </div>
              ))}
            </div>

            <div className="scanner-presets">
              <span className="scanner-presets-label">Samples:</span>
              <div className="scanner-preset-row">
                {PRESET_DOMAINS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    className={`scanner-preset-link ${trimmed.toLowerCase() === preset ? 'is-selected' : ''}`}
                    onClick={() => applyPreset(preset)}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </Reveal>

        <Reveal delayMs={70} className="scanner-workbench-col">
          <div className="scanner-workbench-slot">{children}</div>
        </Reveal>
      </div>
    </div>
  );
}
