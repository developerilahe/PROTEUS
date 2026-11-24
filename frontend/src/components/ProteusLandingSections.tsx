import { useState, type CSSProperties } from 'react';
import { ArrowRight, ArrowUpRight } from 'lucide-react';
import { Reveal } from './Reveal.tsx';

interface ProteusLandingSectionsProps {
  onSelectScanner: () => void;
  onOpenHowItWorks: () => void;
}

interface PipelineStage {
  num: string;
  label: string;
  title: string;
}

interface CapabilityItem {
  num: string;
  title: string;
}

interface EditionTier {
  id: string;
  index: string;
  name: string;
  ctaLabel: string;
  featured?: boolean;
}

const PIPELINE_STAGES: PipelineStage[] = [
  {
    num: '01',
    label: 'Permutations',
    title: 'Domain & Lookalike Generation',
  },
  {
    num: '02',
    label: 'Resolution',
    title: 'Live DNS, RDAP & Certificate Checks',
  },
  {
    num: '03',
    label: 'Scoring',
    title: 'Transparent Risk Scoring',
  },
  {
    num: '04',
    label: 'Dossier',
    title: 'Analyst Dossier & Takedown',
  },
];

const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    title: 'Lookalike & Impersonation Discovery',
  },
  {
    num: '02',
    title: 'Evidence-Backed Scoring',
  },
  {
    num: '03',
    title: 'Change Detection Between Scans',
  },
  {
    num: '04',
    title: 'Evidence Dossier & Takedown',
  },
];

const EDITION_TIERS: EditionTier[] = [
  {
    id: 'growth',
    index: '01',
    name: 'Brand Watch',
    ctaLabel: 'Try Scanner',
  },
  {
    id: 'enterprise',
    index: '02',
    name: 'Security Team',
    ctaLabel: 'Try Scanner',
    featured: true,
  },
  {
    id: 'consortium',
    index: '03',
    name: 'Organization Workspace',
    ctaLabel: 'Open Walkthrough',
  },
];

export function ProteusLandingSections({
  onSelectScanner,
  onOpenHowItWorks,
}: ProteusLandingSectionsProps) {
  const [activeIdx, setActiveIdx] = useState<number>(0);
  const currentStage = PIPELINE_STAGES[activeIdx];
  const railStyle = { '--arch-idx': activeIdx } as CSSProperties;

  return (
    <div className="proteus-landing-flow">
      {/* Chapter 04 — Evidence Architecture: Horizontal Sliding Glider Track */}
      <section
        id="overview"
        className="proteus-band proteus-band-charcoal"
        aria-label="Evidence Architecture"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <h2 className="proteus-section-title">Evidence Architecture</h2>
              <button
                type="button"
                className="studio-btn-obsidian"
                onClick={onOpenHowItWorks}
              >
                <span>Open 3D Walkthrough</span>
                <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </Reveal>

          <Reveal delayMs={60}>
            <div className="proteus-arch-rail" style={railStyle}>
              <div
                className="proteus-arch-stops"
                role="tablist"
                aria-label="Architecture stages"
              >
                {PIPELINE_STAGES.map((stage, idx) => {
                  const isActive = idx === activeIdx;
                  return (
                    <button
                      key={stage.num}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      className={`proteus-arch-stop ${isActive ? 'is-active' : ''}`}
                      onClick={() => setActiveIdx(idx)}
                      onMouseEnter={() => setActiveIdx(idx)}
                    >
                      <span className="proteus-arch-stop-num">{stage.num}</span>
                      <span className="proteus-arch-stop-label">{stage.label}</span>
                    </button>
                  );
                })}
              </div>

              <div className="proteus-arch-track" aria-hidden="true">
                <div className="proteus-arch-glider" />
              </div>

              <div
                key={currentStage.num}
                className="proteus-arch-stage"
                role="tabpanel"
                aria-live="polite"
              >
                <span className="proteus-arch-stage-num">{currentStage.num}</span>
                <h3 className="proteus-arch-stage-title">{currentStage.title}</h3>
                <button
                  type="button"
                  className="studio-btn-telemetry"
                  onClick={onOpenHowItWorks}
                >
                  <span>Inspect Stage</span>
                  <ArrowUpRight size={14} className="studio-btn-icon" aria-hidden="true" />
                </button>
              </div>
            </div>
          </Reveal>
        </div>
      </section>

      {/* Chapter 05 — Capabilities: Clean Minimalist Spread on Obsidian */}
      <section
        id="capabilities"
        className="proteus-band proteus-band-obsidian"
        aria-label="Platform Capabilities"
      >
        <div className="proteus-band-inner">
          <div className="proteus-cap-layout">
            <Reveal>
              <div className="proteus-cap-sticky">
                <h2 className="proteus-section-title">
                  Platform Capabilities
                </h2>
                <button
                  type="button"
                  className="studio-btn-amber"
                  onClick={onSelectScanner}
                >
                  <span>Test a domain</span>
                  <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
              </div>
            </Reveal>

            <div className="proteus-cap-gallery">
              {CAPABILITIES.map((cap, idx) => (
                <Reveal
                  key={cap.num}
                  delayMs={idx * 65}
                  className={idx % 2 === 1 ? 'proteus-cap-offset' : undefined}
                >
                  <button
                    type="button"
                    className="proteus-cap-spread-item"
                    onClick={onSelectScanner}
                  >
                    <div className="proteus-cap-spread-head">
                      <span className="proteus-cap-num">{cap.num}</span>
                      <ArrowUpRight size={16} className="proteus-cap-arrow" aria-hidden="true" />
                    </div>
                    <div className="proteus-cap-title">{cap.title}</div>
                  </button>
                </Reveal>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Chapter 06 — Editions & Access: Clean Minimalist Index */}
      <section
        id="pricing"
        className="proteus-band proteus-band-charcoal"
        aria-label="Editions and Workspace Access"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <h2 className="proteus-section-title">Editions &amp; Access</h2>
            </div>
          </Reveal>

          <div className="proteus-license-list">
            {EDITION_TIERS.map((tier, idx) => (
              <Reveal key={tier.id} delayMs={idx * 70}>
                <article
                  className={`proteus-license-row ${tier.featured ? 'is-featured' : ''}`}
                >
                  <span className="proteus-license-index">{tier.index}</span>
                  <h3 className="proteus-license-name">{tier.name}</h3>
                  <div className="proteus-license-action">
                    <button
                      type="button"
                      className={tier.featured ? 'studio-btn-primary' : 'studio-btn-obsidian'}
                      onClick={
                        tier.id === 'consortium' ? onOpenHowItWorks : onSelectScanner
                      }
                    >
                      <span>{tier.ctaLabel}</span>
                      <ArrowRight size={14} className="studio-btn-icon" aria-hidden="true" />
                    </button>
                  </div>
                </article>
              </Reveal>
            ))}
          </div>
        </div>
      </section>

      {/* Chapter 07 — Closing Finale on Obsidian */}
      <section className="proteus-band proteus-closing-obsidian" aria-label="Launch PROTEUS">
        <div className="proteus-band-inner">
          <Reveal direction="scale">
            <div className="proteus-closing-grid">
              <h2 className="proteus-closing-title">
                Trace every lookalike domain to its evidence.
              </h2>
              <div className="proteus-closing-actions">
                <button
                  type="button"
                  className="studio-btn-primary"
                  onClick={onSelectScanner}
                >
                  <span className="studio-btn-label">Open Domain Scanner</span>
                  <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="studio-btn-obsidian"
                  onClick={onOpenHowItWorks}
                >
                  <span>Launch 3D Walkthrough</span>
                  <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
              </div>
            </div>
          </Reveal>
        </div>
      </section>

      {/* Studio Footer */}
      <footer className="proteus-footer">
        <div className="proteus-footer-inner">
          <span className="proteus-footer-wordmark">PROTEUS</span>

          <nav className="proteus-footer-links" aria-label="Footer navigation">
            <a href="#demo-dashboard">Specimen</a>
            <a href="#proteus-workbench">Scanner</a>
            <a href="#overview">Architecture</a>
            <a href="#capabilities">Capabilities</a>
            <a href="#pricing">Editions</a>
            <a
              href="/how-it-works"
              onClick={(e) => {
                e.preventDefault();
                onOpenHowItWorks();
              }}
            >
              How It Works
            </a>
          </nav>

          <div className="proteus-footer-legal">
            &copy; {new Date().getFullYear()} PROTEUS
          </div>
        </div>
      </footer>
    </div>
  );
}
