import { Check } from 'lucide-react';

interface ProteusLandingSectionsProps {
  onSelectScanner: () => void;
  onOpenHowItWorks: () => void;
}

interface CapabilityItem {
  num: string;
  title: string;
  description: string;
  detail: string;
}

interface PricingTier {
  id: string;
  name: string;
  badge?: string;
  price: string;
  cadence: string;
  summary: string;
  features: string[];
  ctaLabel: string;
  featured?: boolean;
}

// Copy rule for this page: describe only capabilities that exist in this
// repository. Anything not yet built is either omitted or explicitly labelled
// "Planned". Do not reintroduce continuous-monitoring, alerting, Trust Network,
// billing, or SIEM claims until those systems exist.
const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    title: 'Lookalike & Impersonation Discovery',
    description:
      'Generates lookalike candidates across typosquatting, Unicode homoglyphs, combosquats and risky TLDs, then scores each one from explicit, inspectable signals rather than an opaque model.',
    detail: 'Deterministic permutation families, not guesswork',
  },
  {
    num: '02',
    title: 'Evidence-Backed Scoring & Provenance',
    description:
      'Every finding carries its signals, points and supporting evidence text. Results are labelled by source — live observation, offline fixture, stale, unknown or display-only heuristic — and are never presented as equivalent.',
    detail: 'Fixture / live / stale / synthetic stay distinct',
  },
  {
    num: '03',
    title: 'Change Detection Between Scans',
    description:
      'Re-running a scan compares new observations against recorded ones and reports genuine changes. Detection happens when a scan runs; there is no background monitoring or scheduled alerting in this build.',
    detail: 'Manual rescan comparison, live data required',
  },
  {
    num: '04',
    title: 'Evidence Dossier & Takedown Draft',
    description:
      'Compiles a per-domain dossier with DNS, RDAP, TLS and inspection evidence, plus CSV, JSON and MISP exports and a takedown notice draft your team can review and send.',
    detail: 'CSV · JSON · MISP · takedown notice text',
  },
];

const PRICING_TIERS: PricingTier[] = [
  {
    id: 'growth',
    name: 'Growth / Brand Watch',
    price: 'TBC',
    cadence: 'Pricing not set',
    summary:
      'Intended entry packaging for a team defending one customer-facing brand.',
    features: [
      'Lookalike discovery for one brand',
      'Offline and live-enriched scans',
      'CSV and JSON exports',
      'Evidence dossier and takedown draft',
    ],
    ctaLabel: 'Try the scanner',
  },
  {
    id: 'enterprise',
    name: 'Enterprise Shield',
    badge: 'Indicative',
    price: 'TBC',
    cadence: 'Pricing not set',
    summary:
      'Intended packaging for security and fraud teams working several brands.',
    features: [
      'Multiple brands (one scan per brand)',
      'MISP export',
      'Hosting cluster and geo map',
      'Planned: scheduled monitoring and alerts',
    ],
    ctaLabel: 'Try the scanner',
    featured: true,
  },
  {
    id: 'consortium',
    name: 'Consortium & Trust Network',
    price: 'TBC',
    cadence: 'Pricing not set',
    summary:
      'Concept packaging for multi-entity deployments. Not available.',
    features: [
      'Planned: multi-entity deployments',
      'Planned: SSO and audit export',
      'Planned: pre-transaction lookup API',
      'Planned: compliance reporting',
    ],
    ctaLabel: 'See what works today',
  },
];

function MinimalArchitectureSvg() {
  return (
    <div className="proteus-arch-frame" aria-hidden="true">
      <svg
        viewBox="0 0 540 290"
        className="proteus-arch-svg"
        xmlns="http://www.w3.org/2000/svg"
      >
        {/* Subtle grid */}
        <g stroke="#141822" strokeWidth="1">
          <line x1="0" y1="72" x2="540" y2="72" />
          <line x1="0" y1="145" x2="540" y2="145" />
          <line x1="0" y1="218" x2="540" y2="218" />
          <line x1="180" y1="0" x2="180" y2="290" />
          <line x1="360" y1="0" x2="360" y2="290" />
        </g>

        {/* Clean orthogonal connection lines */}
        <path
          d="M 244 72 H 296 M 406 114 V 145 H 134 V 176 M 244 218 H 296"
          fill="none"
          stroke="#222838"
          strokeWidth="1.5"
        />

        {/* Animated subtle indigo pulse along pipeline */}
        <path
          d="M 244 72 H 296 M 406 114 V 145 H 134 V 176 M 244 218 H 296"
          fill="none"
          stroke="#4246ce"
          strokeWidth="1.8"
          strokeLinecap="round"
          className="proteus-arch-flow"
        />

        {/* Node 1 */}
        <g transform="translate(24, 30)">
          <rect width="220" height="84" rx="8" fill="#101318" stroke="#1E2430" />
          <text x="16" y="25" className="proteus-svg-kicker">01 · TARGET INTAKE</text>
          <text x="16" y="47" className="proteus-svg-title">Brand &amp; URL Vectoring</text>
          <text x="16" y="67" className="proteus-svg-meta">Deterministic candidate generation</text>
        </g>

        {/* Node 2 */}
        <g transform="translate(296, 30)">
          <rect width="220" height="84" rx="8" fill="#101318" stroke="#1E2430" />
          <text x="16" y="25" className="proteus-svg-kicker">02 · LIVE RESOLUTION</text>
          <text x="16" y="47" className="proteus-svg-title">DNS, RDAP &amp; TLS</text>
          <text x="16" y="67" className="proteus-svg-meta">Registrar · ASN · CT records</text>
        </g>

        {/* Node 3 */}
        <g transform="translate(24, 176)">
          <rect width="220" height="84" rx="8" fill="#101318" stroke="#1E2430" />
          <text x="16" y="25" className="proteus-svg-kicker">03 · RISK TELEMETRY</text>
          <text x="16" y="47" className="proteus-svg-title">Severity &amp; Geo Map</text>
          <text x="16" y="67" className="proteus-svg-meta">0–100 scoring · locations</text>
        </g>

        {/* Node 4 */}
        <g transform="translate(296, 176)">
          <rect width="220" height="84" rx="8" fill="#151921" stroke="#4246ce" />
          <text x="16" y="25" className="proteus-svg-kicker">04 · RESPONSE</text>
          <text x="16" y="47" className="proteus-svg-title">Dossier &amp; Takedown</text>
          <text x="16" y="67" className="proteus-svg-meta">Abuse packet · MISP / JSON</text>
        </g>
      </svg>
    </div>
  );
}

export function ProteusLandingSections({
  onSelectScanner,
  onOpenHowItWorks,
}: ProteusLandingSectionsProps) {
  return (
    <div className="proteus-landing-flow">
      {/* Executive Summary + Minimal Architectural Pipeline */}
      <section
        id="overview"
        className="proteus-band proteus-overview-band"
        aria-label="About Proteus"
      >
        <div className="proteus-band-inner">
          <div className="proteus-overview-grid">
            <div className="proteus-overview-content">
              <p className="proteus-section-kicker">Executive Summary</p>
              <h2 className="proteus-section-title">
                Brand intelligence built for evidence, not guesswork
              </h2>

              <div className="proteus-overview-copy">
                <p>
                  <strong>PROTEUS</strong> is a brand protection and lookalike
                  domain intelligence workspace. Starting from a brand domain, it
                  generates impersonation candidates, optionally resolves live
                  DNS, RDAP and TLS data, optionally inspects candidate sites, and
                  presents the evidence in an analyst dossier.
                </p>
                <p>
                  Scoring is deterministic and explainable: every point comes from
                  a named signal with supporting evidence. Results are labelled by
                  source, so fixture data, live observations, stale readings and
                  display-only heuristics are never blurred into a single
                  authoritative threat score.
                </p>
              </div>
            </div>

            <div className="proteus-overview-visual">
              <MinimalArchitectureSvg />
            </div>
          </div>
        </div>
      </section>

      {/* Key Capabilities */}
      <section
        id="capabilities"
        className="proteus-band proteus-capabilities-band"
        aria-label="Key Capabilities"
      >
        <div className="proteus-band-inner">
          <div className="proteus-section-head">
            <p className="proteus-section-kicker">Platform Capabilities</p>
            <h2 className="proteus-section-title">
              What the current build actually does
            </h2>
          </div>

          <div className="proteus-capabilities-grid">
            {CAPABILITIES.map((cap) => (
              <article key={cap.num} className="proteus-cap-card">
                <div className="proteus-cap-num">{cap.num}</div>
                <h3 className="proteus-cap-title">{cap.title}</h3>
                <p className="proteus-cap-desc">{cap.description}</p>
                <div className="proteus-cap-detail">{cap.detail}</div>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Commercial packaging (not yet purchasable) */}
      <section
        id="pricing"
        className="proteus-band proteus-pricing-band"
        aria-label="Planned Commercial Packaging"
      >
        <div className="proteus-band-inner">
          <div className="proteus-section-head">
            <p className="proteus-section-kicker">Commercial Licensing</p>
            <h2 className="proteus-section-title">
              Packaging under consideration
            </h2>
            <p className="proteus-pricing-disclaimer">
              No plans are currently available for purchase and no prices have
              been set. The tiers below describe intended packaging only; items
              marked “Planned” are not implemented.
            </p>
          </div>

          <div className="proteus-pricing-grid">
            {PRICING_TIERS.map((tier) => (
              <article
                key={tier.id}
                className={`proteus-pricing-card ${tier.featured ? 'is-featured' : ''}`}
              >
                <div className="proteus-pricing-top">
                  <div className="proteus-pricing-head">
                    <h3 className="proteus-pricing-name">{tier.name}</h3>
                    {tier.badge && (
                      <span className="proteus-pricing-flag">{tier.badge}</span>
                    )}
                  </div>

                  <div className="proteus-pricing-figure">
                    <span className="proteus-pricing-amount">{tier.price}</span>
                    <span className="proteus-pricing-cadence">{tier.cadence}</span>
                  </div>

                  <p className="proteus-pricing-summary">{tier.summary}</p>
                </div>

                <ul className="proteus-pricing-features">
                  {tier.features.map((feat) => (
                    <li key={feat}>
                      <Check size={14} className="proteus-pricing-check" aria-hidden="true" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>

                <button
                  type="button"
                  className={`proteus-pricing-cta ${tier.featured ? 'is-primary' : ''}`}
                  onClick={onSelectScanner}
                >
                  {tier.ctaLabel}
                </button>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Compact Footer */}
      <footer className="proteus-footer">
        <div className="proteus-footer-inner">
          <div className="proteus-footer-brand">
            <span className="proteus-footer-wordmark">PROTEUS</span>
            <span className="proteus-footer-sep" aria-hidden="true">
              ·
            </span>
            <span className="proteus-footer-copy">
              Brand Impersonation &amp; Domain Intelligence
            </span>
          </div>

          <nav className="proteus-footer-links" aria-label="Footer navigation">
            <a href="#demo-dashboard">Demo</a>
            <a href="#overview">Overview</a>
            <a href="#capabilities">Capabilities</a>
            <a href="#pricing">Packaging</a>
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
