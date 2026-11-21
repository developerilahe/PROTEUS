import { useState } from 'react';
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

const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    title: 'Lookalike & Impersonation Discovery',
    description:
      'Maps high-risk lookalike domain variations across typosquatting, Unicode homoglyphs, and credential-lure patterns while filtering out inactive noise automatically.',
    detail: '17 deterministic permutation techniques',
  },
  {
    num: '02',
    title: 'Early Staging & Drift Detection',
    description:
      'Monitors newly registered infrastructure, DNS record mutations, and TLS certificate issuances to flag phishing staging before customers are targeted.',
    detail: 'Continuous infrastructure delta tracking',
  },
  {
    num: '03',
    title: 'PROTEUS Trust Network',
    description:
      'Connects verified threat indicators across participating institutions so hosting clusters and registrar patterns identified on one organization shield peers early.',
    detail: 'Cross-organization early warning',
  },
  {
    num: '04',
    title: 'One-Click Evidence & Takedown Readiness',
    description:
      'Compiles structured incident dossiers, registrar and hosting abuse packets, and CSV, JSON, or MISP exports ready for immediate legal and SOC escalation.',
    detail: 'Registrar, host & SIEM-ready output',
  },
];

const PRICING_TIERS: PricingTier[] = [
  {
    id: 'growth',
    name: 'Growth / Brand Watch',
    price: '$490',
    cadence: '/ mo',
    summary:
      'Continuous protection for fast-growing digital teams defending a primary customer-facing brand.',
    features: [
      'Single flagship brand monitoring',
      'Automated lookalike domain discovery',
      'Daily DNS and TLS drift alerts',
      'CSV and JSON incident exports',
    ],
    ctaLabel: 'Start with Brand Watch',
  },
  {
    id: 'enterprise',
    name: 'Enterprise Shield',
    badge: 'Most Popular',
    price: '$1,490',
    cadence: '/ mo',
    summary:
      'Full-spectrum domain intelligence and rapid takedown readiness for security and fraud teams.',
    features: [
      'Multi-brand portfolio up to 15 domains',
      'Real-time staging & infrastructure alerts',
      'Automated registrar takedown packets',
      'SIEM, Splunk, and MISP integration',
    ],
    ctaLabel: 'Start Enterprise Shield',
    featured: true,
  },
  {
    id: 'consortium',
    name: 'Consortium & Trust Network',
    price: 'Custom',
    cadence: 'Annual License',
    summary:
      'Dedicated institutional deployment for banks, telcos, payment networks, and holding groups.',
    features: [
      'Unlimited subsidiaries and brand domains',
      'Cross-sector Trust Network early-warning feed',
      'Pre-transaction domain risk lookup API',
      'Dedicated compliance & audit reporting',
    ],
    ctaLabel: 'Request Institutional License',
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
          <text x="16" y="67" className="proteus-svg-meta">17 permutation techniques</text>
        </g>

        {/* Node 2 */}
        <g transform="translate(296, 30)">
          <rect width="220" height="84" rx="8" fill="#101318" stroke="#1E2430" />
          <text x="16" y="25" className="proteus-svg-kicker">02 · LIVE RESOLUTION</text>
          <text x="16" y="47" className="proteus-svg-title">DNS, RDAP &amp; TLS</text>
          <text x="16" y="67" className="proteus-svg-meta">Registrar · ASN · SSL probe</text>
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
  const [inquiryOpen, setInquiryOpen] = useState<boolean>(false);
  const [orgName, setOrgName] = useState<string>('');
  const [workEmail, setWorkEmail] = useState<string>('');
  const [inquiryError, setInquiryError] = useState<string | null>(null);
  const [inquirySent, setInquirySent] = useState<boolean>(false);

  const handleInquirySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedOrg = orgName.trim();
    const trimmedEmail = workEmail.trim();
    if (!trimmedOrg) {
      setInquiryError('Please enter your institution or organization name.');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setInquiryError('Please enter a valid work email address.');
      return;
    }
    setInquiryError(null);
    setInquirySent(true);
  };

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
                Institutional brand protection built for early disruption
              </h2>

              <div className="proteus-overview-copy">
                <p>
                  <strong>PROTEUS</strong> is an institutional-grade brand protection and
                  lookalike domain intelligence platform built for banks, fintechs, telecoms,
                  and digital enterprises. It discovers impersonation portals across DNS,
                  certificate logs, and shared hosting infrastructure before phishing kits go
                  active against customers.
                </p>
                <p>
                  Every risk assessment is produced deterministically from live network
                  telemetry and structural domain evidence—preventing customer fraud loss and
                  accelerating takedown response without relying on costly third-party AI APIs.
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
              Deterministic detection from domain generation to takedown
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

      {/* Commercial Licensing / Enterprise Pricing */}
      <section
        id="pricing"
        className="proteus-band proteus-pricing-band"
        aria-label="Enterprise Pricing"
      >
        <div className="proteus-band-inner">
          <div className="proteus-section-head">
            <p className="proteus-section-kicker">Commercial Licensing</p>
            <h2 className="proteus-section-title">
              Enterprise plans structured for institutional security teams
            </h2>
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
                  onClick={() => {
                    if (tier.id === 'consortium') {
                      setInquiryOpen((prev) => !prev);
                      setInquirySent(false);
                      setInquiryError(null);
                    } else {
                      onSelectScanner();
                    }
                  }}
                >
                  {tier.ctaLabel}
                </button>
              </article>
            ))}
          </div>

          {inquiryOpen && (
            <div
              className="proteus-inquiry-panel"
              role="region"
              aria-label="Institutional licensing request"
            >
              {inquirySent ? (
                <div className="proteus-inquiry-confirm">
                  <div>
                    <h3 className="proteus-inquiry-title">Institutional request recorded</h3>
                    <p className="proteus-inquiry-note">
                      Our security architecture team will follow up with{' '}
                      <span className="proteus-mono-inline">{workEmail}</span> regarding
                      Consortium &amp; Trust Network deployment for{' '}
                      <strong>{orgName}</strong>.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="proteus-inquiry-close"
                    onClick={() => setInquiryOpen(false)}
                  >
                    Done
                  </button>
                </div>
              ) : (
                <form className="proteus-inquiry-form" onSubmit={handleInquirySubmit}>
                  <div className="proteus-inquiry-copy">
                    <h3 className="proteus-inquiry-title">
                      Request Consortium &amp; Trust Network Briefing
                    </h3>
                    <p className="proteus-inquiry-note">
                      Share your institution details for multi-entity licensing and Trust
                      Network API access.
                    </p>
                  </div>

                  <div className="proteus-inquiry-fields">
                    <input
                      type="text"
                      aria-label="Organization or institution name"
                      placeholder="Institution / Organization"
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                    />
                    <input
                      type="email"
                      aria-label="Work email address"
                      placeholder="security@institution.com"
                      value={workEmail}
                      onChange={(e) => setWorkEmail(e.target.value)}
                    />
                    <button type="submit" className="proteus-inquiry-submit">
                      Submit Request
                    </button>
                  </div>
                  {inquiryError && (
                    <div className="proteus-inquiry-error">{inquiryError}</div>
                  )}
                </form>
              )}
            </div>
          )}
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
            <a href="#pricing">Pricing</a>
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
