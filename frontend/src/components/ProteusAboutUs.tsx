interface ProteusAboutUsProps {
  onStartScan: () => void;
  onBackTop: () => void;
  onBackHome: () => void;
}

const PRINCIPLES = [
  {
    title: 'Evidence Labelled by Source',
    body: 'Every finding is tagged as live observation, offline fixture, stale, unknown, or display-only heuristic, and its score is the sum of explicit signals you can inspect. Fixture data is never presented as observed intelligence.',
  },
  {
    title: 'Complete Infrastructure Context',
    body: 'Instead of jumping between separate WHOIS, DNS, and IP lookup tools, analysts get registrar ownership, abuse contacts, ASN hosting clusters, and regional maps in a single dossier.',
  },
  {
    title: 'Deterministic & Independent',
    body: 'Risk scoring runs strictly on structural rules and, when live lookup is enabled, public DNS, RDAP and TLS data. The same inputs produce the same score, with no third-party AI service in the scoring path.',
  },
];

export function ProteusAboutUs({
  onStartScan,
  onBackTop,
  onBackHome,
}: ProteusAboutUsProps) {
  return (
    <div className="about-page-wrap">
      <section id="about-us" className="about-section" aria-label="About Us">
        <div className="about-inner">
          <div className="about-grid">
            <div className="about-lead">
              <p className="about-kicker">About Us</p>
              <h2 className="about-title">
                Practical domain intelligence built for teams defending real brands
              </h2>
            </div>

            <div className="about-narrative">
              <p>
                <strong>PROTEUS</strong> surfaces active lookalike domains before phishing campaigns
                reach customers—combining permutation discovery with DNS, RDAP, and TLS inspection.
              </p>
              <p>
                Live lookups are opt-in and time-bounded; offline scans run deterministically
                against the local fixture with every score tied directly to inspectable evidence.
              </p>
            </div>
          </div>

          <div className="about-principles">
            {PRINCIPLES.map((item) => (
              <article key={item.title} className="about-principle-card">
                <h3 className="about-principle-title">{item.title}</h3>
                <p className="about-principle-body">{item.body}</p>
              </article>
            ))}
          </div>

          <div className="about-cta-bar">
            <div>
              <h3 className="about-cta-title">Test PROTEUS on your own domain</h3>
              <p className="about-cta-copy">
                Return to the main workspace to run a lookalike discovery scan.
              </p>
            </div>
            <div className="about-cta-actions">
              <button type="button" className="about-btn-secondary" onClick={onBackTop}>
                Back to 3D Walkthrough
              </button>
              <button type="button" className="about-btn-primary" onClick={onStartScan}>
                Scan Your Domain
              </button>
            </div>
          </div>
        </div>
      </section>

      <footer className="proteus-footer">
        <div className="proteus-footer-inner">
          <div className="proteus-footer-brand">
            <span className="proteus-footer-wordmark">PROTEUS</span>
            <span className="proteus-footer-sep" aria-hidden="true">·</span>
            <span className="proteus-footer-copy">
              Brand Impersonation &amp; Domain Intelligence
            </span>
          </div>

          <nav className="proteus-footer-links" aria-label="Footer navigation">
            <a
              href="/"
              onClick={(e) => {
                e.preventDefault();
                onBackHome();
              }}
            >
              Home
            </a>
            <a href="#about-us">About Us</a>
          </nav>

          <div className="proteus-footer-legal">
            &copy; {new Date().getFullYear()} PROTEUS
          </div>
        </div>
      </footer>
    </div>
  );
}
