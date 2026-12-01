import { ArrowUpRight } from 'lucide-react';
import { HowItWorksShowcase3D } from './HowItWorksShowcase3D.tsx';

interface ProteusAboutUsProps {
  onStartScan: () => void;
  onBackTop: () => void;
  onBackHome: () => void;
}

export function ProteusAboutUs({
  onStartScan,
  onBackTop,
  onBackHome,
}: ProteusAboutUsProps) {
  return (
    <div className="about-page-wrap">
      <section id="about-us" className="about-section" aria-label="Pipeline Architecture">
        <div className="about-inner">
          <div className="proteus-section-head">
            <div className="proteus-cap-head-copy">
              <p className="about-kicker">HOW IT WORKS</p>
              <h2 className="proteus-section-title">Pipeline Architecture</h2>
            </div>
            <button
              type="button"
              className="studio-btn-obsidian"
              onClick={onBackTop}
            >
              <span>Back to 3D Walkthrough</span>
              <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
            </button>
          </div>

          <HowItWorksShowcase3D
            onOpenWalkthrough={onBackTop}
            onStartScan={onStartScan}
          />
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
