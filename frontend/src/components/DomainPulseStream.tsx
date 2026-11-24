import { useEffect, useRef, useState } from 'react';

interface StreamObservation {
  id: string;
  prefix: string;
  highlight: string;
  suffix: string;
  vector: string;
  network: string;
  certificate: string;
  score: number;
  tier: 'CRITICAL' | 'HIGH' | 'WATCH' | 'LOW';
}

const STREAM_OBSERVATIONS: StreamObservation[] = [
  {
    id: 'obs-1',
    prefix: 'paypa',
    highlight: '1',
    suffix: '-resolution.com',
    vector: 'Digit Swap',
    network: 'AS13335 Cloudflare',
    certificate: "Let's Encrypt E5",
    score: 94,
    tier: 'CRITICAL',
  },
  {
    id: 'obs-2',
    prefix: 'signin-micros',
    highlight: '0',
    suffix: 'ftonline.com',
    vector: 'Zero Substitution',
    network: 'AS24940 Hetzner',
    certificate: 'ZeroSSL RSA',
    score: 92,
    tier: 'CRITICAL',
  },
  {
    id: 'obs-3',
    prefix: 'app',
    highlight: 'I',
    suffix: 'e-idverify.com',
    vector: 'Homoglyph',
    network: 'AS14061 DigitalOcean',
    certificate: 'ZeroSSL RSA',
    score: 89,
    tier: 'CRITICAL',
  },
  {
    id: 'obs-4',
    prefix: 'binanc',
    highlight: 'e-p2p',
    suffix: 'escrow.org',
    vector: 'P2P Kit',
    network: 'AS20473 Vultr',
    certificate: 'TLS 1.3',
    score: 90,
    tier: 'CRITICAL',
  },
  {
    id: 'obs-5',
    prefix: 'chase-',
    highlight: 'wirealerts',
    suffix: '.net',
    vector: 'Brand Lure',
    network: 'AS16509 Amazon AWS',
    certificate: 'Amazon RSA',
    score: 85,
    tier: 'HIGH',
  },
  {
    id: 'obs-6',
    prefix: 'coinb',
    highlight: '4',
    suffix: 'se-vaultauth.io',
    vector: 'Leetspeak',
    network: 'AS13335 Cloudflare',
    certificate: 'Google Trust',
    score: 82,
    tier: 'HIGH',
  },
  {
    id: 'obs-7',
    prefix: 'str',
    highlight: '1',
    suffix: 'pe-payoutportal.co',
    vector: 'TLD Pivot',
    network: 'AS63949 Akamai',
    certificate: "Let's Encrypt R10",
    score: 78,
    tier: 'HIGH',
  },
  {
    id: 'obs-8',
    prefix: 'okta-sso-',
    highlight: 'verifiy',
    suffix: '.com',
    vector: 'Insertion Typo',
    network: 'AS14061 DigitalOcean',
    certificate: 'CT Match',
    score: 71,
    tier: 'WATCH',
  },
  {
    id: 'obs-9',
    prefix: 'cl',
    highlight: '0',
    suffix: 'udflare-zerotrust.net',
    vector: 'Edge Spoof',
    network: 'AS24940 Hetzner',
    certificate: "Let's Encrypt E5",
    score: 64,
    tier: 'WATCH',
  },
  {
    id: 'obs-10',
    prefix: 'nv',
    highlight: '1d1a',
    suffix: '-drivershub.com',
    vector: 'Multi-Digit',
    network: 'AS212238 Datacamp',
    certificate: 'Sectigo DV',
    score: 87,
    tier: 'HIGH',
  },
  {
    id: 'obs-11',
    prefix: 'dhl-',
    highlight: 'customsclearance',
    suffix: '.info',
    vector: 'Logistics Lure',
    network: 'AS49505 Selectel',
    certificate: 'MX Active',
    score: 59,
    tier: 'WATCH',
  },
  {
    id: 'obs-12',
    prefix: 'fidell',
    highlight: 'ty',
    suffix: '-wealthdesk.com',
    vector: 'Char Repeat',
    network: 'Parked NS',
    certificate: 'No TLS',
    score: 38,
    tier: 'LOW',
  },
];

interface DomainPulseStreamProps {
  paused?: boolean;
}

function StreamSegment({ duplicate = false }: { duplicate?: boolean }) {
  return (
    <div className="obs-marquee-segment" aria-hidden={duplicate || undefined}>
      {STREAM_OBSERVATIONS.map((obs) => (
        <span key={`${duplicate ? 'dup-' : ''}${obs.id}`} className="obs-strip-item">
          <span className="obs-strip-domain">
            {obs.prefix}
            <span className="obs-strip-token">{obs.highlight}</span>
            {obs.suffix}
          </span>
          <span className="obs-strip-meta">
            {obs.vector} · {obs.network} · {obs.certificate}
          </span>
          <span className="obs-strip-score" data-tier={obs.tier}>
            {obs.score}
          </span>
          <span className="obs-strip-sep" aria-hidden="true">
            /
          </span>
        </span>
      ))}
    </div>
  );
}

export function DomainPulseStream({ paused = false }: DomainPulseStreamProps) {
  const rootRef = useRef<HTMLDivElement | null>(null);
  const [isVisible, setIsVisible] = useState<boolean>(true);
  const [isDocHidden, setIsDocHidden] = useState<boolean>(() =>
    typeof document !== 'undefined' ? document.hidden : false
  );

  useEffect(() => {
    const onVisibility = () => setIsDocHidden(document.hidden);
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (entry) setIsVisible(entry.isIntersecting);
      },
      { threshold: 0.05 }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const isAnimationPaused = paused || !isVisible || isDocHidden;

  return (
    <div
      ref={rootRef}
      className="obs-strip-stage"
      aria-label="Live domain observation telemetry stream"
    >
      <div className="obs-strip-head">
        <span className="obs-strip-heading">LIVE DOMAIN TELEMETRY</span>
        <span className="obs-strip-spec">CT / DNS / RDAP</span>
      </div>

      <div className="obs-marquee-viewport">
        <div className={`obs-marquee-track ${isAnimationPaused ? 'is-paused' : ''}`}>
          <StreamSegment />
          <StreamSegment duplicate />
        </div>
      </div>
    </div>
  );
}
