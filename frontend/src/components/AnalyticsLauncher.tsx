import { useEffect, useRef, useState } from 'react';
import { BarChart3 } from 'lucide-react';
import { Stage2AnalyticsView } from './Stage2AnalyticsView';
import type { ScanResultsDto } from '../types/proteus-api.ts';

/**
 * Builds a structurally valid empty ScanResultsDto for the current brand.
 * Contains zero fabricated IPs, ASNs, scores, clusters or geo points — only
 * empty collections and explicit "UNASSESSED" placeholders so
 * Stage2AnalyticsView renders clean empty states on every tab.
 */
export function createEmptyScanResults(brand: string): ScanResultsDto {
  return {
    scan_id: 'empty-preview',
    brand,
    scan_pass: 1,
    online_enrich: false,
    inspect_websites: false,
    generated: 0,
    tiers: { CRITICAL: 0, HIGH: 0, WATCH: 0, LOW: 0 },
    impact: {
      harm_category: 'UNASSESSED',
      triage_hours: 0,
      exposure_low: '—',
      exposure_high: '—',
      defensive_cost: '—',
      note: 'No completed scan is available yet.',
    },
    findings: [],
    geo: [],
    clusters: [],
    discovery_candidates: [],
    discovery_candidates_total: 0,
    discovery_candidates_total_is_exact: true,
    evidence_tier_counts: {},
    completed_at: new Date().toISOString(),
  };
}

interface AnalyticsLauncherProps {
  brand: string;
  results?: ScanResultsDto | null;
  className?: string;
}

/**
 * Self-contained Analytics trigger + Stage2 overlay.
 * Drop <AnalyticsLauncher brand={brandInput} results={scanResults} /> into
 * any top-bar / workbench control area. Clicking opens Stage2AnalyticsView
 * immediately — real scan data if available, clean empty DTO otherwise.
 */
export function AnalyticsLauncher({ brand, results, className }: AnalyticsLauncherProps) {
  const [open, setOpen] = useState(false);
  const [activeResults, setActiveResults] = useState<ScanResultsDto | null>(null);
  const [selectedDomain, setSelectedDomain] = useState<string>('');
  const openingRef = useRef(false);

  const openAnalytics = () => {
    if (openingRef.current) return;
    openingRef.current = true;
    const source = results ?? createEmptyScanResults(brand);
    setActiveResults(source);
    setSelectedDomain(source.findings[0]?.domain ?? '');
    setOpen(true);
    if (typeof window !== 'undefined') {
      window.requestAnimationFrame(() => {
        openingRef.current = false;
      });
    } else {
      openingRef.current = false;
    }
  };

  const closeAnalytics = () => setOpen(false);

  // Escape closes the overlay
  useEffect(() => {
    if (!open || typeof window === 'undefined') return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);

  // Lock body scroll while the overlay is mounted
  useEffect(() => {
    if (!open || typeof document === 'undefined') return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, [open]);

  return (
    <>
      <button
        type="button"
        className={`wb-btn-sm wb-analytics-trigger${className ? ` ${className}` : ''}`}
        onClick={openAnalytics}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label="Open scan analytics"
      >
        <BarChart3 size={13} aria-hidden="true" />
        <span>Analytics</span>
      </button>

      {open && activeResults && (
        <div
          className="wb-analytics-view"
          role="dialog"
          aria-modal="true"
          aria-label="Scan analytics"
        >
          <Stage2AnalyticsView
            brand={activeResults.brand}
            results={activeResults}
            selectedDomain={selectedDomain}
            onSelectDomain={setSelectedDomain}
            onReturnToMap={closeAnalytics}
            onExitScan={closeAnalytics}
          />
        </div>
      )}
    </>
  );
}