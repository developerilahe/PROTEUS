/**
 * Standalone URL Check tool (UIX-02): the existing UrlRiskEvaluator mounted
 * outside the investigation workspace. Same component, same endpoints
 * (POST /api/inspect-url, GET /api/url-inspections) — only the home changed.
 */

import type { ReactNode } from 'react';
import { UrlRiskEvaluator } from '../../components/UrlRiskEvaluator.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { PageHeader, Section } from '../ui/primitives.tsx';

export function UrlCheckPage(): ReactNode {
  return (
    <AppLayout context="URL Check">
      <div className="app-page">
        <PageHeader
          title="URL Check"
          description="Evaluate a single URL against DNS, RDAP, TLS, redirect and form signals."
        />
        <Section>
          <UrlRiskEvaluator />
        </Section>
      </div>
    </AppLayout>
  );
}
