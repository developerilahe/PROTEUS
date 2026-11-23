/**
 * `/how-it-works` — the full-screen 3D pipeline walkthrough plus the About Us
 * narrative. The walkthrough is a full-bleed takeover with its own Home
 * control, so it intentionally renders outside the public shell bar (a shell
 * header would push its 100vh canvas into overflow).
 */

import type { ReactNode } from 'react';
import { ProteusBriefing3D } from '../../components/ProteusBriefing3D.tsx';
import { ProteusAboutUs } from '../../components/ProteusAboutUs.tsx';
import { navigate } from '../router.tsx';

export function BriefingPage(): ReactNode {
  return (
    <>
      <ProteusBriefing3D onBackHome={() => navigate('/')} />
      <ProteusAboutUs
        onStartScan={() => {
          navigate('/');
          window.setTimeout(() => {
            document
              .getElementById('proteus-workbench')
              ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            const input = document.getElementById('brand-input') as HTMLInputElement | null;
            input?.focus();
          }, 150);
        }}
        onBackTop={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
        onBackHome={() => navigate('/')}
      />
    </>
  );
}
