/**
 * 404 page.
 *
 * Unknown paths land here instead of silently rendering the homepage, which
 * previously made every broken link look like a success.
 */

import type { ReactNode } from 'react';
import { Link } from '../router.tsx';

export function NotFoundPage({ path }: { path: string }): ReactNode {
  return (
    <div className="page-404">
      <div className="page-404-inner">
        <p className="page-404-code">404</p>
        <h1 className="page-404-title">Page not found</h1>
        <p className="page-404-body">
          The address does not match any page in PROTEUS. Check the URL, or go
          back to the scanner.
        </p>

        <code className="page-404-path">{path}</code>

        <div className="page-404-actions">
          <Link to="/" className="shell-btn is-primary">
            Go to scanner
          </Link>
          <Link to="/how-it-works" className="shell-btn">
            How It Works
          </Link>
        </div>

        <nav className="page-404-links" aria-label="Available pages">
          <Link to="/">Home</Link>
          <Link to="/how-it-works">How It Works</Link>
        </nav>
      </div>
    </div>
  );
}
