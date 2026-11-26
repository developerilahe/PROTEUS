/** Write Cloudflare Pages redirects after the frontend production build.
 *  Requires an approved HTTPS backend origin; does not hardcode a domain.
 */
import { writeFileSync } from 'node:fs';

const origin = (process.env.PROTEUS_API_ORIGIN || '').replace(/\/$/, '');
if (!origin.startsWith('https://') || origin.includes('localhost') || origin.includes('127.0.0.1')) {
  throw new Error('PROTEUS_API_ORIGIN must be an approved HTTPS origin');
}

const content = `/api/* ${origin}/api/:splat 200\n/* /index.html 200\n`;
writeFileSync(new URL('../frontend/dist/_redirects', import.meta.url), content);
console.log('Wrote frontend/dist/_redirects with the approved HTTPS API origin');
