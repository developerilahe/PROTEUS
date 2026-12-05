// Real Vite UI -> FastAPI -> disposable PostgreSQL acceptance. No route mocks.
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require = createRequire(process.env.PEEP_PLAYWRIGHT_PACKAGE);
const { chromium } = require('playwright');
const config = JSON.parse(await fs.readFile(process.argv[2], 'utf8'));
const browser = await chromium.launch({ headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  await context.addCookies(config.cookies);
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    return ['127.0.0.1', 'localhost'].includes(url.hostname) ? route.continue() : route.abort();
  });
  page = await context.newPage();
  page.on('response', response => {
    if (response.status() >= 400) console.error(response.status(), response.url());
  });
  page.on('pageerror', error => console.error(error.message));
  await page.goto(`http://127.0.0.1:3000/scan/${config.scan}`);
  await page.getByRole('button', { name: 'Open saved report', exact: true }).click();
  const panel = page.getByRole('region', { name: 'Saved investigation report' });
  await panel.getByLabel('Report executive summary', { exact: true }).waitFor();
  await panel.screenshot({ path: path.join(config.out, `browser-${config.phase}-open.png`) });
  if (config.phase === 'error') {
    await panel.getByRole('button', { name: 'Download selected PDF', exact: true }).click();
    await panel.getByRole('alert').filter({ hasText: 'Snapshot evidence is no longer export-permitted' }).waitFor();
    await panel.screenshot({ path: path.join(config.out, 'browser-export-error.png') });
    console.log(JSON.stringify({ phase: config.phase, outcome: 'passed' }));
  } else {
  if (config.phase === 'edit') {
    await panel.getByLabel('Report executive summary', { exact: true }).fill('BROWSER-EDITED-NARRATIVE');
    await panel.getByRole('button', { name: 'Save draft version', exact: true }).click();
    await panel.getByText('New report version saved.', { exact: true }).waitFor();
    await panel.screenshot({ path: path.join(config.out, 'browser-edit-saved.png') });
  } else {
    await panel.getByText(/Stale report:/).waitFor();
    await panel.screenshot({ path: path.join(config.out, 'browser-stale.png') });
    await panel.getByRole('button', { name: 'Save with current evidence', exact: true }).click();
    await panel.getByText('New report version saved.', { exact: true }).waitFor();
  }
  for (const version of ['1', config.phase === 'edit' ? '2' : '3']) {
    await panel.getByLabel('Report version', { exact: true }).selectOption(version);
    await panel.getByText(new RegExp(`Version ${version} ·`)).waitFor();
    for (const mode of ['executive', 'detailed']) {
      await panel.getByLabel('Report presentation', { exact: true }).selectOption(mode);
      const waiting = page.waitForEvent('download');
      await panel.getByRole('button', { name: 'Download selected PDF', exact: true }).click();
      const download = await waiting;
      await download.saveAs(path.join(config.out, `browser-${config.phase}-v${version}-${mode}.pdf`));
      await panel.getByText('PDF downloaded. No additional AI quota used.', { exact: true }).waitFor();
    }
  }
  await panel.screenshot({ path: path.join(config.out, `browser-${config.phase}-download.png`) });
  if (config.phase === 'refresh') {
    await panel.getByRole('button', { name: 'Finalize report', exact: true }).click();
    await panel.getByText('Report finalized.', { exact: true }).waitFor();
    await panel.screenshot({ path: path.join(config.out, 'browser-finalized.png') });
  }
  console.log(JSON.stringify({ phase: config.phase, outcome: 'passed' }));
  }
} catch (error) {
  console.error(await page?.locator('body').innerText());
  await page?.screenshot({ path: path.join(config.out, 'browser-error.png') });
  throw error;
} finally {
  await browser.close();
}
