import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

test('scan status contract carries the owning organization', () => {
  const schema = source('../../core/schemas.py');
  assert.match(schema, /class ScanProgress\(BaseModel\):/);
  assert.match(schema, /organization_id: UUID \| None = None/);
  const app = source('../../app.py');
  assert.match(app, /organization_id=scan\.organization_id/);
  const dto = source('../src/types/proteus-api.ts');
  assert.match(dto, /organization_id\?: string \| null/);
});

test('scan page aligns the workspace before rendering scan data', () => {
  const page = source('../src/app/pages/ScanPage.tsx');
  assert.match(page, /switchOrganization\(statusPayload\.organization_id\)/);
  assert.match(page, /setAuthorizedOrg\(statusPayload\.organization_id/);
  assert.match(page, /const scanReady = scanId === 'demo-example-com' \|\| authorizedOrg === organizationId/);
  assert.match(page, /if \(!scanReady\)/);
  assert.doesNotMatch(page, /navigate\('\/', \{ replace: true \}\)/);
});
