import test from 'node:test';
import assert from 'node:assert/strict';
import { deliveryStatus, reportPath } from '../src/lib/delivery.ts';

test('HTTP acknowledgement never claims SIEM ingestion or incident creation', () => {
  assert.match(deliveryStatus('acknowledged'), /HTTP accepted/);
  assert.match(deliveryStatus('acknowledged'), /not verified/);
  assert.match(deliveryStatus('policy_blocked'), /permission/);
  assert.match(deliveryStatus('unknown'), /Unknown/);
});

test('report download paths encode scope and reject unsupported output formats', () => {
  assert.equal(reportPath('org/one', 'case', 'case/id', 'pdf'),
    '/api/organizations/org%2Fone/reports/case/case%2Fid?format=pdf');
  assert.throws(() => reportPath('org', 'case', 'id', 'html'));
});
