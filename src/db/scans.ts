import { and, desc, eq } from 'drizzle-orm';
import { db } from './index.ts';
import { scans, users } from './schema.ts';
import { getOrCreateUser } from './users.ts';
import type { ScanResults } from '../../server/types.ts';

export interface SavedScanSummary {
  scan_id: string;
  brand: string;
  scan_pass: number;
  online_enrich: boolean;
  inspect_websites: boolean;
  generated: number;
  findings_count: number;
  tiers: Record<string, number>;
  created_at: string;
  completed_at: string;
}

export async function saveUserScan(params: {
  uid: string;
  email: string;
  displayName?: string | null;
  results: ScanResults;
}): Promise<SavedScanSummary> {
  const { uid, email, displayName, results } = params;
  try {
    const userRow = await getOrCreateUser(uid, email, displayName);
    const completedDate = results.completed_at
      ? new Date(results.completed_at)
      : new Date();

    const [saved] = await db
      .insert(scans)
      .values({
        scanId: results.scan_id,
        userId: userRow.id,
        brand: results.brand,
        scanPass: results.scan_pass,
        onlineEnrich: results.online_enrich,
        inspectWebsites: results.inspect_websites,
        status: 'complete',
        generatedCount: results.generated,
        findingsCount: results.findings.length,
        tiersJson: results.tiers as unknown as Record<string, number>,
        impactJson: results.impact as unknown as Record<string, unknown>,
        resultsJson: results as unknown as Record<string, unknown>,
        completedAt: completedDate,
      })
      .onConflictDoUpdate({
        target: scans.scanId,
        set: {
          brand: results.brand,
          scanPass: results.scan_pass,
          onlineEnrich: results.online_enrich,
          inspectWebsites: results.inspect_websites,
          status: 'complete',
          generatedCount: results.generated,
          findingsCount: results.findings.length,
          tiersJson: results.tiers as unknown as Record<string, number>,
          impactJson: results.impact as unknown as Record<string, unknown>,
          resultsJson: results as unknown as Record<string, unknown>,
          completedAt: completedDate,
        },
      })
      .returning({
        scanId: scans.scanId,
        brand: scans.brand,
        scanPass: scans.scanPass,
        onlineEnrich: scans.onlineEnrich,
        inspectWebsites: scans.inspectWebsites,
        generatedCount: scans.generatedCount,
        findingsCount: scans.findingsCount,
        tiersJson: scans.tiersJson,
        createdAt: scans.createdAt,
        completedAt: scans.completedAt,
      });

    return {
      scan_id: saved.scanId,
      brand: saved.brand,
      scan_pass: saved.scanPass,
      online_enrich: saved.onlineEnrich,
      inspect_websites: saved.inspectWebsites,
      generated: saved.generatedCount,
      findings_count: saved.findingsCount,
      tiers: saved.tiersJson,
      created_at: saved.createdAt.toISOString(),
      completed_at: saved.completedAt.toISOString(),
    };
  } catch (error) {
    console.error('Database query failed in saveUserScan:', error);
    throw new Error('Failed to save scan results.', { cause: error });
  }
}

export async function listUserScans(uid: string): Promise<SavedScanSummary[]> {
  try {
    const rows = await db
      .select({
        scanId: scans.scanId,
        brand: scans.brand,
        scanPass: scans.scanPass,
        onlineEnrich: scans.onlineEnrich,
        inspectWebsites: scans.inspectWebsites,
        generatedCount: scans.generatedCount,
        findingsCount: scans.findingsCount,
        tiersJson: scans.tiersJson,
        createdAt: scans.createdAt,
        completedAt: scans.completedAt,
      })
      .from(scans)
      .innerJoin(users, eq(scans.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(scans.completedAt))
      .limit(25);

    return rows.map((row) => ({
      scan_id: row.scanId,
      brand: row.brand,
      scan_pass: row.scanPass,
      online_enrich: row.onlineEnrich,
      inspect_websites: row.inspectWebsites,
      generated: row.generatedCount,
      findings_count: row.findingsCount,
      tiers: row.tiersJson,
      created_at: row.createdAt.toISOString(),
      completed_at: row.completedAt.toISOString(),
    }));
  } catch (error) {
    console.error('Database query failed in listUserScans:', error);
    throw new Error('Failed to load saved scans.', { cause: error });
  }
}

export async function getUserScanById(
  uid: string,
  scanId: string
): Promise<ScanResults | null> {
  try {
    const rows = await db
      .select({
        resultsJson: scans.resultsJson,
      })
      .from(scans)
      .innerJoin(users, eq(scans.userId, users.id))
      .where(and(eq(users.uid, uid), eq(scans.scanId, scanId)))
      .limit(1);

    if (!rows.length) {
      return null;
    }
    return rows[0].resultsJson as unknown as ScanResults;
  } catch (error) {
    console.error('Database query failed in getUserScanById:', error);
    throw new Error('Failed to load scan details.', { cause: error });
  }
}

export async function deleteUserScan(uid: string, scanId: string): Promise<boolean> {
  try {
    const userRows = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.uid, uid))
      .limit(1);

    if (!userRows.length) {
      return false;
    }

    const deleted = await db
      .delete(scans)
      .where(and(eq(scans.scanId, scanId), eq(scans.userId, userRows[0].id)))
      .returning({ id: scans.id });

    return deleted.length > 0;
  } catch (error) {
    console.error('Database query failed in deleteUserScan:', error);
    throw new Error('Failed to delete saved scan.', { cause: error });
  }
}
