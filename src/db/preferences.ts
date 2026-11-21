import { eq } from 'drizzle-orm';
import { db } from './index.ts';
import { userPreferences, users } from './schema.ts';
import { getOrCreateUser } from './users.ts';

export interface UserPreferencesDto {
  live_lookup_enabled: boolean;
  inspect_websites_enabled: boolean;
  auto_drift_check: boolean;
  default_takedown_channel: string;
  allowlist_csv: string;
  updated_at: string;
}

const DEFAULT_PREFERENCES: Omit<UserPreferencesDto, 'updated_at'> = {
  live_lookup_enabled: true,
  inspect_websites_enabled: false,
  auto_drift_check: false,
  default_takedown_channel: 'Domain Registrar',
  allowlist_csv: '',
};

const ALLOWED_CHANNELS = new Set([
  'Domain Registrar',
  'Hosting Provider',
  'CERT / National CSIRT',
]);

function mapRowToDto(row: typeof userPreferences.$inferSelect): UserPreferencesDto {
  return {
    live_lookup_enabled: row.liveLookupEnabled,
    inspect_websites_enabled: row.inspectWebsitesEnabled,
    auto_drift_check: row.autoDriftCheck,
    default_takedown_channel: ALLOWED_CHANNELS.has(row.defaultTakedownChannel)
      ? row.defaultTakedownChannel
      : 'Domain Registrar',
    allowlist_csv: row.allowlistCsv,
    updated_at: row.updatedAt.toISOString(),
  };
}

export async function getUserPreferences(
  uid: string,
  email: string,
  displayName?: string | null
): Promise<UserPreferencesDto> {
  try {
    const userRow = await getOrCreateUser(uid, email, displayName);
    const existing = await db
      .select()
      .from(userPreferences)
      .where(eq(userPreferences.userId, userRow.id))
      .limit(1);

    if (existing.length > 0) {
      return mapRowToDto(existing[0]);
    }

    const [created] = await db
      .insert(userPreferences)
      .values({
        userId: userRow.id,
        liveLookupEnabled: DEFAULT_PREFERENCES.live_lookup_enabled,
        inspectWebsitesEnabled: DEFAULT_PREFERENCES.inspect_websites_enabled,
        autoDriftCheck: DEFAULT_PREFERENCES.auto_drift_check,
        defaultTakedownChannel: DEFAULT_PREFERENCES.default_takedown_channel,
        allowlistCsv: DEFAULT_PREFERENCES.allowlist_csv,
      })
      .onConflictDoNothing({ target: userPreferences.userId })
      .returning();

    if (created) {
      return mapRowToDto(created);
    }

    const retry = await db
      .select()
      .from(userPreferences)
      .where(eq(userPreferences.userId, userRow.id))
      .limit(1);

    if (retry.length > 0) {
      return mapRowToDto(retry[0]);
    }

    return {
      ...DEFAULT_PREFERENCES,
      updated_at: new Date().toISOString(),
    };
  } catch (error) {
    console.error('Database query failed in getUserPreferences:', error);
    throw new Error('Failed to load user preferences.', { cause: error });
  }
}

export async function upsertUserPreferences(params: {
  uid: string;
  email: string;
  displayName?: string | null;
  patch: Partial<{
    live_lookup_enabled: boolean;
    inspect_websites_enabled: boolean;
    auto_drift_check: boolean;
    default_takedown_channel: string;
    allowlist_csv: string;
  }>;
}): Promise<UserPreferencesDto> {
  try {
    const userRow = await getOrCreateUser(params.uid, params.email, params.displayName);
    const current = await getUserPreferences(params.uid, params.email, params.displayName);

    const nextLive =
      typeof params.patch.live_lookup_enabled === 'boolean'
        ? params.patch.live_lookup_enabled
        : current.live_lookup_enabled;
    const nextInspect =
      typeof params.patch.inspect_websites_enabled === 'boolean'
        ? params.patch.inspect_websites_enabled
        : current.inspect_websites_enabled;
    const nextDrift =
      typeof params.patch.auto_drift_check === 'boolean'
        ? params.patch.auto_drift_check
        : current.auto_drift_check;
    const nextChannel =
      typeof params.patch.default_takedown_channel === 'string' &&
      ALLOWED_CHANNELS.has(params.patch.default_takedown_channel)
        ? params.patch.default_takedown_channel
        : current.default_takedown_channel;
    const nextAllowlist =
      typeof params.patch.allowlist_csv === 'string'
        ? params.patch.allowlist_csv
            .split(/[,\n]/)
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
            .slice(0, 50)
            .join(', ')
        : current.allowlist_csv;

    const [saved] = await db
      .insert(userPreferences)
      .values({
        userId: userRow.id,
        liveLookupEnabled: nextLive,
        inspectWebsitesEnabled: nextInspect,
        autoDriftCheck: nextDrift,
        defaultTakedownChannel: nextChannel,
        allowlistCsv: nextAllowlist,
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: userPreferences.userId,
        set: {
          liveLookupEnabled: nextLive,
          inspectWebsitesEnabled: nextInspect,
          autoDriftCheck: nextDrift,
          defaultTakedownChannel: nextChannel,
          allowlistCsv: nextAllowlist,
          updatedAt: new Date(),
        },
      })
      .returning();

    return mapRowToDto(saved);
  } catch (error) {
    console.error('Database query failed in upsertUserPreferences:', error);
    throw new Error('Failed to save user preferences.', { cause: error });
  }
}

export async function getUserPreferencesIfExists(uid: string): Promise<UserPreferencesDto | null> {
  try {
    const rows = await db
      .select({ pref: userPreferences })
      .from(userPreferences)
      .innerJoin(users, eq(userPreferences.userId, users.id))
      .where(eq(users.uid, uid))
      .limit(1);
    return rows.length > 0 ? mapRowToDto(rows[0].pref) : null;
  } catch {
    return null;
  }
}
