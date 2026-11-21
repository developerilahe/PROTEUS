import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  createdAt: timestamp('created_at').defaultNow(),
});

export const scans = pgTable('scans', {
  id: serial('id').primaryKey(),
  scanId: text('scan_id').notNull().unique(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  brand: text('brand').notNull(),
  scanPass: integer('scan_pass').notNull().default(1),
  onlineEnrich: boolean('online_enrich').notNull().default(false),
  inspectWebsites: boolean('inspect_websites').notNull().default(false),
  status: text('status').notNull().default('complete'),
  generatedCount: integer('generated_count').notNull().default(0),
  findingsCount: integer('findings_count').notNull().default(0),
  tiersJson: jsonb('tiers_json').$type<Record<string, number>>().notNull(),
  impactJson: jsonb('impact_json').$type<Record<string, unknown>>().notNull(),
  resultsJson: jsonb('results_json').$type<Record<string, unknown>>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  completedAt: timestamp('completed_at').defaultNow().notNull(),
});

export const userPreferences = pgTable('user_preferences', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull()
    .unique(),
  liveLookupEnabled: boolean('live_lookup_enabled').notNull().default(true),
  inspectWebsitesEnabled: boolean('inspect_websites_enabled').notNull().default(false),
  autoDriftCheck: boolean('auto_drift_check').notNull().default(false),
  defaultTakedownChannel: text('default_takedown_channel').notNull().default('Domain Registrar'),
  allowlistCsv: text('allowlist_csv').notNull().default(''),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many, one }) => ({
  scans: many(scans),
  preferences: one(userPreferences, {
    fields: [users.id],
    references: [userPreferences.userId],
  }),
}));

export const scansRelations = relations(scans, ({ one }) => ({
  owner: one(users, {
    fields: [scans.userId],
    references: [users.id],
  }),
}));

export const userPreferencesRelations = relations(userPreferences, ({ one }) => ({
  owner: one(users, {
    fields: [userPreferences.userId],
    references: [users.id],
  }),
}));
