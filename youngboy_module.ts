import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Express, NextFunction, Request, Response } from 'express';

export type UserRole = 'admin' | 'adjoint' | 'public';

export interface YbUser {
  id: number;
  username: string;
  hash: string;
  role: UserRole;
  active: boolean;
  createdAt: number;
  telegramChatId?: string;
  maxDailyCreations?: number;
  maxActiveConfigs?: number;
  creationsToday?: number;
  quotaDayKey?: string;
  totalCreations?: number;
  lastCreateAt?: number;
}

export interface YbProfile {
  id: number;
  ownerId: number;
  ownerName: string;
  label: string;
  app: 'npvs' | 'dark';
  sshhost: string;
  port: number;
  sshuser: string;
  sshpassEnc: string;
  front: string;
  distribution: string;
  backend: string;
  payloadTemplate?: string;
  sourceAccountId?: number | null;
  created: number;
  expires: number;
}

export interface YbHistoryEntry {
  id: number;
  ownerId: number;
  ownerName: string;
  action: 'created' | 'exported' | 'expired' | 'deleted' | 'adjoint_created' | 'web_issued';
  label: string;
  app?: string;
  detail: string;
  ts: number;
}

export interface PublicSettings {
  publicBotEnabled: boolean;
  publicWebEnabled: boolean;
  dailyLimit: number;
  maxActiveAccounts: number;
  cooldownSeconds: number;
  spamMaxMsgsPer15s: number;
  retentionDays: number;
}

export interface PublicTelegramUser {
  chatId: string;
  username: string;
  firstName: string;
  webUserId: number | null;
  suspended: boolean;
  customDailyQuota: number | null;
  customMaxAccounts: number | null;
  creationsToday: number;
  quotaDayKey: string;
  totalCreations: number;
  lastCreateAt: number;
  firstSeenAt: number;
  lastSeenAt: number;
}

export interface AdminAuditEntry {
  id: number;
  actorId: number | null;
  actorName: string;
  actorTelegramChatId?: string;
  action: string;
  target: string;
  detail: string;
  ts: number;
}

export interface QuotaSummary {
  role: UserRole;
  dailyUsed: number;
  dailyLimit: number; // 0 or -1 means unlimited for admin
  activeUsed: number;
  maxActive: number;
  cooldownSeconds: number;
  remainingCooldownSec: number;
  retentionDays: number;
  suspended: boolean;
  totalCreations: number;
}

export interface TelegramActorResolution {
  tier: UserRole;
  ybUser: YbUser | null;
  pubUser: PublicTelegramUser | null;
  suspended: boolean;
}

interface YbSession {
  token: string;
  userId: number;
  expiresAt: number;
}

interface YbStoreData {
  schemaVersion: number;
  migrationsApplied: string[];
  nextUserId: number;
  nextProfileId: number;
  nextHistoryId: number;
  nextAuditId: number;
  users: YbUser[];
  profiles: YbProfile[];
  history: YbHistoryEntry[];
  publicSettings: PublicSettings;
  publicUsers: PublicTelegramUser[];
  auditLogs: AdminAuditEntry[];
}

export interface DanaelAccountLike {
  id: number;
  username?: string;
  full_username: string;
  password: string;
  server_key?: string;
  server_address: string;
  server_name?: string;
  port?: string;
  ssh_payload?: string;
}

export interface YoungBoyCallbacks {
  onProfileCreated?: (profile: YbProfile) => void;
  onProfilesExpired?: (expired: YbProfile[]) => void;
  onDataSaved?: (data: YbStoreData) => void;
  resolveAccountById?: (accountId: number, user?: YbUser) => DanaelAccountLike | undefined;
  countActiveAccountsForActor?: (actor: { userId?: number | null; chatId?: string; role: UserRole }) => number;
}

export const SSH_HOST_PRESETS = ['m.batch.com', 'abessvpn.pagnol.xyz', 'www.peddygist.com'] as const;
export const DEFAULT_SSH_HOST: string = SSH_HOST_PRESETS[0];
export const DEFAULT_FRONT_HOST: string = SSH_HOST_PRESETS[0];
export const DEFAULT_BACKEND_HOST = 'crashlyticsreports-pa.googleapis.com';
export const DEFAULT_DISTRIBUTION_HOST = 'd16l6nb4do0zu4.cloudfront.net';
export const DEFAULT_SSH_PORT = 80;
export const RETENTION_DAYS = 4;

export const DEFAULT_PUBLIC_SETTINGS: PublicSettings = {
  publicBotEnabled: true,
  publicWebEnabled: true,
  dailyLimit: 2,
  maxActiveAccounts: 3,
  cooldownSeconds: 45,
  spamMaxMsgsPer15s: 8,
  retentionDays: RETENTION_DAYS,
};

export const DEFAULT_PAYLOAD_TEMPLATE =
  'GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: {front}[crlf][crlf]' +
  'X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]' +
  'GET /tieme HTTP/1.1[crlf]Host: {distribution}[crlf]Backend: {backend}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]';

export function todayDayKey(nowMs = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export function isValidHostname(x: unknown): boolean {
  return (
    typeof x === 'string' &&
    x.length >= 1 &&
    x.length <= 253 &&
    /^[a-zA-Z0-9.-]+$/.test(x) &&
    !x.includes('..') &&
    !x.startsWith('.') &&
    !x.endsWith('.')
  );
}

/**
 * Renders the payload template using validated domains while strictly
 * preserving all constants and native markers ([crlf], [host], [ua]).
 */
export function buildTunnelPayload(
  front: string,
  distribution: string,
  backend: string,
  sshhost: string = DEFAULT_SSH_HOST,
  template?: string
): string {
  const safeFront = front || DEFAULT_FRONT_HOST;
  const safeDist = distribution || DEFAULT_DISTRIBUTION_HOST;
  const safeBackend = backend || DEFAULT_BACKEND_HOST;
  const safeSshHost = sshhost || DEFAULT_SSH_HOST;
  const tpl = typeof template === 'string' && template.trim() ? template : DEFAULT_PAYLOAD_TEMPLATE;

  let rendered = tpl
    .replace(/\{front\}|\$\{front\}|\[front\]/gi, safeFront)
    .replace(/\{distribution\}|\$\{distribution\}|\[distribution\]/gi, safeDist)
    .replace(/\{backend\}|\$\{backend\}|\[backend\]/gi, safeBackend)
    .replace(/\{sshhost\}|\$\{sshhost\}|\[sshhost\]/gi, safeSshHost);

  if (!/\{distribution\}|\$\{distribution\}|\[distribution\]/i.test(tpl) && safeDist !== DEFAULT_DISTRIBUTION_HOST) {
    rendered = rendered.replace(/d16l6nb4do0zu4\.cloudfront\.net/gi, safeDist);
  }
  return rendered;
}

export function buildNpvsConfig(params: {
  label: string;
  sshhost: string;
  port: number;
  sshuser: string;
  sshpass: string;
  payload: string;
}): string {
  const b64 = (x: string) => `npvs1:${Buffer.from(x, 'utf8').toString('base64')}`;
  return (
    'NPVO1\n' +
    JSON.stringify({
      configs: [
        {
          name: params.label,
          address: `${params.sshhost}:${params.port}`,
          type: 'SSH',
          sshConfig: {
            sshConfigType: b64('SSH-Payload'),
            remarks: b64(params.label),
            sshHost: b64(params.sshhost),
            sshPort: params.port,
            sshUsername: b64(params.sshuser),
            sshPassword: b64(params.sshpass),
            payload: b64(params.payload),
          },
        },
      ],
    })
  );
}

export function buildDarkConfig(params: {
  label: string;
  sshhost: string;
  port: number;
  sshuser: string;
  sshpass: string;
  front: string;
  payload: string;
}): string {
  const obj = {
    type: 'SSH',
    name: params.label,
    sshTunnelConfig: {
      sshConfig: {
        host: params.sshhost,
        port: params.port,
        username: params.sshuser,
        password: params.sshpass,
      },
      injectConfig: {
        enabled: true,
        mode: 'PROXY',
        proxyHost: params.front,
        proxyPort: params.port,
        payload: params.payload,
      },
    },
  };
  return 'darktunnel://' + Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function extractPrimaryPort(portStr?: string): number {
  const m = String(portStr || String(DEFAULT_SSH_PORT)).match(/\d+/);
  const p = m ? Number(m[0]) : DEFAULT_SSH_PORT;
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : DEFAULT_SSH_PORT;
}

export function normalizeSshHost(raw?: string): string {
  const val = String(raw || '').trim();
  if (!val) return DEFAULT_SSH_HOST;
  if (val.toLowerCase() === 'm.batch.col') return 'm.batch.com';
  return isValidHostname(val) ? val : DEFAULT_SSH_HOST;
}

export function buildNpvsFromDanaelAccount(
  acc: DanaelAccountLike,
  sshHostOverride?: string,
  frontOverride?: string
): string {
  const cloudfrontHost = isValidHostname(acc.server_address) ? acc.server_address : DEFAULT_DISTRIBUTION_HOST;
  const sshhost = normalizeSshHost(sshHostOverride);
  const front = isValidHostname(frontOverride) ? String(frontOverride).trim() : sshhost;
  const backend = DEFAULT_BACKEND_HOST;
  const port = extractPrimaryPort(acc.port);
  const payload = buildTunnelPayload(front, cloudfrontHost, backend, sshhost, DEFAULT_PAYLOAD_TEMPLATE);
  return buildNpvsConfig({
    label: acc.full_username,
    sshhost,
    port,
    sshuser: acc.full_username,
    sshpass: acc.password,
    payload,
  });
}

export function buildDarkFromDanaelAccount(
  acc: DanaelAccountLike,
  sshHostOverride?: string,
  frontOverride?: string
): string {
  const cloudfrontHost = isValidHostname(acc.server_address) ? acc.server_address : DEFAULT_DISTRIBUTION_HOST;
  const sshhost = normalizeSshHost(sshHostOverride);
  const front = isValidHostname(frontOverride) ? String(frontOverride).trim() : sshhost;
  const backend = DEFAULT_BACKEND_HOST;
  const port = extractPrimaryPort(acc.port);
  const payload = buildTunnelPayload(front, cloudfrontHost, backend, sshhost, DEFAULT_PAYLOAD_TEMPLATE);
  return buildDarkConfig({
    label: acc.full_username,
    sshhost,
    port,
    sshuser: acc.full_username,
    sshpass: acc.password,
    front,
    payload,
  });
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

function verifyPasswordScrypt(password: string, stored: string): boolean {
  const parts = String(stored || '').split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function generatePublicWebPassword(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#';
  let out = '';
  for (let i = 0; i < 14; i++) {
    out += chars[crypto.randomInt(chars.length)];
  }
  return out;
}

function clampInt(val: unknown, min: number, max: number, fallback: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

export class YoungBoyManager {
  private dataFile: string;
  private keyFile: string;
  private aesKey: Buffer;
  private data: YbStoreData = {
    schemaVersion: 2,
    migrationsApplied: [],
    nextUserId: 1,
    nextProfileId: 1,
    nextHistoryId: 1,
    nextAuditId: 1,
    users: [],
    profiles: [],
    history: [],
    publicSettings: { ...DEFAULT_PUBLIC_SETTINGS },
    publicUsers: [],
    auditLogs: [],
  };
  private sessions = new Map<string, YbSession>();
  private spamWindows = new Map<string, number[]>();
  private spamWarnedAt = new Map<string, number>();
  private purgeTimer: NodeJS.Timeout | null = null;
  private callbacks: YoungBoyCallbacks = {};

  constructor(dataDir: string, callbacks: YoungBoyCallbacks = {}) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.dataFile = path.join(dataDir, 'youngboy.json');
    this.keyFile = path.join(dataDir, '.runtime_key');
    this.callbacks = callbacks;
    this.aesKey = this.resolveAesKey();
    this.loadOrInit();
    this.purgeExpired();
    this.purgeTimer = setInterval(() => this.purgeExpired(), 60_000);
    this.purgeTimer.unref();
  }

  setCallbacks(callbacks: YoungBoyCallbacks): void {
    this.callbacks = { ...this.callbacks, ...callbacks };
  }

  private resolveAesKey(): Buffer {
    const rawKey = (process.env.DATA_KEY || '').trim();
    if (rawKey) {
      return crypto.createHash('sha256').update(rawKey).digest();
    }
    const secret = (process.env.SESSION_SECRET || '').trim();
    if (secret) {
      return crypto.createHash('sha256').update(secret).digest();
    }
    try {
      if (fs.existsSync(this.keyFile)) {
        const stored = fs.readFileSync(this.keyFile, 'utf8').trim();
        if (stored.length >= 32) {
          return crypto.createHash('sha256').update(stored).digest();
        }
      }
      const generated = crypto.randomBytes(32).toString('hex');
      fs.writeFileSync(this.keyFile, generated, { encoding: 'utf8', mode: 0o600 });
      return crypto.createHash('sha256').update(generated).digest();
    } catch {
      return crypto.randomBytes(32);
    }
  }

  encryptSecret(plain: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.aesKey, iv);
    const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return [iv.toString('hex'), cipher.getAuthTag().toString('hex'), enc.toString('hex')].join('.');
  }

  decryptSecret(payload: string): string {
    const [ivHex, tagHex, encHex] = String(payload || '').split('.');
    if (!ivHex || !tagHex || !encHex) return '';
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.aesKey, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    return Buffer.concat([
      decipher.update(Buffer.from(encHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
  }

  private loadOrInit(): void {
    if (fs.existsSync(this.dataFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.dataFile, 'utf8'));
        if (parsed && typeof parsed === 'object') {
          this.data = {
            schemaVersion: Number(parsed.schemaVersion || 1),
            migrationsApplied: Array.isArray(parsed.migrationsApplied) ? parsed.migrationsApplied : [],
            nextUserId: Number(parsed.nextUserId || 1),
            nextProfileId: Number(parsed.nextProfileId || 1),
            nextHistoryId: Number(parsed.nextHistoryId || 1),
            nextAuditId: Number(parsed.nextAuditId || 1),
            users: Array.isArray(parsed.users) ? parsed.users : [],
            profiles: Array.isArray(parsed.profiles) ? parsed.profiles : [],
            history: Array.isArray(parsed.history) ? parsed.history : [],
            publicSettings: {
              ...DEFAULT_PUBLIC_SETTINGS,
              ...(parsed.publicSettings && typeof parsed.publicSettings === 'object' ? parsed.publicSettings : {}),
            },
            publicUsers: Array.isArray(parsed.publicUsers) ? parsed.publicUsers : [],
            auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
          };
        }
      } catch {
        // ignore corrupt state
      }
    }

    this.runMigrations();

    const envPass = (process.env.ADMIN_PASSWORD || '').trim();
    const envUser = (process.env.ADMIN_USERNAME || 'admin').trim() || 'admin';
    if (envPass) {
      const existingAdmin = this.data.users.find((u) => u.role === 'admin');
      if (!existingAdmin) {
        this.data.users.push({
          id: this.data.nextUserId++,
          username: envUser,
          hash: hashPasswordScrypt(envPass),
          role: 'admin',
          active: true,
          createdAt: Date.now(),
        });
      } else {
        existingAdmin.username = envUser;
        existingAdmin.hash = hashPasswordScrypt(envPass);
        existingAdmin.active = true;
      }
    }
    this.save();
  }

  private runMigrations(): void {
    const applied = new Set(this.data.migrationsApplied);
    let dirty = false;

    if (!applied.has('v2_semi_public_3_tier')) {
      const day = todayDayKey();
      for (const u of this.data.users) {
        if (u.role === 'adjoint') {
          if (u.maxDailyCreations == null) u.maxDailyCreations = 20;
          if (u.maxActiveConfigs == null) u.maxActiveConfigs = 50;
          if (u.creationsToday == null) u.creationsToday = 0;
          if (!u.quotaDayKey) u.quotaDayKey = day;
          if (u.totalCreations == null) u.totalCreations = 0;
          if (u.lastCreateAt == null) u.lastCreateAt = 0;
        }
      }
      this.data.publicSettings = {
        ...DEFAULT_PUBLIC_SETTINGS,
        ...(this.data.publicSettings || {}),
        retentionDays: RETENTION_DAYS,
      };
      this.data.schemaVersion = 2;
      applied.add('v2_semi_public_3_tier');
      dirty = true;
    }

    this.data.migrationsApplied = Array.from(applied);
    if (dirty) this.save();
  }

  private save(): void {
    const tmp = `${this.dataFile}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
    try {
      this.callbacks.onDataSaved?.(this.data);
    } catch {
      // ignore sync hook errors
    }
  }

  getSnapshot(): YbStoreData {
    return this.data;
  }

  private addHistory(entry: Omit<YbHistoryEntry, 'id' | 'ts'>): void {
    this.data.history.unshift({
      id: this.data.nextHistoryId++,
      ts: Date.now(),
      ...entry,
    });
    this.data.history = this.data.history.slice(0, 400);
  }

  recordAudit(entry: Omit<AdminAuditEntry, 'id' | 'ts'>): AdminAuditEntry {
    const row: AdminAuditEntry = {
      id: this.data.nextAuditId++,
      ts: Date.now(),
      ...entry,
    };
    this.data.auditLogs.unshift(row);
    this.data.auditLogs = this.data.auditLogs.slice(0, 500);
    this.save();
    return row;
  }

  listAuditLogs(limit = 100): AdminAuditEntry[] {
    return this.data.auditLogs.slice(0, clampInt(limit, 1, 500, 100));
  }

  purgeExpired(nowMs = Date.now()): YbProfile[] {
    const expired = this.data.profiles.filter((p) => p.expires <= nowMs);
    if (expired.length > 0) {
      this.data.profiles = this.data.profiles.filter((p) => p.expires > nowMs);
      for (const p of expired) {
        this.addHistory({
          ownerId: p.ownerId,
          ownerName: p.ownerName,
          action: 'expired',
          label: p.label,
          app: p.app,
          detail: `Suppression automatique après ${RETENTION_DAYS} jours (${p.sshuser}@${p.sshhost}:${p.port})`,
        });
      }
      this.save();
      try {
        this.callbacks.onProfilesExpired?.(expired);
      } catch {
        // ignore callback errors
      }
    }

    for (const [tok, sess] of this.sessions.entries()) {
      if (sess.expiresAt <= nowMs) this.sessions.delete(tok);
    }
    return expired;
  }

  hasAdmin(): boolean {
    return this.data.users.some((u) => u.role === 'admin');
  }

  getPrimaryAdmin(): YbUser | null {
    return this.data.users.find((u) => u.role === 'admin') || null;
  }

  getUserById(uid: number): YbUser | null {
    return this.data.users.find((u) => u.id === uid) || null;
  }

  private rollUserDay(u: YbUser, nowMs = Date.now()): boolean {
    const day = todayDayKey(nowMs);
    if (u.quotaDayKey !== day) {
      u.quotaDayKey = day;
      u.creationsToday = 0;
      return true;
    }
    return false;
  }

  private rollPublicDay(pub: PublicTelegramUser, nowMs = Date.now()): boolean {
    const day = todayDayKey(nowMs);
    if (pub.quotaDayKey !== day) {
      pub.quotaDayKey = day;
      pub.creationsToday = 0;
      return true;
    }
    return false;
  }

  private revokeUserSessions(userId: number): void {
    for (const [tok, sess] of this.sessions.entries()) {
      if (sess.userId === userId) this.sessions.delete(tok);
    }
  }

  // --- Public Settings ---
  getPublicSettings(): PublicSettings {
    return { ...this.data.publicSettings };
  }

  updatePublicSettings(
    patch: Partial<PublicSettings>,
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ): PublicSettings {
    const s = this.data.publicSettings;
    if (typeof patch.publicBotEnabled === 'boolean') s.publicBotEnabled = patch.publicBotEnabled;
    if (typeof patch.publicWebEnabled === 'boolean') s.publicWebEnabled = patch.publicWebEnabled;
    if (patch.dailyLimit !== undefined) s.dailyLimit = clampInt(patch.dailyLimit, 0, 1000, s.dailyLimit);
    if (patch.maxActiveAccounts !== undefined) {
      s.maxActiveAccounts = clampInt(patch.maxActiveAccounts, 0, 1000, s.maxActiveAccounts);
    }
    if (patch.cooldownSeconds !== undefined) {
      s.cooldownSeconds = clampInt(patch.cooldownSeconds, 0, 86400, s.cooldownSeconds);
    }
    if (patch.spamMaxMsgsPer15s !== undefined) {
      s.spamMaxMsgsPer15s = clampInt(patch.spamMaxMsgsPer15s, 2, 100, s.spamMaxMsgsPer15s);
    }
    s.retentionDays = RETENTION_DAYS;

    if (!s.publicWebEnabled) {
      for (const u of this.data.users) {
        if (u.role === 'public') this.revokeUserSessions(u.id);
      }
    }

    this.recordAudit({
      actorId: actor?.id ?? null,
      actorName: actor?.username || 'admin',
      actorTelegramChatId: actor?.telegramChatId,
      action: 'public_settings_updated',
      target: 'publicSettings',
      detail: `Bot=${s.publicBotEnabled ? 'ON' : 'OFF'}, Web=${s.publicWebEnabled ? 'ON' : 'OFF'}, Quota=${s.dailyLimit}/j, MaxActifs=${s.maxActiveAccounts}, Cooldown=${s.cooldownSeconds}s, AntiSpam=${s.spamMaxMsgsPer15s}/15s`,
    });
    return { ...s };
  }

  // --- Adjoints CRUD & Quotas ---
  listAdjoints(): Array<{
    id: number;
    username: string;
    active: boolean;
    createdAt: number;
    telegramChatId: string;
    maxDailyCreations: number;
    maxActiveConfigs: number;
    creationsToday: number;
    totalCreations: number;
  }> {
    let dirty = false;
    const rows = this.data.users
      .filter((u) => u.role === 'adjoint')
      .map((u) => {
        if (this.rollUserDay(u)) dirty = true;
        return {
          id: u.id,
          username: u.username,
          active: u.active,
          createdAt: u.createdAt,
          telegramChatId: u.telegramChatId || '',
          maxDailyCreations: u.maxDailyCreations ?? 20,
          maxActiveConfigs: u.maxActiveConfigs ?? 50,
          creationsToday: u.creationsToday ?? 0,
          totalCreations: u.totalCreations ?? 0,
        };
      });
    if (dirty) this.save();
    return rows;
  }

  findAdjoint(identifier: string | number): YbUser | null {
    const raw = String(identifier || '').trim();
    if (!raw) return null;
    if (/^\d+$/.test(raw)) {
      const byId = this.data.users.find((u) => u.role === 'adjoint' && u.id === Number(raw));
      if (byId) return byId;
    }
    return this.data.users.find((u) => u.role === 'adjoint' && u.username.toLowerCase() === raw.toLowerCase()) || null;
  }

  findAdjointByChatId(chatId: string): YbUser | null {
    const clean = String(chatId || '').trim();
    if (!clean) return null;
    return this.data.users.find((u) => u.role === 'adjoint' && u.telegramChatId === clean) || null;
  }

  createAdjoint(
    username: string,
    password: string,
    opts?: { telegramChatId?: string; maxDailyCreations?: number; maxActiveConfigs?: number },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ): {
    id: number;
    username: string;
    active: boolean;
    telegramChatId: string;
    maxDailyCreations: number;
    maxActiveConfigs: number;
  } {
    const clean = String(username || '').trim();
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(clean) || typeof password !== 'string' || password.length < 12) {
      throw new Error('Identifiant invalide ou mot de passe trop court (12 caractères minimum).');
    }
    if (this.data.users.some((u) => u.username.toLowerCase() === clean.toLowerCase())) {
      throw new Error('Identifiant déjà utilisé.');
    }
    const tgChatId = String(opts?.telegramChatId || '').trim();
    if (tgChatId) {
      if (!/^-?\d{4,20}$/.test(tgChatId)) {
        throw new Error('Chat ID Telegram invalide (chiffres uniquement).');
      }
      if (this.data.users.some((u) => u.role === 'adjoint' && u.telegramChatId === tgChatId)) {
        throw new Error('Ce Chat ID Telegram est déjà lié à un autre adjoint.');
      }
    }
    const maxDaily = clampInt(opts?.maxDailyCreations, 1, 5000, 20);
    const maxActive = clampInt(opts?.maxActiveConfigs, 1, 5000, 50);

    const user: YbUser = {
      id: this.data.nextUserId++,
      username: clean,
      hash: hashPasswordScrypt(password),
      role: 'adjoint',
      active: true,
      createdAt: Date.now(),
      telegramChatId: tgChatId || undefined,
      maxDailyCreations: maxDaily,
      maxActiveConfigs: maxActive,
      creationsToday: 0,
      quotaDayKey: todayDayKey(),
      totalCreations: 0,
      lastCreateAt: 0,
    };
    this.data.users.push(user);
    this.addHistory({
      ownerId: user.id,
      ownerName: user.username,
      action: 'adjoint_created',
      label: user.username,
      detail: `Compte adjoint créé (quota ${maxDaily}/j, max ${maxActive}${tgChatId ? `, TG ${tgChatId}` : ''})`,
    });
    this.recordAudit({
      actorId: actor?.id ?? null,
      actorName: actor?.username || 'admin',
      actorTelegramChatId: actor?.telegramChatId,
      action: 'adjoint_created',
      target: user.username,
      detail: `ID #${user.id}, quota=${maxDaily}/j, max=${maxActive}${tgChatId ? `, chatId=${tgChatId}` : ''}`,
    });
    return {
      id: user.id,
      username: user.username,
      active: user.active,
      telegramChatId: user.telegramChatId || '',
      maxDailyCreations: maxDaily,
      maxActiveConfigs: maxActive,
    };
  }

  updateAdjoint(
    identifier: string | number,
    patch: {
      active?: boolean;
      telegramChatId?: string | null;
      maxDailyCreations?: number;
      maxActiveConfigs?: number;
      newPassword?: string;
    },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ): YbUser {
    const user = this.findAdjoint(identifier);
    if (!user) throw new Error('Adjoint introuvable.');

    const changes: string[] = [];
    if (typeof patch.active === 'boolean' && patch.active !== user.active) {
      user.active = patch.active;
      changes.push(`active=${user.active}`);
      if (!user.active) this.revokeUserSessions(user.id);
    }
    if (patch.telegramChatId !== undefined) {
      const cleanTg = String(patch.telegramChatId || '').trim();
      if (!cleanTg || cleanTg === 'none' || cleanTg === '-') {
        user.telegramChatId = undefined;
        changes.push('chatId=aucun');
      } else {
        if (!/^-?\d{4,20}$/.test(cleanTg)) {
          throw new Error('Chat ID Telegram invalide (chiffres uniquement).');
        }
        const dup = this.data.users.find(
          (u) => u.role === 'adjoint' && u.id !== user.id && u.telegramChatId === cleanTg
        );
        if (dup) throw new Error(`Chat ID déjà lié à l'adjoint ${dup.username}.`);
        user.telegramChatId = cleanTg;
        changes.push(`chatId=${cleanTg}`);
      }
    }
    if (patch.maxDailyCreations !== undefined) {
      user.maxDailyCreations = clampInt(patch.maxDailyCreations, 0, 5000, user.maxDailyCreations ?? 20);
      changes.push(`daily=${user.maxDailyCreations}`);
    }
    if (patch.maxActiveConfigs !== undefined) {
      user.maxActiveConfigs = clampInt(patch.maxActiveConfigs, 1, 5000, user.maxActiveConfigs ?? 50);
      changes.push(`maxActive=${user.maxActiveConfigs}`);
    }
    if (typeof patch.newPassword === 'string' && patch.newPassword.length > 0) {
      if (patch.newPassword.length < 12) {
        throw new Error('Le nouveau mot de passe doit contenir au moins 12 caractères.');
      }
      user.hash = hashPasswordScrypt(patch.newPassword);
      this.revokeUserSessions(user.id);
      changes.push('password_reset');
    }

    this.recordAudit({
      actorId: actor?.id ?? null,
      actorName: actor?.username || 'admin',
      actorTelegramChatId: actor?.telegramChatId,
      action:
        typeof patch.active === 'boolean' && changes.length === 1
          ? patch.active
            ? 'adjoint_reactivated'
            : 'adjoint_suspended'
          : 'adjoint_updated',
      target: user.username,
      detail: changes.join(', ') || 'mise à jour',
    });
    return user;
  }

  deleteAdjoint(
    identifier: string | number,
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ): YbUser {
    const user = this.findAdjoint(identifier);
    if (!user) throw new Error('Adjoint introuvable.');
    this.data.users = this.data.users.filter((u) => u.id !== user.id);
    this.data.profiles = this.data.profiles.filter((p) => p.ownerId !== user.id);
    this.revokeUserSessions(user.id);
    this.recordAudit({
      actorId: actor?.id ?? null,
      actorName: actor?.username || 'admin',
      actorTelegramChatId: actor?.telegramChatId,
      action: 'adjoint_deleted',
      target: user.username,
      detail: `Adjoint #${user.id} supprimé`,
    });
    return user;
  }

  // --- Public Telegram Users ---
  touchPublicTelegramUser(
    chatId: string,
    info?: { username?: string; firstName?: string }
  ): PublicTelegramUser {
    const cleanId = String(chatId || '').trim();
    const now = Date.now();
    const day = todayDayKey(now);
    let pub = this.data.publicUsers.find((p) => p.chatId === cleanId);
    let dirty = false;
    if (!pub) {
      pub = {
        chatId: cleanId,
        username: String(info?.username || '').trim(),
        firstName: String(info?.firstName || '').trim(),
        webUserId: null,
        suspended: false,
        customDailyQuota: null,
        customMaxAccounts: null,
        creationsToday: 0,
        quotaDayKey: day,
        totalCreations: 0,
        lastCreateAt: 0,
        firstSeenAt: now,
        lastSeenAt: now,
      };
      this.data.publicUsers.unshift(pub);
      this.data.publicUsers = this.data.publicUsers.slice(0, 2000);
      dirty = true;
    } else {
      if (this.rollPublicDay(pub, now)) dirty = true;
      if (info?.username && pub.username !== info.username) {
        pub.username = info.username;
        dirty = true;
      }
      if (info?.firstName && pub.firstName !== info.firstName) {
        pub.firstName = info.firstName;
        dirty = true;
      }
      if (now - (pub.lastSeenAt || 0) > 60_000) {
        pub.lastSeenAt = now;
        dirty = true;
      }
    }
    if (dirty) this.save();
    return pub;
  }

  listPublicUsers(): Array<
    PublicTelegramUser & {
      effectiveDailyQuota: number;
      effectiveMaxAccounts: number;
      webUsername: string;
    }
  > {
    let dirty = false;
    const s = this.data.publicSettings;
    const rows = this.data.publicUsers.map((p) => {
      if (this.rollPublicDay(p)) dirty = true;
      const webUser = p.webUserId ? this.getUserById(p.webUserId) : null;
      return {
        ...p,
        effectiveDailyQuota: p.customDailyQuota ?? s.dailyLimit,
        effectiveMaxAccounts: p.customMaxAccounts ?? s.maxActiveAccounts,
        webUsername: webUser?.username || '',
      };
    });
    if (dirty) this.save();
    return rows;
  }

  updatePublicUser(
    chatId: string,
    patch: {
      suspended?: boolean;
      customDailyQuota?: number | null;
      customMaxAccounts?: number | null;
    },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ): PublicTelegramUser {
    const cleanId = String(chatId || '').trim();
    const pub = this.data.publicUsers.find((p) => p.chatId === cleanId);
    if (!pub) throw new Error(`Utilisateur Telegram ${cleanId} introuvable.`);

    const changes: string[] = [];
    if (typeof patch.suspended === 'boolean') {
      pub.suspended = patch.suspended;
      changes.push(`suspended=${pub.suspended}`);
      if (pub.webUserId) {
        const webUser = this.getUserById(pub.webUserId);
        if (webUser) {
          webUser.active = !pub.suspended;
          if (pub.suspended) this.revokeUserSessions(webUser.id);
        }
      }
    }
    if (patch.customDailyQuota !== undefined) {
      pub.customDailyQuota =
        patch.customDailyQuota === null ? null : clampInt(patch.customDailyQuota, 0, 5000, this.data.publicSettings.dailyLimit);
      changes.push(`dailyQuota=${pub.customDailyQuota ?? 'défaut'}`);
    }
    if (patch.customMaxAccounts !== undefined) {
      pub.customMaxAccounts =
        patch.customMaxAccounts === null
          ? null
          : clampInt(patch.customMaxAccounts, 0, 5000, this.data.publicSettings.maxActiveAccounts);
      changes.push(`maxAccounts=${pub.customMaxAccounts ?? 'défaut'}`);
    }

    this.recordAudit({
      actorId: actor?.id ?? null,
      actorName: actor?.username || 'admin',
      actorTelegramChatId: actor?.telegramChatId,
      action:
        typeof patch.suspended === 'boolean' && changes.length === 1
          ? patch.suspended
            ? 'user_suspended'
            : 'user_reactivated'
          : 'public_user_updated',
      target: `tg:${pub.chatId}${pub.username ? ` (@${pub.username})` : ''}`,
      detail: changes.join(', ') || 'mise à jour',
    });
    return pub;
  }

  issuePublicWebAccess(
    chatId: string,
    info?: { username?: string; firstName?: string }
  ): { username: string; password: string; user: YbUser } {
    if (!this.data.publicSettings.publicBotEnabled || !this.data.publicSettings.publicWebEnabled) {
      throw new Error("L'accès Web public est actuellement désactivé par l'administrateur.");
    }
    const pub = this.touchPublicTelegramUser(chatId, info);
    if (pub.suspended) {
      throw new Error('Votre compte est suspendu par l’administrateur.');
    }

    const safeId = chatId.replace(/[^0-9-]/g, '_');
    const webUsername = `tg_${safeId}`.slice(0, 32);
    const plainPassword = generatePublicWebPassword();

    let user = pub.webUserId ? this.getUserById(pub.webUserId) : null;
    if (!user) {
      user = this.data.users.find((u) => u.username === webUsername && u.role === 'public') || null;
    }
    if (!user) {
      if (this.data.users.some((u) => u.username === webUsername)) {
        throw new Error('Conflit identifiant Web.');
      }
      user = {
        id: this.data.nextUserId++,
        username: webUsername,
        hash: hashPasswordScrypt(plainPassword),
        role: 'public',
        active: true,
        createdAt: Date.now(),
        telegramChatId: chatId,
      };
      this.data.users.push(user);
    } else {
      user.hash = hashPasswordScrypt(plainPassword);
      user.active = true;
      user.telegramChatId = chatId;
    }
    pub.webUserId = user.id;
    this.addHistory({
      ownerId: user.id,
      ownerName: user.username,
      action: 'web_issued',
      label: user.username,
      detail: `Accès Web personnel généré via Telegram (chat ${chatId})`,
    });
    this.save();
    return { username: user.username, password: plainPassword, user };
  }

  // --- Telegram Actor Resolution, Anti-Spam & Quotas ---
  resolveTelegramActor(
    chatId: string,
    isAdminByEnv: boolean,
    info?: { username?: string; firstName?: string }
  ): TelegramActorResolution {
    if (isAdminByEnv) {
      return {
        tier: 'admin',
        ybUser: this.getPrimaryAdmin(),
        pubUser: null,
        suspended: false,
      };
    }

    const adj = this.findAdjointByChatId(chatId);
    if (adj) {
      return {
        tier: 'adjoint',
        ybUser: adj,
        pubUser: null,
        suspended: !adj.active,
      };
    }

    const pub = this.touchPublicTelegramUser(chatId, info);
    const linkedUser = pub.webUserId ? this.getUserById(pub.webUserId) : null;
    return {
      tier: 'public',
      ybUser: linkedUser,
      pubUser: pub,
      suspended: pub.suspended,
    };
  }

  checkTelegramSpam(chatId: string, tier: UserRole): { allowed: boolean; shouldWarn: boolean; retryAfterSec: number } {
    if (tier === 'admin') return { allowed: true, shouldWarn: false, retryAfterSec: 0 };
    const now = Date.now();
    const limit =
      tier === 'adjoint'
        ? Math.max(16, this.data.publicSettings.spamMaxMsgsPer15s * 2)
        : Math.max(2, this.data.publicSettings.spamMaxMsgsPer15s);
    const windowMs = 15_000;
    const recent = (this.spamWindows.get(chatId) || []).filter((ts) => now - ts < windowMs);
    if (recent.length >= limit) {
      const oldest = recent[0] || now;
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
      const lastWarn = this.spamWarnedAt.get(chatId) || 0;
      const shouldWarn = now - lastWarn > 5000;
      if (shouldWarn) this.spamWarnedAt.set(chatId, now);
      return { allowed: false, shouldWarn, retryAfterSec };
    }
    recent.push(now);
    this.spamWindows.set(chatId, recent);
    return { allowed: true, shouldWarn: false, retryAfterSec: 0 };
  }

  getQuotaSummary(actor: {
    role: UserRole;
    user?: YbUser | null;
    chatId?: string;
    channel?: 'telegram' | 'web';
  }): QuotaSummary {
    const s = this.data.publicSettings;
    const now = Date.now();
    this.purgeExpired(now);

    if (actor.role === 'admin') {
      const profilesOwned = actor.user
        ? this.data.profiles.filter((p) => p.ownerId === actor.user!.id && !p.sourceAccountId).length
        : this.data.profiles.filter((p) => !p.sourceAccountId).length;
      const accsOwned =
        this.callbacks.countActiveAccountsForActor?.({
          role: 'admin',
          userId: actor.user?.id,
          chatId: actor.chatId,
        }) ?? 0;
      return {
        role: 'admin',
        dailyUsed: actor.user?.creationsToday ?? 0,
        dailyLimit: 0,
        activeUsed: profilesOwned + accsOwned,
        maxActive: 0,
        cooldownSeconds: 0,
        remainingCooldownSec: 0,
        retentionDays: RETENTION_DAYS,
        suspended: false,
        totalCreations: actor.user?.totalCreations ?? 0,
      };
    }

    if (actor.role === 'adjoint' && actor.user) {
      const u = actor.user;
      if (this.rollUserDay(u, now)) this.save();
      const profilesOwned = this.data.profiles.filter((p) => p.ownerId === u.id && !p.sourceAccountId).length;
      const accsOwned =
        this.callbacks.countActiveAccountsForActor?.({
          role: 'adjoint',
          userId: u.id,
          chatId: u.telegramChatId || actor.chatId,
        }) ?? 0;
      const lastAt = Number(u.lastCreateAt || 0);
      const remCooldown = lastAt ? Math.max(0, Math.ceil((lastAt + 3000 - now) / 1000)) : 0;
      return {
        role: 'adjoint',
        dailyUsed: u.creationsToday ?? 0,
        dailyLimit: u.maxDailyCreations ?? 20,
        activeUsed: profilesOwned + accsOwned,
        maxActive: u.maxActiveConfigs ?? 50,
        cooldownSeconds: 3,
        remainingCooldownSec: remCooldown,
        retentionDays: RETENTION_DAYS,
        suspended: !u.active,
        totalCreations: u.totalCreations ?? 0,
      };
    }

    const effectiveChatId = actor.chatId || actor.user?.telegramChatId || '';
    const pub = effectiveChatId ? this.touchPublicTelegramUser(effectiveChatId) : null;
    if (pub) this.rollPublicDay(pub, now);

    const userId = actor.user?.id ?? pub?.webUserId ?? null;
    const profilesOwned = userId ? this.data.profiles.filter((p) => p.ownerId === userId && !p.sourceAccountId).length : 0;
    const accsOwned =
      this.callbacks.countActiveAccountsForActor?.({
        role: 'public',
        userId,
        chatId: effectiveChatId,
      }) ?? 0;

    const dailyLimit = pub?.customDailyQuota ?? s.dailyLimit;
    const maxActive = pub?.customMaxAccounts ?? s.maxActiveAccounts;
    const dailyUsed = pub?.creationsToday ?? actor.user?.creationsToday ?? 0;
    const lastAt = pub?.lastCreateAt ?? actor.user?.lastCreateAt ?? 0;
    const remCooldown =
      s.cooldownSeconds > 0 && lastAt ? Math.max(0, Math.ceil((lastAt + s.cooldownSeconds * 1000 - now) / 1000)) : 0;

    return {
      role: 'public',
      dailyUsed,
      dailyLimit,
      activeUsed: profilesOwned + accsOwned,
      maxActive,
      cooldownSeconds: s.cooldownSeconds,
      remainingCooldownSec: remCooldown,
      retentionDays: RETENTION_DAYS,
      suspended: Boolean(pub?.suspended || (actor.user && !actor.user.active)),
      totalCreations: pub?.totalCreations ?? actor.user?.totalCreations ?? 0,
    };
  }

  checkCreationAllowed(actor: {
    role: UserRole;
    user?: YbUser | null;
    chatId?: string;
    channel?: 'telegram' | 'web';
  }): { ok: true; summary: QuotaSummary } | { ok: false; reason: string; summary: QuotaSummary } {
    const s = this.data.publicSettings;
    const summary = this.getQuotaSummary(actor);

    if (actor.role === 'admin') return { ok: true, summary };

    if (summary.suspended) {
      return { ok: false, reason: 'Compte suspendu par l’administrateur.', summary };
    }

    if (actor.role === 'public') {
      if (actor.channel === 'telegram' && !s.publicBotEnabled) {
        return { ok: false, reason: 'Les créations publiques via Telegram sont temporairement désactivées.', summary };
      }
      if (actor.channel === 'web' && !s.publicWebEnabled) {
        return { ok: false, reason: 'Les créations via l’espace Web public sont désactivées.', summary };
      }
    }

    if (summary.dailyLimit === 0 || (summary.dailyLimit > 0 && summary.dailyUsed >= summary.dailyLimit)) {
      return {
        ok: false,
        reason: `Quota journalier atteint (${summary.dailyUsed}/${summary.dailyLimit} créations aujourd'hui).`,
        summary,
      };
    }

    if (summary.maxActive === 0 || (summary.maxActive > 0 && summary.activeUsed >= summary.maxActive)) {
      return {
        ok: false,
        reason: `Limite de comptes/configurations actifs atteinte (${summary.activeUsed}/${summary.maxActive}).`,
        summary,
      };
    }

    if (summary.remainingCooldownSec > 0) {
      return {
        ok: false,
        reason: `Protection anti-spam : veuillez patienter encore ${summary.remainingCooldownSec}s avant la prochaine création.`,
        summary,
      };
    }

    return { ok: true, summary };
  }

  recordCreationSuccess(actor: { role: UserRole; user?: YbUser | null; chatId?: string }): void {
    const now = Date.now();
    const day = todayDayKey(now);
    let dirty = false;

    if (actor.user) {
      const targetUser = this.getUserById(actor.user.id);
      if (targetUser) {
        this.rollUserDay(targetUser, now);
        targetUser.creationsToday = (targetUser.creationsToday || 0) + 1;
        targetUser.totalCreations = (targetUser.totalCreations || 0) + 1;
        targetUser.lastCreateAt = now;
        targetUser.quotaDayKey = day;
        dirty = true;
      }
    }

    const chatId = actor.chatId || actor.user?.telegramChatId || '';
    if (chatId && actor.role === 'public') {
      const pub = this.touchPublicTelegramUser(chatId);
      this.rollPublicDay(pub, now);
      pub.creationsToday += 1;
      pub.totalCreations += 1;
      pub.lastCreateAt = now;
      pub.quotaDayKey = day;
      dirty = true;
    }

    if (dirty) this.save();
  }

  getStats(): {
    initialized: boolean;
    profilesCount: number;
    adjointsCount: number;
    publicUsersCount: number;
    historyCount: number;
    sshHostPresets: readonly string[];
    publicSettings: PublicSettings;
  } {
    this.purgeExpired();
    return {
      initialized: this.hasAdmin(),
      profilesCount: this.data.profiles.length,
      adjointsCount: this.data.users.filter((u) => u.role === 'adjoint').length,
      publicUsersCount: this.data.publicUsers.length,
      historyCount: this.data.history.length,
      sshHostPresets: SSH_HOST_PRESETS,
      publicSettings: this.getPublicSettings(),
    };
  }

  createProfileForUser(user: YbUser, b: Record<string, any>): { profile: YbProfile; expiresISO: string } {
    const gate = this.checkCreationAllowed({
      role: user.role,
      user,
      chatId: user.telegramChatId,
      channel: 'web',
    });
    if (!gate.ok) {
      throw new Error(gate.reason);
    }

    let sshuser = String(b.sshuser || '').trim().slice(0, 128);
    let sshpass = String(b.sshpass || '');
    let sshhost = normalizeSshHost(b.sshhost);
    let distribution = String(b.distribution || '').trim();
    let port = Number(b.port || DEFAULT_SSH_PORT);
    const sourceAccountId = b.sourceAccountId != null && b.sourceAccountId !== '' ? Number(b.sourceAccountId) : null;

    if (sourceAccountId && this.callbacks.resolveAccountById) {
      const acc = this.callbacks.resolveAccountById(sourceAccountId, user);
      if (acc) {
        if (!sshuser) sshuser = acc.full_username;
        if (!sshpass) sshpass = acc.password;
        if (!distribution) distribution = acc.server_address;
        if (!b.port) port = extractPrimaryPort(acc.port);
      }
    }

    if (!sshhost) sshhost = DEFAULT_SSH_HOST;
    const appType = String(b.app || '').trim();
    const label = String(b.label || '').trim().slice(0, 80);
    const rawFront = String(b.front || '').trim();
    const front = rawFront ? normalizeSshHost(rawFront) : sshhost;
    if (!distribution) distribution = DEFAULT_DISTRIBUTION_HOST;
    const backend = String(b.backend || DEFAULT_BACKEND_HOST).trim();
    const payloadTemplate = typeof b.payloadTemplate === 'string' ? b.payloadTemplate.slice(0, 2000) : '';

    if (
      (appType !== 'npvs' && appType !== 'dark') ||
      !label ||
      !sshuser ||
      !sshpass ||
      ![sshhost, front, distribution, backend].every(isValidHostname)
    ) {
      throw new Error('Champs manquants ou hôtes invalides. Utilisez uniquement des domaines valides.');
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port invalide (1-65535).');
    }

    const t = Date.now();
    const expires = t + RETENTION_DAYS * 86400000;
    const profile: YbProfile = {
      id: this.data.nextProfileId++,
      ownerId: user.id,
      ownerName: user.username,
      label,
      app: appType,
      sshhost,
      port,
      sshuser,
      sshpassEnc: this.encryptSecret(sshpass),
      front,
      distribution,
      backend,
      payloadTemplate: payloadTemplate || undefined,
      sourceAccountId,
      created: t,
      expires,
    };
    this.data.profiles.push(profile);
    this.addHistory({
      ownerId: user.id,
      ownerName: user.username,
      action: 'created',
      label: profile.label,
      app: profile.app,
      detail: `${profile.sshuser}@${profile.sshhost}:${profile.port} (expire ${new Date(expires).toISOString()})`,
    });
    this.recordCreationSuccess({ role: user.role, user, chatId: user.telegramChatId });
    this.save();
    try {
      this.callbacks.onProfileCreated?.(profile);
    } catch {
      // ignore
    }
    return { profile, expiresISO: new Date(expires).toISOString() };
  }

  autoRegisterAccountConfigs(
    acc: DanaelAccountLike,
    ownerUser: YbUser | null,
    sshHost: string = DEFAULT_SSH_HOST
  ): { npvs: YbProfile; dark: YbProfile } {
    const existingNpvs = this.data.profiles.find((p) => p.sourceAccountId === acc.id && p.app === 'npvs');
    const existingDark = this.data.profiles.find((p) => p.sourceAccountId === acc.id && p.app === 'dark');
    if (existingNpvs && existingDark) {
      return { npvs: existingNpvs, dark: existingDark };
    }

    const owner = ownerUser || this.getPrimaryAdmin();
    const ownerId = owner?.id ?? 0;
    const ownerName = owner?.username || 'admin';
    const host = normalizeSshHost(sshHost);
    const distribution = isValidHostname(acc.server_address) ? acc.server_address : DEFAULT_DISTRIBUTION_HOST;
    const backend = DEFAULT_BACKEND_HOST;
    const port = extractPrimaryPort(acc.port);
    const sshuser = String(acc.full_username || `danael_${acc.id}`).trim();
    const sshpassEnc = this.encryptSecret(String(acc.password || ''));
    const t = Date.now();
    const expires = t + RETENTION_DAYS * 86400000;
    const baseLabel = `${sshuser}_${acc.server_key || 'cf'}`.slice(0, 72);

    const makeOne = (appType: 'npvs' | 'dark'): YbProfile => {
      const profile: YbProfile = {
        id: this.data.nextProfileId++,
        ownerId,
        ownerName,
        label: baseLabel,
        app: appType,
        sshhost: host,
        port,
        sshuser,
        sshpassEnc,
        front: host,
        distribution,
        backend,
        sourceAccountId: acc.id,
        created: t,
        expires,
      };
      this.data.profiles.push(profile);
      this.addHistory({
        ownerId,
        ownerName,
        action: 'created',
        label: profile.label,
        app: appType,
        detail: `Auto-généré (.${appType}) pour ${sshuser}@${host}:${port}`,
      });
      return profile;
    };

    const npvs = existingNpvs || makeOne('npvs');
    const dark = existingDark || makeOne('dark');
    this.save();
    return { npvs, dark };
  }

  exportProfileContent(profile: YbProfile): { filename: string; content: string } {
    const sshpass = this.decryptSecret(profile.sshpassEnc);
    const payloadStr = buildTunnelPayload(
      profile.front,
      profile.distribution,
      profile.backend,
      profile.sshhost,
      profile.payloadTemplate
    );
    const content =
      profile.app === 'npvs'
        ? buildNpvsConfig({
            label: profile.label,
            sshhost: profile.sshhost,
            port: profile.port,
            sshuser: profile.sshuser,
            sshpass,
            payload: payloadStr,
          })
        : buildDarkConfig({
            label: profile.label,
            sshhost: profile.sshhost,
            port: profile.port,
            sshuser: profile.sshuser,
            sshpass,
            front: profile.front,
            payload: payloadStr,
          });
    const safeName = profile.label.replace(/[^\w-]/g, '_') || `profile_${profile.id}`;
    return { filename: `${safeName}.${profile.app}`, content };
  }

  private issueToken(userId: number): string {
    const token = crypto.randomBytes(32).toString('hex');
    this.sessions.set(token, {
      token,
      userId,
      expiresAt: Date.now() + 8 * 3600 * 1000,
    });
    return token;
  }

  private isHttpsRequest(req: Request): boolean {
    const xfProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
    return Boolean(
      req.secure ||
        xfProto.includes('https') ||
        String(process.env.APP_URL || '').trim().startsWith('https://')
    );
  }

  private setAuthCookie(req: Request, res: Response, token: string): void {
    const isSecure = this.isHttpsRequest(req);
    const parts = [
      `yb_sid=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      `Max-Age=${8 * 3600}`,
      isSecure ? 'SameSite=None' : 'SameSite=Lax',
    ];
    if (isSecure) {
      parts.push('Secure', 'Partitioned');
    }
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  private clearAuthCookie(req: Request, res: Response): void {
    const isSecure = this.isHttpsRequest(req);
    const parts = [
      'yb_sid=',
      'Path=/',
      'HttpOnly',
      'Max-Age=0',
      isSecure ? 'SameSite=None' : 'SameSite=Lax',
    ];
    if (isSecure) parts.push('Secure', 'Partitioned');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  verifyToken(token: string): YbUser | null {
    if (!token) return null;
    const sess = this.sessions.get(token);
    if (!sess || sess.expiresAt <= Date.now()) {
      if (sess) this.sessions.delete(token);
      return null;
    }
    const user = this.data.users.find((u) => u.id === sess.userId);
    if (!user || !user.active) return null;
    if (user.role === 'public') {
      if (!this.data.publicSettings.publicWebEnabled) return null;
      if (user.telegramChatId) {
        const pub = this.data.publicUsers.find((p) => p.chatId === user.telegramChatId);
        if (pub && pub.suspended) return null;
      }
    }
    return user;
  }

  extractToken(req: Request): string {
    const authHeader = String(req.headers.authorization || '');
    if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
    const cookieHeader = String(req.headers.cookie || '');
    for (const pair of cookieHeader.split(';')) {
      const idx = pair.indexOf('=');
      if (idx > 0 && pair.slice(0, idx).trim() === 'yb_sid') {
        try {
          return decodeURIComponent(pair.slice(idx + 1).trim());
        } catch {
          return pair.slice(idx + 1).trim();
        }
      }
    }
    return '';
  }

  authenticateRequest(req: Request): YbUser | null {
    return this.verifyToken(this.extractToken(req));
  }

  getAuthMiddleware() {
    const requireAuth = (req: Request, res: Response, next: NextFunction) => {
      const user = this.authenticateRequest(req);
      if (!user) {
        res.status(401).json({ error: 'Authentification requise.' });
        return;
      }
      (req as any).ybUser = user;
      next();
    };

    const requireStaff = (req: Request, res: Response, next: NextFunction) => {
      const u = (req as any).ybUser as YbUser | undefined;
      if (!u || (u.role !== 'admin' && u.role !== 'adjoint')) {
        res.status(403).json({ error: 'Accès réservé à l’administrateur ou aux adjoints.' });
        return;
      }
      next();
    };

    const requireAdmin = (req: Request, res: Response, next: NextFunction) => {
      const u = (req as any).ybUser as YbUser | undefined;
      if (!u || u.role !== 'admin') {
        res.status(403).json({ error: 'Accès réservé à l’administrateur principal.' });
        return;
      }
      next();
    };

    return {
      requireAuth,
      requireStaff,
      requireAdmin,
      authenticateRequest: (req: Request) => this.authenticateRequest(req),
      verifyToken: (tok: string) => this.verifyToken(tok),
    };
  }

  mountRoutes(app: Express): void {
    const { requireAuth, requireAdmin } = this.getAuthMiddleware();

    for (const prefix of ['/api', '/api/yb']) {
      app.get(`${prefix}/yb-status`, (req: Request, res: Response) => {
        const u = this.authenticateRequest(req);
        if (!u) {
          res.json({ initialized: this.hasAdmin(), locked: true });
          return;
        }
        const stats = this.getStats();
        res.json({
          initialized: stats.initialized,
          profilesCount: u.role === 'admin' ? stats.profilesCount : this.data.profiles.filter((p) => p.ownerId === u.id).length,
          adjointsCount: u.role === 'admin' ? stats.adjointsCount : 0,
          publicUsersCount: u.role === 'admin' ? stats.publicUsersCount : 0,
          historyCount: u.role === 'admin' ? stats.historyCount : this.data.history.filter((h) => h.ownerId === u.id).length,
          sshHostPresets: stats.sshHostPresets,
          locked: false,
          role: u.role,
          username: u.username,
        });
      });

      if (prefix === '/api/yb') {
        app.get(`${prefix}/status`, (req: Request, res: Response) => {
          const u = this.authenticateRequest(req);
          if (!u) {
            res.json({ initialized: this.hasAdmin(), locked: true });
            return;
          }
          const stats = this.getStats();
          res.json({
            initialized: stats.initialized,
            profilesCount: u.role === 'admin' ? stats.profilesCount : this.data.profiles.filter((p) => p.ownerId === u.id).length,
            adjointsCount: u.role === 'admin' ? stats.adjointsCount : 0,
            publicUsersCount: u.role === 'admin' ? stats.publicUsersCount : 0,
            historyCount: u.role === 'admin' ? stats.historyCount : this.data.history.filter((h) => h.ownerId === u.id).length,
            sshHostPresets: stats.sshHostPresets,
            locked: false,
            role: u.role,
            username: u.username,
          });
        });
      }

      app.post(`${prefix}/setup`, (req: Request, res: Response) => {
        if (this.hasAdmin()) {
          res.status(409).json({ error: 'Compte administrateur déjà initialisé.' });
          return;
        }
        const username = String(req.body?.username || 'admin').trim();
        const password = String(req.body?.password || '');
        if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username) || password.length < 6) {
          res.status(400).json({ error: 'Identifiant (3-32 car.) et mot de passe (6 car. min) requis.' });
          return;
        }
        const adminUser: YbUser = {
          id: this.data.nextUserId++,
          username,
          hash: hashPasswordScrypt(password),
          role: 'admin',
          active: true,
          createdAt: Date.now(),
        };
        this.data.users.push(adminUser);
        this.save();
        const token = this.issueToken(adminUser.id);
        this.setAuthCookie(req, res, token);
        res.json({ token, user: { id: adminUser.id, username: adminUser.username, role: adminUser.role } });
      });

      app.post(`${prefix}/login`, (req: Request, res: Response) => {
        const username = String(req.body?.username || '').trim();
        const password = String(req.body?.password || '');
        const u = this.data.users.find((x) => x.username === username);
        if (!u || !u.active || !verifyPasswordScrypt(password, u.hash)) {
          res.status(401).json({ error: 'Identifiants invalides ou compte suspendu.' });
          return;
        }
        if (u.role === 'public') {
          if (!this.data.publicSettings.publicWebEnabled) {
            res.status(403).json({ error: 'L’accès Web public est désactivé par l’administrateur.' });
            return;
          }
          if (u.telegramChatId) {
            const pub = this.data.publicUsers.find((p) => p.chatId === u.telegramChatId);
            if (pub && pub.suspended) {
              res.status(403).json({ error: 'Votre compte a été suspendu par l’administrateur.' });
              return;
            }
          }
        }
        const token = this.issueToken(u.id);
        this.setAuthCookie(req, res, token);
        res.json({
          token,
          username: u.username,
          role: u.role,
          user: { id: u.id, username: u.username, role: u.role, telegramChatId: u.telegramChatId || '' },
        });
      });

      app.post(`${prefix}/logout`, requireAuth, (req: Request, res: Response) => {
        const tok = this.extractToken(req);
        if (tok) this.sessions.delete(tok);
        this.clearAuthCookie(req, res);
        res.json({ ok: true });
      });

      app.get(`${prefix}/me`, requireAuth, (req: Request, res: Response) => {
        const u = (req as any).ybUser as YbUser;
        res.json({
          id: u.id,
          username: u.username,
          role: u.role,
          active: u.active,
          telegramChatId: u.telegramChatId || '',
          quota: this.getQuotaSummary({ role: u.role, user: u, chatId: u.telegramChatId, channel: 'web' }),
        });
      });

      app.get(`${prefix}/quota`, requireAuth, (req: Request, res: Response) => {
        const u = (req as any).ybUser as YbUser;
        res.json(this.getQuotaSummary({ role: u.role, user: u, chatId: u.telegramChatId, channel: 'web' }));
      });

      // --- Admin: Adjoints CRUD & Quotas ---
      app.get(`${prefix}/users`, requireAuth, requireAdmin, (_req: Request, res: Response) => {
        res.json(this.listAdjoints());
      });

      app.post(`${prefix}/users`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const adminUser = (req as any).ybUser as YbUser;
        try {
          const created = this.createAdjoint(
            String(req.body?.username || ''),
            String(req.body?.password || ''),
            {
              telegramChatId: req.body?.telegramChatId ? String(req.body.telegramChatId) : undefined,
              maxDailyCreations: req.body?.maxDailyCreations,
              maxActiveConfigs: req.body?.maxActiveConfigs,
            },
            { id: adminUser.id, username: adminUser.username }
          );
          res.json(created);
        } catch (err: any) {
          const msg = err?.message || 'Erreur création adjoint';
          res.status(msg.includes('utilisé') || msg.includes('déjà lié') ? 409 : 400).json({ error: msg });
        }
      });

      app.patch(`${prefix}/users/:id`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const adminUser = (req as any).ybUser as YbUser;
        try {
          const updated = this.updateAdjoint(
            Number(req.params.id),
            {
              active: typeof req.body?.active === 'boolean' ? req.body.active : undefined,
              telegramChatId:
                req.body?.telegramChatId !== undefined ? (req.body.telegramChatId as string | null) : undefined,
              maxDailyCreations:
                req.body?.maxDailyCreations !== undefined ? Number(req.body.maxDailyCreations) : undefined,
              maxActiveConfigs:
                req.body?.maxActiveConfigs !== undefined ? Number(req.body.maxActiveConfigs) : undefined,
              newPassword: typeof req.body?.newPassword === 'string' ? req.body.newPassword : undefined,
            },
            { id: adminUser.id, username: adminUser.username }
          );
          res.json({
            ok: true,
            id: updated.id,
            username: updated.username,
            active: updated.active,
            telegramChatId: updated.telegramChatId || '',
            maxDailyCreations: updated.maxDailyCreations ?? 20,
            maxActiveConfigs: updated.maxActiveConfigs ?? 50,
          });
        } catch (err: any) {
          const msg = err?.message || 'Erreur modification adjoint';
          res.status(msg.includes('introuvable') ? 404 : msg.includes('déjà lié') ? 409 : 400).json({ error: msg });
        }
      });

      app.delete(`${prefix}/users/:id`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const adminUser = (req as any).ybUser as YbUser;
        try {
          this.deleteAdjoint(Number(req.params.id), { id: adminUser.id, username: adminUser.username });
          res.json({ ok: true });
        } catch (err: any) {
          res.status(404).json({ error: err?.message || 'Adjoint introuvable.' });
        }
      });

      // --- Admin: Public Settings, Public Users & Audit Logs ---
      app.get(`${prefix}/public-settings`, requireAuth, requireAdmin, (_req: Request, res: Response) => {
        res.json(this.getPublicSettings());
      });

      app.put(`${prefix}/public-settings`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const adminUser = (req as any).ybUser as YbUser;
        const updated = this.updatePublicSettings(req.body || {}, {
          id: adminUser.id,
          username: adminUser.username,
        });
        res.json(updated);
      });

      app.get(`${prefix}/public-users`, requireAuth, requireAdmin, (_req: Request, res: Response) => {
        res.json(this.listPublicUsers());
      });

      app.patch(`${prefix}/public-users/:chatId`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const adminUser = (req as any).ybUser as YbUser;
        try {
          const b = req.body || {};
          const updated = this.updatePublicUser(
            String(req.params.chatId),
            {
              suspended: typeof b.suspended === 'boolean' ? b.suspended : undefined,
              customDailyQuota:
                b.customDailyQuota === '' || b.customDailyQuota === null
                  ? null
                  : b.customDailyQuota !== undefined
                    ? Number(b.customDailyQuota)
                    : undefined,
              customMaxAccounts:
                b.customMaxAccounts === '' || b.customMaxAccounts === null
                  ? null
                  : b.customMaxAccounts !== undefined
                    ? Number(b.customMaxAccounts)
                    : undefined,
            },
            { id: adminUser.id, username: adminUser.username }
          );
          res.json({ ok: true, user: updated });
        } catch (err: any) {
          res.status(err?.message?.includes('introuvable') ? 404 : 400).json({ error: err?.message || 'Erreur' });
        }
      });

      app.get(`${prefix}/audit-logs`, requireAuth, requireAdmin, (req: Request, res: Response) => {
        const limit = Number(req.query.limit || 100);
        res.json(this.listAuditLogs(limit));
      });

      // --- Profiles ---
      app.get(`${prefix}/profiles`, requireAuth, (req: Request, res: Response) => {
        this.purgeExpired();
        const u = (req as any).ybUser as YbUser;
        const rows =
          u.role === 'admin'
            ? this.data.profiles
            : this.data.profiles.filter((p) => p.ownerId === u.id);
        res.json(
          [...rows]
            .sort((a, b) => b.id - a.id)
            .map((p) => ({
              id: p.id,
              ownerId: p.ownerId,
              owner: p.ownerName,
              label: p.label,
              app: p.app,
              sshhost: p.sshhost,
              port: p.port,
              sshuser: p.sshuser,
              front: p.front,
              distribution: p.distribution,
              backend: p.backend,
              payloadTemplate: p.payloadTemplate || '',
              sourceAccountId: p.sourceAccountId ?? null,
              created: p.created,
              expires: p.expires,
              expiresISO: new Date(p.expires).toISOString(),
            }))
        );
      });

      app.post(`${prefix}/profiles`, requireAuth, (req: Request, res: Response) => {
        const u = (req as any).ybUser as YbUser;
        try {
          const { profile, expiresISO } = this.createProfileForUser(u, req.body || {});
          res.json({ id: profile.id, expires: profile.expires, expiresISO });
        } catch (err: any) {
          const msg = err?.message || 'Données invalides.';
          const status = msg.includes('Quota') || msg.includes('Limite') || msg.includes('anti-spam') ? 429 : 400;
          res.status(status).json({ error: msg });
        }
      });

      app.delete(`${prefix}/profiles/:id`, requireAuth, (req: Request, res: Response) => {
        const u = (req as any).ybUser as YbUser;
        const pid = Number(req.params.id);
        const p = this.data.profiles.find((x) => x.id === pid);
        if (!p) {
          res.status(404).json({ error: 'Configuration introuvable.' });
          return;
        }
        if (u.role !== 'admin' && p.ownerId !== u.id) {
          res.status(403).json({ error: 'Accès interdit.' });
          return;
        }
        this.data.profiles = this.data.profiles.filter((x) => x.id !== pid);
        this.addHistory({
          ownerId: p.ownerId,
          ownerName: p.ownerName,
          action: 'deleted',
          label: p.label,
          app: p.app,
          detail: `Supprimé par ${u.username}`,
        });
        this.save();
        res.json({ ok: true });
      });

      app.get(`${prefix}/profiles/:id/export`, requireAuth, (req: Request, res: Response) => {
        this.purgeExpired();
        const u = (req as any).ybUser as YbUser;
        const pid = Number(req.params.id);
        const p = this.data.profiles.find((x) => x.id === pid);
        if (!p || p.expires <= Date.now()) {
          res.status(404).json({ error: 'Configuration introuvable ou expirée.' });
          return;
        }
        if (u.role !== 'admin' && p.ownerId !== u.id) {
          res.status(403).json({ error: 'Accès interdit.' });
          return;
        }
        const { filename, content } = this.exportProfileContent(p);
        this.addHistory({
          ownerId: u.id,
          ownerName: u.username,
          action: 'exported',
          label: p.label,
          app: p.app,
          detail: `Exporté (${filename})`,
        });
        this.save();
        res.type('application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
        res.send(content);
      });

      app.get(`${prefix}/history`, requireAuth, (req: Request, res: Response) => {
        const u = (req as any).ybUser as YbUser;
        const rows =
          u.role === 'admin'
            ? this.data.history
            : this.data.history.filter((h) => h.ownerId === u.id);
        res.json(rows.slice(0, 100));
      });
    }
  }
}
