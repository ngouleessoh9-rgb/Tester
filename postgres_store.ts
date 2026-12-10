import fs from 'node:fs';
import path from 'node:path';
import { Pool, type PoolClient } from 'pg';

export interface PostgresStatus {
  configured: boolean;
  connected: boolean;
  maskedUrl: string;
  host: string;
  database: string;
  lastSyncAt: number | null;
  lastError: string;
}

export interface ParsedPgCandidate {
  connectionString: string;
  maskedUrl: string;
  host: string;
  database: string;
  useSsl: boolean;
}

export function maskDatabaseUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const user = u.username ? `${decodeURIComponent(u.username)}:***@` : '';
    const port = u.port ? `:${u.port}` : '';
    return `${u.protocol}//${user}${u.hostname}${port}${u.pathname || '/postgres'}`;
  } catch {
    return '***';
  }
}

export function buildPgCandidates(rawInput?: string): ParsedPgCandidate[] {
  const raw = String(
    rawInput ||
      process.env.DATABASE_URL ||
      process.env.POSTGRES_URL ||
      process.env.SUPABASE_DB_URL ||
      ''
  ).trim();
  if (!raw) return [];

  const urlsToTry: string[] = [];
  const pushNormalized = (candidateStr: string) => {
    try {
      const u = new URL(candidateStr);
      if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') return;
      if (!u.pathname || u.pathname === '/') {
        u.pathname = '/postgres';
      }
      const norm = u.toString();
      if (!urlsToTry.includes(norm)) urlsToTry.push(norm);
    } catch {
      // ignore invalid URL
    }
  };

  pushNormalized(raw);

  // Common Supabase typo guard: db.<ref>.supabase.com -> db.<ref>.supabase.co
  try {
    const u = new URL(raw);
    if (/^db\.[a-z0-9-]+\.supabase\.com$/i.test(u.hostname)) {
      u.hostname = u.hostname.replace(/\.supabase\.com$/i, '.supabase.co');
      if (!u.pathname || u.pathname === '/') u.pathname = '/postgres';
      pushNormalized(u.toString());
    }
  } catch {
    // ignore
  }

  return urlsToTry.map((connectionString) => {
    const u = new URL(connectionString);
    const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
    const sslParam = (u.searchParams.get('sslmode') || '').toLowerCase();
    const useSsl = sslParam !== 'disable' && !isLocal;
    return {
      connectionString,
      maskedUrl: maskDatabaseUrl(connectionString),
      host: u.hostname,
      database: (u.pathname || '/postgres').replace(/^\//, '') || 'postgres',
      useSsl,
    };
  });
}

function toBigIntOrNull(val: unknown): number | null {
  const n = Number(val);
  return Number.isFinite(n) ? Math.round(n) : null;
}

function toIntOrNull(val: unknown): number | null {
  const n = Number(val);
  return Number.isInteger(n) ? n : null;
}

export class PostgresPersistence {
  private dataDir: string;
  private pool: Pool | null = null;
  private activeCandidate: ParsedPgCandidate | null = null;
  private configured = false;
  private connected = false;
  private lastSyncAt: number | null = null;
  private lastError = '';
  private syncTimerStore: NodeJS.Timeout | null = null;
  private syncTimerYb: NodeJS.Timeout | null = null;
  private pendingStoreData: Record<string, any> | null = null;
  private pendingYbData: Record<string, any> | null = null;
  private syncChain: Promise<void> = Promise.resolve();
  private onLog?: (level: string, msg: string) => void;

  constructor(dataDir: string, onLog?: (level: string, msg: string) => void) {
    this.dataDir = dataDir;
    this.onLog = onLog;
  }

  isConnected(): boolean {
    return this.connected && Boolean(this.pool);
  }

  getStatus(): PostgresStatus {
    return {
      configured: this.configured,
      connected: this.connected,
      maskedUrl: this.activeCandidate?.maskedUrl || '',
      host: this.activeCandidate?.host || '',
      database: this.activeCandidate?.database || '',
      lastSyncAt: this.lastSyncAt,
      lastError: this.lastError,
    };
  }

  private log(level: string, msg: string): void {
    if (this.onLog) {
      this.onLog(level, msg);
    } else if (level === 'ERROR' || level === 'WARNING') {
      console.warn(`[postgres] ${msg}`);
    } else {
      console.log(`[postgres] ${msg}`);
    }
  }

  async bootstrap(overrideUrl?: string): Promise<boolean> {
    const candidates = buildPgCandidates(overrideUrl);
    if (!candidates.length) {
      this.configured = false;
      this.connected = false;
      this.lastError = '';
      return false;
    }

    this.configured = true;
    await this.closePool();

    for (const candidate of candidates) {
      const pool = new Pool({
        connectionString: candidate.connectionString,
        ssl: candidate.useSsl ? { rejectUnauthorized: false } : false,
        max: 5,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 6_000,
      });
      pool.on('error', (err) => {
        this.lastError = err?.message || String(err);
      });

      try {
        await pool.query('SELECT 1');
        this.pool = pool;
        this.activeCandidate = candidate;
        this.connected = true;
        this.lastError = '';
        await this.ensureSchema();
        await this.hydrateLocalFiles();
        this.log('INFO', `Stockage permanent PostgreSQL connecté (${candidate.host}/${candidate.database}).`);
        return true;
      } catch (err: any) {
        this.lastError = err?.message || String(err);
        await pool.end().catch(() => {});
      }
    }

    this.connected = false;
    this.activeCandidate = candidates[0];
    this.log(
      'WARNING',
      `PostgreSQL indisponible (${this.lastError}) — repli temporaire sur le stockage JSON local.`
    );
    return false;
  }

  private async ensureSchema(): Promise<void> {
    if (!this.pool) return;
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS yb_kv_state (
        key TEXT PRIMARY KEY,
        payload JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        role TEXT NOT NULL,
        active BOOLEAN NOT NULL DEFAULT TRUE,
        telegram_chat_id TEXT NOT NULL DEFAULT '',
        max_daily_creations INTEGER,
        max_active_configs INTEGER,
        creations_today INTEGER NOT NULL DEFAULT 0,
        total_creations INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_accounts (
        id INTEGER PRIMARY KEY,
        owner_id INTEGER,
        owner_name TEXT NOT NULL DEFAULT '',
        owner_role TEXT NOT NULL DEFAULT 'admin',
        telegram_chat_id TEXT NOT NULL DEFAULT '',
        full_username TEXT NOT NULL DEFAULT '',
        server_address TEXT NOT NULL DEFAULT '',
        server_name TEXT NOT NULL DEFAULT '',
        port TEXT NOT NULL DEFAULT '',
        expires_at_ms BIGINT,
        created_at BIGINT,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_profiles (
        id INTEGER PRIMARY KEY,
        owner_id INTEGER NOT NULL DEFAULT 0,
        owner_name TEXT NOT NULL DEFAULT '',
        label TEXT NOT NULL DEFAULT '',
        app TEXT NOT NULL,
        sshhost TEXT NOT NULL DEFAULT '',
        port INTEGER NOT NULL DEFAULT 80,
        sshuser TEXT NOT NULL DEFAULT '',
        distribution TEXT NOT NULL DEFAULT '',
        source_account_id INTEGER,
        created_ms BIGINT NOT NULL,
        expires_ms BIGINT NOT NULL,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_public_users (
        chat_id TEXT PRIMARY KEY,
        username TEXT NOT NULL DEFAULT '',
        first_name TEXT NOT NULL DEFAULT '',
        web_user_id INTEGER,
        suspended BOOLEAN NOT NULL DEFAULT FALSE,
        creations_today INTEGER NOT NULL DEFAULT 0,
        total_creations INTEGER NOT NULL DEFAULT 0,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_history (
        id INTEGER PRIMARY KEY,
        owner_id INTEGER NOT NULL DEFAULT 0,
        owner_name TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        app TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        ts BIGINT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS yb_audit_logs (
        id INTEGER PRIMARY KEY,
        actor_id INTEGER,
        actor_name TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        ts BIGINT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_yb_accounts_expires ON yb_accounts (expires_at_ms);
      CREATE INDEX IF NOT EXISTS idx_yb_profiles_expires ON yb_profiles (expires_ms);
      CREATE INDEX IF NOT EXISTS idx_yb_profiles_owner ON yb_profiles (owner_id);
      CREATE INDEX IF NOT EXISTS idx_yb_accounts_owner ON yb_accounts (owner_id);
    `);
  }

  private async hydrateLocalFiles(): Promise<void> {
    if (!this.pool) return;
    fs.mkdirSync(this.dataDir, { recursive: true });

    const { rows } = await this.pool.query<{
      key: string;
      payload: any;
      updated_ms: string;
    }>(`SELECT key, payload, (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint::text AS updated_ms FROM yb_kv_state`);

    const remoteMap = new Map<string, { payload: any; updatedMs: number }>();
    for (const r of rows) {
      remoteMap.set(r.key, { payload: r.payload, updatedMs: Number(r.updated_ms || 0) });
    }

    // 1. Restore .runtime_key first so AES-256-GCM passwords stay decryptable on fresh containers
    const keyFile = path.join(this.dataDir, '.runtime_key');
    const remoteKey = remoteMap.get('runtime_key');
    if (remoteKey?.payload?.key && !fs.existsSync(keyFile)) {
      fs.writeFileSync(keyFile, String(remoteKey.payload.key), { encoding: 'utf8', mode: 0o600 });
    }

    // 2. Helper to decide whether remote JSON should hydrate local JSON
    const shouldRestoreFile = (filePath: string, remoteUpdatedMs: number, isLocalEmptyFn: (obj: any) => boolean): boolean => {
      if (!fs.existsSync(filePath)) return true;
      try {
        const stat = fs.statSync(filePath);
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        if (isLocalEmptyFn(parsed)) return true;
        return remoteUpdatedMs > stat.mtimeMs + 1000;
      } catch {
        return true;
      }
    };

    const writeAtomic = (filePath: string, obj: any) => {
      const tmp = `${filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
      fs.renameSync(tmp, filePath);
    };

    const remoteYb = remoteMap.get('youngboy');
    const ybFile = path.join(this.dataDir, 'youngboy.json');
    if (
      remoteYb?.payload &&
      typeof remoteYb.payload === 'object' &&
      shouldRestoreFile(ybFile, remoteYb.updatedMs, (p) => {
        const users = Array.isArray(p?.users) ? p.users : [];
        const profiles = Array.isArray(p?.profiles) ? p.profiles : [];
        const pubUsers = Array.isArray(p?.publicUsers) ? p.publicUsers : [];
        return users.length <= 1 && profiles.length === 0 && pubUsers.length === 0;
      })
    ) {
      writeAtomic(ybFile, remoteYb.payload);
    }

    const remoteStore = remoteMap.get('store');
    const storeFile = path.join(this.dataDir, 'store.json');
    if (
      remoteStore?.payload &&
      typeof remoteStore.payload === 'object' &&
      shouldRestoreFile(storeFile, remoteStore.updatedMs, (s) => {
        const accs = Array.isArray(s?.accounts) ? s.accounts : [];
        const ops = Array.isArray(s?.operations) ? s.operations : [];
        const proxies = Array.isArray(s?.proxy_pool) ? s.proxy_pool : [];
        return accs.length === 0 && ops.length === 0 && proxies.length === 0;
      })
    ) {
      writeAtomic(storeFile, remoteStore.payload);
    }

    const remoteProxies = remoteMap.get('proxies');
    const proxiesFile = path.join(this.dataDir, 'proxies.json');
    if (remoteProxies?.payload && Array.isArray(remoteProxies.payload) && !fs.existsSync(proxiesFile)) {
      writeAtomic(proxiesFile, remoteProxies.payload);
    }
  }

  scheduleStoreSync(storeData: Record<string, any>): void {
    if (!this.isConnected()) return;
    this.pendingStoreData = JSON.parse(JSON.stringify(storeData));
    if (this.syncTimerStore) clearTimeout(this.syncTimerStore);
    this.syncTimerStore = setTimeout(() => {
      this.syncTimerStore = null;
      const snap = this.pendingStoreData;
      this.pendingStoreData = null;
      if (snap) {
        this.enqueue(() => this.persistStoreSnapshot(snap));
      }
    }, 250);
    this.syncTimerStore.unref();
  }

  scheduleYbSync(ybData: Record<string, any>): void {
    if (!this.isConnected()) return;
    this.pendingYbData = JSON.parse(JSON.stringify(ybData));
    if (this.syncTimerYb) clearTimeout(this.syncTimerYb);
    this.syncTimerYb = setTimeout(() => {
      this.syncTimerYb = null;
      const snap = this.pendingYbData;
      this.pendingYbData = null;
      if (snap) {
        this.enqueue(() => this.persistYbSnapshot(snap));
      }
    }, 250);
    this.syncTimerYb.unref();
  }

  async syncAllNow(storeData: Record<string, any>, ybData: Record<string, any>): Promise<boolean> {
    if (!this.isConnected()) return false;
    if (this.syncTimerStore) {
      clearTimeout(this.syncTimerStore);
      this.syncTimerStore = null;
    }
    if (this.syncTimerYb) {
      clearTimeout(this.syncTimerYb);
      this.syncTimerYb = null;
    }
    this.pendingStoreData = null;
    this.pendingYbData = null;

    const sSnap = JSON.parse(JSON.stringify(storeData));
    const ySnap = JSON.parse(JSON.stringify(ybData));
    await this.enqueue(async () => {
      await this.persistRuntimeKey();
      await this.persistStoreSnapshot(sSnap);
      await this.persistYbSnapshot(ySnap);
    });
    return !this.lastError;
  }

  async flushPending(): Promise<void> {
    if (this.syncTimerStore) {
      clearTimeout(this.syncTimerStore);
      this.syncTimerStore = null;
    }
    if (this.syncTimerYb) {
      clearTimeout(this.syncTimerYb);
      this.syncTimerYb = null;
    }
    const sSnap = this.pendingStoreData;
    const ySnap = this.pendingYbData;
    this.pendingStoreData = null;
    this.pendingYbData = null;
    if (sSnap) {
      this.enqueue(() => this.persistStoreSnapshot(sSnap));
    }
    if (ySnap) {
      this.enqueue(() => this.persistYbSnapshot(ySnap));
    }
    await this.syncChain;
  }

  private enqueue(fn: () => Promise<void>): Promise<void> {
    this.syncChain = this.syncChain
      .then(fn)
      .then(() => {
        this.lastSyncAt = Date.now();
        this.lastError = '';
      })
      .catch((err: any) => {
        this.lastError = err?.message || String(err);
        this.log('WARNING', `Synchronisation PostgreSQL échouée : ${this.lastError}`);
      });
    return this.syncChain;
  }

  private async withTx<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    if (!this.pool) throw new Error('PostgreSQL non connecté');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  private async persistRuntimeKey(): Promise<void> {
    if (!this.pool) return;
    const keyFile = path.join(this.dataDir, '.runtime_key');
    if (!fs.existsSync(keyFile)) return;
    const key = fs.readFileSync(keyFile, 'utf8').trim();
    if (!key) return;
    await this.pool.query(
      `INSERT INTO yb_kv_state (key, payload, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
      ['runtime_key', JSON.stringify({ key })]
    );
  }

  private async persistStoreSnapshot(storeData: Record<string, any>): Promise<void> {
    await this.withTx(async (client) => {
      await client.query(
        `INSERT INTO yb_kv_state (key, payload, updated_at)
         VALUES ($1, $2::jsonb, NOW())
         ON CONFLICT (key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
        ['store', JSON.stringify(storeData)]
      );

      const accounts = Array.isArray(storeData.accounts) ? storeData.accounts : [];
      const accIds: number[] = [];
      for (const acc of accounts) {
        const id = toIntOrNull(acc?.id);
        if (id == null) continue;
        accIds.push(id);
        await client.query(
          `INSERT INTO yb_accounts (
             id, owner_id, owner_name, owner_role, telegram_chat_id,
             full_username, server_address, server_name, port,
             expires_at_ms, created_at, data, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, NOW())
           ON CONFLICT (id) DO UPDATE SET
             owner_id = EXCLUDED.owner_id,
             owner_name = EXCLUDED.owner_name,
             owner_role = EXCLUDED.owner_role,
             telegram_chat_id = EXCLUDED.telegram_chat_id,
             full_username = EXCLUDED.full_username,
             server_address = EXCLUDED.server_address,
             server_name = EXCLUDED.server_name,
             port = EXCLUDED.port,
             expires_at_ms = EXCLUDED.expires_at_ms,
             created_at = EXCLUDED.created_at,
             data = EXCLUDED.data,
             updated_at = NOW()`,
          [
            id,
            toIntOrNull(acc.owner_id),
            String(acc.owner_name || ''),
            String(acc.owner_role || 'admin'),
            String(acc.telegram_chat_id || ''),
            String(acc.full_username || acc.username || ''),
            String(acc.server_address || ''),
            String(acc.server_name || ''),
            String(acc.port || ''),
            toBigIntOrNull(acc.expires_at_ms),
            toBigIntOrNull(acc.created_at),
            JSON.stringify(acc),
          ]
        );
      }
      if (accIds.length) {
        await client.query(`DELETE FROM yb_accounts WHERE id <> ALL($1::int[])`, [accIds]);
      } else {
        await client.query(`DELETE FROM yb_accounts`);
      }
    });
  }

  private async persistYbSnapshot(ybData: Record<string, any>): Promise<void> {
    await this.withTx(async (client) => {
      await client.query(
        `INSERT INTO yb_kv_state (key, payload, updated_at)
         VALUES ($1, $2::jsonb, NOW())
         ON CONFLICT (key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
        ['youngboy', JSON.stringify(ybData)]
      );

      // Users
      const users = Array.isArray(ybData.users) ? ybData.users : [];
      const userIds: number[] = [];
      for (const u of users) {
        const id = toIntOrNull(u?.id);
        if (id == null) continue;
        userIds.push(id);
        await client.query(
          `INSERT INTO yb_users (
             id, username, role, active, telegram_chat_id,
             max_daily_creations, max_active_configs, creations_today, total_creations,
             created_at, data, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10 / 1000.0), $11::jsonb, NOW())
           ON CONFLICT (id) DO UPDATE SET
             username = EXCLUDED.username,
             role = EXCLUDED.role,
             active = EXCLUDED.active,
             telegram_chat_id = EXCLUDED.telegram_chat_id,
             max_daily_creations = EXCLUDED.max_daily_creations,
             max_active_configs = EXCLUDED.max_active_configs,
             creations_today = EXCLUDED.creations_today,
             total_creations = EXCLUDED.total_creations,
             data = EXCLUDED.data,
             updated_at = NOW()`,
          [
            id,
            String(u.username || ''),
            String(u.role || 'public'),
            u.active !== false,
            String(u.telegramChatId || ''),
            toIntOrNull(u.maxDailyCreations),
            toIntOrNull(u.maxActiveConfigs),
            toIntOrNull(u.creationsToday) ?? 0,
            toIntOrNull(u.totalCreations) ?? 0,
            Number(u.createdAt || Date.now()),
            JSON.stringify(u),
          ]
        );
      }
      if (userIds.length) {
        await client.query(`DELETE FROM yb_users WHERE id <> ALL($1::int[])`, [userIds]);
      } else {
        await client.query(`DELETE FROM yb_users`);
      }

      // Profiles (.npvs & .dark)
      const profiles = Array.isArray(ybData.profiles) ? ybData.profiles : [];
      const profileIds: number[] = [];
      for (const p of profiles) {
        const id = toIntOrNull(p?.id);
        if (id == null) continue;
        profileIds.push(id);
        await client.query(
          `INSERT INTO yb_profiles (
             id, owner_id, owner_name, label, app, sshhost, port, sshuser,
             distribution, source_account_id, created_ms, expires_ms, data, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, NOW())
           ON CONFLICT (id) DO UPDATE SET
             owner_id = EXCLUDED.owner_id,
             owner_name = EXCLUDED.owner_name,
             label = EXCLUDED.label,
             app = EXCLUDED.app,
             sshhost = EXCLUDED.sshhost,
             port = EXCLUDED.port,
             sshuser = EXCLUDED.sshuser,
             distribution = EXCLUDED.distribution,
             source_account_id = EXCLUDED.source_account_id,
             created_ms = EXCLUDED.created_ms,
             expires_ms = EXCLUDED.expires_ms,
             data = EXCLUDED.data,
             updated_at = NOW()`,
          [
            id,
            toIntOrNull(p.ownerId) ?? 0,
            String(p.ownerName || ''),
            String(p.label || ''),
            String(p.app || 'npvs'),
            String(p.sshhost || ''),
            toIntOrNull(p.port) ?? 80,
            String(p.sshuser || ''),
            String(p.distribution || ''),
            toIntOrNull(p.sourceAccountId),
            toBigIntOrNull(p.created) ?? Date.now(),
            toBigIntOrNull(p.expires) ?? Date.now(),
            JSON.stringify(p),
          ]
        );
      }
      if (profileIds.length) {
        await client.query(`DELETE FROM yb_profiles WHERE id <> ALL($1::int[])`, [profileIds]);
      } else {
        await client.query(`DELETE FROM yb_profiles`);
      }

      // Public Telegram users
      const pubUsers = Array.isArray(ybData.publicUsers) ? ybData.publicUsers : [];
      const pubIds: string[] = [];
      for (const pu of pubUsers) {
        const chatId = String(pu?.chatId || '').trim();
        if (!chatId) continue;
        pubIds.push(chatId);
        await client.query(
          `INSERT INTO yb_public_users (
             chat_id, username, first_name, web_user_id, suspended,
             creations_today, total_creations, data, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, NOW())
           ON CONFLICT (chat_id) DO UPDATE SET
             username = EXCLUDED.username,
             first_name = EXCLUDED.first_name,
             web_user_id = EXCLUDED.web_user_id,
             suspended = EXCLUDED.suspended,
             creations_today = EXCLUDED.creations_today,
             total_creations = EXCLUDED.total_creations,
             data = EXCLUDED.data,
             updated_at = NOW()`,
          [
            chatId,
            String(pu.username || ''),
            String(pu.firstName || ''),
            toIntOrNull(pu.webUserId),
            Boolean(pu.suspended),
            toIntOrNull(pu.creationsToday) ?? 0,
            toIntOrNull(pu.totalCreations) ?? 0,
            JSON.stringify(pu),
          ]
        );
      }
      if (pubIds.length) {
        await client.query(`DELETE FROM yb_public_users WHERE chat_id <> ALL($1::text[])`, [pubIds]);
      } else {
        await client.query(`DELETE FROM yb_public_users`);
      }

      // History
      const history = Array.isArray(ybData.history) ? ybData.history : [];
      const histIds: number[] = [];
      for (const h of history) {
        const id = toIntOrNull(h?.id);
        if (id == null) continue;
        histIds.push(id);
        await client.query(
          `INSERT INTO yb_history (id, owner_id, owner_name, action, label, app, detail, ts, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
           ON CONFLICT (id) DO UPDATE SET
             detail = EXCLUDED.detail,
             updated_at = NOW()`,
          [
            id,
            toIntOrNull(h.ownerId) ?? 0,
            String(h.ownerName || ''),
            String(h.action || 'created'),
            String(h.label || ''),
            String(h.app || ''),
            String(h.detail || ''),
            toBigIntOrNull(h.ts) ?? Date.now(),
          ]
        );
      }
      if (histIds.length) {
        await client.query(`DELETE FROM yb_history WHERE id <> ALL($1::int[])`, [histIds]);
      } else {
        await client.query(`DELETE FROM yb_history`);
      }

      // Audit logs
      const audits = Array.isArray(ybData.auditLogs) ? ybData.auditLogs : [];
      const auditIds: number[] = [];
      for (const a of audits) {
        const id = toIntOrNull(a?.id);
        if (id == null) continue;
        auditIds.push(id);
        await client.query(
          `INSERT INTO yb_audit_logs (id, actor_id, actor_name, action, target, detail, ts, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
           ON CONFLICT (id) DO NOTHING`,
          [
            id,
            toIntOrNull(a.actorId),
            String(a.actorName || ''),
            String(a.action || ''),
            String(a.target || ''),
            String(a.detail || ''),
            toBigIntOrNull(a.ts) ?? Date.now(),
          ]
        );
      }
      if (auditIds.length) {
        await client.query(`DELETE FROM yb_audit_logs WHERE id <> ALL($1::int[])`, [auditIds]);
      } else {
        await client.query(`DELETE FROM yb_audit_logs`);
      }
    });
  }

  async closePool(): Promise<void> {
    if (this.pool) {
      await this.pool.end().catch(() => {});
      this.pool = null;
    }
  }
}
