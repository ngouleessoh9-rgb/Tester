import crypto from 'node:crypto';
import type { Express, Request, Response } from 'express';
import {
  DEFAULT_SSH_HOST,
  RETENTION_DAYS,
  SSH_HOST_PRESETS,
  buildDarkFromDanaelAccount,
  buildNpvsFromDanaelAccount,
  isValidHostname,
  normalizeSshHost,
  type AdminAuditEntry,
  type DanaelAccountLike,
  type PublicSettings,
  type QuotaSummary,
  type TelegramActorResolution,
  type UserRole,
  type YbProfile,
  type YbUser,
} from './youngboy_module.js';

export interface CreationOwnerContext {
  id?: number | null;
  username: string;
  role: UserRole;
  telegramChatId?: string;
  preferredSshHost?: string;
}

export interface TelegramBridgeDeps {
  emitLog: (level: string, message: string, operationId?: number | null, ownerId?: number | null) => void;
  getRunnerState: () => { running: boolean; current_step: string; last_created_account: any };
  listAccounts: (limit?: number) => any[];
  listProxies: () => any[];
  runDiscoveryIfLow: () => void;
  autoCreateAndWait: (
    username: string,
    password: string,
    preferredServer: string,
    owner?: CreationOwnerContext
  ) => Promise<any>;
  resolveActor: (
    chatId: string,
    isAdminByEnv: boolean,
    info?: { username?: string; firstName?: string }
  ) => TelegramActorResolution;
  checkSpam: (chatId: string, tier: UserRole) => { allowed: boolean; shouldWarn: boolean; retryAfterSec: number };
  checkCreationAllowed: (actor: {
    role: UserRole;
    user?: YbUser | null;
    chatId?: string;
    channel?: 'telegram' | 'web';
  }) => { ok: true; summary: QuotaSummary } | { ok: false; reason: string; summary: QuotaSummary };
  getQuotaSummary: (actor: { role: UserRole; user?: YbUser | null; chatId?: string }) => QuotaSummary;
  issuePublicWebAccess: (
    chatId: string,
    info?: { username?: string; firstName?: string }
  ) => { username: string; password: string; user: YbUser };
  listAdjoints: () => Array<{
    id: number;
    username: string;
    active: boolean;
    createdAt: number;
    telegramChatId: string;
    maxDailyCreations: number;
    maxActiveConfigs: number;
    creationsToday: number;
    totalCreations: number;
  }>;
  createAdjoint: (
    username: string,
    password: string,
    opts?: { telegramChatId?: string; maxDailyCreations?: number; maxActiveConfigs?: number },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ) => { id: number; username: string; active: boolean; maxDailyCreations: number; maxActiveConfigs: number };
  updateAdjoint: (
    identifier: string | number,
    patch: {
      active?: boolean;
      telegramChatId?: string | null;
      maxDailyCreations?: number;
      maxActiveConfigs?: number;
    },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ) => YbUser;
  deleteAdjoint: (
    identifier: string | number,
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ) => YbUser;
  getPublicSettings: () => PublicSettings;
  updatePublicSettings: (
    patch: Partial<PublicSettings>,
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ) => PublicSettings;
  listPublicUsers: () => Array<any>;
  updatePublicUser: (
    chatId: string,
    patch: { suspended?: boolean; customDailyQuota?: number | null; customMaxAccounts?: number | null },
    actor?: { id?: number | null; username?: string; telegramChatId?: string }
  ) => any;
  listAuditLogs: (limit?: number) => AdminAuditEntry[];
  purgeAllExpired: (actorName?: string) => { profiles: YbProfile[]; accounts: any[] };
  getYbStats?: () => {
    initialized: boolean;
    profilesCount: number;
    adjointsCount: number;
    publicUsersCount?: number;
    historyCount: number;
    sshHostPresets?: readonly string[];
    publicSettings?: PublicSettings;
  };
}

interface TelegramStatus {
  configured: boolean;
  mode: 'disabled' | 'polling' | 'webhook';
  botUsername: string;
  webhookUrl: string;
  lastError: string;
  messagesHandled: number;
  lastPollAt: number | null;
  allowedChatsCount: number;
  adminChatsCount: number;
  semiPublic: boolean;
}

interface AdjointWizardState {
  step: 'username' | 'password' | 'quotas' | 'telegramChatId';
  username?: string;
  password?: string;
  generatedPassword?: boolean;
  maxDailyCreations?: number;
  maxActiveConfigs?: number;
  expiresAt: number;
}

export class TelegramBotBridge {
  private deps: TelegramBridgeDeps;
  private token: string;
  private webhookSecret: string;
  private allowedChats: Set<string>;
  private adminChats: Set<string>;
  private mode: 'disabled' | 'polling' | 'webhook' = 'disabled';
  private botUsername = '';
  private webhookUrl = '';
  private lastError = '';
  private messagesHandled = 0;
  private lastPollAt: number | null = null;
  private updateOffset = 0;
  private pollingActive = false;
  private pollGeneration = 0;
  private watchdogTimer: NodeJS.Timeout | null = null;
  private lastWebhookCheckAt = 0;
  private manualModeOverride: 'polling' | 'webhook' | null = null;
  private stopped = false;
  private selectedHosts = new Map<string, string>();
  private adminWizard = new Map<string, AdjointWizardState>();

  constructor(deps: TelegramBridgeDeps) {
    this.deps = deps;
    this.token = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
    this.webhookSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || '').trim();

    // TELEGRAM_ALLOWED_CHAT_IDS & TELEGRAM_ADMIN_CHAT_IDS grant privileged admin access;
    // they NEVER block public users from starting the bot in semi-public mode.
    this.allowedChats = new Set(
      (process.env.TELEGRAM_ALLOWED_CHAT_IDS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    );
    const explicitAdmins = (process.env.TELEGRAM_ADMIN_CHAT_IDS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    this.adminChats = new Set([...explicitAdmins, ...Array.from(this.allowedChats)]);
  }

  getStatus(): TelegramStatus {
    const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
    const suggestedWebhook = appUrl ? `${appUrl}/api/telegram/webhook` : '';
    const pubSettings = this.deps.getPublicSettings();
    return {
      configured: Boolean(this.token),
      mode: this.token ? this.mode : 'disabled',
      botUsername: this.botUsername,
      webhookUrl: this.webhookUrl || suggestedWebhook,
      lastError: this.lastError,
      messagesHandled: this.messagesHandled,
      lastPollAt: this.lastPollAt,
      allowedChatsCount: this.allowedChats.size,
      adminChatsCount: this.adminChats.size,
      semiPublic: pubSettings.publicBotEnabled,
    };
  }

  isAdminChat(chatId: string): boolean {
    const clean = String(chatId || '').trim();
    return Boolean(clean) && (this.adminChats.has(clean) || this.allowedChats.has(clean));
  }

  getNotificationTargets(): string[] {
    return Array.from(new Set([...Array.from(this.adminChats), ...Array.from(this.allowedChats)]));
  }

  getSelectedHost(chatId: string): string {
    return this.selectedHosts.get(chatId) || DEFAULT_SSH_HOST;
  }

  resolveHostArg(rawArg?: string): string | null {
    const val = String(rawArg || '').trim();
    if (!val) return null;
    if (/^[1-9]$/.test(val)) {
      const idx = Number(val) - 1;
      return SSH_HOST_PRESETS[idx] || null;
    }
    const lower = val.toLowerCase();
    if (lower === 'm.batch.col') return 'm.batch.com';
    const preset = SSH_HOST_PRESETS.find((h) => h.toLowerCase() === lower);
    if (preset) return preset;
    if (val.includes('.') && isValidHostname(val)) return normalizeSshHost(val);
    return null;
  }

  setSelectedHost(chatId: string, host: string): string {
    const clean = normalizeSshHost(host);
    this.selectedHosts.set(chatId, clean);
    return clean;
  }

  private hostKeyboard(activeHost: string) {
    return {
      inline_keyboard: [
        ...SSH_HOST_PRESETS.map((h) => [
          {
            text: `${h === activeHost ? '✅ ' : ''}${h}`,
            callback_data: `set_host:${h}`,
          },
        ]),
        [
          { text: '➕ Créer SSH', callback_data: 'menu:create' },
          { text: '📊 Mon Quota', callback_data: 'menu:quota' },
        ],
      ],
    };
  }

  private adminPanelKeyboard() {
    return {
      inline_keyboard: [
        [
          { text: '➕ Créer un adjoint', callback_data: 'admin:add_adjoint' },
          { text: '👥 Liste des adjoints', callback_data: 'admin:adjoints' },
        ],
        [
          { text: '🌐 Utilisateurs publics', callback_data: 'admin:public_users' },
          { text: '📜 Logs d’audit', callback_data: 'admin:audit' },
        ],
        [
          { text: '🧹 Purger (> 4j)', callback_data: 'admin:purge' },
          { text: '🔙 Menu principal', callback_data: 'menu:home' },
        ],
      ],
    };
  }

  private generateSecureAdjointPassword(): string {
    const raw = crypto.randomBytes(12).toString('base64url').replace(/[^a-zA-Z0-9]/g, '');
    return (`Yb@${raw}9aZ`).slice(0, 14);
  }

  private async sendAdminPanel(chatId: string): Promise<void> {
    const st = this.deps.getYbStats?.();
    const s = this.deps.getPublicSettings();
    await this.sendMessage(
      chatId,
      [
        '🛡️ Panneau Administrateur Telegram',
        `• Adjoints : ${st?.adjointsCount ?? 0}`,
        `• Utilisateurs publics : ${st?.publicUsersCount ?? 0}`,
        `• Configs actives : ${st?.profilesCount ?? 0}`,
        `• Mode Semi-Public : Bot=${s.publicBotEnabled ? 'ON' : 'OFF'} · Web=${s.publicWebEnabled ? 'ON' : 'OFF'}`,
        `• Limite publique : ${s.dailyLimit}/jour · max ${s.maxActiveAccounts} actifs · cooldown ${s.cooldownSeconds}s · anti-spam ${s.spamMaxMsgsPer15s}/15s`,
        '',
        'Commandes rapides :',
        '/adjoints · /add_adjoint · /link_adjoint · /set_adjoint_quota',
        '/public_toggle <on|off> · /public_quota <jour> <max> [cooldown] [spam]',
        '/public_users · /set_user_quota · /suspend <id> · /unsuspend <id> · /audit · /purge',
      ].join('\n'),
      this.adminPanelKeyboard()
    );
  }

  private async sendAdjointsList(chatId: string): Promise<void> {
    const list = this.deps.listAdjoints();
    if (!list.length) {
      await this.sendMessage(
        chatId,
        'Aucun compte adjoint enregistré.\nAppuyez sur "➕ Créer un adjoint" ci-dessous ou envoyez /add_adjoint.',
        {
          inline_keyboard: [
            [{ text: '➕ Créer un adjoint', callback_data: 'admin:add_adjoint' }],
            [{ text: '🛡️ Panneau Admin', callback_data: 'menu:admin' }],
          ],
        }
      );
      return;
    }
    const lines = [
      `👥 Adjoints (${list.length}) :`,
      ...list.map(
        (u) =>
          `#${u.id} · ${u.username} — ${u.active ? '✅ Actif' : '⛔ Suspendu'} · Quota ${u.creationsToday}/${u.maxDailyCreations}/j · Max ${u.maxActiveConfigs} · TG: ${u.telegramChatId || 'non lié'}`
      ),
      '',
      'Actions rapides : /link_adjoint <user|id> <tgChatId|none> · /set_adjoint_quota <user|id> <jour> [max] · /del_adjoint <user|id>',
    ];
    const toggleRows = list.slice(0, 6).map((u) => [
      {
        text: u.active ? `⛔ Suspendre ${u.username}` : `✅ Réactiver ${u.username}`,
        callback_data: `adj_toggle:${u.id}`,
      },
    ]);
    await this.sendMessage(chatId, lines.join('\n'), {
      inline_keyboard: [
        [{ text: '➕ Créer un adjoint', callback_data: 'admin:add_adjoint' }],
        ...toggleRows,
        [{ text: '🛡️ Panneau Admin', callback_data: 'menu:admin' }],
      ],
    });
  }

  private async startAdjointWizard(chatId: string, prefilledUsername?: string): Promise<void> {
    const expiresAt = Date.now() + 10 * 60_000;
    if (prefilledUsername) {
      const clean = prefilledUsername.trim();
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(clean)) {
        await this.sendMessage(
          chatId,
          '❌ Identifiant invalide (3 à 32 caractères : lettres, chiffres, _, ., -).'
        );
        return;
      }
      this.adminWizard.set(chatId, { step: 'password', username: clean, expiresAt });
      await this.sendMessage(
        chatId,
        [
          `➕ Création d'adjoint — Identifiant : ${clean}`,
          '',
          'Étape 2/4 : Envoyez le mot de passe de cet adjoint (12 caractères minimum), ou cliquez sur le bouton ci-dessous pour en générer un automatiquement.',
        ].join('\n'),
        {
          inline_keyboard: [
            [{ text: '🎲 Générer mot de passe sécurisé', callback_data: 'admin:gen_adj_pass' }],
            [{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }],
          ],
        }
      );
      return;
    }

    this.adminWizard.set(chatId, { step: 'username', expiresAt });
    await this.sendMessage(
      chatId,
      [
        '➕ Création d’un nouveau compte Adjoint',
        '',
        'Étape 1/4 : Envoyez l’identifiant souhaité pour cet adjoint (3 à 32 caractères, ex : revendeur_01).',
        '',
        '(Astuce : vous pouvez aussi créer en 1 ligne avec /add_adjoint <user> <pass> [quotaJour] [maxActifs] [tgChatId])',
      ].join('\n'),
      {
        inline_keyboard: [[{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }]],
      }
    );
  }

  private async promptAdjointQuotasStep(chatId: string, state: AdjointWizardState): Promise<void> {
    state.step = 'quotas';
    state.expiresAt = Date.now() + 10 * 60_000;
    this.adminWizard.set(chatId, state);
    await this.sendMessage(
      chatId,
      [
        `✅ Mot de passe enregistré pour ${state.username}.`,
        '',
        'Étape 3/4 : Choisissez les quotas de cet adjoint ci-dessous, ou envoyez deux nombres (ex : 30 80 pour 30/jour et 80 actifs max).',
      ].join('\n'),
      {
        inline_keyboard: [
          [
            { text: '10/jour · max 25', callback_data: 'admin:adj_quota:10:25' },
            { text: '20/jour · max 50 (Défaut)', callback_data: 'admin:adj_quota:20:50' },
          ],
          [
            { text: '50/jour · max 100', callback_data: 'admin:adj_quota:50:100' },
            { text: '100/jour · max 200', callback_data: 'admin:adj_quota:100:200' },
          ],
          [{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }],
        ],
      }
    );
  }

  private async promptAdjointTelegramStep(chatId: string, state: AdjointWizardState): Promise<void> {
    state.step = 'telegramChatId';
    state.expiresAt = Date.now() + 10 * 60_000;
    this.adminWizard.set(chatId, state);
    await this.sendMessage(
      chatId,
      [
        `📊 Quotas sélectionnés : ${state.maxDailyCreations ?? 20}/jour · max ${state.maxActiveConfigs ?? 50} actifs.`,
        '',
        'Étape 4/4 : Envoyez le Chat ID Telegram de l’adjoint pour lier automatiquement son compte Telegram (il l’obtient avec /myid), ou cliquez sur Ignorer.',
      ].join('\n'),
      {
        inline_keyboard: [
          [{ text: '⏭️ Ignorer (sans Chat ID)', callback_data: 'admin:skip_adj_tg' }],
          [{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }],
        ],
      }
    );
  }

  private async finalizeAdjointWizard(
    chatId: string,
    actor: TelegramActorResolution,
    state: AdjointWizardState,
    telegramChatId?: string
  ): Promise<void> {
    if (!state.username || !state.password) {
      this.adminWizard.delete(chatId);
      await this.sendMessage(chatId, '❌ Session de création expirée. Recommencez avec /add_adjoint.');
      return;
    }
    const adminActor = {
      id: actor.ybUser?.id ?? null,
      username: actor.ybUser?.username || `tg_admin_${chatId}`,
      telegramChatId: chatId,
    };
    const created = this.deps.createAdjoint(
      state.username,
      state.password,
      {
        maxDailyCreations: state.maxDailyCreations ?? 20,
        maxActiveConfigs: state.maxActiveConfigs ?? 50,
        telegramChatId: telegramChatId || undefined,
      },
      adminActor
    );
    this.adminWizard.delete(chatId);
    const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
    await this.sendMessage(
      chatId,
      [
        `✅ Compte Adjoint créé (#${created.id})`,
        `• Identifiant : ${created.username}`,
        state.generatedPassword
          ? `• Mot de passe généré : ${state.password}`
          : '• Mot de passe : défini manuellement',
        `• Quotas : ${created.maxDailyCreations}/jour · max ${created.maxActiveConfigs} actifs`,
        `• Chat ID Telegram lié : ${telegramChatId || 'non lié (/link_adjoint pour lier plus tard)'}`,
        appUrl ? `• Interface Web : ${appUrl}` : '',
      ]
        .filter(Boolean)
        .join('\n'),
      {
        inline_keyboard: [
          [
            { text: '➕ Créer un autre adjoint', callback_data: 'admin:add_adjoint' },
            { text: '👥 Liste des adjoints', callback_data: 'admin:adjoints' },
          ],
          [{ text: '🛡️ Panneau Admin', callback_data: 'menu:admin' }],
        ],
      }
    );
  }

  private async handleAdjointWizardStep(
    chatId: string,
    actor: TelegramActorResolution,
    text: string
  ): Promise<void> {
    const state = this.adminWizard.get(chatId);
    if (!state || Date.now() > state.expiresAt) {
      this.adminWizard.delete(chatId);
      await this.sendMessage(chatId, '⏳ Assistant expiré. Utilisez /add_adjoint pour recommencer.');
      return;
    }
    const cleanText = text.trim();

    if (state.step === 'username') {
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(cleanText)) {
        await this.sendMessage(
          chatId,
          '❌ Identifiant invalide. Utilisez 3 à 32 caractères (lettres, chiffres, _, ., -) ou /cancel pour annuler.'
        );
        return;
      }
      if (this.deps.listAdjoints().some((u) => u.username.toLowerCase() === cleanText.toLowerCase())) {
        await this.sendMessage(chatId, '❌ Cet identifiant est déjà utilisé. Envoyez un autre identifiant :');
        return;
      }
      state.username = cleanText;
      state.step = 'password';
      state.expiresAt = Date.now() + 10 * 60_000;
      this.adminWizard.set(chatId, state);
      await this.sendMessage(
        chatId,
        [
          `✅ Identifiant : ${cleanText}`,
          '',
          'Étape 2/4 : Envoyez le mot de passe de cet adjoint (12 caractères minimum) ou générez-en un automatiquement :',
        ].join('\n'),
        {
          inline_keyboard: [
            [{ text: '🎲 Générer mot de passe sécurisé', callback_data: 'admin:gen_adj_pass' }],
            [{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }],
          ],
        }
      );
      return;
    }

    if (state.step === 'password') {
      if (cleanText.length < 12) {
        await this.sendMessage(
          chatId,
          '❌ Mot de passe trop court (12 caractères minimum). Réessayez ou cliquez sur "🎲 Générer mot de passe sécurisé".',
          {
            inline_keyboard: [
              [{ text: '🎲 Générer mot de passe sécurisé', callback_data: 'admin:gen_adj_pass' }],
              [{ text: '❌ Annuler', callback_data: 'admin:cancel_wizard' }],
            ],
          }
        );
        return;
      }
      state.password = cleanText;
      state.generatedPassword = false;
      await this.promptAdjointQuotasStep(chatId, state);
      return;
    }

    if (state.step === 'quotas') {
      const nums = cleanText.split(/[\s,;:/]+/).filter(Boolean);
      if (!nums.length || !/^\d+$/.test(nums[0])) {
        await this.sendMessage(
          chatId,
          '❌ Format invalide. Envoyez par exemple `20 50` (quotaJour maxActifs) ou choisissez un bouton ci-dessus.'
        );
        return;
      }
      state.maxDailyCreations = Math.max(1, Math.min(5000, Number(nums[0])));
      state.maxActiveConfigs =
        nums[1] && /^\d+$/.test(nums[1]) ? Math.max(1, Math.min(5000, Number(nums[1]))) : 50;
      await this.promptAdjointTelegramStep(chatId, state);
      return;
    }

    if (state.step === 'telegramChatId') {
      const lower = cleanText.toLowerCase();
      if (['none', 'aucun', 'skip', 'ignorer', '-'].includes(lower)) {
        await this.finalizeAdjointWizard(chatId, actor, state);
        return;
      }
      if (!/^-?\d{4,20}$/.test(cleanText)) {
        await this.sendMessage(
          chatId,
          '❌ Chat ID Telegram invalide (chiffres uniquement, ex : 123456789). Réessayez ou cliquez sur Ignorer.'
        );
        return;
      }
      await this.finalizeAdjointWizard(chatId, actor, state, cleanText);
    }
  }

  private personalMenuKeyboard(tier: UserRole, activeHost: string) {
    const rows: Array<Array<{ text: string; callback_data: string }>> = [
      [
        { text: '➕ Créer un compte SSH', callback_data: 'menu:create' },
        { text: '📦 Mes comptes', callback_data: 'menu:accounts' },
      ],
      [
        { text: `🛰️ Host (${activeHost})`, callback_data: 'menu:host' },
        { text: '📊 Mon Quota', callback_data: 'menu:quota' },
      ],
      [{ text: '🌐 Mon Espace Web', callback_data: 'menu:web' }],
    ];
    if (tier === 'admin') {
      rows.push([
        { text: '➕ Créer un adjoint', callback_data: 'admin:add_adjoint' },
        { text: '🛡️ Panneau Admin', callback_data: 'menu:admin' },
      ]);
    }
    return { inline_keyboard: rows };
  }

  private filterAccountsForActor(accounts: any[], chatId: string, actor: TelegramActorResolution): any[] {
    if (actor.tier === 'admin') return accounts;
    const uid = actor.ybUser?.id ?? actor.pubUser?.webUserId ?? null;
    return accounts.filter((a) => {
      if (uid != null && a.owner_id != null && Number(a.owner_id) === uid) return true;
      if (a.telegram_chat_id && String(a.telegram_chat_id) === chatId) return true;
      return false;
    });
  }

  private formatQuotaBlock(q: QuotaSummary, tier: UserRole): string {
    const roleLabel = tier === 'admin' ? 'Administrateur Principal' : tier === 'adjoint' ? 'Adjoint' : 'Utilisateur Public';
    const dailyStr = q.dailyLimit <= 0 && tier === 'admin' ? `${q.dailyUsed} / Illimité` : `${q.dailyUsed} / ${q.dailyLimit}`;
    const activeStr = q.maxActive <= 0 && tier === 'admin' ? `${q.activeUsed} / Illimité` : `${q.activeUsed} / ${q.maxActive}`;
    return [
      `📊 Profil & Quotas (${roleLabel})`,
      `• Créations aujourd'hui : ${dailyStr}`,
      `• Comptes / Configs actifs : ${activeStr}`,
      `• Total historique : ${q.totalCreations}`,
      `• Conservation auto : ${q.retentionDays} jours`,
      q.cooldownSeconds > 0
        ? `• Cooldown : ${q.cooldownSeconds}s${q.remainingCooldownSec > 0 ? ` (encore ${q.remainingCooldownSec}s)` : ' (prêt)'}`
        : '',
    ]
      .filter(Boolean)
      .join('\n');
  }

  private async callApi(method: string, payload?: Record<string, any>, timeoutMs = 15_000): Promise<any> {
    if (!this.token) throw new Error('TELEGRAM_BOT_TOKEN non configuré');
    const resp = await fetch(`https://api.telegram.org/bot${this.token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload ? JSON.stringify(payload) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data: any = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.ok) {
      const err: any = new Error(data?.description || `Telegram HTTP ${resp.status}`);
      err.statusCode = resp.status;
      throw err;
    }
    return data.result;
  }

  private async sendMessage(chatId: number | string, text: string, replyMarkup?: Record<string, any>): Promise<void> {
    const chunks: string[] = [];
    let rest = String(text || '');
    while (rest.length > 3900) {
      chunks.push(rest.slice(0, 3900));
      rest = rest.slice(3900);
    }
    if (rest) chunks.push(rest);

    for (let i = 0; i < chunks.length; i++) {
      const payload: Record<string, any> = {
        chat_id: chatId,
        text: chunks[i],
        disable_web_page_preview: true,
      };
      if (replyMarkup && i === chunks.length - 1) payload.reply_markup = replyMarkup;
      await this.callApi('sendMessage', payload);
    }
  }

  private async sendDocument(
    chatId: number | string,
    filename: string,
    content: string,
    caption = ''
  ): Promise<void> {
    if (!this.token) return;
    let lastErr: any = null;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const form = new FormData();
        form.append('chat_id', String(chatId));
        if (caption) form.append('caption', caption);
        const bytes = Buffer.from(String(content || ''), 'utf8');
        form.append('document', new Blob([bytes], { type: 'application/octet-stream' }), filename);
        const resp = await fetch(`https://api.telegram.org/bot${this.token}/sendDocument`, {
          method: 'POST',
          body: form,
          signal: AbortSignal.timeout(20_000),
        });
        const data: any = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.ok) {
          throw new Error(data?.description || `sendDocument HTTP ${resp.status}`);
        }
        return;
      } catch (err: any) {
        lastErr = err;
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 600));
        }
      }
    }
    throw lastErr || new Error('sendDocument failed');
  }

  async notifyCreation(kind: 'ssh' | 'profile', item: any): Promise<void> {
    const targets = this.getNotificationTargets();
    if (!this.token || !targets.length || !item) return;
    const text =
      kind === 'ssh'
        ? [
            `🔔 Nouveau compte SSH créé (#${item.id || '?'})`,
            `👤 Utilisateur : ${item.full_username || item.username}`,
            `🔑 Mot de passe : ${item.password}`,
            `🏷️ Créateur : ${item.owner_name || 'admin'} (${item.owner_role || 'admin'})`,
            `📡 Serveur : ${item.server_address} (${item.server_name || 'CloudFront'})`,
            `🔌 Port : ${item.port || '80 / 443'}`,
            `⏳ Expiration : ${item.expires_at || `${RETENTION_DAYS} jours`}`,
            `🛰️ IP utilisée : ${item.public_ip_used || 'n/d'}`,
          ].join('\n')
        : [
            `📦 Nouvelle configuration .${item.app} créée`,
            `🏷️ Nom : ${item.label}`,
            `👤 Propriétaire : ${item.ownerName || 'admin'}`,
            `🔐 SSH : ${item.sshuser}@${item.sshhost}:${item.port}`,
            `🌐 Front / Dist : ${item.front} / ${item.distribution}`,
            `⏳ Expire le : ${new Date(item.expires).toISOString()}`,
          ].join('\n');

    for (const chatId of targets) {
      await this.sendMessage(chatId, text).catch((err) => {
        this.deps.emitLog('WARNING', `[Telegram] Notification création échouée (${chatId}) : ${err?.message || err}`);
      });
    }
  }

  async notifyExpiration(expiredProfiles: YbProfile[]): Promise<void> {
    const targets = this.getNotificationTargets();
    if (!this.token || !targets.length || !expiredProfiles.length) return;
    const lines = [
      `⏰ Expiration automatique (${RETENTION_DAYS} jours) — ${expiredProfiles.length} configuration(s) supprimée(s) :`,
      ...expiredProfiles
        .slice(0, 15)
        .map((p) => `• [${p.ownerName}] ${p.label} (.${p.app}) — ${p.sshuser}@${p.sshhost}:${p.port}`),
    ];
    const msg = lines.join('\n');
    for (const chatId of targets) {
      await this.sendMessage(chatId, msg).catch((err) => {
        this.deps.emitLog('WARNING', `[Telegram] Notification expiration échouée (${chatId}) : ${err?.message || err}`);
      });
    }
  }

  async notifyAccountExpiration(expiredAccounts: any[]): Promise<void> {
    const targets = this.getNotificationTargets();
    if (!this.token || !targets.length || !expiredAccounts.length) return;
    const lines = [
      `⏰ Expiration automatique (${RETENTION_DAYS} jours) — ${expiredAccounts.length} compte(s) SSH supprimé(s) :`,
      ...expiredAccounts
        .slice(0, 15)
        .map((a) => `• [${a.owner_name || 'public'}] ${a.full_username} @ ${a.server_address || ''}`),
    ];
    const msg = lines.join('\n');
    for (const chatId of targets) {
      await this.sendMessage(chatId, msg).catch(() => {});
    }
  }

  private formatAccountSummary(acc: any, sshHost: string = DEFAULT_SSH_HOST): string {
    const lines = [
      `✅ Compte SSH #${acc.id}`,
      `👤 Utilisateur : ${acc.full_username}`,
      `🔑 Mot de passe : ${acc.password}`,
      acc.uuid ? `🆔 UUID : ${acc.uuid}` : '',
      `🌍 Serveur : ${acc.server_name || ''} (${acc.server_city || ''})`,
      `📡 CloudFront : ${acc.server_address}`,
      `🛰️ SSH Host actif : ${sshHost}`,
      `🔌 Ports : ${acc.port || '80 / 443'}`,
      `⏳ Expiration : ${acc.expires_at || `${RETENTION_DAYS} jours`}`,
      acc.ssh_payload ? `\nPayload SSH:\n${acc.ssh_payload}` : '',
      acc.vless_wss_uri ? `\nVLESS WSS (443):\n${acc.vless_wss_uri}` : '',
      acc.vmess_wss_uri ? `\nVMESS WSS (443):\n${acc.vmess_wss_uri}` : '',
      `\nChanger SSH Host : /host · Exporter : /npvs ${acc.id} · /dark ${acc.id}`,
    ];
    return lines.filter(Boolean).join('\n');
  }

  private buildCreationOwnerContext(
    chatId: string,
    actor: TelegramActorResolution,
    tgUsername?: string,
    preferredSshHost?: string
  ): CreationOwnerContext {
    if (actor.tier === 'admin') {
      return {
        id: actor.ybUser?.id ?? null,
        username: actor.ybUser?.username || 'admin',
        role: 'admin',
        telegramChatId: chatId,
        preferredSshHost,
      };
    }
    if (actor.tier === 'adjoint' && actor.ybUser) {
      return {
        id: actor.ybUser.id,
        username: actor.ybUser.username,
        role: 'adjoint',
        telegramChatId: chatId,
        preferredSshHost,
      };
    }
    const cleanHint = tgUsername ? `@${tgUsername}` : `tg_${chatId}`;
    return {
      id: actor.ybUser?.id ?? actor.pubUser?.webUserId ?? null,
      username: cleanHint,
      role: 'public',
      telegramChatId: chatId,
      preferredSshHost,
    };
  }

  private async executeCreateCommand(
    chatId: string,
    actor: TelegramActorResolution,
    args: string[],
    tgUsername?: string
  ): Promise<void> {
    const check = this.deps.checkCreationAllowed({
      role: actor.tier,
      user: actor.ybUser,
      chatId,
      channel: 'telegram',
    });
    if (!check.ok) {
      await this.sendMessage(chatId, `⛔ ${check.reason}\n\n${this.formatQuotaBlock(check.summary, actor.tier)}`);
      return;
    }

    const runner = this.deps.getRunnerState();
    if (runner.running) {
      await this.sendMessage(chatId, '⏳ Création déjà en cours, veuillez patienter quelques secondes...');
      return;
    }

    let username = '';
    let password = '';
    let server = 'auto';
    let chosenHost = this.getSelectedHost(chatId);
    const nonHostArgs: string[] = [];
    for (const arg of args) {
      const maybeHost = arg.includes('.') ? this.resolveHostArg(arg) : null;
      if (maybeHost) {
        chosenHost = maybeHost;
      } else {
        nonHostArgs.push(arg);
      }
    }
    if (nonHostArgs.length === 1 && ['usa', 'uk', 'mexico', 'auto'].includes(nonHostArgs[0].toLowerCase())) {
      server = nonHostArgs[0].toLowerCase();
    } else {
      if (nonHostArgs[0] && nonHostArgs[0] !== 'auto') username = nonHostArgs[0];
      if (nonHostArgs[1] && nonHostArgs[1] !== 'auto') password = nonHostArgs[1];
      if (nonHostArgs[2] && ['usa', 'uk', 'mexico', 'auto'].includes(nonHostArgs[2].toLowerCase())) {
        server = nonHostArgs[2].toLowerCase();
      }
    }

    const ownerCtx = this.buildCreationOwnerContext(chatId, actor, tgUsername, chosenHost);
    await this.sendMessage(chatId, '⏳ Création en cours...');
    this.deps.emitLog(
      'INFO',
      `[Telegram:${actor.tier}] Commande /create reçue (${ownerCtx.username}, chat ${chatId}, host ${chosenHost}).`,
      null,
      ownerCtx.id ?? null
    );

    const acc = await this.deps.autoCreateAndWait(username, password, server, ownerCtx);
    if (!acc) {
      await this.sendMessage(
        chatId,
        '❌ Échec de la création pour le moment. Veuillez réessayer dans un instant.'
      );
      return;
    }

    const updatedQuota = this.deps.getQuotaSummary({ role: actor.tier, user: actor.ybUser, chatId });
    await this.sendMessage(
      chatId,
      `${this.formatAccountSummary(acc, chosenHost)}\n\n📊 Quota : ${updatedQuota.dailyUsed}/${updatedQuota.dailyLimit <= 0 && actor.tier === 'admin' ? '∞' : updatedQuota.dailyLimit} aujourd'hui`
    );
    const safe = String(acc.full_username || acc.username || `ssh_${acc.id}`).replace(/[^\w-]/g, '_');
    const failedFormats: string[] = [];
    try {
      await this.sendDocument(
        chatId,
        `${safe}.npvs`,
        buildNpvsFromDanaelAccount(acc, chosenHost),
        `Config .npvs (${chosenHost})`
      );
    } catch (err: any) {
      failedFormats.push('.npvs');
      this.deps.emitLog('WARNING', `[Telegram] Envoi .npvs échoué (${chatId}) : ${err?.message || err}`);
    }
    try {
      await this.sendDocument(
        chatId,
        `${safe}.dark`,
        buildDarkFromDanaelAccount(acc, chosenHost),
        `Config .dark (${chosenHost})`
      );
    } catch (err: any) {
      failedFormats.push('.dark');
      this.deps.emitLog('WARNING', `[Telegram] Envoi .dark échoué (${chatId}) : ${err?.message || err}`);
    }
    if (failedFormats.length) {
      await this.sendMessage(
        chatId,
        `⚠️ Envoi pièce jointe (${failedFormats.join(', ')}) interrompu. Récupérez vos fichiers directement avec :\n/npvs ${acc.id}\n/dark ${acc.id}`
      ).catch(() => {});
    }
  }

  private async sendHelpForActor(chatId: string, actor: TelegramActorResolution): Promise<void> {
    const curHost = this.getSelectedHost(chatId);
    const pubSettings = this.deps.getPublicSettings();
    const roleName =
      actor.tier === 'admin'
        ? 'Administrateur Principal'
        : actor.tier === 'adjoint'
          ? `Adjoint (${actor.ybUser?.username})`
          : 'Utilisateur Public';

    const lines = [
      '🤖 YoungBoy Engine Bot',
      `👤 Niveau d'accès : ${roleName}`,
      `🛰️ SSH Host actif : ${curHost}`,
      '',
      'Commandes personnelles :',
      '/create [user] [pass] [auto|usa|uk|mexico] [host] — Créer un compte SSH + .npvs / .dark',
      '/accounts — Voir vos comptes SSH actifs (conservés 4j)',
      '/npvs [id] [host] — Exporter en .npvs (NPV Tunnel)',
      '/dark [id] [host] — Exporter en .dark (DarkTunnel)',
      '/host [1|2|3|domaine] — Choisir le SSH Host (m.batch.com, pagnol, peddygist)',
      '/quota — Voir vos quotas et limites personnels',
      pubSettings.publicWebEnabled || actor.tier !== 'public'
        ? '/web — Obtenir vos identifiants personnels pour l’interface Web'
        : '',
      '/myid — Afficher votre Chat ID et rôle',
    ].filter(Boolean);

    if (actor.tier === 'adjoint' || actor.tier === 'admin') {
      lines.push('/status — État temps réel du moteur');
    }

    if (actor.tier === 'admin') {
      lines.push(
        '/proxies — État du pool de proxys & découverte',
        '',
        '🔐 Commandes Administrateur :',
        '/admin — Panneau admin interactif (créer & gérer adjoints)',
        '/adjoints — Lister et gérer les adjoints',
        '/add_adjoint [user] [pass] [quotaJour] [maxActifs] [tgChatId] — Créer un adjoint (assistant ou 1 ligne)',
        '/link_adjoint <user|id> <tgChatId|none>',
        '/set_adjoint_quota <user|id> <quotaJour> [maxActifs]',
        '/suspend_adjoint <user|id> · /activate_adjoint <user|id> · /del_adjoint <user|id>',
        '/public_toggle <on|off> — Activer/couper le bot public',
        '/public_quota <quotaJour> <maxActifs> [cooldownSec] [spamMax15s]',
        '/public_users — Lister les utilisateurs publics',
        '/set_user_quota <chatId> <quotaJour|default> [maxActifs|default]',
        '/suspend <chatId> · /unsuspend <chatId>',
        '/audit — Voir les dernières actions admin',
        '/purge — Purger comptes & configs > 4 jours'
      );
    }

    await this.sendMessage(chatId, lines.join('\n'), this.personalMenuKeyboard(actor.tier, curHost));
  }

  async handleUpdate(update: any): Promise<void> {
    if (update?.callback_query) {
      const cq = update.callback_query;
      const cqChatId = String(cq.message?.chat?.id || cq.from?.id || '');
      const cqData = String(cq.data || '');
      if (!cqChatId) return;

      const actor = this.deps.resolveActor(cqChatId, this.isAdminChat(cqChatId), {
        username: cq.from?.username,
        firstName: cq.from?.first_name,
      });

      if (actor.suspended) {
        await this.callApi('answerCallbackQuery', {
          callback_query_id: cq.id,
          text: '⛔ Votre accès a été suspendu par l’administrateur.',
          show_alert: true,
        }).catch(() => {});
        return;
      }

      const pubSettings = this.deps.getPublicSettings();
      if (actor.tier === 'public' && !pubSettings.publicBotEnabled) {
        await this.callApi('answerCallbackQuery', {
          callback_query_id: cq.id,
          text: '⛔ Mode public temporairement désactivé.',
          show_alert: true,
        }).catch(() => {});
        return;
      }

      const spam = this.deps.checkSpam(cqChatId, actor.tier);
      if (!spam.allowed) {
        await this.callApi('answerCallbackQuery', {
          callback_query_id: cq.id,
          text: `⏳ Trop de requêtes. Patientez ${spam.retryAfterSec}s.`,
        }).catch(() => {});
        return;
      }

      if (cqData.startsWith('set_host:')) {
        const chosen = this.setSelectedHost(cqChatId, cqData.slice('set_host:'.length));
        await this.callApi('answerCallbackQuery', {
          callback_query_id: cq.id,
          text: `SSH Host sélectionné : ${chosen}`,
        }).catch(() => {});
        if (cq.message?.chat?.id && cq.message?.message_id) {
          await this.callApi('editMessageText', {
            chat_id: cq.message.chat.id,
            message_id: cq.message.message_id,
            text: `🛰️ SSH Host actif pour vos exports .npvs / .dark :\n• ${chosen}\n\nChoisissez une constante ci-dessous :`,
            reply_markup: this.hostKeyboard(chosen),
          }).catch(() => {});
        }
        return;
      }

      if (cqData.startsWith('menu:')) {
        const action = cqData.slice('menu:'.length);
        await this.callApi('answerCallbackQuery', { callback_query_id: cq.id }).catch(() => {});
        if (action === 'host') {
          const curHost = this.getSelectedHost(cqChatId);
          await this.sendMessage(
            cqChatId,
            `🛰️ SSH Host actif : ${curHost}\nChoisissez une constante ci-dessous :`,
            this.hostKeyboard(curHost)
          );
          return;
        }
        if (action === 'quota') {
          const q = this.deps.getQuotaSummary({ role: actor.tier, user: actor.ybUser, chatId: cqChatId });
          await this.sendMessage(cqChatId, this.formatQuotaBlock(q, actor.tier));
          return;
        }
        if (action === 'accounts') {
          const own = this.filterAccountsForActor(this.deps.listAccounts(200), cqChatId, actor).slice(0, 10);
          if (!own.length) {
            await this.sendMessage(cqChatId, 'Aucun compte enregistré pour votre espace. Appuyez sur Créer SSH ou envoyez /create.');
            return;
          }
          const curHost = this.getSelectedHost(cqChatId);
          const lines = own.map(
            (a) => `#${a.id} · ${a.full_username} | MdP: ${a.password} | ${a.server_address || ''} | Exp: ${a.expires_at || '4j'}`
          );
          lines.push(`\nSSH Host actif : ${curHost} · Exporter : /npvs <id> ou /dark <id>`);
          await this.sendMessage(cqChatId, lines.join('\n'));
          return;
        }
        if (action === 'create') {
          await this.executeCreateCommand(cqChatId, actor, [], cq.from?.username);
          return;
        }
        if (action === 'web') {
          if (cq.message?.chat?.type !== 'private') {
            await this.sendMessage(cqChatId, '🔐 Pour votre sécurité, envoyez /web en message privé au bot.');
            return;
          }
          try {
            if (actor.tier === 'admin' || actor.tier === 'adjoint') {
              const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
              await this.sendMessage(
                cqChatId,
                `🌐 Connectez-vous avec votre compte ${actor.tier.toUpperCase()} (${actor.ybUser?.username || 'admin'})${appUrl ? ` sur ${appUrl}` : ''}.`
              );
            } else {
              const creds = this.deps.issuePublicWebAccess(cqChatId, {
                username: cq.from?.username,
                firstName: cq.from?.first_name,
              });
              const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
              await this.sendMessage(
                cqChatId,
                [
                  '🌐 Votre accès personnel à l’interface Web est prêt :',
                  appUrl ? `• URL : ${appUrl}` : '',
                  `• Identifiant : ${creds.username}`,
                  `• Mot de passe : ${creds.password}`,
                  '',
                  '⚠️ Ce mot de passe n’est affiché qu’une seule fois (stocké chiffré). Refaites /web pour en générer un nouveau.',
                ]
                  .filter(Boolean)
                  .join('\n')
              );
            }
          } catch (err: any) {
            await this.sendMessage(cqChatId, `⛔ ${err?.message || err}`);
          }
          return;
        }
        if (action === 'home') {
          await this.sendHelpForActor(cqChatId, actor);
          return;
        }
        if (action === 'admin') {
          if (actor.tier !== 'admin') {
            await this.sendMessage(cqChatId, '⛔ Accès réservé à l’administrateur principal.');
            return;
          }
          await this.sendAdminPanel(cqChatId);
          return;
        }
      }

      if (cqData.startsWith('admin:') || cqData.startsWith('adj_toggle:')) {
        await this.callApi('answerCallbackQuery', { callback_query_id: cq.id }).catch(() => {});
        if (actor.tier !== 'admin') {
          await this.sendMessage(cqChatId, '⛔ Action réservée à l’administrateur principal.');
          return;
        }
        try {
          if (cqData === 'admin:add_adjoint') {
            await this.startAdjointWizard(cqChatId);
            return;
          }
          if (cqData === 'admin:adjoints') {
            await this.sendAdjointsList(cqChatId);
            return;
          }
          if (cqData === 'admin:cancel_wizard') {
            this.adminWizard.delete(cqChatId);
            await this.sendMessage(cqChatId, '❌ Création d’adjoint annulée.', this.adminPanelKeyboard());
            return;
          }
          if (cqData === 'admin:gen_adj_pass') {
            const state = this.adminWizard.get(cqChatId);
            if (!state || !state.username) {
              await this.sendMessage(cqChatId, '⏳ Session expirée. Appuyez sur "➕ Créer un adjoint" pour recommencer.');
              return;
            }
            state.password = this.generateSecureAdjointPassword();
            state.generatedPassword = true;
            await this.promptAdjointQuotasStep(cqChatId, state);
            return;
          }
          if (cqData.startsWith('admin:adj_quota:')) {
            const state = this.adminWizard.get(cqChatId);
            if (!state || !state.username || !state.password) {
              await this.sendMessage(cqChatId, '⏳ Session expirée. Appuyez sur "➕ Créer un adjoint" pour recommencer.');
              return;
            }
            const [, , dStr, mStr] = cqData.split(':');
            state.maxDailyCreations = Number(dStr) || 20;
            state.maxActiveConfigs = Number(mStr) || 50;
            await this.promptAdjointTelegramStep(cqChatId, state);
            return;
          }
          if (cqData === 'admin:skip_adj_tg') {
            const state = this.adminWizard.get(cqChatId);
            if (!state) {
              await this.sendMessage(cqChatId, '⏳ Session expirée.');
              return;
            }
            await this.finalizeAdjointWizard(cqChatId, actor, state);
            return;
          }
          if (cqData.startsWith('adj_toggle:')) {
            const adjId = Number(cqData.slice('adj_toggle:'.length));
            const target = this.deps.listAdjoints().find((u) => u.id === adjId);
            if (!target) {
              await this.sendMessage(cqChatId, '❌ Adjoint introuvable.');
              return;
            }
            const adminActor = {
              id: actor.ybUser?.id ?? null,
              username: actor.ybUser?.username || `tg_admin_${cqChatId}`,
              telegramChatId: cqChatId,
            };
            this.deps.updateAdjoint(adjId, { active: !target.active }, adminActor);
            await this.sendAdjointsList(cqChatId);
            return;
          }
          if (cqData === 'admin:public_users') {
            const users = this.deps.listPublicUsers().slice(0, 20);
            if (!users.length) {
              await this.sendMessage(cqChatId, 'Aucun utilisateur public enregistré pour le moment.', this.adminPanelKeyboard());
              return;
            }
            const lines = [
              `🌐 Utilisateurs publics (${users.length} affichés) :`,
              ...users.map(
                (u) =>
                  `• ${u.chatId}${u.username ? ` (@${u.username})` : ''} — ${u.suspended ? '⛔ Suspendu' : '✅ Actif'} · ${u.creationsToday}/${u.effectiveDailyQuota}/j · Total ${u.totalCreations}`
              ),
            ];
            await this.sendMessage(cqChatId, lines.join('\n'), this.adminPanelKeyboard());
            return;
          }
          if (cqData === 'admin:audit') {
            const logs = this.deps.listAuditLogs(12);
            if (!logs.length) {
              await this.sendMessage(cqChatId, 'Aucune action administrative enregistrée.', this.adminPanelKeyboard());
              return;
            }
            const lines = [
              '📜 Dernières opérations administratives :',
              ...logs.map(
                (l) => `• ${new Date(l.ts).toLocaleString('fr-FR')} [${l.actorName}] ${l.action} → ${l.target} (${l.detail})`
              ),
            ];
            await this.sendMessage(cqChatId, lines.join('\n'), this.adminPanelKeyboard());
            return;
          }
          if (cqData === 'admin:purge') {
            const adminActor = {
              id: actor.ybUser?.id ?? null,
              username: actor.ybUser?.username || `tg_admin_${cqChatId}`,
              telegramChatId: cqChatId,
            };
            const res = this.deps.purgeAllExpired(adminActor.username);
            const total = res.profiles.length + res.accounts.length;
            await this.sendMessage(
              cqChatId,
              total
                ? `🧹 Purge terminée : ${res.accounts.length} compte(s) SSH et ${res.profiles.length} configuration(s) expirés (> ${RETENTION_DAYS} jours) supprimés.`
                : `✅ Aucun élément expiré (> ${RETENTION_DAYS} jours) à purger.`,
              this.adminPanelKeyboard()
            );
            return;
          }
        } catch (err: any) {
          await this.sendMessage(cqChatId, `❌ Erreur : ${err?.message || err}`);
        }
        return;
      }
      return;
    }

    const msg = update?.message || update?.edited_message;
    if (!msg || !msg.chat || typeof msg.text !== 'string') return;
    const chatId = String(msg.chat.id);
    const chatType = String(msg.chat.type || 'private');
    const text = msg.text.trim();
    const parts = text.split(/\s+/);
    const cmd = (parts[0] || '').split('@')[0].toLowerCase();

    const isEnvAdmin = this.isAdminChat(chatId);
    const actor = this.deps.resolveActor(chatId, isEnvAdmin, {
      username: msg.from?.username,
      firstName: msg.from?.first_name,
    });

    if (cmd === '/myid') {
      this.messagesHandled += 1;
      await this.sendMessage(
        chatId,
        [
          `🆔 Votre Chat ID Telegram : ${chatId}`,
          `• Niveau d'accès : ${actor.tier.toUpperCase()}`,
          `• Statut : ${actor.suspended ? 'Suspendu' : 'Actif'}`,
          actor.tier === 'adjoint' && actor.ybUser ? `• Compte adjoint lié : ${actor.ybUser.username}` : '',
        ]
          .filter(Boolean)
          .join('\n')
      ).catch(() => {});
      return;
    }

    if (actor.suspended) {
      await this.sendMessage(
        chatId,
        `⛔ Votre accès (${chatId}) a été suspendu par l'administrateur.`
      ).catch(() => {});
      return;
    }

    const pubSettings = this.deps.getPublicSettings();
    if (actor.tier === 'public' && !pubSettings.publicBotEnabled) {
      await this.sendMessage(
        chatId,
        '⛔ Le mode semi-public est actuellement désactivé par l’administrateur.'
      ).catch(() => {});
      return;
    }

    const spam = this.deps.checkSpam(chatId, actor.tier);
    if (!spam.allowed) {
      if (spam.shouldWarn) {
        await this.sendMessage(
          chatId,
          `⏳ Protection anti-spam : trop de messages envoyés. Réessayez dans ${spam.retryAfterSec}s.`
        ).catch(() => {});
      }
      return;
    }

    this.messagesHandled += 1;

    try {
      if (cmd === '/cancel') {
        if (this.adminWizard.delete(chatId)) {
          await this.sendMessage(chatId, '❌ Création d’adjoint annulée.');
        } else {
          await this.sendMessage(chatId, 'Aucune opération en cours.');
        }
        return;
      }

      if (cmd.startsWith('/') && this.adminWizard.has(chatId)) {
        this.adminWizard.delete(chatId);
      }

      if (cmd === '/start' || cmd === '/help') {
        await this.sendHelpForActor(chatId, actor);
        return;
      }

      if (cmd === '/me' || cmd === '/quota') {
        const q = this.deps.getQuotaSummary({ role: actor.tier, user: actor.ybUser, chatId });
        const curHost = this.getSelectedHost(chatId);
        await this.sendMessage(
          chatId,
          `${this.formatQuotaBlock(q, actor.tier)}\n• SSH Host sélectionné : ${curHost}`,
          this.personalMenuKeyboard(actor.tier, curHost)
        );
        return;
      }

      if (cmd === '/web') {
        if (chatType !== 'private') {
          await this.sendMessage(chatId, '🔐 Envoyez /web en message privé au bot afin de protéger vos identifiants.');
          return;
        }
        const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
        if (actor.tier === 'admin' || actor.tier === 'adjoint') {
          await this.sendMessage(
            chatId,
            [
              `🌐 Votre compte ${actor.tier.toUpperCase()} : ${actor.ybUser?.username || 'admin'}`,
              appUrl ? `• Interface Web : ${appUrl}` : '',
              'Utilisez votre mot de passe personnel défini lors de la configuration.',
            ]
              .filter(Boolean)
              .join('\n')
          );
          return;
        }
        const creds = this.deps.issuePublicWebAccess(chatId, {
          username: msg.from?.username,
          firstName: msg.from?.first_name,
        });
        await this.sendMessage(
          chatId,
          [
            '🌐 Accès Web personnel généré :',
            appUrl ? `• URL : ${appUrl}` : '',
            `• Identifiant : ${creds.username}`,
            `• Mot de passe : ${creds.password}`,
            '',
            '⚠️ Gardez ce mot de passe secret (non conservé en clair). Refaites /web si besoin d’un nouveau mot de passe.',
          ]
            .filter(Boolean)
            .join('\n')
        );
        return;
      }

      if (cmd === '/host' || cmd === '/sshhost') {
        const arg = parts[1];
        if (!arg) {
          const curHost = this.getSelectedHost(chatId);
          await this.sendMessage(
            chatId,
            [
              `🛰️ SSH Host actif : ${curHost}`,
              '',
              'Hôtes disponibles :',
              ...SSH_HOST_PRESETS.map((h, i) => `${i + 1}. ${h}${h === curHost ? ' (actif)' : ''}`),
              '',
              'Cliquez sur un bouton ci-dessous ou envoyez /host <nom_ou_numero>.',
            ].join('\n'),
            this.hostKeyboard(curHost)
          );
          return;
        }
        const resolved = this.resolveHostArg(arg);
        if (!resolved) {
          await this.sendMessage(
            chatId,
            `❌ Hôte invalide. Choix rapides : ${SSH_HOST_PRESETS.join(', ')}`
          );
          return;
        }
        const saved = this.setSelectedHost(chatId, resolved);
        await this.sendMessage(
          chatId,
          `✅ SSH Host mis à jour : ${saved}\nLes prochains exports .npvs et .dark utiliseront ${saved}.`,
          this.hostKeyboard(saved)
        );
        return;
      }

      if (cmd === '/accounts') {
        const scoped = this.filterAccountsForActor(this.deps.listAccounts(200), chatId, actor).slice(0, 12);
        if (!scoped.length) {
          await this.sendMessage(chatId, 'Aucun compte enregistré dans votre espace. Utilisez /create pour en générer un.');
          return;
        }
        const curHost = this.getSelectedHost(chatId);
        const lines = scoped.map(
          (a) =>
            `#${a.id} · ${a.full_username} | MdP: ${a.password} | ${a.server_address || ''} | Exp: ${a.expires_at || '4j'}`
        );
        lines.push(`\nSSH Host actif : ${curHost} (/host pour changer)`);
        lines.push('Utilisez /npvs <id> ou /dark <id> pour recevoir le fichier prêt à importer.');
        await this.sendMessage(chatId, lines.join('\n'));
        return;
      }

      if (cmd === '/npvs' || cmd === '/dark') {
        const scoped = this.filterAccountsForActor(this.deps.listAccounts(300), chatId, actor);
        if (!scoped.length) {
          await this.sendMessage(chatId, 'Aucun compte disponible dans votre espace.');
          return;
        }
        let reqId: number | null = null;
        let hostOverride: string | null = null;
        if (parts[1]) {
          if (/^\d+$/.test(parts[1])) {
            reqId = Number(parts[1]);
            if (parts[2]) hostOverride = this.resolveHostArg(parts[2]);
          } else {
            hostOverride = this.resolveHostArg(parts[1]);
          }
        }
        const chosenHost = hostOverride || this.getSelectedHost(chatId);
        const acc: DanaelAccountLike | undefined = reqId
          ? scoped.find((a) => Number(a.id) === reqId)
          : scoped[0];
        if (!acc) {
          await this.sendMessage(chatId, `⛔ Compte #${reqId} introuvable ou hors de votre espace.`);
          return;
        }
        const isNpvs = cmd === '/npvs';
        const content = isNpvs
          ? buildNpvsFromDanaelAccount(acc, chosenHost)
          : buildDarkFromDanaelAccount(acc, chosenHost);
        const filename = `${acc.full_username.replace(/[^\w-]/g, '_')}.${isNpvs ? 'npvs' : 'dark'}`;
        await this.sendDocument(
          chatId,
          filename,
          content,
          `Configuration ${isNpvs ? 'NPV (.npvs)' : 'DarkTunnel (.dark)'} · ${acc.full_username} · Host: ${chosenHost}`
        );
        return;
      }

      if (cmd === '/create') {
        await this.executeCreateCommand(chatId, actor, parts.slice(1), msg.from?.username);
        return;
      }

      if (cmd === '/status') {
        if (actor.tier === 'public') {
          await this.sendMessage(chatId, '⛔ Commande réservée au personnel autorisé. Utilisez /quota.');
          return;
        }
        const runner = this.deps.getRunnerState();
        const curHost = this.getSelectedHost(chatId);
        const scopedAcc = this.filterAccountsForActor(this.deps.listAccounts(200), chatId, actor);
        if (actor.tier === 'admin') {
          const proxies = this.deps.listProxies();
          const avail = proxies.filter((p) => !p.restricted && p.status === 'Disponible').length;
          const yb = this.deps.getYbStats?.();
          await this.sendMessage(
            chatId,
            [
              `⚙️ Moteur : ${runner.running ? `Actif (${runner.current_step})` : 'Prêt (veille active)'}`,
              `🛰️ SSH Host sélectionné : ${curHost}`,
              `🌐 Proxys disponibles : ${avail} / ${proxies.length}`,
              `📦 Comptes SSH sauvegardés : ${scopedAcc.length}`,
              yb ? `🗂️ Configs : ${yb.profilesCount} · Adjoints : ${yb.adjointsCount} · Publics : ${yb.publicUsersCount ?? 0}` : '',
              `🤖 Bot Telegram : ${this.mode}${this.botUsername ? ` (@${this.botUsername})` : ''}`,
            ]
              .filter(Boolean)
              .join('\n')
          );
        } else {
          const q = this.deps.getQuotaSummary({ role: 'adjoint', user: actor.ybUser, chatId });
          await this.sendMessage(
            chatId,
            [
              `⚙️ Moteur : ${runner.running ? 'Actif' : 'Prêt'}`,
              `🛰️ SSH Host : ${curHost}`,
              `📦 Vos comptes SSH : ${scopedAcc.length}`,
              this.formatQuotaBlock(q, 'adjoint'),
            ].join('\n\n')
          );
        }
        return;
      }

      if (cmd === '/proxies') {
        if (actor.tier !== 'admin') {
          await this.sendMessage(chatId, "⛔ Commande réservée à l'administrateur principal.");
          return;
        }
        const proxies = this.deps.listProxies();
        const avail = proxies.filter((p) => !p.restricted && p.status === 'Disponible');
        const used = proxies.filter((p) => p.restricted || p.status?.includes('4j'));
        this.deps.runDiscoveryIfLow();
        const lines = [
          `🌐 Pool de proxys : ${avail.length} disponible(s), ${used.length} utilisé(s) (4j), ${proxies.length} total.`,
          ...avail.slice(0, 8).map((p) => `• ${p.label} — IP ${p.last_public_ip || '?'} (${p.latency_ms ?? '?'} ms)`),
        ];
        if (avail.length < 3) lines.push('\n🔄 Recherche automatique de nouveaux proxys vierges déclenchée.');
        await this.sendMessage(chatId, lines.join('\n'));
        return;
      }

      // --- Strictly Admin Commands ---
      const ADMIN_CMDS = new Set([
        '/admin',
        '/adjoints',
        '/add_adjoint',
        '/link_adjoint',
        '/set_adjoint_quota',
        '/suspend_adjoint',
        '/activate_adjoint',
        '/del_adjoint',
        '/public_toggle',
        '/public_quota',
        '/public_users',
        '/set_user_quota',
        '/suspend',
        '/unsuspend',
        '/purge',
        '/audit',
      ]);

      if (ADMIN_CMDS.has(cmd)) {
        if (actor.tier !== 'admin') {
          await this.sendMessage(
            chatId,
            `⛔ Commande réservée à l'administrateur principal. Votre niveau : ${actor.tier.toUpperCase()} (${chatId}).`
          );
          return;
        }
        const adminActor = {
          id: actor.ybUser?.id ?? null,
          username: actor.ybUser?.username || `tg_admin_${chatId}`,
          telegramChatId: chatId,
        };

        if (cmd === '/admin') {
          await this.sendAdminPanel(chatId);
          return;
        }

        if (cmd === '/adjoints') {
          await this.sendAdjointsList(chatId);
          return;
        }

        if (cmd === '/add_adjoint') {
          const user = parts[1] || '';
          const pass = parts[2] || '';
          if (!user) {
            await this.startAdjointWizard(chatId);
            return;
          }
          if (!pass) {
            await this.startAdjointWizard(chatId, user);
            return;
          }
          const created = this.deps.createAdjoint(
            user,
            pass,
            {
              maxDailyCreations: parts[3] ? Number(parts[3]) : undefined,
              maxActiveConfigs: parts[4] ? Number(parts[4]) : undefined,
              telegramChatId: parts[5] || undefined,
            },
            adminActor
          );
          await this.sendMessage(
            chatId,
            `✅ Adjoint créé : ${created.username} (#${created.id})\n• Quota/jour : ${created.maxDailyCreations} · Max actifs : ${created.maxActiveConfigs}`,
            {
              inline_keyboard: [
                [
                  { text: '➕ Créer un autre adjoint', callback_data: 'admin:add_adjoint' },
                  { text: '👥 Liste des adjoints', callback_data: 'admin:adjoints' },
                ],
              ],
            }
          );
          return;
        }

        if (cmd === '/link_adjoint') {
          const ident = parts[1] || '';
          const tgId = parts[2] || '';
          if (!ident || !tgId) {
            await this.sendMessage(chatId, 'Usage : /link_adjoint <username|id> <telegramChatId|none>');
            return;
          }
          const updated = this.deps.updateAdjoint(ident, { telegramChatId: tgId }, adminActor);
          await this.sendMessage(
            chatId,
            `✅ Adjoint ${updated.username} mis à jour · Telegram Chat ID : ${updated.telegramChatId || 'aucun'}`
          );
          return;
        }

        if (cmd === '/set_adjoint_quota') {
          const ident = parts[1] || '';
          const daily = parts[2];
          if (!ident || !daily || !/^\d+$/.test(daily)) {
            await this.sendMessage(chatId, 'Usage : /set_adjoint_quota <username|id> <quotaJour> [maxActifs]');
            return;
          }
          const updated = this.deps.updateAdjoint(
            ident,
            {
              maxDailyCreations: Number(daily),
              maxActiveConfigs: parts[3] && /^\d+$/.test(parts[3]) ? Number(parts[3]) : undefined,
            },
            adminActor
          );
          await this.sendMessage(
            chatId,
            `✅ Quotas adjoint ${updated.username} : ${updated.maxDailyCreations}/jour · max ${updated.maxActiveConfigs} actifs`
          );
          return;
        }

        if (cmd === '/suspend_adjoint' || cmd === '/activate_adjoint') {
          const ident = parts[1] || '';
          if (!ident) {
            await this.sendMessage(chatId, `Usage : ${cmd} <username|id>`);
            return;
          }
          const active = cmd === '/activate_adjoint';
          const updated = this.deps.updateAdjoint(ident, { active }, adminActor);
          await this.sendMessage(
            chatId,
            `${active ? '✅ Adjoint réactivé' : '⛔ Adjoint suspendu'} : ${updated.username}`
          );
          return;
        }

        if (cmd === '/del_adjoint') {
          const ident = parts[1] || '';
          if (!ident) {
            await this.sendMessage(chatId, 'Usage : /del_adjoint <username|id>');
            return;
          }
          const removed = this.deps.deleteAdjoint(ident, adminActor);
          await this.sendMessage(chatId, `🗑️ Adjoint supprimé : ${removed.username} (#${removed.id})`);
          return;
        }

        if (cmd === '/public_toggle') {
          const arg = (parts[1] || '').toLowerCase();
          if (!['on', 'off', 'true', 'false', '1', '0'].includes(arg)) {
            const cur = this.deps.getPublicSettings().publicBotEnabled;
            await this.sendMessage(
              chatId,
              `Mode Semi-Public actuellement : ${cur ? 'ON' : 'OFF'}\nUsage : /public_toggle <on|off>`
            );
            return;
          }
          const enabled = ['on', 'true', '1'].includes(arg);
          const s = this.deps.updatePublicSettings({ publicBotEnabled: enabled }, adminActor);
          await this.sendMessage(
            chatId,
            `✅ Accès bot semi-public : ${s.publicBotEnabled ? 'ACTIVÉ' : 'DÉSACTIVÉ'}`
          );
          return;
        }

        if (cmd === '/public_quota') {
          if (!parts[1] || !/^\d+$/.test(parts[1])) {
            const s = this.deps.getPublicSettings();
            await this.sendMessage(
              chatId,
              [
                '⚙️ Limites publiques actuelles :',
                `• Quota journalier : ${s.dailyLimit}/jour`,
                `• Max actifs : ${s.maxActiveAccounts}`,
                `• Cooldown : ${s.cooldownSeconds}s`,
                `• Anti-spam : ${s.spamMaxMsgsPer15s} msgs / 15s`,
                '',
                'Usage : /public_quota <quotaJour> [maxActifs] [cooldownSec] [spamMax15s]',
              ].join('\n')
            );
            return;
          }
          const patch: Partial<PublicSettings> = { dailyLimit: Number(parts[1]) };
          if (parts[2] && /^\d+$/.test(parts[2])) patch.maxActiveAccounts = Number(parts[2]);
          if (parts[3] && /^\d+$/.test(parts[3])) patch.cooldownSeconds = Number(parts[3]);
          if (parts[4] && /^\d+$/.test(parts[4])) patch.spamMaxMsgsPer15s = Number(parts[4]);
          const s = this.deps.updatePublicSettings(patch, adminActor);
          await this.sendMessage(
            chatId,
            `✅ Limites publiques mises à jour : ${s.dailyLimit}/jour · max ${s.maxActiveAccounts} actifs · cooldown ${s.cooldownSeconds}s · anti-spam ${s.spamMaxMsgsPer15s}/15s`
          );
          return;
        }

        if (cmd === '/public_users') {
          const users = this.deps.listPublicUsers().slice(0, 25);
          if (!users.length) {
            await this.sendMessage(chatId, 'Aucun utilisateur public enregistré pour le moment.');
            return;
          }
          const lines = [
            `🌐 Utilisateurs publics (${users.length} affichés) :`,
            ...users.map(
              (u) =>
                `• ${u.chatId}${u.username ? ` (@${u.username})` : ''} — ${u.suspended ? '⛔ Suspendu' : '✅ Actif'} · ${u.creationsToday}/${u.effectiveDailyQuota}/j · Total ${u.totalCreations}`
            ),
          ];
          await this.sendMessage(chatId, lines.join('\n'));
          return;
        }

        if (cmd === '/set_user_quota') {
          const targetId = parts[1] || '';
          const dailyRaw = parts[2] || '';
          if (!targetId || !dailyRaw) {
            await this.sendMessage(chatId, 'Usage : /set_user_quota <chatId> <quotaJour|default> [maxActifs|default]');
            return;
          }
          const customDaily = dailyRaw === 'default' ? null : Number(dailyRaw);
          const customMax =
            parts[3] !== undefined ? (parts[3] === 'default' ? null : Number(parts[3])) : undefined;
          const updated = this.deps.updatePublicUser(
            targetId,
            {
              customDailyQuota: customDaily !== null && Number.isNaN(customDaily) ? null : customDaily,
              customMaxAccounts:
                customMax !== undefined ? (customMax !== null && Number.isNaN(customMax) ? null : customMax) : undefined,
            },
            adminActor
          );
          await this.sendMessage(
            chatId,
            `✅ Quota utilisateur ${updated.chatId} mis à jour : jour=${updated.customDailyQuota ?? 'défaut'}, max=${updated.customMaxAccounts ?? 'défaut'}`
          );
          return;
        }

        if (cmd === '/suspend' || cmd === '/unsuspend') {
          const targetId = parts[1] || '';
          if (!targetId) {
            await this.sendMessage(chatId, `Usage : ${cmd} <chatId>`);
            return;
          }
          const suspended = cmd === '/suspend';
          const updated = this.deps.updatePublicUser(targetId, { suspended }, adminActor);
          await this.sendMessage(
            chatId,
            `${suspended ? '⛔ Utilisateur suspendu' : '✅ Utilisateur réactivé'} : ${updated.chatId}`
          );
          return;
        }

        if (cmd === '/audit') {
          const logs = this.deps.listAuditLogs(15);
          if (!logs.length) {
            await this.sendMessage(chatId, 'Aucune action administrative enregistrée.');
            return;
          }
          const lines = [
            '📜 Dernières opérations administratives :',
            ...logs.map(
              (l) =>
                `• ${new Date(l.ts).toLocaleString('fr-FR')} [${l.actorName}] ${l.action} → ${l.target} (${l.detail})`
            ),
          ];
          await this.sendMessage(chatId, lines.join('\n'));
          return;
        }

        if (cmd === '/purge') {
          const res = this.deps.purgeAllExpired(adminActor.username);
          const total = res.profiles.length + res.accounts.length;
          await this.sendMessage(
            chatId,
            total
              ? `🧹 Purge terminée : ${res.accounts.length} compte(s) SSH et ${res.profiles.length} configuration(s) expirés (> ${RETENTION_DAYS} jours) supprimés.`
              : `✅ Aucun élément expiré (> ${RETENTION_DAYS} jours) à purger.`
          );
          return;
        }
      }

      if (actor.tier === 'admin' && this.adminWizard.has(chatId) && !text.startsWith('/')) {
        await this.handleAdjointWizardStep(chatId, actor, text);
        return;
      }

      await this.sendMessage(chatId, 'Commande non reconnue. Envoyez /help pour voir les commandes.');
    } catch (err: any) {
      this.lastError = err?.message || String(err);
      this.deps.emitLog('ERROR', `[Telegram] Erreur traitement message : ${this.lastError}`);
      try {
        await this.sendMessage(chatId, `❌ Erreur : ${this.lastError}`);
      } catch {
        // ignore
      }
    }
  }

  private async probePublicWebhookTarget(baseUrl: string): Promise<boolean> {
    if (!baseUrl || !baseUrl.startsWith('https://')) return false;
    try {
      const resp = await fetch(`${baseUrl}/api/ping`, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
      });
      if (resp.status !== 200) return false;
      const data: any = await resp.json().catch(() => null);
      return Boolean(data && data.ok === true);
    } catch {
      return false;
    }
  }

  private async registerWebhookForBaseUrl(baseUrl: string): Promise<string> {
    const cleanBase = baseUrl.trim().replace(/\/+$/, '');
    const targetWebhook = `${cleanBase}/api/telegram/webhook`;
    const payload: Record<string, any> = {
      url: targetWebhook,
      allowed_updates: ['message', 'edited_message', 'callback_query'],
    };
    if (this.webhookSecret) payload.secret_token = this.webhookSecret;
    await this.callApi('setWebhook', payload);
    this.webhookUrl = targetWebhook;
    this.mode = 'webhook';
    this.lastError = '';
    this.lastWebhookCheckAt = Date.now();
    return targetWebhook;
  }

  private startWatchdog(): void {
    if (this.watchdogTimer || !this.token) return;
    this.watchdogTimer = setInterval(() => {
      if (this.stopped || !this.token) return;

      if (this.mode === 'disabled') {
        void this.start();
        return;
      }

      if (this.mode === 'polling') {
        const nowSec = Date.now() / 1000;
        const stale = this.lastPollAt != null && nowSec - this.lastPollAt > 42;
        if (!this.pollingActive || stale) {
          this.deps.emitLog(
            'WARNING',
            stale
              ? '[Telegram] Relance automatique du polling (connexion inactive détectée par le watchdog).'
              : '[Telegram] Watchdog : redémarrage du polling Telegram...'
          );
          this.startPollingLoop(true);
        }
        return;
      }

      if (this.mode === 'webhook' && Date.now() - this.lastWebhookCheckAt > 300_000) {
        this.lastWebhookCheckAt = Date.now();
        void (async () => {
          try {
            const info = await this.callApi('getWebhookInfo');
            const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
            if ((!info?.url || info.url !== this.webhookUrl) && appUrl.startsWith('https://')) {
              const canRegisterSelf = await this.probePublicWebhookTarget(appUrl);
              if (canRegisterSelf) {
                const target = await this.registerWebhookForBaseUrl(appUrl);
                this.deps.emitLog('INFO', `[Telegram] Watchdog : Webhook ré-enregistré sur ${target}`);
              } else if (info?.url) {
                this.webhookUrl = String(info.url);
              }
            } else if (info?.last_error_message) {
              this.lastError = String(info.last_error_message);
            }
          } catch (err: any) {
            this.lastError = err?.message || String(err);
          }
        })();
      }
    }, 30_000);
    this.watchdogTimer.unref();
  }

  async start(): Promise<void> {
    if (!this.token) {
      this.mode = 'disabled';
      return;
    }
    this.stopped = false;
    try {
      const me = await this.callApi('getMe');
      this.botUsername = String(me?.username || '');
      this.deps.emitLog('INFO', `[Telegram] Bot connecté (mode semi-public) : @${this.botUsername}`);

      await this.callApi('setMyCommands', {
        commands: [
          { command: 'start', description: 'Menu principal & statut' },
          { command: 'create', description: 'Créer un compte SSH (.npvs / .dark)' },
          { command: 'host', description: 'Choisir SSH Host (m.batch.com, pagnol, peddygist)' },
          { command: 'accounts', description: 'Voir vos comptes générés' },
          { command: 'npvs', description: 'Exporter un compte en .npvs' },
          { command: 'dark', description: 'Exporter un compte en .dark' },
          { command: 'quota', description: 'Voir vos quotas et limites' },
          { command: 'web', description: 'Obtenir un accès Web personnel' },
          { command: 'myid', description: 'Afficher votre Chat ID & rôle' },
          { command: 'admin', description: 'Panneau Admin & gestion adjoints' },
          { command: 'add_adjoint', description: 'Créer un adjoint (Admin)' },
        ],
      }).catch(() => {});

      const whInfo = await this.callApi('getWebhookInfo').catch(() => null);
      if (whInfo && whInfo.url) {
        this.webhookUrl = String(whInfo.url);
      }
    } catch (err: any) {
      this.lastError = err?.message || String(err);
      this.deps.emitLog('WARNING', `[Telegram] Impossible de contacter l'API Telegram : ${this.lastError}`);
    }

    const prefMode = this.manualModeOverride || (process.env.TELEGRAM_MODE || 'auto').toLowerCase();
    const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');

    if (prefMode === 'webhook') {
      if (appUrl.startsWith('https://')) {
        try {
          const target = await this.registerWebhookForBaseUrl(appUrl);
          this.deps.emitLog('INFO', `[Telegram] Webhook actif : ${target}`);
          this.startWatchdog();
          return;
        } catch (err: any) {
          this.lastError = err?.message || String(err);
        }
      } else if (this.webhookUrl) {
        this.mode = 'webhook';
        this.lastError = '';
        this.lastWebhookCheckAt = Date.now();
        this.startWatchdog();
        return;
      }
    }

    if (prefMode === 'auto' && appUrl.startsWith('https://')) {
      const isPublic = await this.probePublicWebhookTarget(appUrl);
      if (isPublic) {
        try {
          const target = await this.registerWebhookForBaseUrl(appUrl);
          this.deps.emitLog('INFO', `[Telegram] Ingress public détecté — Webhook 24/7 activé : ${target}`);
          this.startWatchdog();
          return;
        } catch (err: any) {
          this.lastError = err?.message || String(err);
        }
      } else if (this.webhookUrl) {
        const existingBase = this.webhookUrl.replace(/\/api\/telegram\/webhook$/, '');
        const existingReachable = await this.probePublicWebhookTarget(existingBase);
        if (existingReachable) {
          // Another live public deployment owns the webhook — do NOT delete or hijack it from an auth-gated preview!
          this.mode = 'webhook';
          this.lastError = '';
          this.lastWebhookCheckAt = Date.now();
          this.deps.emitLog('INFO', `[Telegram] Webhook public actif conservé : ${this.webhookUrl}`);
          this.startWatchdog();
          return;
        }
        // Clear genuinely unreachable/dead webhook so polling can run cleanly
        await this.callApi('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
        this.webhookUrl = '';
      }
    }

    if (prefMode === 'polling' && this.webhookUrl) {
      await this.callApi('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
      this.webhookUrl = '';
    }

    this.startPollingLoop(true);
    this.startWatchdog();
  }

  private startPollingLoop(force = false): void {
    if (!this.token || this.stopped) return;
    if (this.pollingActive && !force) return;
    this.pollGeneration += 1;
    const myGen = this.pollGeneration;
    this.pollingActive = true;
    this.mode = 'polling';
    this.lastPollAt = Date.now() / 1000;

    void (async () => {
      let backoffMs = 1500;
      while (!this.stopped && this.mode === 'polling' && myGen === this.pollGeneration) {
        try {
          this.lastPollAt = Date.now() / 1000;
          const updates = await this.callApi(
            'getUpdates',
            {
              offset: this.updateOffset,
              timeout: 20,
              allowed_updates: ['message', 'edited_message', 'callback_query'],
            },
            28_000
          );
          if (myGen !== this.pollGeneration || this.stopped) break;
          this.lastPollAt = Date.now() / 1000;
          backoffMs = 1500;
          this.lastError = '';
          if (Array.isArray(updates)) {
            for (const u of updates) {
              if (typeof u.update_id === 'number' && u.update_id >= this.updateOffset) {
                this.updateOffset = u.update_id + 1;
              }
              void this.handleUpdate(u);
            }
          }
        } catch (err: any) {
          if (myGen !== this.pollGeneration || this.stopped) break;
          const msg = err?.message || String(err);
          if (err?.statusCode === 409 || /webhook is set/i.test(msg)) {
            const prefMode = this.manualModeOverride || (process.env.TELEGRAM_MODE || 'auto').toLowerCase();
            if (prefMode === 'webhook') {
              this.mode = 'webhook';
              this.lastError = '';
              this.deps.emitLog('INFO', '[Telegram] Webhook actif détecté — bascule en mode Webhook.');
              break;
            }
            const whInfo = await this.callApi('getWebhookInfo').catch(() => null);
            const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
            const currentWh = String(whInfo?.url || '');
            const reachable = currentWh ? await this.probePublicWebhookTarget(currentWh.replace(/\/api\/telegram\/webhook$/, '')) : false;
            if (reachable) {
              this.webhookUrl = currentWh;
              this.mode = 'webhook';
              this.lastError = '';
              this.lastWebhookCheckAt = Date.now();
              this.deps.emitLog('INFO', `[Telegram] Webhook public actif : ${currentWh}`);
              break;
            }
            // Stale/unreachable webhook blocking getUpdates: remove it and continue polling
            await this.callApi('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
            this.webhookUrl = '';
            if (appUrl.startsWith('https://') && (await this.probePublicWebhookTarget(appUrl))) {
              await this.registerWebhookForBaseUrl(appUrl).catch(() => {});
              break;
            }
            continue;
          }
          this.lastError = msg;
          await new Promise((r) => setTimeout(r, backoffMs));
          backoffMs = Math.min(15000, backoffMs * 1.5);
        }
      }
      if (myGen === this.pollGeneration) {
        this.pollingActive = false;
      }
    })();
  }

  stop(): void {
    this.stopped = true;
    this.pollGeneration += 1;
    this.pollingActive = false;
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  mountRoutes(
    app: Express,
    requireAuth?: (req: Request, res: Response, next: () => void) => void,
    requireAdmin?: (req: Request, res: Response, next: () => void) => void,
    requireStaff?: (req: Request, res: Response, next: () => void) => void
  ): void {
    const pass = (_req: Request, _res: Response, next: () => void) => next();
    const authMw = requireAuth || pass;
    const adminMw = requireAdmin || pass;
    const staffMw = requireStaff || pass;

    app.get('/api/telegram/status', authMw, staffMw, (_req: Request, res: Response) => {
      res.json(this.getStatus());
    });

    app.post('/api/telegram/webhook', (req: Request, res: Response) => {
      if (this.webhookSecret) {
        const incomingSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '');
        const a = Buffer.from(incomingSecret);
        const b = Buffer.from(this.webhookSecret);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          res.status(401).json({ error: 'Secret webhook invalide' });
          return;
        }
      }
      this.mode = 'webhook';
      const update = req.body;
      res.status(200).json({ ok: true });
      if (update && typeof update === 'object') {
        void this.handleUpdate(update);
      }
    });

    app.post('/api/telegram/register-webhook', authMw, adminMw, async (req: Request, res: Response) => {
      if (!this.token) {
        res.status(400).json({ detail: 'Configurez TELEGRAM_BOT_TOKEN dans les secrets/variables serveur.' });
        return;
      }
      try {
        const enable = req.body?.enabled !== false;
        if (!enable) {
          this.manualModeOverride = 'polling';
          await this.callApi('deleteWebhook', { drop_pending_updates: false });
          this.webhookUrl = '';
          this.startPollingLoop(true);
          this.startWatchdog();
          res.json({ ok: true, status: this.getStatus() });
          return;
        }
        const envUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
        const hostUrl = req.get('host') ? `${req.protocol}://${req.get('host')}` : '';
        const baseUrl = envUrl || hostUrl;
        if (!baseUrl || !baseUrl.startsWith('https://')) {
          res.status(400).json({ detail: 'APP_URL HTTPS requis pour activer le Webhook Telegram.' });
          return;
        }
        this.manualModeOverride = 'webhook';
        const targetWebhook = await this.registerWebhookForBaseUrl(baseUrl);
        this.startWatchdog();
        this.deps.emitLog('INFO', `[Telegram] Webhook enregistré sur ${targetWebhook}`);
        res.json({ ok: true, status: this.getStatus() });
      } catch (err: any) {
        this.lastError = err?.message || String(err);
        res.status(500).json({ detail: this.lastError });
      }
    });
  }
}
