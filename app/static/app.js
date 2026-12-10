(() => {
  'use strict';

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const SSH_HOST_PRESETS = ['m.batch.com', 'abessvpn.pagnol.xyz', 'www.peddygist.com'];
  const DEFAULT_YB_PAYLOAD =
    'GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: {front}[crlf][crlf]' +
    'X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]' +
    'GET /tieme HTTP/1.1[crlf]Host: {distribution}[crlf]Backend: {backend}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]';

  const VIEW_TITLES = {
    dashboard: 'Tableau de bord',
    create: 'Créer un Compte',
    accounts: 'Mes Comptes',
    configs: 'Mes Configs (.npvs / .dark)',
    proxies: 'Proxys & Sessions',
    adjoints: 'Adjoints',
    telegram: 'Bot Telegram',
    logs: 'Journal & Activité',
  };

  const el = {
    authGate: $('#auth-gate'),
    appWorkspace: $('#app-workspace'),
    appSidebar: $('#app-sidebar'),
    sidebarBackdrop: $('#sidebar-backdrop'),
    btnMobileMenu: $('#btn-mobile-menu'),
    currentViewTitle: $('#current-view-title'),
    topbarEngineStatus: $('#topbar-engine-status'),
    sideStatusDot: $('#side-status-dot'),
    topbarAction: $('#topbar-action'),
    ybAccessSub: $('#yb-access-sub'),
    ybWho: $('#yb-who'),
    btnTopAction: $('#btn-top-action'),
    btnYbLogout: $('#btn-yb-logout'),
    btnYbLogoutSide: $('#btn-yb-logout-side'),
    ybSetupBox: $('#yb-setup-box'),
    ybSetupForm: $('#yb-setup-form'),
    ybLoginBox: $('#yb-login-box'),
    ybLoginForm: $('#yb-login-form'),
    navProxies: $('#nav-proxies'),
    navAdjoints: $('#nav-adjoints'),
    navTelegram: $('#nav-telegram'),
    navLogs: $('#nav-logs'),
    runnerState: $('#runner-state-text'),
    runnerStep: $('#runner-step-text'),
    envSummary: $('#env-summary'),
    storageMode: $('#storage-mode-text'),
    tgSidebarStatus: $('#telegram-sidebar-status'),
    btnFbAuthSide: $('#btn-fb-auth-side'),
    btnFbAuth: $('#btn-fb-auth'),
    btnFbSync: $('#btn-fb-sync'),
    fbSyncCallout: $('#fb-sync-callout'),
    fbSyncTitle: $('#fb-sync-title'),
    fbSyncDetail: $('#fb-sync-detail'),
    alertBanner: $('#alert-banner'),
    alertTitle: $('#alert-title'),
    alertBody: $('#alert-body'),
    alertClose: $('#alert-close'),
    toast: $('#toast'),

    // Dashboard
    heroWelcomeTitle: $('#hero-welcome-title'),
    kpiAdjoints: $('#kpi-adjoints'),
    kpiAdjointsLabel: $('#kpi-adjoints-label'),
    kpiAdjointsSub: $('#kpi-adjoints-sub'),
    kpiAccounts: $('#kpi-accounts'),
    kpiAccountsSub: $('#kpi-accounts-sub'),
    kpiConfigs: $('#kpi-configs'),
    kpiConfigsSub: $('#kpi-configs-sub'),
    kpiProxies: $('#kpi-proxies'),
    kpiProxiesLabel: $('#kpi-proxies-label'),
    kpiBestServer: $('#kpi-best-server'),
    chartRangeSelect: $('#chart-range-select'),
    activityChartSvg: $('#activity-chart-svg'),
    recentActivityList: $('#recent-activity-list'),
    btnRecentSeeAll: $('#btn-recent-see-all'),
    btnQuickRole: $('#btn-quick-role'),
    quickRoleLabel: $('#quick-role-label'),
    btnQuickExport: $('#btn-quick-export'),
    quickExportLabel: $('#quick-export-label'),
    ybRoleTitle: $('#yb-role-title'),
    ybRoleDesc: $('#yb-role-desc'),
    roleSpaceHeadline: $('#role-space-headline'),
    btnRoleSpaceGo: $('#btn-role-space-go'),

    // Create & Servers
    btnAutoCreate: $('#btn-auto-create'),
    btnStop: $('#btn-stop'),
    btnStart: $('#btn-start'),
    btnTestServers: $('#btn-test-servers'),
    btnQuickProbe: $('#btn-quick-probe'),
    inputUsername: $('#input-username'),
    inputPassword: $('#input-password'),
    selectServer: $('#select-server'),
    selectSession: $('#select-session'),
    exportSshHostCreate: $('#export-sshhost-create'),
    exportSshHostAccounts: $('#export-sshhost-accounts'),
    createAdvancedAccordion: $('#create-advanced-accordion'),
    serversTbody: $('#servers-tbody'),
    latestAccountBox: $('#latest-account-box'),
    latestResultTitle: $('#latest-result-title'),
    latestResultMeta: $('#latest-result-meta'),
    latestResultKv: $('#latest-result-kv'),
    latestResultActions: $('#latest-result-actions'),
    latestResultRaw: $('#latest-result-raw'),
    btnCopyLatestAll: $('#btn-copy-latest-all'),

    // Accounts
    accountsEmpty: $('#accounts-empty'),
    accountsSummaryWrap: $('#accounts-summary-wrap'),
    accountsSummaryTbody: $('#accounts-summary-tbody'),
    accountsList: $('#accounts-list'),

    // YoungBoy Configs
    btnDownloadZip: $('#btn-download-zip'),
    btnSampleNpvs: $('#btn-sample-npvs'),
    btnSampleDark: $('#btn-sample-dark'),
    ybProfileForm: $('#yb-profile-form'),
    ybSshSource: $('#yb-ssh-source'),
    btnYbAutofillSsh: $('#btn-yb-autofill-ssh'),
    ybSourceId: $('#yb-p-source-id'),
    ybSshHostPreset: $('#yb-sshhost-preset'),
    ybHostInput: $('#yb-p-sshhost'),
    ybFrontInput: $('#yb-p-front'),
    ybPayloadInput: $('#yb-p-payload'),
    ybProfilesTbody: $('#yb-profiles-tbody'),

    // Proxies & Sessions & IP Study
    btnDiscoverProxies: $('#btn-discover-proxies'),
    btnStopDiscover: $('#btn-stop-discover'),
    btnTestProxies: $('#btn-test-proxies'),
    btnRunBatch: $('#btn-run-batch'),
    btnClearProxies: $('#btn-clear-proxies'),
    btnSaveAutoRefresh: $('#btn-save-auto-refresh'),
    discoverStatusText: $('#discover-status-text'),
    selectAutoRefresh: $('#select-auto-refresh'),
    inputDiscoverTarget: $('#input-discover-target'),
    proxyPoolForm: $('#proxy-pool-form'),
    proxyPoolInput: $('#proxy-pool-input'),
    proxiesTbody: $('#proxies-tbody'),
    sessionForm: $('#session-form'),
    sessName: $('#sess-name'),
    sessMethod: $('#sess-method'),
    sessProxy: $('#sess-proxy'),
    sessRotation: $('#sess-rotation'),
    sessLocalAddr: $('#sess-local-addr'),
    sessNotes: $('#sess-notes'),
    sessionsTbody: $('#sessions-tbody'),
    btnRunIpStudy: $('#btn-run-ip-study'),
    recMethodBox: $('#recommended-method-box'),
    recMethodTitle: $('#rec-method-title'),
    recMethodReason: $('#rec-method-reason'),
    ipMethodsAccordion: $('#ip-methods-accordion'),
    ipMethodsForm: $('#ip-methods-form'),
    cfgHttpProxy: $('#cfg-http-proxy'),
    cfgHttpsProxy: $('#cfg-https-proxy'),
    cfgSocks5Proxy: $('#cfg-socks5-proxy'),
    cfgResidentialProxy: $('#cfg-residential-proxy'),
    cfgMobileProxy: $('#cfg-mobile-proxy'),
    cfgRotationProxy: $('#cfg-rotation-proxy'),
    cfgRotationUrl: $('#cfg-rotation-url'),
    ipStudyTbody: $('#ip-study-tbody'),
    supabaseAccordion: $('#supabase-accordion'),
    pgStatusTitle: $('#pg-status-title'),
    pgStatusDetail: $('#pg-status-detail'),
    btnPgSync: $('#btn-pg-sync'),
    supabaseForm: $('#supabase-form'),
    supaUrl: $('#supa-url'),
    supaKey: $('#supa-key'),
    supaEnabled: $('#supa-enabled'),

    // Adjoints, Public Quotas & Audit (Admin)
    ybAdminPanel: $('#yb-admin-panel'),
    publicSettingsForm: $('#public-settings-form'),
    pubBotEnabled: $('#pub-bot-enabled'),
    pubWebEnabled: $('#pub-web-enabled'),
    pubDailyLimit: $('#pub-daily-limit'),
    pubMaxActive: $('#pub-max-active'),
    pubCooldown: $('#pub-cooldown'),
    pubSpamLimit: $('#pub-spam-limit'),
    ybUserForm: $('#yb-user-form'),
    ybUsersList: $('#yb-users-list'),
    ybPublicUsersTbody: $('#yb-public-users-tbody'),
    ybAuditTbody: $('#yb-audit-tbody'),

    // Telegram
    tgAdminActions: $('#tg-admin-actions'),
    btnTgWebhookOn: $('#btn-tg-webhook-on'),
    btnTgWebhookOff: $('#btn-tg-webhook-off'),
    tgConfigured: $('#tg-configured'),
    tgMode: $('#tg-mode'),
    tgUsername: $('#tg-username'),
    tgWebhookUrl: $('#tg-webhook-url'),
    tgMsgCount: $('#tg-msg-count'),
    tgLastError: $('#tg-last-error'),

    // Logs & History
    btnClearLogs: $('#btn-clear-logs-view'),
    logTerminal: $('#log-terminal'),
    ybHistoryTbody: $('#yb-history-tbody'),
    operationsTbody: $('#operations-tbody'),
  };

  let stateCache = {
    runner: { running: false, current_step: 'Inactif' },
    sessions: [],
    proxies: [],
    proxy_discovery: { discovering: false, status_text: 'Inactif', config: {} },
    servers: [],
    ip_study: { results: [] },
    accounts: [],
    operations: [],
    logs: [],
    ssh_host_presets: SSH_HOST_PRESETS,
  };
  let toastTimer = null;
  let ybToken = '';
  let currentUser = null;
  let activeView = 'dashboard';
  let selectedExportHost = 'm.batch.com';
  let ybProfilesCache = [];
  let ybHistoryCache = [];
  let ybUsersCache = [];
  let ybPublicUsersCache = [];
  let ybAuditLogsCache = [];
  let quotaCache = null;
  let logsWs = null;
  let wsReconnectTimer = null;

  function showToast(text) {
    if (!el.toast) return;
    el.toast.textContent = text;
    el.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove('show'), 2400);
  }

  function showAlert(title, message, isError = false) {
    if (!el.alertBanner) return;
    el.alertTitle.textContent = title;
    el.alertBody.textContent = message;
    el.alertBanner.classList.toggle('error', isError);
    el.alertBanner.hidden = false;
  }

  el.alertClose?.addEventListener('click', () => {
    el.alertBanner.hidden = true;
  });

  function fmtTime(ts) {
    if (!ts) return '—';
    return new Date(ts * 1000).toLocaleTimeString('fr-FR', { hour12: false });
  }

  function fmtDateTime(ts) {
    if (!ts) return '—';
    return new Date(ts * 1000).toLocaleString('fr-FR');
  }

  function fmtRelative(msTs) {
    if (!msTs) return '—';
    const diffMin = Math.max(0, Math.round((Date.now() - msTs) / 60000));
    if (diffMin < 1) return "À l'instant";
    if (diffMin < 60) return `Il y a ${diffMin} min`;
    const diffH = Math.round(diffMin / 60);
    if (diffH < 24) return `Il y a ${diffH} h`;
    return `Il y a ${Math.round(diffH / 24)} j`;
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // --- Navigation & Mobile Sidebar ---
  function setMobileMenu(open) {
    if (!el.appSidebar || !el.sidebarBackdrop) return;
    el.appSidebar.classList.toggle('open', open);
    el.sidebarBackdrop.hidden = !open;
  }

  function switchView(viewName) {
    if (viewName === 'adjoints' && currentUser?.role !== 'admin') {
      viewName = 'dashboard';
    }
    if (currentUser?.role === 'public' && ['proxies', 'telegram', 'logs'].includes(viewName)) {
      viewName = 'dashboard';
    }
    if (!VIEW_TITLES[viewName]) viewName = 'dashboard';
    activeView = viewName;

    $$('.view-section').forEach((sec) => {
      sec.hidden = sec.id !== `view-${viewName}`;
    });
    $$('.nav-item[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    if (el.currentViewTitle) {
      el.currentViewTitle.textContent = VIEW_TITLES[viewName];
    }
    setMobileMenu(false);
  }

  el.btnMobileMenu?.addEventListener('click', () => {
    setMobileMenu(!el.appSidebar.classList.contains('open'));
  });
  el.sidebarBackdrop?.addEventListener('click', () => setMobileMenu(false));

  document.addEventListener('click', (ev) => {
    const navBtn = ev.target instanceof Element ? ev.target.closest('[data-view]') : null;
    if (navBtn) {
      switchView(navBtn.getAttribute('data-view'));
      return;
    }
    const goBtn = ev.target instanceof Element ? ev.target.closest('[data-go-view]') : null;
    if (goBtn) {
      switchView(goBtn.getAttribute('data-go-view'));
    }
  });

  // --- SSH Host Selectors Sync ---
  function setExportHost(host) {
    const clean = (host || 'm.batch.com').trim() || 'm.batch.com';
    selectedExportHost = clean;
    if (el.exportSshHostCreate && el.exportSshHostCreate.value !== clean) {
      el.exportSshHostCreate.value = clean;
    }
    if (el.exportSshHostAccounts && el.exportSshHostAccounts.value !== clean) {
      el.exportSshHostAccounts.value = clean;
    }
    if (el.kpiConfigsSub) {
      el.kpiConfigsSub.textContent = `Host : ${clean}`;
    }
    if (stateCache.runner?.last_created_account) {
      renderLatestAccount(stateCache.runner.last_created_account, stateCache.runner.last_duration_sec);
    }
    renderAccounts(stateCache.accounts || []);
  }

  el.exportSshHostCreate?.addEventListener('change', () => {
    setExportHost(el.exportSshHostCreate.value);
    showToast(`SSH Host d'export : ${selectedExportHost}`);
  });

  el.exportSshHostAccounts?.addEventListener('change', () => {
    setExportHost(el.exportSshHostAccounts.value);
    showToast(`SSH Host d'export : ${selectedExportHost}`);
  });

  el.ybSshHostPreset?.addEventListener('change', () => {
    const val = el.ybSshHostPreset.value;
    if (val === '__custom__') {
      el.ybHostInput?.focus();
      return;
    }
    if (el.ybHostInput) el.ybHostInput.value = val;
    if (el.ybFrontInput) el.ybFrontInput.value = val;
  });

  el.ybHostInput?.addEventListener('input', () => {
    const val = el.ybHostInput.value.trim();
    if (el.ybFrontInput) el.ybFrontInput.value = val;
    if (el.ybSshHostPreset) {
      el.ybSshHostPreset.value = SSH_HOST_PRESETS.includes(val) ? val : '__custom__';
    }
  });

  function populateHostSelectors(presets) {
    const list = Array.isArray(presets) && presets.length ? presets : SSH_HOST_PRESETS;
    if (el.exportSshHostCreate) {
      el.exportSshHostCreate.innerHTML = list.map((h) => `<option value="${escapeHtml(h)}">${escapeHtml(h)}</option>`).join('');
      el.exportSshHostCreate.value = list.includes(selectedExportHost) ? selectedExportHost : list[0];
    }
    if (el.exportSshHostAccounts) {
      el.exportSshHostAccounts.innerHTML = list.map((h) => `<option value="${escapeHtml(h)}">Host : ${escapeHtml(h)}</option>`).join('');
      el.exportSshHostAccounts.value = list.includes(selectedExportHost) ? selectedExportHost : list[0];
    }
    if (el.ybSshHostPreset) {
      el.ybSshHostPreset.innerHTML =
        list.map((h, idx) => `<option value="${escapeHtml(h)}">${escapeHtml(h)}${idx === 0 ? ' (Défaut)' : ''}</option>`).join('') +
        '<option value="__custom__">Autre hôte personnalisé...</option>';
    }
  }

  // --- Auth & Workspace Lock ---
  function resetWorkspaceData() {
    stateCache = {
      runner: { running: false, current_step: 'Inactif' },
      sessions: [],
      proxies: [],
      proxy_discovery: { discovering: false, status_text: 'Inactif', config: {} },
      servers: [],
      ip_study: { results: [] },
      accounts: [],
      operations: [],
      logs: [],
      ssh_host_presets: SSH_HOST_PRESETS,
    };
    ybProfilesCache = [];
    ybHistoryCache = [];
    ybUsersCache = [];
    ybPublicUsersCache = [];
    ybAuditLogsCache = [];
    quotaCache = null;
    if (el.latestAccountBox) el.latestAccountBox.hidden = true;
    if (el.accountsSummaryTbody) el.accountsSummaryTbody.innerHTML = '';
    if (el.accountsList) el.accountsList.innerHTML = '';
    if (el.proxiesTbody) el.proxiesTbody.innerHTML = '';
    if (el.sessionsTbody) el.sessionsTbody.innerHTML = '';
    if (el.operationsTbody) el.operationsTbody.innerHTML = '';
    if (el.logTerminal) el.logTerminal.innerHTML = '';
    if (el.ybProfilesTbody) el.ybProfilesTbody.innerHTML = '';
    if (el.ybHistoryTbody) el.ybHistoryTbody.innerHTML = '';
    if (el.ybUsersList) el.ybUsersList.innerHTML = '';
    if (el.ybPublicUsersTbody) el.ybPublicUsersTbody.innerHTML = '';
    if (el.ybAuditTbody) el.ybAuditTbody.innerHTML = '';
    if (el.proxyPoolInput) el.proxyPoolInput.value = '';
  }

  function applyAuthLockState(authenticated, user = null) {
    currentUser = authenticated ? user : null;
    const isAdmin = authenticated && user?.role === 'admin';
    const isAdjoint = authenticated && user?.role === 'adjoint';
    const isPublic = authenticated && user?.role === 'public';
    if (el.authGate) el.authGate.hidden = authenticated;
    if (el.appWorkspace) el.appWorkspace.hidden = !authenticated;

    if (!authenticated) {
      if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
      }
      if (logsWs) {
        logsWs.onclose = null;
        logsWs.close();
        logsWs = null;
      }
      resetWorkspaceData();
      return;
    }

    const roleTag = isAdmin ? 'Admin' : isAdjoint ? 'Adjoint' : 'Public';
    if (el.ybWho) el.ybWho.textContent = `${user.username} · ${roleTag}`;
    if (el.heroWelcomeTitle) el.heroWelcomeTitle.textContent = `Bienvenue, ${user.username} !`;

    if (el.navAdjoints) el.navAdjoints.hidden = !isAdmin;
    if (el.ybAdminPanel) el.ybAdminPanel.hidden = !isAdmin;
    if (el.btnDownloadZip) el.btnDownloadZip.hidden = !isAdmin;
    if (el.btnRunBatch) el.btnRunBatch.hidden = !isAdmin;
    if (el.proxyPoolForm) el.proxyPoolForm.hidden = !isAdmin;
    if (el.ipMethodsAccordion) el.ipMethodsAccordion.hidden = !isAdmin;
    if (el.supabaseAccordion) el.supabaseAccordion.hidden = !isAdmin;
    if (el.tgAdminActions) el.tgAdminActions.hidden = !isAdmin;

    if (el.navProxies) el.navProxies.hidden = isPublic;
    if (el.navTelegram) el.navTelegram.hidden = isPublic;
    if (el.navLogs) el.navLogs.hidden = isPublic;
    if (el.btnRecentSeeAll) el.btnRecentSeeAll.hidden = isPublic;
    if (el.createAdvancedAccordion) el.createAdvancedAccordion.hidden = isPublic;
    if (el.btnSampleNpvs) el.btnSampleNpvs.hidden = isPublic;
    if (el.btnSampleDark) el.btnSampleDark.hidden = isPublic;
    if (el.fbSyncCallout) el.fbSyncCallout.hidden = isPublic;
    if (el.btnFbAuth) el.btnFbAuth.hidden = isPublic;
    if (el.btnFbAuthSide) el.btnFbAuthSide.hidden = isPublic;
    if (el.btnFbSync) el.btnFbSync.hidden = isPublic;

    if (isPublic && el.tgSidebarStatus) {
      el.tgSidebarStatus.textContent = user.telegramChatId ? `Telegram ID : ${user.telegramChatId}` : 'Compte Web public';
    }
    if (isPublic && el.envSummary) {
      el.envSummary.textContent = 'Espace public isolé';
    }

    if (isAdmin) {
      el.btnQuickRole?.setAttribute('data-go-view', 'adjoints');
      if (el.quickRoleLabel) el.quickRoleLabel.textContent = 'Gérer les adjoints';
      el.btnQuickExport?.setAttribute('data-auth-dl', '/api/project/export-zip');
      el.btnQuickExport?.setAttribute('data-filename', 'youngboy-engine-complete.zip');
      el.btnQuickExport?.removeAttribute('data-go-view');
      if (el.quickExportLabel) el.quickExportLabel.textContent = 'Télécharger Projet';
      if (el.btnRoleSpaceGo) {
        el.btnRoleSpaceGo.textContent = 'Gérer les adjoints →';
        el.btnRoleSpaceGo.setAttribute('data-go-view', 'adjoints');
      }
    } else {
      el.btnQuickRole?.setAttribute('data-go-view', 'accounts');
      if (el.quickRoleLabel) el.quickRoleLabel.textContent = 'Mes comptes SSH';
      el.btnQuickExport?.removeAttribute('data-auth-dl');
      el.btnQuickExport?.removeAttribute('data-filename');
      el.btnQuickExport?.setAttribute('data-go-view', 'configs');
      if (el.quickExportLabel) el.quickExportLabel.textContent = 'Exporter .npvs / .dark';
      if (el.btnRoleSpaceGo) {
        el.btnRoleSpaceGo.textContent = 'Accéder à mes configs →';
        el.btnRoleSpaceGo.setAttribute('data-go-view', 'configs');
      }
    }
  }

  async function api(url, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (ybToken) headers.Authorization = `Bearer ${ybToken}`;
    const resp = await fetch(url, {
      ...options,
      headers,
      credentials: 'same-origin',
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      ybToken = '';
      applyAuthLockState(false);
      if (el.ybLoginBox) el.ybLoginBox.hidden = false;
      if (el.ybSetupBox) el.ybSetupBox.hidden = true;
      if (el.ybAccessSub) el.ybAccessSub.textContent = 'Session requise — veuillez vous connecter.';
      throw new Error(data.error || data.detail || 'Authentification requise.');
    }
    if (!resp.ok) {
      throw new Error(data.detail || data.error || `Erreur HTTP ${resp.status}`);
    }
    return data;
  }

  async function downloadAuthenticated(url, fallbackName = 'export.bin') {
    const headers = {};
    if (ybToken) headers.Authorization = `Bearer ${ybToken}`;
    const resp = await fetch(url, { headers, credentials: 'same-origin' });
    if (resp.status === 401) {
      ybToken = '';
      applyAuthLockState(false);
      if (el.ybLoginBox) el.ybLoginBox.hidden = false;
      showAlert('Connexion requise', 'Veuillez vous reconnecter pour télécharger ce fichier.', true);
      return;
    }
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      showAlert('Téléchargement refusé', errData.detail || errData.error || `Erreur HTTP ${resp.status}`, true);
      return;
    }
    const cd = resp.headers.get('Content-Disposition') || '';
    const fnMatch = cd.match(/filename="?([^";]+)"?/i);
    const filename = (fnMatch ? fnMatch[1] : fallbackName).replace(/[^\w.-]/g, '_');
    const blob = await resp.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 15000);
  }

  document.addEventListener('click', (ev) => {
    const target = ev.target instanceof Element ? ev.target.closest('[data-auth-dl]') : null;
    if (!target) return;
    const dlUrl = target.getAttribute('data-auth-dl');
    if (!dlUrl) return;
    ev.preventDefault();
    const fn = target.getAttribute('data-filename') || 'export.bin';
    void downloadAuthenticated(dlUrl, fn);
  });

  async function copyText(value) {
    try {
      await navigator.clipboard.writeText(value);
      showToast('Copié dans le presse-papiers');
    } catch {
      showToast('Copie manuelle requise');
    }
  }

  // --- Dashboard Metrics, Chart & Timeline ---
  function renderDashboardMetrics() {
    const role = currentUser?.role;
    const isAdmin = role === 'admin';
    const q = quotaCache || stateCache.quota || null;
    const accounts = stateCache.accounts || [];
    const proxies = stateCache.proxies || [];
    const availProxies = proxies.filter((p) => !p.restricted && p.status === 'Disponible').length;

    if (el.kpiAdjoints) {
      if (isAdmin) {
        el.kpiAdjoints.textContent = String(ybUsersCache.length);
        if (el.kpiAdjointsLabel) el.kpiAdjointsLabel.textContent = 'Adjoints';
        if (el.kpiAdjointsSub) {
          const activeAdj = ybUsersCache.filter((u) => u.active).length;
          el.kpiAdjointsSub.textContent = `${activeAdj} actif(s) · ${ybPublicUsersCache.length} public(s)`;
        }
      } else if (q) {
        el.kpiAdjoints.textContent = `${q.dailyUsed} / ${q.dailyLimit}`;
        if (el.kpiAdjointsLabel) el.kpiAdjointsLabel.textContent = 'Quota du jour';
        if (el.kpiAdjointsSub) el.kpiAdjointsSub.textContent = `Total : ${q.totalCreations ?? 0} créé(s)`;
      } else {
        el.kpiAdjoints.textContent = role === 'public' ? 'Public' : 'Adjoint';
        if (el.kpiAdjointsLabel) el.kpiAdjointsLabel.textContent = 'Espace isolé';
        if (el.kpiAdjointsSub) el.kpiAdjointsSub.textContent = currentUser?.username || '';
      }
    }
    if (el.kpiAccounts) el.kpiAccounts.textContent = String(accounts.length);
    if (el.kpiConfigs) el.kpiConfigs.textContent = String(ybProfilesCache.length);
    if (el.kpiConfigsSub) el.kpiConfigsSub.textContent = `Host : ${selectedExportHost}`;

    if (isAdmin || !q) {
      if (el.kpiProxies) el.kpiProxies.textContent = String(availProxies);
      if (el.kpiProxiesLabel) el.kpiProxiesLabel.textContent = 'Proxys disponibles';
      if (el.kpiBestServer) el.kpiBestServer.textContent = `${proxies.length} au pool`;
    } else {
      if (el.kpiProxies) el.kpiProxies.textContent = `${q.activeUsed} / ${q.maxActive}`;
      if (el.kpiProxiesLabel) el.kpiProxiesLabel.textContent = 'Limite actifs';
      if (el.kpiBestServer) {
        el.kpiBestServer.textContent =
          q.remainingCooldownSec > 0 ? `Cooldown ${q.remainingCooldownSec}s` : 'Conservation 4j';
      }
    }

    renderActivityChart();
    renderRecentTimeline();
  }

  function renderActivityChart() {
    const svg = el.activityChartSvg;
    if (!svg) return;
    const days = Number(el.chartRangeSelect?.value || 7);
    const now = new Date();
    const buckets = [];
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      const label = `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}`;
      buckets.push({ key, label, count: 0 });
    }
    const map = new Map(buckets.map((b) => [b.key, b]));

    for (const acc of stateCache.accounts || []) {
      const ms = Number(acc.created_at || 0) * 1000;
      if (!ms) continue;
      const d = new Date(ms);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      if (map.has(key)) map.get(key).count += 1;
    }
    for (const prof of ybProfilesCache || []) {
      const ms = Number(prof.created || 0);
      if (!ms) continue;
      const d = new Date(ms);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      if (map.has(key)) map.get(key).count += 1;
    }

    const maxVal = Math.max(4, ...buckets.map((b) => b.count));
    const W = 560;
    const H = 200;
    const padL = 36;
    const padR = 18;
    const padT = 18;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const pts = buckets.map((b, i) => {
      const x = buckets.length > 1 ? padL + (i / (buckets.length - 1)) * plotW : padL + plotW / 2;
      const y = padT + plotH - (b.count / maxVal) * plotH;
      return { x, y, ...b };
    });

    const lineD = pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
    const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

    const yTicks = [0, Math.round(maxVal / 2), maxVal];
    const gridLines = yTicks
      .map((val) => {
        const y = padT + plotH - (val / maxVal) * plotH;
        return `
          <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="#1e293b" stroke-dasharray="3 3" />
          <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#64748b" font-size="11" font-family="JetBrains Mono">${val}</text>
        `;
      })
      .join('');

    const xLabels = pts
      .map(
        (p) => `
          <line x1="${p.x.toFixed(1)}" y1="${padT}" x2="${p.x.toFixed(1)}" y2="${padT + plotH}" stroke="#1e293b" stroke-opacity="0.5" />
          <text x="${p.x.toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="JetBrains Mono">${escapeHtml(p.label)}</text>
        `
      )
      .join('');

    const dots = pts
      .map(
        (p) => `
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#818cf8" stroke="#0f172a" stroke-width="2">
            <title>${escapeHtml(p.label)} : ${p.count} création(s)</title>
          </circle>
        `
      )
      .join('');

    svg.innerHTML = `
      <defs>
        <linearGradient id="chartAreaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#6366f1" stop-opacity="0.4"/>
          <stop offset="100%" stop-color="#6366f1" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      ${gridLines}
      ${xLabels}
      <path d="${areaD}" fill="url(#chartAreaGrad)" />
      <path d="${lineD}" fill="none" stroke="#818cf8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" />
      ${dots}
    `;
  }

  function renderRecentTimeline() {
    if (!el.recentActivityList) return;
    const events = [];

    for (const h of ybHistoryCache.slice(0, 6)) {
      const actionMap = {
        created: ['ok', `Config .${h.app || 'npvs'} créée`, `${h.label} · par ${h.ownerName || 'admin'}`],
        exported: ['info', `Export .${h.app || 'npvs'}`, `${h.label} · par ${h.ownerName || 'admin'}`],
        expired: ['warn', 'Expiration auto (4j)', `${h.label} supprimée`],
        deleted: ['err', 'Configuration supprimée', `${h.label}`],
        adjoint_created: ['info', 'Adjoint créé', `${h.label}`],
      };
      const [cls, title, sub] = actionMap[h.action] || ['info', h.action, h.label || ''];
      events.push({ ts: Number(h.ts || 0), cls, title, sub });
    }

    for (const op of (stateCache.operations || []).slice(0, 6)) {
      const cls = op.status === 'success' ? 'ok' : op.status === 'error' ? 'err' : op.status === 'restricted' ? 'warn' : 'info';
      const title = op.status === 'success' ? `Compte SSH créé (${op.username || 'Danael'})` : `Opération ${op.status}`;
      const sub = `${op.server_selected || op.session_name || ''}${op.public_ip ? ` · IP ${op.public_ip}` : ''}`;
      events.push({ ts: Number(op.started_at || 0) * 1000, cls, title, sub });
    }

    events.sort((a, b) => b.ts - a.ts);
    const top = events.slice(0, 4);
    if (!top.length) {
      el.recentActivityList.innerHTML = '<div class="empty-box">Aucune activité récente.</div>';
      return;
    }

    el.recentActivityList.innerHTML = top
      .map(
        (ev) => `
          <div class="timeline-item">
            <div class="timeline-main">
              <span class="timeline-dot ${ev.cls}"></span>
              <div>
                <div class="timeline-title">${escapeHtml(ev.title)}</div>
                <div class="timeline-sub">${escapeHtml(ev.sub)}</div>
              </div>
            </div>
            <span class="timeline-time">${escapeHtml(fmtRelative(ev.ts))}</span>
          </div>
        `
      )
      .join('');
  }

  el.chartRangeSelect?.addEventListener('change', renderActivityChart);

  // --- Runner & Accounts & Tables ---
  function renderRunner() {
    const running = Boolean(stateCache.runner?.running);
    if (el.runnerState) el.runnerState.textContent = running ? 'Actif (création)' : 'Moteur prêt';
    if (el.runnerStep) el.runnerStep.textContent = stateCache.runner?.current_step || 'Veille active';
    if (el.topbarEngineStatus) el.topbarEngineStatus.textContent = running ? 'En cours' : 'En ligne';
    if (el.sideStatusDot) el.sideStatusDot.classList.toggle('busy', running);
    if (el.btnAutoCreate) el.btnAutoCreate.disabled = running;
    if (el.btnStart) el.btnStart.disabled = running;
    if (el.btnRunBatch) el.btnRunBatch.disabled = running;
    if (el.btnStop) el.btnStop.disabled = !running;
    if (el.btnTopAction) {
      el.btnTopAction.textContent = running ? 'Arrêter' : 'Créer un compte';
      el.btnTopAction.className = running ? 'btn btn-danger' : 'btn btn-primary';
    }
    if (stateCache.runner?.last_created_account) {
      renderLatestAccount(stateCache.runner.last_created_account, stateCache.runner.last_duration_sec);
    }
  }

  function renderIpStudy(study) {
    const results = study?.results || [];
    const rec = study?.recommended_method;
    if (rec && el.recMethodBox) {
      el.recMethodTitle.textContent = `Sélection automatique : ${rec.method} (${rec.latency_ms ?? '—'} ms)`;
      el.recMethodReason.textContent = rec.reason;
      el.recMethodBox.hidden = false;
    } else if (el.recMethodBox) {
      el.recMethodBox.hidden = true;
    }
    if (!el.ipStudyTbody) return;
    if (!results.length) {
      el.ipStudyTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Aucun test exécuté.</td></tr>';
      return;
    }
    el.ipStudyTbody.innerHTML = results
      .map((r) => {
        const resStr = String(r.test_result || '');
        const cls = resStr.startsWith('SUCCÈS') ? 'status-ok' : resStr.startsWith('ÉCHEC') ? 'status-err' : 'status-muted';
        return `
          <tr class="${r.auto_selected ? 'row-recommended' : ''}">
            <td><strong>${escapeHtml(r.method)}</strong></td>
            <td class="tabular-nums">${escapeHtml(r.public_ip)}</td>
            <td class="num">${r.latency_ms != null ? `${r.latency_ms} ms` : '—'}</td>
            <td class="num">${r.stability_pct != null ? `${r.stability_pct}%` : '—'}</td>
            <td>${escapeHtml(r.availability)}</td>
            <td><span class="status-text ${cls}">${escapeHtml(resStr)}</span></td>
          </tr>
        `;
      })
      .join('');
  }

  function renderServers(servers) {
    if (!el.serversTbody) return;
    if (!servers || !servers.length) {
      el.serversTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Cliquez sur « Tester serveurs » pour mesurer la latence CloudFront.</td></tr>';
      return;
    }
    el.serversTbody.innerHTML = servers
      .map((s) => {
        const quotaText = s.weekly_used != null && s.weekly_limit != null ? `${s.weekly_used} / ${s.weekly_limit}` : 'n/d';
        const statusClass = s.recommended ? 'status-ok' : s.available ? 'status-muted' : 'status-err';
        const statusLabel = s.recommended ? 'Recommandé' : s.available ? 'Disponible' : s.error || 'Indisponible';
        return `
          <tr>
            <td><strong>${escapeHtml(s.name)}</strong> · ${escapeHtml(s.city || '')}</td>
            <td class="tabular-nums">${escapeHtml(s.domain)}</td>
            <td class="num">${s.latency_ms != null ? `${s.latency_ms} ms` : '—'}</td>
            <td class="num">${s.mbps != null ? `${s.mbps} Mbps` : '—'}</td>
            <td class="num">${escapeHtml(quotaText)}</td>
            <td><span class="status-text ${statusClass}">${escapeHtml(statusLabel)}</span></td>
          </tr>
        `;
      })
      .join('');
  }

  function renderSessions(sessions) {
    if (el.selectSession) {
      const prev = el.selectSession.value;
      el.selectSession.innerHTML = sessions
        .map((s) => `<option value="${s.id}">${escapeHtml(s.name)}${s.last_public_ip ? ` (${escapeHtml(s.last_public_ip)})` : ''}</option>`)
        .join('');
      if (prev && sessions.some((s) => String(s.id) === prev)) el.selectSession.value = prev;
    }
    if (!el.sessionsTbody) return;
    el.sessionsTbody.innerHTML = sessions
      .map((s) => `
        <tr>
          <td><strong>${escapeHtml(s.name)}</strong></td>
          <td class="tabular-nums">${escapeHtml(s.method_type)}${s.proxy_url ? ` · ${escapeHtml(s.proxy_url)}` : ' · Direct'}</td>
          <td><span class="status-text ${s.connection_state === 'Connecté' ? 'status-ok' : s.connection_state?.includes('Erreur') ? 'status-err' : 'status-muted'}">${escapeHtml(s.connection_state || 'Prêt')}</span></td>
          <td class="num">${s.last_public_ip ? escapeHtml(s.last_public_ip) : 'Non vérifiée'}</td>
          <td class="num">${s.cookies_count ?? 0}</td>
          <td class="num">${s.accounts_count ?? 0}</td>
          <td>
            <div class="btn-group">
              <button class="btn-ghost" type="button" data-check-ip="${s.id}">Tester IP</button>
              ${sessions.length > 1 ? `<button class="btn-ghost" type="button" data-del-session="${s.id}">Supprimer</button>` : ''}
            </div>
          </td>
        </tr>
      `)
      .join('');

    el.sessionsTbody.querySelectorAll('[data-check-ip]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-check-ip');
        btn.disabled = true;
        try {
          const res = await api(`/api/sessions/${id}/check-ip`, { method: 'POST' });
          if (res.ip) showToast(`IP session : ${res.ip} (${res.latency_ms} ms)`);
          else showAlert('Échec vérification IP', res.error || 'Sortie réseau inaccessible', true);
          await refreshState();
        } catch (err) {
          showAlert('Erreur IP', err.message, true);
        } finally {
          btn.disabled = false;
        }
      });
    });

    el.sessionsTbody.querySelectorAll('[data-del-session]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/sessions/${btn.getAttribute('data-del-session')}`, { method: 'DELETE' });
          await refreshState();
        } catch (err) {
          showAlert('Suppression impossible', err.message, true);
        }
      });
    });
  }

  function renderProxies(proxies) {
    const isAdmin = currentUser?.role === 'admin';
    if (isAdmin && el.proxyPoolInput && document.activeElement !== el.proxyPoolInput && proxies.length && !el.proxyPoolInput.value.trim()) {
      el.proxyPoolInput.value = proxies.map((p) => p.url).join('\n');
    }
    if (!el.proxiesTbody) return;
    if (!proxies.length) {
      el.proxiesTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Aucun proxy enregistré dans le pool.</td></tr>';
      return;
    }
    el.proxiesTbody.innerHTML = proxies
      .map((p) => {
        const cls =
          p.status === 'Disponible'
            ? 'status-ok'
            : p.status === 'Inaccessible'
              ? 'status-err'
              : p.status?.includes('Limite') || p.status?.includes('Partiel')
                ? 'status-warn'
                : 'status-muted';
        return `
          <tr>
            <td class="tabular-nums">${escapeHtml(p.label)}<div class="muted-meta">${escapeHtml(p.error || p.url)}</div></td>
            <td>${escapeHtml((p.protocol || '').toUpperCase())}</td>
            <td class="tabular-nums">${escapeHtml(p.last_public_ip || 'Non testée')}</td>
            <td class="num">${p.latency_ms != null ? `${p.latency_ms} ms` : '—'}</td>
            <td><span class="status-text ${cls}">${escapeHtml(p.status || 'Non testé')}</span></td>
            <td class="num">${p.accounts_created ?? 0}</td>
            <td>${isAdmin ? `<button class="btn-ghost" type="button" data-del-proxy="${p.id}">Retirer</button>` : '—'}</td>
          </tr>
        `;
      })
      .join('');

    if (isAdmin) {
      el.proxiesTbody.querySelectorAll('[data-del-proxy]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await api(`/api/proxies/${btn.getAttribute('data-del-proxy')}`, { method: 'DELETE' });
          if (el.proxyPoolInput) el.proxyPoolInput.value = '';
          await refreshState();
        });
      });
    }
  }

  function renderProxyDiscovery(discovery) {
    const active = Boolean(discovery?.discovering);
    if (el.btnDiscoverProxies) el.btnDiscoverProxies.disabled = active;
    if (el.btnStopDiscover) el.btnStopDiscover.hidden = !active;
    if (el.discoverStatusText) el.discoverStatusText.textContent = discovery?.status_text || 'Inactif';
    const cfg = discovery?.config;
    if (cfg && document.activeElement !== el.selectAutoRefresh && document.activeElement !== el.inputDiscoverTarget) {
      if (el.selectAutoRefresh) el.selectAutoRefresh.value = cfg.enabled ? String(cfg.interval_seconds || 300) : '0';
      if (el.inputDiscoverTarget) el.inputDiscoverTarget.value = String(cfg.target_alive || 5);
    }
  }

  function buildAccountFullText(a) {
    return [
      `Nom d'utilisateur : ${a.full_username || ''}`,
      `Mot de passe : ${a.password || ''}`,
      a.uuid ? `UUID : ${a.uuid}` : '',
      `Serveur : ${a.server_name || ''} (${a.server_city || ''})`,
      `CloudFront : ${a.server_address || ''}`,
      `SSH Host export : ${selectedExportHost}`,
      `Ports : ${a.port || ''}`,
      `Expiration : ${a.expires_at || ''}`,
      `IP utilisée : ${a.public_ip_used || 'n/d'}`,
      a.ssh_payload ? `Payload SSH : ${a.ssh_payload}` : '',
      a.vmess_ws_uri ? `VMESS WS (80) : ${a.vmess_ws_uri}` : '',
      a.vmess_wss_uri ? `VMESS WSS (443) : ${a.vmess_wss_uri}` : '',
      a.vless_ws_uri ? `VLESS WS (80) : ${a.vless_ws_uri}` : '',
      a.vless_wss_uri ? `VLESS WSS (443) : ${a.vless_wss_uri}` : '',
    ]
      .filter(Boolean)
      .join('\n');
  }

  function renderLatestAccount(a, durationSec) {
    if (!a || !el.latestAccountBox) return;
    el.latestAccountBox.hidden = false;
    el.latestResultTitle.textContent = `Compte prêt : ${a.full_username}${durationSec ? ` (${durationSec}s)` : ''}`;
    el.latestResultMeta.textContent = `${a.server_name || ''} · IP : ${a.public_ip_used || 'n/d'} · SSH Host : ${selectedExportHost}`;

    const rows = [
      ["Nom d'utilisateur", a.full_username],
      ['Mot de passe', a.password],
      a.uuid ? ['UUID V2Ray', a.uuid] : null,
      ['CloudFront', a.server_address],
      ['SSH Host export', selectedExportHost],
      ['Ports', a.port],
      ['Expiration', a.expires_at],
    ].filter(Boolean);

    el.latestResultKv.innerHTML = rows
      .map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${escapeHtml(v)}</span>`)
      .join('');

    const fullText = buildAccountFullText(a);
    el.btnCopyLatestAll.onclick = () => copyText(fullText);

    const actions = [
      ['Copier Login:Pass', `${a.full_username}:${a.password}`],
      ['Copier MdP', a.password],
      a.uuid ? ['Copier UUID', a.uuid] : null,
      a.vless_wss_uri ? ['VLESS WSS', a.vless_wss_uri] : null,
      a.vmess_wss_uri ? ['VMESS WSS', a.vmess_wss_uri] : null,
    ].filter(Boolean);

    const hostQ = encodeURIComponent(selectedExportHost);
    el.latestResultActions.innerHTML =
      actions
        .map(([label, val]) => `<button class="btn-ghost" type="button" data-copy="${escapeHtml(val)}">${escapeHtml(label)}</button>`)
        .join('') +
      `<button class="btn btn-primary btn-sm" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=npvs&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.npvs">.npvs (${escapeHtml(selectedExportHost)})</button>` +
      `<button class="btn btn-secondary btn-sm" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=dark&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.dark">.dark (${escapeHtml(selectedExportHost)})</button>`;

    el.latestResultActions.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy') || ''));
    });

    el.latestResultRaw.textContent = a.raw_response || fullText;
  }

  function populateYbSshSources(accounts) {
    if (!el.ybSshSource) return;
    const prev = el.ybSshSource.value;
    const opts = ['<option value="">-- Saisie manuelle ou sélectionnez un compte SSH --</option>'];
    for (const a of accounts || []) {
      opts.push(
        `<option value="${a.id}">#${a.id} · ${escapeHtml(a.full_username)} @ ${escapeHtml(a.server_address)}</option>`
      );
    }
    el.ybSshSource.innerHTML = opts.join('');
    if (prev && (accounts || []).some((a) => String(a.id) === prev)) {
      el.ybSshSource.value = prev;
    }
  }

  function applySshAccountToGenerator(acc) {
    if (!acc || !el.ybProfileForm) return;
    const cloudfrontHost = acc.server_address || 'd16l6nb4do0zu4.cloudfront.net';
    const portMatch = String(acc.port || '80').match(/\d+/);
    const primaryPort = portMatch ? portMatch[0] : '80';
    if (el.ybSourceId) el.ybSourceId.value = String(acc.id || '');
    el.ybProfileForm.querySelector('[name="label"]').value = `${acc.full_username}_${acc.server_key || 'cf'}`;
    el.ybProfileForm.querySelector('[name="sshuser"]').value = acc.full_username || '';
    el.ybProfileForm.querySelector('[name="sshpass"]').value = acc.password || '';
    const chosenHost = el.ybHostInput?.value.trim() || selectedExportHost || 'm.batch.com';
    el.ybProfileForm.querySelector('[name="sshhost"]').value = chosenHost;
    el.ybProfileForm.querySelector('[name="front"]').value = chosenHost;
    el.ybProfileForm.querySelector('[name="distribution"]').value = cloudfrontHost;
    el.ybProfileForm.querySelector('[name="port"]').value = primaryPort;
    showToast(`Identifiants SSH & CloudFront (${cloudfrontHost}) injectés`);
  }

  function renderAccounts(accounts) {
    populateYbSshSources(accounts);
    if (!el.accountsEmpty || !el.accountsSummaryWrap || !el.accountsList) return;
    if (!accounts.length) {
      el.accountsEmpty.hidden = false;
      el.accountsSummaryWrap.hidden = true;
      el.accountsSummaryTbody.innerHTML = '';
      el.accountsList.innerHTML = '';
      return;
    }
    el.accountsEmpty.hidden = true;
    el.accountsSummaryWrap.hidden = false;
    const hostQ = encodeURIComponent(selectedExportHost);

    el.accountsSummaryTbody.innerHTML = accounts
      .map((a) => `
        <tr>
          <td class="num">#${a.id}</td>
          <td class="tabular-nums"><strong>${escapeHtml(a.full_username)}</strong></td>
          <td class="tabular-nums">${escapeHtml(a.password)}</td>
          <td>${escapeHtml(a.server_name || '')}${a.server_city ? ` · ${escapeHtml(a.server_city)}` : ''}</td>
          <td class="tabular-nums">${escapeHtml(a.port || '—')}</td>
          <td class="tabular-nums">${escapeHtml(a.expires_at || '—')}</td>
          <td class="tabular-nums">${escapeHtml(a.public_ip_used || 'n/d')}</td>
          <td>
            <div class="btn-group">
              <button class="btn-ghost" type="button" data-copy="${escapeHtml(buildAccountFullText(a))}">Copier</button>
              <button class="btn-ghost" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=npvs&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.npvs">.npvs</button>
              <button class="btn-ghost" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=dark&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.dark">.dark</button>
            </div>
          </td>
        </tr>
      `)
      .join('');

    el.accountsList.innerHTML = accounts
      .map((a) => {
        const vmessWss = a.vmess_wss_uri || a.vmess_uri || '';
        const vlessWss = a.vless_wss_uri || a.vless_uri || '';
        return `
        <article class="account-card">
          <div class="account-top">
            <div>
              <div class="account-title">${escapeHtml(a.full_username)}</div>
              <div class="account-meta">${escapeHtml(a.server_name)} · ${escapeHtml(a.server_city)}</div>
            </div>
            <div class="account-meta">${escapeHtml(fmtDateTime(a.created_at))}</div>
          </div>
          <div class="kv-list">
            <span class="kv-key">Utilisateur</span><span class="kv-val">${escapeHtml(a.full_username)}</span>
            <span class="kv-key">Mot de passe</span><span class="kv-val">${escapeHtml(a.password)}</span>
            ${a.uuid ? `<span class="kv-key">UUID</span><span class="kv-val">${escapeHtml(a.uuid)}</span>` : ''}
            <span class="kv-key">CloudFront</span><span class="kv-val">${escapeHtml(a.server_address)}</span>
            <span class="kv-key">SSH Host</span><span class="kv-val">${escapeHtml(selectedExportHost)}</span>
            <span class="kv-key">Expiration</span><span class="kv-val">${escapeHtml(a.expires_at)}</span>
          </div>
          <div class="account-actions">
            <button class="btn-ghost" type="button" data-copy="${escapeHtml(a.full_username + ':' + a.password)}">Login:Pass</button>
            ${vmessWss ? `<button class="btn-ghost" type="button" data-copy="${escapeHtml(vmessWss)}">VMESS</button>` : ''}
            ${vlessWss ? `<button class="btn-ghost" type="button" data-copy="${escapeHtml(vlessWss)}">VLESS</button>` : ''}
            <button class="btn-ghost" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=npvs&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.npvs">.npvs</button>
            <button class="btn-ghost" type="button" data-auth-dl="/api/accounts/${a.id}/export?format=dark&sshhost=${hostQ}" data-filename="${escapeHtml(a.full_username || 'account')}.dark">.dark</button>
            <button class="btn-ghost" type="button" data-del-acc="${a.id}">Supprimer</button>
          </div>
        </article>
      `;
      })
      .join('');

    el.accountsSummaryTbody.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy') || ''));
    });
    el.accountsList.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy') || ''));
    });
    el.accountsList.querySelectorAll('[data-del-acc]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/accounts/${btn.getAttribute('data-del-acc')}`, { method: 'DELETE' });
        await refreshState();
      });
    });
  }

  function renderOperations(operations) {
    if (!el.operationsTbody) return;
    if (!operations.length) {
      el.operationsTbody.innerHTML = '<tr><td colspan="8" class="empty-cell">Aucune opération exécutée.</td></tr>';
      return;
    }
    const latest = operations[0];
    if (latest && (latest.status === 'restricted' || latest.status === 'error')) {
      showAlert(
        latest.status === 'restricted' ? 'Restriction détectée' : 'Erreur d\'opération',
        latest.provider_notice || latest.error_message || latest.step,
        latest.status === 'error'
      );
    }
    el.operationsTbody.innerHTML = operations
      .map((op) => {
        const cls =
          op.status === 'success'
            ? 'status-ok'
            : op.status === 'running'
              ? 'status-muted'
              : op.status === 'restricted' || op.status === 'stopped'
                ? 'status-warn'
                : 'status-err';
        return `
          <tr>
            <td class="num">#${op.id}</td>
            <td>${escapeHtml(op.session_name || '—')}</td>
            <td>${escapeHtml(op.method_type || '—')}</td>
            <td>${escapeHtml(op.server_selected || '—')}</td>
            <td class="num">${op.latency_ms != null ? `${op.latency_ms} ms` : '—'}</td>
            <td><span class="status-text ${cls}">${escapeHtml(op.status)}</span></td>
            <td>${escapeHtml(op.step)}${op.error_message ? ` — ${escapeHtml(op.error_message)}` : ''}</td>
            <td class="tabular-nums">${escapeHtml(op.public_ip || '—')}</td>
          </tr>
        `;
      })
      .join('');
  }

  function appendLogLine(entry) {
    if (!el.logTerminal) return;
    const div = document.createElement('div');
    div.className = 'log-line';
    div.innerHTML =
      `<span class="log-time">[${escapeHtml(fmtTime(entry.created_at))}]</span> ` +
      `<span class="log-${escapeHtml(entry.level)}">[${escapeHtml(entry.level)}]</span> ` +
      `${escapeHtml(entry.message)}`;
    el.logTerminal.appendChild(div);
    el.logTerminal.scrollTop = el.logTerminal.scrollHeight;
  }

  function renderLogs(logs) {
    if (!el.logTerminal) return;
    el.logTerminal.innerHTML = '';
    logs.forEach(appendLogLine);
  }

  function renderTelegram(tg) {
    if (!tg || !el.tgConfigured) return;
    el.tgConfigured.textContent = tg.configured ? 'Configuré côté serveur (Secrets)' : 'Non configuré';
    el.tgMode.textContent = tg.mode || 'disabled';
    el.tgUsername.textContent = tg.botUsername ? `@${tg.botUsername}` : '—';
    el.tgWebhookUrl.textContent = tg.webhookUrl || '—';
    el.tgMsgCount.textContent = String(tg.messagesHandled ?? 0);
    el.tgLastError.textContent = tg.lastError || 'Actif sans erreur';
    if (el.btnTgWebhookOn) el.btnTgWebhookOn.disabled = !tg.configured;
    if (el.btnTgWebhookOff) el.btnTgWebhookOff.disabled = !tg.configured;
    if (el.tgSidebarStatus) {
      el.tgSidebarStatus.textContent = tg.configured ? `Telegram : @${tg.botUsername || 'Bot'} (${tg.mode})` : 'Telegram : inactif';
    }
  }

  async function refreshState() {
    if (!currentUser && !ybToken) return;
    const data = await api('/api/state');
    stateCache = data;
    if (data.quota) {
      quotaCache = data.quota;
    }
    if (Array.isArray(data.ssh_host_presets) && data.ssh_host_presets.length) {
      populateHostSelectors(data.ssh_host_presets);
    }

    if (el.envSummary) {
      if (currentUser?.role === 'public') {
        el.envSummary.textContent = 'Compte public · Isolation stricte';
      } else if (data.environment) {
        el.envSummary.textContent = `${data.environment.os} · ${data.environment.python_version}`;
      }
    }
    if (el.storageMode) {
      el.storageMode.textContent = data.storage_mode || 'Stockage local JSON';
    }

    if (data.method_configs) {
      if (el.cfgHttpProxy) el.cfgHttpProxy.value = data.method_configs.http_proxy || '';
      if (el.cfgHttpsProxy) el.cfgHttpsProxy.value = data.method_configs.https_proxy || '';
      if (el.cfgSocks5Proxy) el.cfgSocks5Proxy.value = data.method_configs.socks5_proxy || '';
      if (el.cfgResidentialProxy) el.cfgResidentialProxy.value = data.method_configs.residential_proxy || '';
      if (el.cfgMobileProxy) el.cfgMobileProxy.value = data.method_configs.mobile_4g_5g_proxy || '';
      if (el.cfgRotationProxy) el.cfgRotationProxy.value = data.method_configs.rotation_proxy || '';
      if (el.cfgRotationUrl) el.cfgRotationUrl.value = data.method_configs.rotation_trigger_url || '';
    }
    if (data.supabase) {
      if (el.supaUrl) el.supaUrl.value = data.supabase.url || '';
      if (el.supaEnabled) el.supaEnabled.value = data.supabase.enabled ? 'true' : 'false';
    }
    if (data.postgres && el.pgStatusTitle && el.pgStatusDetail) {
      const pg = data.postgres;
      if (pg.connected) {
        const syncTxt = pg.lastSyncAt ? `Dernière synchro : ${new Date(pg.lastSyncAt).toLocaleString()}` : 'Synchronisé au démarrage';
        el.pgStatusTitle.textContent = `✅ PostgreSQL Permanent actif (${pg.host || 'Supabase'})`;
        el.pgStatusDetail.textContent = `Base : ${pg.database || 'postgres'} · ${syncTxt}`;
      } else if (pg.configured) {
        el.pgStatusTitle.textContent = '⚠️ PostgreSQL configuré mais hors ligne';
        el.pgStatusDetail.textContent = pg.lastError || 'Repli actif sur JSON local.';
      } else {
        el.pgStatusTitle.textContent = 'PostgreSQL Permanent non configuré';
        el.pgStatusDetail.textContent = 'Définissez DATABASE_URL dans Railway Variables ou Secrets serveur.';
      }
    }

    renderRunner();
    if (data.telegram) renderTelegram(data.telegram);
    renderIpStudy(data.ip_study || {});
    renderServers(data.servers || []);
    renderProxies(data.proxies || []);
    renderProxyDiscovery(data.proxy_discovery || {});
    renderSessions(data.sessions || []);
    renderAccounts(data.accounts || []);
    renderOperations(data.operations || []);
    renderLogs(data.logs || []);
    renderDashboardMetrics();

    if (currentUser?.role !== 'public' && window.DanaelFirebase?.getStatus().signedIn) {
      window.DanaelFirebase.syncAccountsToFirestore(data.accounts || []).catch(() => {});
    }
  }

  // --- Actions & Forms ---
  async function startAutoCreate() {
    try {
      await api('/api/bot/auto-create', {
        method: 'POST',
        body: JSON.stringify({
          username: el.inputUsername.value.trim(),
          password: el.inputPassword.value.trim(),
          preferred_server: el.selectServer.value,
          sshhost: selectedExportHost,
        }),
      });
      el.alertBanner.hidden = true;
      showToast('Recherche automatique d\'IP/proxy et création démarrées...');
      await refreshState();
    } catch (err) {
      showAlert('Démarrage auto impossible', err.message, true);
    }
  }

  async function startBot() {
    const sessionId = Number(el.selectSession.value);
    if (!sessionId) {
      showAlert('Session requise', 'Sélectionnez ou créez une session réseau.', true);
      return;
    }
    try {
      await api('/api/bot/start', {
        method: 'POST',
        body: JSON.stringify({
          session_id: sessionId,
          username: el.inputUsername.value.trim(),
          password: el.inputPassword.value.trim(),
          preferred_server: el.selectServer.value,
        }),
      });
      el.alertBanner.hidden = true;
      await refreshState();
    } catch (err) {
      showAlert('Démarrage impossible', err.message, true);
    }
  }

  async function stopBot() {
    try {
      await api('/api/bot/stop', { method: 'POST' });
      await refreshState();
    } catch (err) {
      showAlert('Erreur arrêt', err.message, true);
    }
  }

  async function runIpStudy(withConfigs = false) {
    if (el.btnRunIpStudy) el.btnRunIpStudy.disabled = true;
    try {
      const payload = withConfigs
        ? {
            http_proxy: el.cfgHttpProxy.value.trim(),
            https_proxy: el.cfgHttpsProxy.value.trim(),
            socks5_proxy: el.cfgSocks5Proxy.value.trim(),
            residential_proxy: el.cfgResidentialProxy.value.trim(),
            mobile_4g_5g_proxy: el.cfgMobileProxy.value.trim(),
            rotation_proxy: el.cfgRotationProxy.value.trim(),
            rotation_trigger_url: el.cfgRotationUrl.value.trim(),
            extra_egress_proxies: [],
          }
        : undefined;
      const study = await api('/api/ip-study/run', {
        method: 'POST',
        body: payload ? JSON.stringify(payload) : undefined,
      });
      renderIpStudy(study);
      showToast('Comparatif IP terminé');
      await refreshState();
    } catch (err) {
      showAlert('Erreur étude IP', err.message, true);
    } finally {
      if (el.btnRunIpStudy) el.btnRunIpStudy.disabled = false;
    }
  }

  async function runServerBenchmark(quick = false) {
    if (el.btnTestServers) el.btnTestServers.disabled = true;
    if (el.btnQuickProbe) el.btnQuickProbe.disabled = true;
    try {
      const sessionId = Number(el.selectSession?.value) || '';
      const data = await api(`/api/servers/test?session_id=${sessionId}&quick=${quick}`);
      renderServers(data.servers || []);
      if (data.best_server) showToast(`Meilleur serveur : ${data.best_server.name} (${data.best_server.latency_ms} ms)`);
      await refreshState();
    } catch (err) {
      showAlert('Erreur test serveurs', err.message, true);
    } finally {
      if (el.btnTestServers) el.btnTestServers.disabled = false;
      if (el.btnQuickProbe) el.btnQuickProbe.disabled = false;
    }
  }

  el.btnAutoCreate?.addEventListener('click', startAutoCreate);
  el.btnStart?.addEventListener('click', startBot);
  el.btnStop?.addEventListener('click', stopBot);
  el.btnTopAction?.addEventListener('click', () => {
    if (stateCache.runner?.running) {
      void stopBot();
    } else {
      switchView('create');
      void startAutoCreate();
    }
  });
  el.btnTestServers?.addEventListener('click', () => runServerBenchmark(false));
  el.btnQuickProbe?.addEventListener('click', () => runServerBenchmark(true));
  el.btnRunIpStudy?.addEventListener('click', () => runIpStudy(false));
  el.ipMethodsForm?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    void runIpStudy(true);
  });

  el.proxyPoolForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('/api/proxies', {
        method: 'POST',
        body: JSON.stringify({ raw_text: el.proxyPoolInput.value, replace: true }),
      });
      showToast(`${res.count} proxy(s) enregistré(s)`);
      await refreshState();
    } catch (err) {
      showAlert('Erreur pool proxies', err.message, true);
    }
  });

  el.btnTestProxies?.addEventListener('click', async () => {
    el.btnTestProxies.disabled = true;
    try {
      const res = await api('/api/proxies/test', { method: 'POST' });
      showToast(`${res.operational}/${res.proxies.length} proxy(s) opérationnel(s)`);
      await refreshState();
    } catch (err) {
      showAlert('Erreur test pool', err.message, true);
    } finally {
      el.btnTestProxies.disabled = false;
    }
  });

  el.btnRunBatch?.addEventListener('click', async () => {
    try {
      await api('/api/bot/batch', {
        method: 'POST',
        body: JSON.stringify({ preferred_server: el.selectServer.value, delay_seconds: 2.0 }),
      });
      el.alertBanner.hidden = true;
      showToast('Rotation sur le pool démarrée');
      await refreshState();
    } catch (err) {
      showAlert('Rotation pool impossible', err.message, true);
    }
  });

  el.btnClearProxies?.addEventListener('click', async () => {
    await api('/api/proxies', { method: 'DELETE' });
    if (el.proxyPoolInput) el.proxyPoolInput.value = '';
    showToast('Pool vidé');
    await refreshState();
  });

  el.btnDiscoverProxies?.addEventListener('click', async () => {
    try {
      const targetAlive = Math.max(1, Math.min(20, Number(el.inputDiscoverTarget.value) || 5));
      await api('/api/proxies/discover', {
        method: 'POST',
        body: JSON.stringify({ target_alive: targetAlive, max_candidates: 360, replace_dead: true }),
      });
      showToast('Scan de proxys démarré');
      await refreshState();
    } catch (err) {
      showAlert('Auto-découverte impossible', err.message, true);
    }
  });

  el.btnStopDiscover?.addEventListener('click', async () => {
    await api('/api/proxies/discover/stop', { method: 'POST' });
    await refreshState();
  });

  el.btnSaveAutoRefresh?.addEventListener('click', async () => {
    try {
      const interval = Number(el.selectAutoRefresh.value) || 0;
      const targetAlive = Math.max(1, Math.min(20, Number(el.inputDiscoverTarget.value) || 5));
      await api('/api/proxies/auto-refresh', {
        method: 'POST',
        body: JSON.stringify({
          enabled: interval > 0,
          interval_seconds: interval > 0 ? interval : 300,
          target_alive: targetAlive,
          max_candidates: 360,
        }),
      });
      showToast(interval > 0 ? `Auto-rafraîchissement activé (${interval}s)` : 'Auto-rafraîchissement désactivé');
      await refreshState();
    } catch (err) {
      showAlert('Erreur auto-refresh', err.message, true);
    }
  });

  el.sessionForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/sessions', {
        method: 'POST',
        body: JSON.stringify({
          name: el.sessName.value.trim(),
          method_type: el.sessMethod.value,
          proxy_url: el.sessProxy.value.trim(),
          rotation_url: el.sessRotation.value.trim(),
          local_address: el.sessLocalAddr.value.trim(),
          notes: el.sessNotes.value.trim(),
        }),
      });
      ev.target.reset();
      showToast('Session isolée créée');
      await refreshState();
    } catch (err) {
      showAlert('Erreur création session', err.message, true);
    }
  });

  el.supabaseForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/settings/supabase', {
        method: 'POST',
        body: JSON.stringify({
          url: el.supaUrl.value.trim(),
          key: el.supaKey.value.trim(),
          enabled: el.supaEnabled.value === 'true',
        }),
      });
      showToast('Configuration Supabase enregistrée');
      await refreshState();
    } catch (err) {
      showAlert('Erreur Supabase', err.message, true);
    }
  });

  el.btnPgSync?.addEventListener('click', async () => {
    try {
      const res = await api('/api/storage/postgres/sync', { method: 'POST' });
      showToast(res.ok ? 'Base PostgreSQL synchronisée' : 'Synchro terminée avec avertissement');
      await refreshState();
    } catch (err) {
      showAlert('Erreur PostgreSQL', err.message, true);
    }
  });

  el.btnClearLogs?.addEventListener('click', () => {
    if (el.logTerminal) el.logTerminal.innerHTML = '';
  });

  // --- Telegram Webhook controls ---
  async function toggleTelegramWebhook(enabled) {
    try {
      const res = await api('/api/telegram/register-webhook', {
        method: 'POST',
        body: JSON.stringify({ enabled }),
      });
      renderTelegram(res.status);
      showToast(enabled ? 'Webhook Telegram activé' : 'Bot basculé en Polling continu');
      await refreshState();
    } catch (err) {
      showAlert('Erreur Telegram', err.message, true);
    }
  }
  el.btnTgWebhookOn?.addEventListener('click', () => toggleTelegramWebhook(true));
  el.btnTgWebhookOff?.addEventListener('click', () => toggleTelegramWebhook(false));

  // --- Firebase Cloud Auth & Sync ---
  function renderFirebaseUi(fbStatus) {
    if (!el.btnFbAuth) return;
    if (currentUser?.role === 'public') {
      el.btnFbAuth.hidden = true;
      if (el.btnFbAuthSide) el.btnFbAuthSide.hidden = true;
      if (el.btnFbSync) el.btnFbSync.hidden = true;
      if (el.fbSyncCallout) el.fbSyncCallout.hidden = true;
      return;
    }
    if (!fbStatus?.configured) {
      if (el.fbSyncTitle) el.fbSyncTitle.textContent = 'Base Cloud Firestore non configurée';
      if (el.fbSyncDetail) el.fbSyncDetail.textContent = 'Stockage local actif.';
      el.btnFbAuth.hidden = true;
      if (el.btnFbAuthSide) el.btnFbAuthSide.hidden = true;
      if (el.btnFbSync) el.btnFbSync.hidden = true;
      return;
    }
    el.btnFbAuth.hidden = false;
    if (el.btnFbAuthSide) el.btnFbAuthSide.hidden = false;
    if (fbStatus.signedIn) {
      el.btnFbAuth.textContent = `Déconnecter (${fbStatus.user?.email || 'Cloud'})`;
      if (el.btnFbAuthSide) el.btnFbAuthSide.textContent = 'Déconnecter Cloud';
      if (el.btnFbSync) el.btnFbSync.hidden = false;
      if (el.fbSyncTitle) el.fbSyncTitle.textContent = `Base Cloud Firestore connectée (${fbStatus.user?.email || fbStatus.user?.uid})`;
      if (el.fbSyncDetail) el.fbSyncDetail.textContent = 'Vos comptes et configurations sont synchronisés dans Firestore.';
    } else {
      el.btnFbAuth.textContent = 'Connexion Google Cloud';
      if (el.btnFbAuthSide) el.btnFbAuthSide.textContent = 'Connexion Cloud';
      if (el.btnFbSync) el.btnFbSync.hidden = true;
      if (el.fbSyncTitle) el.fbSyncTitle.textContent = 'Base Cloud Firestore prête (connexion requise)';
      if (el.fbSyncDetail) el.fbSyncDetail.textContent = 'Connectez-vous avec Google pour synchroniser vos comptes vers Firestore.';
    }
  }

  async function handleFbAuthClick() {
    if (!window.DanaelFirebase) return;
    const st = window.DanaelFirebase.getStatus();
    try {
      if (st.signedIn) {
        await window.DanaelFirebase.signOut();
        showToast('Déconnecté de Cloud Firestore');
      } else {
        await window.DanaelFirebase.signInWithGoogle();
        showToast('Connecté à Cloud Firestore');
        await runFullFirestoreSync();
      }
    } catch (err) {
      showAlert('Authentification Cloud', err.message, true);
    }
  }

  async function runFullFirestoreSync() {
    if (!window.DanaelFirebase?.getStatus().signedIn) return;
    try {
      const r1 = await window.DanaelFirebase.syncAccountsToFirestore(stateCache.accounts || []);
      let r2 = { synced: 0 };
      if (ybToken || currentUser) {
        const profiles = await ybApi('/profiles').catch(() => []);
        r2 = await window.DanaelFirebase.syncYoungBoyProfilesToFirestore(profiles);
      }
      showToast(`Firestore synchronisé (${r1.synced} compte(s), ${r2.synced} config(s))`);
    } catch (err) {
      showAlert('Synchronisation Firestore', err.message, true);
    }
  }

  el.btnFbAuth?.addEventListener('click', handleFbAuthClick);
  el.btnFbAuthSide?.addEventListener('click', handleFbAuthClick);
  el.btnFbSync?.addEventListener('click', runFullFirestoreSync);
  window.DanaelFirebase?.onChange((st) => {
    renderFirebaseUi(st);
    if (st.signedIn && stateCache.accounts?.length) {
      window.DanaelFirebase.syncAccountsToFirestore(stateCache.accounts).catch(() => {});
    }
  });

  // --- YoungBoy API & Roles ---
  async function ybApi(subpath, method = 'GET', body = undefined) {
    const headers = { 'Content-Type': 'application/json' };
    if (ybToken) headers.Authorization = `Bearer ${ybToken}`;
    const resp = await fetch(`/api/yb${subpath}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const d = resp.headers.get('content-type')?.includes('json') ? await resp.json().catch(() => ({})) : null;
    if (!resp.ok) throw new Error(d?.error || d?.detail || `Erreur HTTP ${resp.status}`);
    return d;
  }

  async function refreshYoungBoy() {
    try {
      const st = await ybApi('/status');
      if (Array.isArray(st.sshHostPresets) && st.sshHostPresets.length) {
        populateHostSelectors(st.sshHostPresets);
      }
      if (!st.initialized) {
        applyAuthLockState(false);
        if (el.ybAccessSub) {
          el.ybAccessSub.textContent = "Définissez votre identifiant et mot de passe Administrateur pour activer l'application.";
        }
        el.ybSetupBox.hidden = false;
        el.ybLoginBox.hidden = true;
        return;
      }
      if (st.locked && !ybToken) {
        applyAuthLockState(false);
        if (el.ybAccessSub) {
          el.ybAccessSub.textContent = 'Connectez-vous (Admin, Adjoint ou Utilisateur Telegram /web) pour accéder à votre espace.';
        }
        el.ybSetupBox.hidden = true;
        el.ybLoginBox.hidden = false;
        return;
      }
      const me = await ybApi('/me');
      quotaCache = me.quota || null;
      el.ybSetupBox.hidden = true;
      el.ybLoginBox.hidden = true;
      applyAuthLockState(true, me);
      switchView(activeView);

      if (el.ybRoleTitle && el.ybRoleDesc && el.roleSpaceHeadline) {
        const q = me.quota;
        if (me.role === 'admin') {
          el.ybRoleTitle.textContent = 'Votre Espace Administrateur';
          el.roleSpaceHeadline.textContent = `Contrôle global (${me.username})`;
          el.ybRoleDesc.textContent =
            'Accès complet : gestion des adjoints, quotas individuels, limites publiques Telegram, audit et toutes les configurations (.npvs / .dark).';
        } else if (me.role === 'adjoint') {
          el.ybRoleTitle.textContent = 'Votre Espace Adjoint';
          el.roleSpaceHeadline.textContent = `Espace isolé (${me.username})`;
          el.ybRoleDesc.textContent = q
            ? `Quota du jour : ${q.dailyUsed}/${q.dailyLimit} · Actifs : ${q.activeUsed}/${q.maxActive} · Expiration auto : ${q.retentionDays} jours.`
            : 'Gérez vos propres comptes SSH, vos exports .npvs / .dark et votre historique personnel en toute sécurité.';
        } else {
          el.ybRoleTitle.textContent = 'Votre Espace Personnel';
          el.roleSpaceHeadline.textContent = `Accès Public (${me.username})`;
          el.ybRoleDesc.textContent = q
            ? `Quota du jour : ${q.dailyUsed}/${q.dailyLimit} · Actifs : ${q.activeUsed}/${q.maxActive} · Conservation : ${q.retentionDays} jours.`
            : 'Créez et exportez vos propres configurations .npvs / .dark dans votre espace privé.';
        }
      }

      if (me.role === 'admin') {
        await Promise.all([
          loadYbUsers().catch(() => {}),
          loadPublicSettings().catch(() => {}),
          loadYbPublicUsers().catch(() => {}),
          loadYbAuditLogs().catch(() => {}),
        ]);
      }
      await loadYbProfiles().catch(() => {});
      await loadYbHistory().catch(() => {});
      await refreshState().catch((err) => showAlert('Erreur chargement', err.message, true));
      connectLogsWebSocket();
    } catch {
      ybToken = '';
      applyAuthLockState(false);
      if (el.ybAccessSub) el.ybAccessSub.textContent = 'Session expirée — veuillez vous reconnecter.';
      el.ybSetupBox.hidden = true;
      el.ybLoginBox.hidden = false;
    }
  }

  async function loadPublicSettings() {
    if (currentUser?.role !== 'admin' || !el.publicSettingsForm) return;
    const s = await ybApi('/public-settings');
    if (el.pubBotEnabled) el.pubBotEnabled.value = s.publicBotEnabled ? 'true' : 'false';
    if (el.pubWebEnabled) el.pubWebEnabled.value = s.publicWebEnabled ? 'true' : 'false';
    if (el.pubDailyLimit) el.pubDailyLimit.value = String(s.dailyLimit ?? 2);
    if (el.pubMaxActive) el.pubMaxActive.value = String(s.maxActiveAccounts ?? 3);
    if (el.pubCooldown) el.pubCooldown.value = String(s.cooldownSeconds ?? 45);
    if (el.pubSpamLimit) el.pubSpamLimit.value = String(s.spamMaxMsgsPer15s ?? 8);
  }

  async function loadYbUsers() {
    ybUsersCache = await ybApi('/users');
    renderDashboardMetrics();
    if (!el.ybUsersList) return;
    if (!ybUsersCache.length) {
      el.ybUsersList.innerHTML = '<div class="muted-meta">Aucun adjoint créé pour le moment.</div>';
      return;
    }
    el.ybUsersList.innerHTML = ybUsersCache
      .map(
        (u) => `
        <div class="account-card" style="padding: 13px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <div>
              <strong>${escapeHtml(u.username)}</strong>
              <span class="badge-role">#${u.id} · ${u.creationsToday ?? 0}/${u.maxDailyCreations ?? 20} ajd (${u.totalCreations ?? 0} tot.)</span>
            </div>
            <span class="status-text ${u.active ? 'status-ok' : 'status-err'}">${u.active ? 'Actif' : 'Suspendu'}</span>
          </div>
          <div class="inline-edit-grid">
            <div class="inline-field">
              <label>Quota / jour</label>
              <input class="inline-num-input" type="number" min="0" max="5000" data-adj-daily="${u.id}" value="${u.maxDailyCreations ?? 20}" />
            </div>
            <div class="inline-field">
              <label>Max actifs</label>
              <input class="inline-num-input" type="number" min="1" max="5000" data-adj-max="${u.id}" value="${u.maxActiveConfigs ?? 50}" />
            </div>
            <div class="inline-field">
              <label>Chat ID TG</label>
              <input class="inline-text-input" type="text" data-adj-tg="${u.id}" value="${escapeHtml(u.telegramChatId || '')}" placeholder="Optionnel" />
            </div>
          </div>
          <div class="btn-group">
            <button class="btn btn-secondary btn-sm" type="button" data-adj-save="${u.id}">Sauver quotas/TG</button>
            <button class="btn-ghost" type="button" data-yb-toggle="${u.id}" data-yb-next="${u.active ? '0' : '1'}">${u.active ? 'Suspendre' : 'Réactiver'}</button>
            <button class="btn-ghost" type="button" data-yb-del-user="${u.id}">Supprimer</button>
          </div>
        </div>`
      )
      .join('');

    el.ybUsersList.querySelectorAll('[data-adj-save]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-adj-save');
        const dailyEl = el.ybUsersList.querySelector(`[data-adj-daily="${id}"]`);
        const maxEl = el.ybUsersList.querySelector(`[data-adj-max="${id}"]`);
        const tgEl = el.ybUsersList.querySelector(`[data-adj-tg="${id}"]`);
        try {
          await ybApi(`/users/${id}`, 'PATCH', {
            maxDailyCreations: Number(dailyEl?.value ?? 20),
            maxActiveConfigs: Number(maxEl?.value ?? 50),
            telegramChatId: tgEl ? tgEl.value.trim() : '',
          });
          showToast('Quotas et Chat ID enregistrés');
          await loadYbUsers();
          await loadYbAuditLogs().catch(() => {});
        } catch (err) {
          showAlert('Modification adjoint', err.message, true);
        }
      });
    });

    el.ybUsersList.querySelectorAll('[data-yb-toggle]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-yb-toggle');
        const active = btn.getAttribute('data-yb-next') === '1';
        try {
          await ybApi(`/users/${id}`, 'PATCH', { active });
          showToast(active ? 'Adjoint réactivé' : 'Adjoint suspendu');
          await loadYbUsers();
          await loadYbAuditLogs().catch(() => {});
        } catch (err) {
          showAlert('Statut adjoint', err.message, true);
        }
      });
    });

    el.ybUsersList.querySelectorAll('[data-yb-del-user]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (btn.getAttribute('data-confirm') !== '1') {
          btn.setAttribute('data-confirm', '1');
          btn.textContent = 'Confirmer ?';
          setTimeout(() => {
            if (btn.isConnected) {
              btn.setAttribute('data-confirm', '0');
              btn.textContent = 'Supprimer';
            }
          }, 3000);
          return;
        }
        try {
          await ybApi(`/users/${btn.getAttribute('data-yb-del-user')}`, 'DELETE');
          showToast('Adjoint supprimé');
          await loadYbUsers();
          await loadYbProfiles();
          await loadYbAuditLogs().catch(() => {});
        } catch (err) {
          showAlert('Suppression adjoint', err.message, true);
        }
      });
    });
  }

  async function loadYbPublicUsers() {
    if (currentUser?.role !== 'admin') return;
    ybPublicUsersCache = await ybApi('/public-users');
    renderDashboardMetrics();
    if (!el.ybPublicUsersTbody) return;
    if (!ybPublicUsersCache.length) {
      el.ybPublicUsersTbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">Aucun utilisateur public enregistré pour le moment.</td></tr>';
      return;
    }
    el.ybPublicUsersTbody.innerHTML = ybPublicUsersCache
      .map((p) => {
        const tgName = [p.firstName, p.username ? `@${p.username}` : ''].filter(Boolean).join(' · ') || 'Utilisateur Telegram';
        const webNote = p.webUsername ? `<div class="muted-meta">Web : ${escapeHtml(p.webUsername)}</div>` : '';
        return `
          <tr>
            <td class="tabular-nums">${escapeHtml(p.chatId)}</td>
            <td><strong>${escapeHtml(tgName)}</strong>${webNote}</td>
            <td class="tabular-nums">${p.creationsToday ?? 0} / ${p.effectiveDailyQuota ?? '—'} (tot. ${p.totalCreations ?? 0})</td>
            <td><input class="inline-num-input compact-w" type="number" min="0" max="5000" placeholder="Défaut" data-pub-daily="${escapeHtml(p.chatId)}" value="${p.customDailyQuota ?? ''}" /></td>
            <td><input class="inline-num-input compact-w" type="number" min="0" max="5000" placeholder="Défaut" data-pub-max="${escapeHtml(p.chatId)}" value="${p.customMaxAccounts ?? ''}" /></td>
            <td><span class="status-text ${p.suspended ? 'status-err' : 'status-ok'}">${p.suspended ? 'Suspendu' : 'Actif'}</span></td>
            <td>
              <div class="btn-group">
                <button class="btn-ghost" type="button" data-pub-save="${escapeHtml(p.chatId)}">Sauver</button>
                <button class="btn-ghost" type="button" data-pub-suspend="${escapeHtml(p.chatId)}" data-next-susp="${p.suspended ? '0' : '1'}">${p.suspended ? 'Réactiver' : 'Suspendre'}</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    el.ybPublicUsersTbody.querySelectorAll('[data-pub-save]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const chatId = btn.getAttribute('data-pub-save');
        const dailyInput = el.ybPublicUsersTbody.querySelector(`[data-pub-daily="${chatId}"]`);
        const maxInput = el.ybPublicUsersTbody.querySelector(`[data-pub-max="${chatId}"]`);
        try {
          await ybApi(`/public-users/${encodeURIComponent(chatId)}`, 'PATCH', {
            customDailyQuota: dailyInput && dailyInput.value.trim() !== '' ? Number(dailyInput.value) : null,
            customMaxAccounts: maxInput && maxInput.value.trim() !== '' ? Number(maxInput.value) : null,
          });
          showToast('Quotas utilisateur mis à jour');
          await loadYbPublicUsers();
          await loadYbAuditLogs().catch(() => {});
        } catch (err) {
          showAlert('Modification quota', err.message, true);
        }
      });
    });

    el.ybPublicUsersTbody.querySelectorAll('[data-pub-suspend]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const chatId = btn.getAttribute('data-pub-suspend');
        const suspended = btn.getAttribute('data-next-susp') === '1';
        try {
          await ybApi(`/public-users/${encodeURIComponent(chatId)}`, 'PATCH', { suspended });
          showToast(suspended ? 'Utilisateur suspendu' : 'Utilisateur réactivé');
          await loadYbPublicUsers();
          await loadYbAuditLogs().catch(() => {});
        } catch (err) {
          showAlert('Suspension', err.message, true);
        }
      });
    });
  }

  async function loadYbAuditLogs() {
    if (currentUser?.role !== 'admin' || !el.ybAuditTbody) return;
    ybAuditLogsCache = await ybApi('/audit-logs?limit=80');
    if (!ybAuditLogsCache.length) {
      el.ybAuditTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">Aucune action enregistrée.</td></tr>';
      return;
    }
    el.ybAuditTbody.innerHTML = ybAuditLogsCache
      .map(
        (a) => `
        <tr>
          <td class="tabular-nums">${escapeHtml(new Date(a.ts).toLocaleString('fr-FR'))}</td>
          <td>${escapeHtml(a.actorName || 'admin')}</td>
          <td><span class="badge-role">${escapeHtml(a.action)}</span></td>
          <td class="tabular-nums">${escapeHtml(a.target || '—')}</td>
          <td>${escapeHtml(a.detail || '—')}</td>
        </tr>`
      )
      .join('');
  }

  async function loadYbProfiles() {
    ybProfilesCache = await ybApi('/profiles');
    renderDashboardMetrics();
    if (!el.ybProfilesTbody) return;
    if (!ybProfilesCache.length) {
      el.ybProfilesTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Aucune configuration enregistrée.</td></tr>';
      return;
    }
    el.ybProfilesTbody.innerHTML = ybProfilesCache
      .map(
        (p) => `
        <tr>
          <td><strong>${escapeHtml(p.label)}</strong></td>
          <td class="tabular-nums">.${escapeHtml(p.app)}</td>
          <td class="tabular-nums">${escapeHtml(p.sshuser)}@${escapeHtml(p.sshhost)}:${p.port}</td>
          <td>${escapeHtml(p.owner || 'moi')}</td>
          <td class="tabular-nums">${escapeHtml(new Date(p.expiresISO).toLocaleString('fr-FR'))}</td>
          <td>
            <div class="btn-group">
              <button class="btn-ghost" type="button" data-yb-export="${p.id}" data-yb-name="${escapeHtml(p.label)}.${escapeHtml(p.app)}">Exporter</button>
              <button class="btn-ghost" type="button" data-yb-del-prof="${p.id}">Supprimer</button>
            </div>
          </td>
        </tr>`
      )
      .join('');

    el.ybProfilesTbody.querySelectorAll('[data-yb-export]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-yb-export');
        const fname = btn.getAttribute('data-yb-name') || 'configuration.npvs';
        await downloadAuthenticated(`/api/yb/profiles/${id}/export`, fname);
        await loadYbHistory().catch(() => {});
      });
    });

    el.ybProfilesTbody.querySelectorAll('[data-yb-del-prof]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await ybApi(`/profiles/${btn.getAttribute('data-yb-del-prof')}`, 'DELETE');
        showToast('Configuration supprimée');
        await loadYbProfiles();
        await loadYbHistory();
      });
    });

    if (window.DanaelFirebase?.getStatus().signedIn) {
      window.DanaelFirebase.syncYoungBoyProfilesToFirestore(ybProfilesCache).catch(() => {});
    }
  }

  async function loadYbHistory() {
    ybHistoryCache = await ybApi('/history').catch(() => []);
    renderDashboardMetrics();
    if (!el.ybHistoryTbody) return;
    if (!ybHistoryCache || !ybHistoryCache.length) {
      el.ybHistoryTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">Aucun événement enregistré.</td></tr>';
      return;
    }
    const actionLabels = {
      created: 'Création',
      exported: 'Export',
      expired: 'Expiration 4j',
      deleted: 'Suppression',
      adjoint_created: 'Nouvel adjoint',
    };
    el.ybHistoryTbody.innerHTML = ybHistoryCache
      .map((h) => {
        const cls =
          h.action === 'created' || h.action === 'exported'
            ? 'status-ok'
            : h.action === 'expired'
              ? 'status-warn'
              : h.action === 'deleted'
                ? 'status-err'
                : 'status-muted';
        return `
          <tr>
            <td class="tabular-nums">${escapeHtml(new Date(h.ts).toLocaleString('fr-FR'))}</td>
            <td><span class="status-text ${cls}">${escapeHtml(actionLabels[h.action] || h.action)}</span></td>
            <td>${escapeHtml(h.ownerName || '—')}</td>
            <td><strong>${escapeHtml(h.label || '—')}</strong>${h.app ? ` (.${escapeHtml(h.app)})` : ''}</td>
            <td class="tabular-nums">${escapeHtml(h.detail || '—')}</td>
          </tr>
        `;
      })
      .join('');
  }

  el.ybSshSource?.addEventListener('change', () => {
    const id = Number(el.ybSshSource.value);
    if (!id) {
      if (el.ybSourceId) el.ybSourceId.value = '';
      return;
    }
    const acc = (stateCache.accounts || []).find((a) => Number(a.id) === id);
    if (acc) applySshAccountToGenerator(acc);
  });

  el.btnYbAutofillSsh?.addEventListener('click', () => {
    const accounts = stateCache.accounts || [];
    if (!accounts.length) {
      showAlert('Aucun compte SSH disponible', 'Créez d’abord un compte SSH depuis « Créer un Compte ».', true);
      return;
    }
    const latest = accounts[0];
    if (el.ybSshSource) el.ybSshSource.value = String(latest.id);
    applySshAccountToGenerator(latest);
  });

  el.ybSetupForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(ev.target));
      const res = await ybApi('/setup', 'POST', payload);
      ybToken = res.token;
      ev.target.reset();
      showToast('Compte Administrateur activé');
      await refreshYoungBoy();
    } catch (err) {
      showAlert('Initialisation', err.message, true);
    }
  });

  el.ybLoginForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(ev.target));
      const res = await ybApi('/login', 'POST', payload);
      ybToken = res.token;
      ev.target.reset();
      showToast(`Connecté (${res.user.username})`);
      await refreshYoungBoy();
    } catch (err) {
      showAlert('Connexion refusée', err.message, true);
    }
  });

  async function doLogout() {
    await ybApi('/logout', 'POST').catch(() => {});
    ybToken = '';
    activeView = 'dashboard';
    showToast('Déconnecté');
    await refreshYoungBoy();
  }

  el.btnYbLogout?.addEventListener('click', doLogout);
  el.btnYbLogoutSide?.addEventListener('click', doLogout);

  el.publicSettingsForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const payload = {
        publicBotEnabled: el.pubBotEnabled?.value === 'true',
        publicWebEnabled: el.pubWebEnabled?.value === 'true',
        dailyLimit: Number(el.pubDailyLimit?.value ?? 2),
        maxActiveAccounts: Number(el.pubMaxActive?.value ?? 3),
        cooldownSeconds: Number(el.pubCooldown?.value ?? 45),
        spamMaxMsgsPer15s: Number(el.pubSpamLimit?.value ?? 8),
      };
      await ybApi('/public-settings', 'PUT', payload);
      showToast('Limites semi-publiques enregistrées');
      await Promise.all([
        loadPublicSettings(),
        loadYbPublicUsers().catch(() => {}),
        loadYbAuditLogs().catch(() => {}),
      ]);
    } catch (err) {
      showAlert('Paramètres publics', err.message, true);
    }
  });

  el.ybUserForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const fd = Object.fromEntries(new FormData(ev.target));
      const payload = {
        username: String(fd.username || '').trim(),
        password: String(fd.password || ''),
        telegramChatId: String(fd.telegramChatId || '').trim(),
        maxDailyCreations: Number(fd.maxDailyCreations || 20),
        maxActiveConfigs: Number(fd.maxActiveConfigs || 50),
      };
      await ybApi('/users', 'POST', payload);
      ev.target.reset();
      const dailyDef = el.ybUserForm.querySelector('[name="maxDailyCreations"]');
      const maxDef = el.ybUserForm.querySelector('[name="maxActiveConfigs"]');
      if (dailyDef) dailyDef.value = '20';
      if (maxDef) maxDef.value = '50';
      showToast('Adjoint créé');
      await loadYbUsers();
      await loadYbHistory();
      await loadYbAuditLogs().catch(() => {});
    } catch (err) {
      showAlert('Création adjoint', err.message, true);
    }
  });

  el.ybProfileForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(ev.target));
      const created = await ybApi('/profiles', 'POST', payload);
      const chosenHost = el.ybHostInput?.value.trim() || 'm.batch.com';
      const safeLabel = String(payload.label || 'configuration').replace(/[^\w-]/g, '_') || 'configuration';
      const appType = payload.app === 'dark' ? 'dark' : 'npvs';
      ev.target.reset();
      if (el.ybSshHostPreset) {
        el.ybSshHostPreset.value = SSH_HOST_PRESETS.includes(chosenHost) ? chosenHost : '__custom__';
      }
      el.ybProfileForm.querySelector('[name="sshhost"]').value = chosenHost;
      el.ybProfileForm.querySelector('[name="front"]').value = chosenHost;
      el.ybProfileForm.querySelector('[name="backend"]').value = 'crashlyticsreports-pa.googleapis.com';
      el.ybProfileForm.querySelector('[name="port"]').value = '80';
      if (el.ybSourceId) el.ybSourceId.value = '';
      if (el.ybPayloadInput) el.ybPayloadInput.value = DEFAULT_YB_PAYLOAD;
      showToast('Configuration générée et téléchargée (expire après 4 jours)');
      await loadYbProfiles();
      await loadYbHistory();
      if (created?.id) {
        await downloadAuthenticated(`/api/yb/profiles/${created.id}/export`, `${safeLabel}.${appType}`);
      }
    } catch (err) {
      showAlert('Création config', err.message, true);
    }
  });

  function connectLogsWebSocket() {
    if (!currentUser && !ybToken) return;
    if (logsWs && (logsWs.readyState === WebSocket.OPEN || logsWs.readyState === WebSocket.CONNECTING)) {
      return;
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/logs`);
    logsWs = ws;
    ws.onopen = () => {
      if (ybToken) {
        try {
          ws.send(JSON.stringify({ type: 'auth', token: ybToken }));
        } catch {
          // ignore
        }
      }
    };
    ws.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.type === 'log') {
          appendLogLine(payload);
          if (payload.runner) {
            stateCache.runner = payload.runner;
            renderRunner();
          }
          if (!payload.runner?.running) {
            refreshState().catch(() => {});
          }
        }
      } catch {
        // Ignore
      }
    };
    ws.onclose = () => {
      if (logsWs === ws) logsWs = null;
      if (currentUser || ybToken) {
        if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
        wsReconnectTimer = setTimeout(connectLogsWebSocket, 3000);
      }
    };
  }

  refreshYoungBoy().catch(() => {});
  setInterval(() => {
    if ((currentUser || ybToken) && (stateCache.runner?.running || stateCache.proxy_discovery?.discovering)) {
      refreshState().catch(() => {});
    }
  }, 900);
})();
