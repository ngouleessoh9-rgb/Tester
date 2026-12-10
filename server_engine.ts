import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import express, { type Request, type Response } from 'express';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { WebSocketServer, type WebSocket } from 'ws';
import {
  DEFAULT_BACKEND_HOST,
  DEFAULT_DISTRIBUTION_HOST,
  DEFAULT_FRONT_HOST,
  DEFAULT_PAYLOAD_TEMPLATE,
  DEFAULT_SSH_HOST,
  RETENTION_DAYS,
  SSH_HOST_PRESETS,
  YoungBoyManager,
  type UserRole,
  type YbUser,
  buildDarkConfig,
  buildDarkFromDanaelAccount,
  buildNpvsConfig,
  buildNpvsFromDanaelAccount,
  buildTunnelPayload,
  isValidHostname,
  normalizeSshHost,
} from './youngboy_module.js';
import { TelegramBotBridge, type CreationOwnerContext } from './telegram_bot.js';
import { buildProjectZip } from './project_zip.js';
import type { PostgresPersistence } from './postgres_store.js';

const TARGET_URL = 'https://danael.fun';
const TARGET_CREATE_URL = 'https://danael.fun/create/cloudfront/?lang=en';
const DANAEL_MBPS_URL = 'https://danael.fun/create/cloudfront/mbps.php';
const PROXYSCRAPE_V4_URL =
  'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json&timeout=5000';

const PUBLIC_PROXY_SOURCES = [
  { name: 'monosans-socks5', protocol: 'socks5', url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt' },
  { name: 'monosans-http', protocol: 'http', url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt' },
  { name: 'vakhov-socks5', protocol: 'socks5', url: 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt' },
  { name: 'vakhov-https', protocol: 'http', url: 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt' },
  { name: 'proxifly-http', protocol: 'http', url: 'https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt' },
  { name: 'proxifly-socks5', protocol: 'socks5', url: 'https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt' },
];

const USER_AGENTS = [
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
];

const PROVIDER_RESTRICTIONS = [
  "1 compte actif par IP sur une période de 4 jours (politique officielle danael.fun).",
  "Quota hebdomadaire par serveur (ex: 1 200 comptes/semaine/serveur).",
  "Le nom d'utilisateur doit contenir entre 3 et 12 caractères alphanumériques.",
  "Le mot de passe doit contenir au moins 5 caractères.",
  "danael.fun résout en IPv4 uniquement (aucun enregistrement DNS AAAA IPv6).",
  "Aucun contournement des limites de création ni des vérifications anti-abus.",
];

interface AnyObj {
  [key: string]: any;
}

const KNOWN_SERVERS: AnyObj[] = [
  { key: 'usa', name: 'USA', city: 'Miami', domain: 'd76eob7wpy03j.cloudfront.net', port: 443 },
  { key: 'uk', name: 'United Kingdom', city: 'London', domain: 'd37bawnvqx75hf.cloudfront.net', port: 443 },
  { key: 'mexico', name: 'Mexico', city: 'Monterrey', domain: 'd1n25gxhpkdmmt.cloudfront.net', port: 443 },
];

function nowSec(): number {
  return Date.now() / 1000;
}

function htmlUnescape(str: string): string {
  return (str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#x27;/gi, "'")
    .replace(/&nbsp;/g, ' ');
}

function stripTags(rawHtml: string): string {
  let text = (rawHtml || '').replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  text = text.replace(/<br\s*\/?>/gi, '\n');
  text = text.replace(/<\/(p|div|li|tr|h\d|section|article)>/gi, '\n');
  text = text.replace(/<[^>]+>/g, ' ');
  text = htmlUnescape(text);
  return text
    .split(/\r?\n/)
    .map((l) => l.replace(/\s+/g, ' ').trim())
    .filter(Boolean)
    .join('\n');
}

function normalizeProxyUrl(raw: string): string {
  const val = (raw || '').trim();
  if (!val) return '';
  return val.includes('://') ? val : `http://${val}`;
}

function normalizeProxyEntry(raw: any): AnyObj | null {
  let url = '';
  let label = '';
  if (typeof raw === 'string') {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return null;
    if (line.includes('://')) {
      url = line;
    } else {
      const parts = line.split(':');
      if (parts.length === 2 && /^\d+$/.test(parts[1])) {
        url = `http://${parts[0]}:${parts[1]}`;
      } else if (parts.length === 4 && /^\d+$/.test(parts[1])) {
        url = `http://${parts[2]}:${parts[3]}@${parts[0]}:${parts[1]}`;
      } else {
        url = `http://${line}`;
      }
    }
  } else if (raw && typeof raw === 'object') {
    label = String(raw.label || raw.name || '').trim();
    if (raw.url) {
      url = normalizeProxyUrl(String(raw.url));
    } else if ((raw.ip || raw.host) && raw.port) {
      const proto = String(raw.protocol || raw.type || 'http').trim().toLowerCase();
      const host = String(raw.ip || raw.host).trim();
      const port = String(raw.port).trim();
      const user = String(raw.username || raw.user || '').trim();
      const pwd = String(raw.password || raw.pass || '').trim();
      const auth = user && pwd ? `${user}:${pwd}@` : '';
      url = `${proto}://${auth}${host}:${port}`;
    }
  }
  if (!url) return null;
  try {
    const parsed = new URL(url);
    const host = parsed.hostname;
    if (!host) return null;
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    if (!['http', 'https', 'socks5', 'socks5h', 'socks4'].includes(scheme)) return null;
    const port = Number(parsed.port) || (scheme === 'https' ? 443 : scheme.startsWith('socks') ? 1080 : 80);
    return { url, label: label || `${host}:${port}`, protocol: scheme, host, port };
  } catch {
    return null;
  }
}

function parseProxiesInput(rawText: string): AnyObj[] {
  const txt = (rawText || '').trim();
  if (!txt) return [];
  const out: AnyObj[] = [];
  if (txt.startsWith('[') || txt.startsWith('{')) {
    try {
      const loaded = JSON.parse(txt);
      const items = Array.isArray(loaded) ? loaded : loaded.proxies || [loaded];
      for (const item of items) {
        const norm = normalizeProxyEntry(item);
        if (norm) out.push(norm);
      }
      return out;
    } catch {
      // Fallback to line parsing
    }
  }
  for (const line of txt.split(/\r?\n/)) {
    for (const chunk of line.split(',')) {
      const norm = normalizeProxyEntry(chunk);
      if (norm) out.push(norm);
    }
  }
  return out;
}

function buildAgent(proxyUrl?: string, localAddress?: string): http.Agent | undefined {
  const norm = normalizeProxyUrl(proxyUrl || '');
  if (norm) {
    if (norm.startsWith('socks')) {
      return new SocksProxyAgent(norm);
    }
    return new HttpsProxyAgent(norm);
  }
  if (localAddress && localAddress.trim()) {
    return new https.Agent({ localAddress: localAddress.trim() } as any);
  }
  return undefined;
}

interface HttpResult {
  status: number;
  url: string;
  headers: http.IncomingHttpHeaders;
  cookies: string[];
  text: string;
}

function httpRequest(
  targetUrl: string,
  opts: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    proxyUrl?: string;
    localAddress?: string;
    cookieHeader?: string;
    timeoutMs?: number; // 0 or undefined = no read timeout limiter
    connectTimeoutMs?: number;
    maxRedirects?: number;
  } = {}
): Promise<HttpResult> {
  const maxRedirects = opts.maxRedirects ?? 5;

  const exec = (curUrl: string, redirectsLeft: number, cookieJar: string[]): Promise<HttpResult> =>
    new Promise((resolve, reject) => {
      let parsed: URL;
      try {
        parsed = new URL(curUrl);
      } catch (err) {
        reject(err);
        return;
      }

      const isHttps = parsed.protocol === 'https:';
      const mod = isHttps ? https : http;
      const agent = buildAgent(opts.proxyUrl, opts.localAddress);
      const headers: Record<string, string> = {
        'User-Agent': USER_AGENTS[0],
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9,fr;q=0.8',
        ...(opts.headers || {}),
      };
      if (cookieJar.length) {
        headers.Cookie = cookieJar.join('; ');
      }
      if (opts.body !== undefined) {
        headers['Content-Length'] = String(Buffer.byteLength(opts.body));
      }

      const req = mod.request(
        {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port || (isHttps ? 443 : 80),
          path: parsed.pathname + parsed.search,
          method: opts.method || 'GET',
          headers,
          agent,
        },
        (res) => {
          const setCookies = res.headers['set-cookie'] || [];
          const nextJar = [...cookieJar];
          for (const sc of setCookies) {
            const kv = sc.split(';')[0].trim();
            if (kv && !nextJar.includes(kv)) nextJar.push(kv);
          }

          const loc = res.headers.location;
          if (loc && [301, 302, 303, 307, 308].includes(res.statusCode || 0) && redirectsLeft > 0) {
            res.resume();
            const nextUrl = new URL(loc, curUrl).toString();
            exec(nextUrl, redirectsLeft - 1, nextJar).then(resolve, reject);
            return;
          }

          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            resolve({
              status: res.statusCode || 0,
              url: curUrl,
              headers: res.headers,
              cookies: nextJar,
              text: Buffer.concat(chunks).toString('utf8'),
            });
          });
          res.on('error', reject);
        }
      );

      if (opts.connectTimeoutMs && opts.connectTimeoutMs > 0) {
        const ct = setTimeout(() => {
          req.destroy(new Error('ConnectTimeout'));
        }, opts.connectTimeoutMs);
        req.on('socket', (socket) => {
          if (socket.connecting) {
            socket.once('connect', () => clearTimeout(ct));
            socket.once('error', () => clearTimeout(ct));
          } else {
            clearTimeout(ct);
          }
        });
        req.on('close', () => clearTimeout(ct));
      }

      if (opts.timeoutMs && opts.timeoutMs > 0) {
        req.setTimeout(opts.timeoutMs, () => {
          req.destroy(new Error('ReadTimeout'));
        });
      }

      req.on('error', reject);
      if (opts.body !== undefined) req.write(opts.body);
      req.end();
    });

  const initialJar = (opts.cookieHeader || '')
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
  return exec(targetUrl, maxRedirects, initialJar);
}

function detectEnvironment() {
  return {
    os: os.type(),
    release: os.release(),
    machine: os.arch(),
    python_version: `Node ${process.version.replace(/^v/, '')}`,
    is_termux: Boolean(process.env.TERMUX_VERSION || fs.existsSync('/data/data/com.termux/files/usr')),
    is_android: os.platform() === 'android' || Boolean(process.env.ANDROID_ROOT),
  };
}

function generateValidUsername(): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = 'usr';
  for (let i = 0; i < 7; i++) out += chars[crypto.randomInt(chars.length)];
  return out;
}

function generateStrongPassword(length = 12): string {
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const digits = '0123456789';
  const all = lower + upper + digits;
  const arr = [
    lower[crypto.randomInt(lower.length)],
    upper[crypto.randomInt(upper.length)],
    digits[crypto.randomInt(digits.length)],
  ];
  for (let i = 3; i < length; i++) arr.push(all[crypto.randomInt(all.length)]);
  for (let i = arr.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr.join('');
}

function parseDanaelFormHtml(htmlText: string, currentUrl: string) {
  const titleM = htmlText.match(/<title>(.*?)<\/title>/is);
  const title = titleM ? htmlUnescape(titleM[1]).trim() : '';
  const hasForm = /<form[^>]+id=["']account-form["']/i.test(htmlText);
  const hasCaptcha = /(cf-turnstile|g-recaptcha|h-captcha|recaptcha\/api\.js|challenges\.cloudflare\.com)/i.test(htmlText);

  let uiData: AnyObj = {};
  const uiM = htmlText.match(/<script[^>]+id=["']ui-data["'][^>]*>([\s\S]*?)<\/script>/i);
  if (uiM) {
    try {
      uiData = JSON.parse(uiM[1].trim());
    } catch {
      uiData = {};
    }
  }

  const knownMap = new Map(KNOWN_SERVERS.map((s) => [s.key, s]));
  const cards: AnyObj[] = [];
  const labelRe = /<label[^>]+class=["'][^"']*server-option[^"']*["'][^>]*>([\s\S]*?)<\/label>/gi;
  let m: RegExpExecArray | null;
  while ((m = labelRe.exec(htmlText)) !== null) {
    const block = m[1];
    const valM = block.match(/name=["']server_choice["'][^>]*value=["']([^"']+)["']/i);
    if (!valM) continue;
    const key = valM[1].trim();
    const srvMeta = (uiData.servers && uiData.servers[key]) || {};
    const fallback = knownMap.get(key) || ({} as AnyObj);
    const countM = block.match(/(\d+)\s*\/\s*(\d+)/);
    cards.push({
      key,
      name: srvMeta.name || fallback.name || key,
      city: srvMeta.state || fallback.city || '',
      domain: srvMeta.domain || fallback.domain || '',
      port: 443,
      weekly_used: countM ? Number(countM[1]) : null,
      weekly_limit: countM ? Number(countM[2]) : null,
    });
  }

  return {
    servers: cards.length ? cards : KNOWN_SERVERS.map((s) => ({ ...s })),
    meta: { url: currentUrl, title, hasForm, hasCaptcha },
  };
}

function parseCreatedCredentials(
  bodyText: string,
  htmlText: string,
  submittedUsername: string,
  submittedPassword: string,
  server: AnyObj
) {
  const combined = htmlUnescape(`${bodyText}\n${htmlText}`);
  const vmessMatches = Array.from(new Set(combined.match(/vmess:\/\/[A-Za-z0-9+/=_-]+/g) || []));
  const vlessMatches = Array.from(new Set(combined.match(/vless:\/\/[^\s"'<>]+/g) || []));

  const vmessWsUri = vmessMatches[0] || '';
  const vmessWssUri = vmessMatches[1] || vmessWsUri;
  const vlessWsUri = vlessMatches[0] || '';
  const vlessWssUri = vlessMatches[1] || vlessWsUri;
  const vmessUri = vmessWssUri || vmessWsUri;
  const vlessUri = vlessWssUri || vlessWsUri;

  const userM = bodyText.match(/Username:\s*(danaelssh-[A-Za-z0-9_-]+)/) || bodyText.match(/(danaelssh-[A-Za-z0-9_-]+)/);
  const fullUsername = userM ? userM[1] : `danaelssh-${submittedUsername}`;

  const passM = bodyText.match(/(?:Password|Contraseña|Senha|Mot de passe)\s*:\s*([A-Za-z0-9!@#$%^&*_+\-=]{4,64})/i);
  const password = passM ? passM[1] : submittedPassword;

  const uuidM = bodyText.match(
    /(?:UUID(?:\s*·\s*V2RAY)?)\s*:?\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/i
  );
  const uuidVal = uuidM ? uuidM[1] : '';

  const expM = bodyText.match(
    /(?:Expira|Expir\w*|Vencimiento|Valid\w*)\s*:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}(?:[ T][0-9]{2}:[0-9]{2})?|[0-9]{2}\/[0-9]{2}\/[0-9]{4}|\d+\s*(?:days|días|jours))/i
  );
  const expiresAt = expM ? expM[1] : '4 days';

  const hostM = bodyText.match(/Host:\s*([a-z0-9]+\.cloudfront\.net)/i) || bodyText.match(/([a-z0-9]+\.cloudfront\.net)/i);
  const host = hostM ? hostM[1] : server.domain || '';

  const portM = bodyText.match(/(?:Ports|Port|Puerto)\s*:?\s*([0-9]+(?:\s*\([^)]+\))?\s*\/\s*[0-9]+|[0-9]+)/i);
  let port = '80 / 443';
  if (portM) {
    const nums = portM[1].match(/\d+/g);
    if (nums && nums.length) port = nums.join(' / ');
  }

  const sshM = bodyText.match(/Payload:\s*(GET\s+\/\S*\s+HTTP\/1\.1\[crlf\][^\n]+)/i);
  let sshPayload = sshM ? sshM[1].trim() : '';
  sshPayload = sshPayload.replace(/\s*Copy configuration\s*$/i, '').trim();

  const protocols: string[] = [];
  if (bodyText.toLowerCase().includes('ssh') || sshPayload) protocols.push('SSH WebSocket');
  if (vmessUri) protocols.push('VMESS');
  if (vlessUri) protocols.push('VLESS');
  const protocol = protocols.length ? protocols.join(' / ') : 'SSH WebSocket / VMESS / VLESS';

  const hasResultSection =
    /(account created|your account is ready|cuenta creada|conta criada|your credentials)/i.test(bodyText) &&
    Boolean(vmessUri || vlessUri || userM);

  return {
    username: submittedUsername,
    full_username: fullUsername,
    password,
    uuid: uuidVal,
    server_address: host,
    port,
    protocol,
    expires_at: expiresAt,
    vmess_uri: vmessUri,
    vmess_ws_uri: vmessWsUri,
    vmess_wss_uri: vmessWssUri,
    vless_uri: vlessUri,
    vless_ws_uri: vlessWsUri,
    vless_wss_uri: vlessWssUri,
    ssh_payload: sshPayload,
    has_real_credentials: hasResultSection,
  };
}

function detectProviderRestriction(bodyText: string, htmlText: string): string | null {
  const lower = bodyText.toLowerCase();
  const patterns: [RegExp, string][] = [
    [
      /already created an account|last 4 days from this ip|one active account per ip|only one account|una cuenta activa por ip|already have an active account|ya tienes una cuenta activa|limite.*ip|rate limit|too many requests|ya creaste/,
      'Restriction danael.fun : 1 seul compte actif autorisé par adresse IP tous les 4 jours (compte déjà créé depuis cette IP).',
    ],
    [/weekly limit|límite semanal|server full|servidor lleno|capacidad máxima/, 'Restriction danael.fun : quota hebdomadaire du serveur atteint.'],
    [/username already|usuario ya existe|already exists|ya está en uso/, "Nom d'utilisateur déjà existant sur ce serveur."],
    [/checking your browser|just a moment|cf-chl|attention required|verify you are human/, 'Vérification anti-bot / Cloudflare détectée. Arrêt sans contournement.'],
  ];
  for (const [pat, msg] of patterns) {
    if (pat.test(lower)) return msg;
  }
  const msgM = htmlText.match(/class=["'][^"']*(?:submit-message|alert|error|notice|status-message)[^"']*["'][^>]*>([\s\S]*?)<\//i);
  if (msgM) {
    const txt = stripTags(msgM[1]).trim();
    if (txt) return txt;
  }
  return null;
}

async function measureTlsLatency(domain: string, port = 443, samples = 2): Promise<{ reachable: boolean; avg_ms: number | null; min_ms: number | null; samples: number[]; error: string }> {
  const timings: number[] = [];
  let lastErr = '';
  for (let i = 0; i < samples; i++) {
    try {
      const ms = await new Promise<number>((resolve, reject) => {
        const t0 = performance.now();
        const sock = tls.connect({ host: domain, port, servername: domain }, () => {
          const dt = Math.round((performance.now() - t0) * 100) / 100;
          sock.destroy();
          resolve(dt);
        });
        sock.setTimeout(3000, () => {
          sock.destroy();
          reject(new Error('TLS timeout'));
        });
        sock.once('error', (err) => {
          sock.destroy();
          reject(err);
        });
      });
      timings.push(ms);
    } catch (err: any) {
      lastErr = err?.message || 'TLS error';
    }
  }
  if (!timings.length) return { reachable: false, avg_ms: null, min_ms: null, samples: [], error: lastErr || 'Unreachable' };
  const sum = timings.reduce((a, b) => a + b, 0);
  return {
    reachable: true,
    min_ms: Math.min(...timings),
    avg_ms: Math.round((sum / timings.length) * 100) / 100,
    samples: timings,
    error: '',
  };
}

async function fetchServerMbps(serverKey: string, proxyUrl = ''): Promise<number | null> {
  try {
    const res = await httpRequest(`${DANAEL_MBPS_URL}?server=${encodeURIComponent(serverKey)}`, {
      proxyUrl,
      timeoutMs: 3500,
      connectTimeoutMs: 2500,
    });
    if (res.status === 200) {
      const val = JSON.parse(res.text).mbps;
      if (val != null) return Math.round(Number(val) * 100) / 100;
    }
  } catch {
    // ignore
  }
  return null;
}

async function benchmarkServers(servers?: AnyObj[], proxyUrl = '', samples = 2, includeMbps = true): Promise<AnyObj[]> {
  const candidates: AnyObj[] = servers && servers.length ? servers : KNOWN_SERVERS.map((s) => ({ ...s }));
  const results: AnyObj[] = await Promise.all(
    candidates.map(async (srv) => {
      const [tlsRes, mbps] = await Promise.all([
        measureTlsLatency(srv.domain, Number(srv.port || 443), samples),
        includeMbps ? fetchServerMbps(srv.key, proxyUrl) : Promise.resolve(null),
      ]);
      const wu = srv.weekly_used;
      const wl = srv.weekly_limit;
      const quotaAvailable = wu == null || !wl ? true : wu < wl;
      const available = Boolean(tlsRes.reachable && quotaAvailable);
      const score = available && tlsRes.avg_ms != null ? Math.round((tlsRes.avg_ms + (mbps || 0) * 0.35) * 100) / 100 : null;
      return {
        ...srv,
        available,
        reachable: tlsRes.reachable,
        quota_available: quotaAvailable,
        latency_ms: tlsRes.avg_ms,
        min_latency_ms: tlsRes.min_ms,
        latency_samples: tlsRes.samples,
        mbps,
        score,
        recommended: false,
        error: tlsRes.error,
      };
    })
  );
  results.sort((a, b) => (a.available === b.available ? (a.score ?? 999999) - (b.score ?? 999999) : a.available ? -1 : 1));
  results.forEach((r, idx) => {
    r.recommended = idx === 0 && Boolean(r.available);
  });
  return results;
}

async function probeHttpEgress(proxyUrl = '', localAddress = '', samples = 1): Promise<AnyObj> {
  const ips: string[] = [];
  const latencies: number[] = [];
  const errors: string[] = [];
  let danaelReachable = false;
  let danaelStatus: number | null = null;

  for (let i = 0; i < samples; i++) {
    const t0 = performance.now();
    try {
      const res = await httpRequest('https://api.ipify.org?format=json', {
        proxyUrl,
        localAddress,
        timeoutMs: 6500,
        connectTimeoutMs: 3500,
      });
      const dt = Math.round((performance.now() - t0) * 100) / 100;
      if (res.status === 200) {
        const ip = String(JSON.parse(res.text).ip || '').trim();
        if (ip) {
          ips.push(ip);
          latencies.push(dt);
        }
      } else {
        errors.push(`ipify HTTP ${res.status}`);
      }
    } catch (err: any) {
      errors.push(err?.message || 'Error');
    }
  }

  try {
    const r = await httpRequest(TARGET_URL, { proxyUrl, localAddress, timeoutMs: 6500, connectTimeoutMs: 3500 });
    danaelStatus = r.status;
    danaelReachable = r.status < 400;
  } catch (err: any) {
    errors.push(`danael.fun: ${err?.message || err}`);
  }

  const avgMs = latencies.length ? Math.round((latencies.reduce((a, b) => a + b, 0) / latencies.length) * 100) / 100 : null;
  const minMs = latencies.length ? Math.min(...latencies) : null;
  const maxMs = latencies.length ? Math.max(...latencies) : null;
  return {
    ok: latencies.length > 0 && danaelReachable,
    ip: ips.length ? ips[ips.length - 1] : '',
    ips_observed: ips,
    latency_ms: avgMs,
    min_ms: minMs,
    max_ms: maxMs,
    jitter_ms: minMs != null && maxMs != null ? Math.round((maxMs - minMs) * 100) / 100 : null,
    stability_pct: samples > 0 ? Math.round((latencies.length / samples) * 1000) / 10 : 0,
    danael_reachable: danaelReachable,
    danael_status: danaelStatus,
    error: errors.length && !latencies.length ? errors[0] : !danaelReachable && errors.length ? errors[errors.length - 1] : '',
  };
}

class JsonStore {
  dataDir: string;
  storeFile: string;
  proxiesFile: string;
  sessionsDir: string;
  logsDir: string;
  data: AnyObj = {};
  private onSave?: (data: AnyObj) => void;

  constructor(appRoot: string, onSave?: (data: AnyObj) => void) {
    this.onSave = onSave;
    this.dataDir = process.env.DANAEL_DATA_DIR || path.join(appRoot, 'data');
    this.storeFile = path.join(this.dataDir, 'store.json');
    this.proxiesFile = path.join(this.dataDir, 'proxies.json');
    this.sessionsDir = path.join(this.dataDir, 'sessions');
    this.logsDir = path.join(appRoot, 'logs');
    fs.mkdirSync(this.dataDir, { recursive: true });
    fs.mkdirSync(this.sessionsDir, { recursive: true });
    fs.mkdirSync(this.logsDir, { recursive: true });
    this.loadOrInit();
  }

  private defaultStore(): AnyObj {
    return {
      schema_version: 2,
      migrations_applied: [],
      next_id: { session: 1, operation: 1, account: 1, log: 1, proxy: 1 },
      sessions: [],
      operations: [],
      accounts: [],
      logs: [],
      proxy_pool: [],
      proxy_cursor: 0,
      auto_pool: { enabled: false, interval_seconds: 300, target_alive: 5, max_candidates: 360, last_run_at: null, last_found_count: 0 },
      ip_study: { ran_at: null, recommended_method: null, results: [] },
      method_configs: {
        http_proxy: '',
        https_proxy: '',
        socks5_proxy: '',
        residential_proxy: '',
        mobile_4g_5g_proxy: '',
        rotation_proxy: '',
        rotation_trigger_url: '',
        extra_egress_proxies: [],
      },
      supabase: { url: '', key: '', enabled: false, last_sync_at: null, last_sync_status: 'Désactivé' },
    };
  }

  loadOrInit(): void {
    if (fs.existsSync(this.storeFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.storeFile, 'utf8'));
        if (parsed && typeof parsed === 'object') this.data = parsed;
      } catch {
        this.data = {};
      }
    }
    const def = this.defaultStore();
    for (const [k, v] of Object.entries(def)) {
      if (!(k in this.data)) this.data[k] = JSON.parse(JSON.stringify(v));
    }
    if (!this.data.next_id.proxy) this.data.next_id.proxy = (this.data.proxy_pool || []).length + 1;

    if (fs.existsSync(this.proxiesFile) && !(this.data.proxy_pool || []).length) {
      try {
        const arr = JSON.parse(fs.readFileSync(this.proxiesFile, 'utf8'));
        if (Array.isArray(arr)) {
          for (const item of arr) {
            const norm = normalizeProxyEntry(item);
            if (norm) this.addProxyInternal(norm);
          }
        }
      } catch {
        // ignore
      }
    }

    if (!this.data.sessions.length) {
      this.createSession({
        name: 'Session Principale (Direct)',
        method_type: 'direct_ipv4',
        notes: 'Session réseau directe isolée par défaut.',
      });
    } else {
      for (const s of this.data.sessions) this.ensureSessionFiles(s);
    }
    this.runMigrations();
    this.enrichAccountsAndProxies();
    this.purgeExpiredAccounts();
    this.save();
  }

  runMigrations(): void {
    const applied = new Set<string>(Array.isArray(this.data.migrations_applied) ? this.data.migrations_applied : []);
    if (!applied.has('v2_account_expiration_and_roles')) {
      for (const acc of this.data.accounts || []) {
        if (!acc.expires_at_ms) {
          const createdMs = Number(acc.created_at || 0) * 1000 || Date.now();
          acc.expires_at_ms = createdMs + RETENTION_DAYS * 86400_000;
        }
        if (!acc.owner_role) acc.owner_role = acc.owner_id ? 'adjoint' : 'admin';
        if (acc.telegram_chat_id === undefined) acc.telegram_chat_id = '';
        if (!acc.source) acc.source = 'web';
      }
      this.data.schema_version = 2;
      applied.add('v2_account_expiration_and_roles');
      this.data.migrations_applied = Array.from(applied);
    }
  }

  enrichAccountsAndProxies(): void {
    const usedIps = new Set<string>();
    for (const acc of this.data.accounts || []) {
      const raw = htmlUnescape(acc.raw_response || '');
      if (raw) {
        if (!acc.uuid) {
          const um = raw.match(/(?:UUID(?:\s*·\s*V2RAY)?)\s*:?\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/i);
          if (um) acc.uuid = um[1];
        }
        const vmesses = Array.from(new Set(raw.match(/vmess:\/\/[A-Za-z0-9+/=_-]+/g) || []));
        const vlesses = Array.from(new Set(raw.match(/vless:\/\/[^\s"'<>]+/g) || []));
        if (vmesses.length) {
          acc.vmess_ws_uri = vmesses[0];
          acc.vmess_wss_uri = vmesses[1] || vmesses[0];
          acc.vmess_uri = acc.vmess_wss_uri;
        }
        if (vlesses.length) {
          acc.vless_ws_uri = vlesses[0];
          acc.vless_wss_uri = vlesses[1] || vlesses[0];
          acc.vless_uri = acc.vless_wss_uri;
        }
        if (['80', '443', '80/443', '443, 80'].includes(acc.port)) acc.port = '80 / 443';
      }
      if (acc.vless_uri) acc.vless_uri = htmlUnescape(acc.vless_uri);
      if (acc.ssh_payload) acc.ssh_payload = acc.ssh_payload.replace(/\s*Copy configuration\s*$/i, '').trim();
      acc.uuid = acc.uuid || '';
      acc.vmess_ws_uri = acc.vmess_ws_uri || acc.vmess_uri || '';
      acc.vmess_wss_uri = acc.vmess_wss_uri || acc.vmess_uri || '';
      acc.vless_ws_uri = acc.vless_ws_uri || acc.vless_uri || '';
      acc.vless_wss_uri = acc.vless_wss_uri || acc.vless_uri || '';
      if (acc.public_ip_used) usedIps.add(acc.public_ip_used);
    }

    for (const p of this.data.proxy_pool || []) {
      if (Number(p.accounts_created || 0) >= 1 || usedIps.has(p.last_public_ip)) {
        p.restricted = true;
        if (p.status === 'Disponible') p.status = 'Utilisé (4j)';
      }
    }
  }

  save(): void {
    const proxiesPayload = (this.data.proxy_pool || []).map((p: AnyObj) => ({
      id: p.id,
      url: p.url,
      label: p.label,
      protocol: p.protocol,
      host: p.host,
      port: p.port,
      status: p.status || 'Non testé',
      last_public_ip: p.last_public_ip || '',
      latency_ms: p.latency_ms ?? null,
      danael_reachable: p.danael_reachable ?? null,
    }));
    fs.writeFileSync(this.proxiesFile, JSON.stringify(proxiesPayload, null, 2), 'utf8');
    this.data.method_configs.extra_egress_proxies = (this.data.proxy_pool || []).map((p: AnyObj) => p.url);
    const tmp = `${this.storeFile}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), 'utf8');
    fs.renameSync(tmp, this.storeFile);
    try {
      this.onSave?.(this.data);
    } catch {
      // ignore sync hook errors
    }
  }

  nextId(kind: string): number {
    const val = Number(this.data.next_id[kind] || 1);
    this.data.next_id[kind] = val + 1;
    return val;
  }

  ensureSessionFiles(session: AnyObj): void {
    const sdir = path.join(this.sessionsDir, `session_${session.id}`);
    session.storage_dir = sdir;
    session.cookies_file = path.join(sdir, 'cookies.json');
    session.history_file = path.join(sdir, 'history.json');
    fs.mkdirSync(sdir, { recursive: true });
    if (!fs.existsSync(session.cookies_file)) fs.writeFileSync(session.cookies_file, '[]', 'utf8');
    if (!fs.existsSync(session.history_file)) fs.writeFileSync(session.history_file, '[]', 'utf8');
    fs.writeFileSync(path.join(sdir, 'session.json'), JSON.stringify(session, null, 2), 'utf8');
  }

  createSession(opts: AnyObj): AnyObj {
    const sid = this.nextId('session');
    const sdir = path.join(this.sessionsDir, `session_${sid}`);
    const session: AnyObj = {
      id: sid,
      owner_id: opts.owner_id ?? null,
      owner_name: String(opts.owner_name || '').trim(),
      name: String(opts.name || `Session #${sid}`).trim(),
      method_type: String(opts.method_type || 'direct_ipv4').trim(),
      proxy_url: String(opts.proxy_url || '').trim(),
      local_address: String(opts.local_address || '').trim(),
      rotation_url: String(opts.rotation_url || '').trim(),
      user_agent: String(opts.user_agent || '').trim(),
      storage_dir: sdir,
      cookies_file: path.join(sdir, 'cookies.json'),
      history_file: path.join(sdir, 'history.json'),
      connection_state: 'Prêt',
      last_public_ip: '',
      last_latency_ms: null,
      ip_verified_at: null,
      notes: String(opts.notes || '').trim(),
      created_at: nowSec(),
    };
    this.ensureSessionFiles(session);
    this.data.sessions.push(session);
    this.save();
    return { ...session };
  }

  listSessions(): AnyObj[] {
    const accounts = this.data.accounts || [];
    return (this.data.sessions || []).map((s: AnyObj) => {
      let cookiesCount = 0;
      try {
        if (s.cookies_file && fs.existsSync(s.cookies_file)) {
          const parsed = JSON.parse(fs.readFileSync(s.cookies_file, 'utf8'));
          if (Array.isArray(parsed)) cookiesCount = parsed.length;
        }
      } catch {
        cookiesCount = 0;
      }
      return {
        ...s,
        accounts_count: accounts.filter((a: AnyObj) => a.session_id === s.id).length,
        cookies_count: cookiesCount,
      };
    });
  }

  getSession(sid: number): AnyObj | null {
    const s = (this.data.sessions || []).find((x: AnyObj) => x.id === sid);
    return s ? { ...s } : null;
  }

  updateSession(sid: number, fields: AnyObj): AnyObj | null {
    const allowed = new Set([
      'name', 'method_type', 'proxy_url', 'local_address', 'rotation_url',
      'connection_state', 'last_public_ip', 'last_latency_ms', 'ip_verified_at', 'notes',
    ]);
    for (const s of this.data.sessions || []) {
      if (s.id === sid) {
        for (const [k, v] of Object.entries(fields)) {
          if (allowed.has(k)) s[k] = v;
        }
        this.ensureSessionFiles(s);
        this.save();
        return { ...s };
      }
    }
    return null;
  }

  deleteSession(sid: number): boolean {
    if ((this.data.sessions || []).length <= 1) return false;
    const before = this.data.sessions.length;
    this.data.sessions = this.data.sessions.filter((s: AnyObj) => s.id !== sid);
    const changed = this.data.sessions.length < before;
    if (changed) this.save();
    return changed;
  }

  loadSessionCookies(sid: number): string {
    const s = this.getSession(sid);
    if (!s || !s.cookies_file || !fs.existsSync(s.cookies_file)) return '';
    try {
      const items = JSON.parse(fs.readFileSync(s.cookies_file, 'utf8'));
      if (Array.isArray(items)) {
        return items
          .map((c: any) => (typeof c === 'string' ? c : `${c.name}=${c.value}`))
          .filter(Boolean)
          .join('; ');
      }
    } catch {
      // ignore
    }
    return '';
  }

  saveSessionCookies(sid: number, cookies: string[]): void {
    const s = this.getSession(sid);
    if (!s || !s.cookies_file) return;
    const serialized = cookies.map((kv) => {
      const idx = kv.indexOf('=');
      return idx > 0
        ? { name: kv.slice(0, idx), value: kv.slice(idx + 1), domain: 'danael.fun', path: '/' }
        : { name: kv, value: '', domain: 'danael.fun', path: '/' };
    });
    fs.writeFileSync(s.cookies_file, JSON.stringify(serialized, null, 2), 'utf8');
  }

  appendSessionHistory(sid: number, entry: AnyObj): void {
    const s = this.getSession(sid);
    if (!s || !s.history_file) return;
    let arr: AnyObj[] = [];
    try {
      if (fs.existsSync(s.history_file)) arr = JSON.parse(fs.readFileSync(s.history_file, 'utf8'));
    } catch {
      arr = [];
    }
    arr.unshift({ ...entry, ts: nowSec() });
    fs.writeFileSync(s.history_file, JSON.stringify(arr.slice(0, 100), null, 2), 'utf8');
  }

  getSessionHistory(sid: number): AnyObj[] {
    const s = this.getSession(sid);
    if (!s || !s.history_file || !fs.existsSync(s.history_file)) return [];
    try {
      return JSON.parse(fs.readFileSync(s.history_file, 'utf8'));
    } catch {
      return [];
    }
  }

  createOperation(
    sessionId: number | null,
    sessionName: string,
    step = 'Initialisation',
    owner?: { id?: number | null; username?: string; role?: UserRole; telegramChatId?: string } | null
  ): number {
    const opId = this.nextId('operation');
    this.data.operations.unshift({
      id: opId,
      owner_id: owner?.id ?? null,
      owner_name: String(owner?.username || '').trim(),
      owner_role: owner?.role || 'admin',
      telegram_chat_id: String(owner?.telegramChatId || '').trim(),
      source: owner?.telegramChatId ? 'telegram' : 'web',
      session_id: sessionId,
      session_name: sessionName,
      status: 'running',
      step,
      method_type: '',
      server_selected: '',
      server_domain: '',
      latency_ms: null,
      mbps: null,
      username: '',
      public_ip: '',
      error_message: '',
      provider_notice: '',
      started_at: nowSec(),
      finished_at: null,
    });
    this.data.operations = this.data.operations.slice(0, 200);
    this.save();
    return opId;
  }

  updateOperation(opId: number, fields: AnyObj): void {
    const allowed = new Set([
      'session_id', 'session_name', 'status', 'step', 'method_type', 'server_selected',
      'server_domain', 'latency_ms', 'mbps', 'username', 'public_ip', 'error_message',
      'provider_notice', 'finished_at',
    ]);
    for (const op of this.data.operations || []) {
      if (op.id === opId) {
        for (const [k, v] of Object.entries(fields)) {
          if (allowed.has(k)) op[k] = v;
        }
        this.save();
        return;
      }
    }
  }

  listOperations(limit = 50): AnyObj[] {
    return (this.data.operations || []).slice(0, limit).map((o: AnyObj) => ({ ...o }));
  }

  saveAccount(data: AnyObj): AnyObj {
    const accId = this.nextId('account');
    const nowMs = Date.now();
    const expiresAtMs =
      data.expires_at_ms != null && Number.isFinite(Number(data.expires_at_ms))
        ? Number(data.expires_at_ms)
        : nowMs + RETENTION_DAYS * 86400_000;
    const acc: AnyObj = {
      id: accId,
      owner_id: data.owner_id ?? null,
      owner_name: String(data.owner_name || '').trim(),
      owner_role: data.owner_role || 'admin',
      telegram_chat_id: String(data.telegram_chat_id || '').trim(),
      source: data.source || (data.telegram_chat_id ? 'telegram' : 'web'),
      operation_id: data.operation_id ?? null,
      session_id: data.session_id ?? null,
      session_name: data.session_name || '',
      method_type: data.method_type || 'direct_ipv4',
      username: data.username,
      full_username: data.full_username,
      password: data.password,
      uuid: data.uuid || '',
      server_key: data.server_key,
      server_name: data.server_name,
      server_city: data.server_city || '',
      server_address: data.server_address,
      port: data.port || '80 / 443',
      protocol: data.protocol || 'SSH WebSocket / VMESS / VLESS',
      ssh_payload: data.ssh_payload || '',
      vmess_uri: data.vmess_uri || '',
      vmess_ws_uri: data.vmess_ws_uri || data.vmess_uri || '',
      vmess_wss_uri: data.vmess_wss_uri || data.vmess_uri || '',
      vless_uri: data.vless_uri || '',
      vless_ws_uri: data.vless_ws_uri || data.vless_uri || '',
      vless_wss_uri: data.vless_wss_uri || data.vless_uri || '',
      raw_response: data.raw_response || '',
      expires_at: data.expires_at || `${RETENTION_DAYS} days`,
      expires_at_ms: expiresAtMs,
      public_ip_used: data.public_ip_used || '',
      created_at: nowSec(),
    };
    this.data.accounts.unshift(acc);
    this.save();
    return { ...acc };
  }

  purgeExpiredAccounts(nowMs = Date.now()): AnyObj[] {
    const accounts = this.data.accounts || [];
    const expired = accounts.filter((a: AnyObj) => Number(a.expires_at_ms || 0) > 0 && Number(a.expires_at_ms) <= nowMs);
    if (!expired.length) return [];
    this.data.accounts = accounts.filter((a: AnyObj) => !(Number(a.expires_at_ms || 0) > 0 && Number(a.expires_at_ms) <= nowMs));
    for (const a of expired) {
      this.addLog(
        'INFO',
        `Expiration automatique (${RETENTION_DAYS}j) : compte SSH ${a.full_username} supprimé.`,
        a.operation_id ?? null,
        a.owner_id ?? null
      );
    }
    this.save();
    return expired;
  }

  countActiveAccountsForActor(actor: { userId?: number | null; chatId?: string; role: UserRole }): number {
    this.purgeExpiredAccounts();
    const list = this.data.accounts || [];
    if (actor.role === 'admin') return list.length;
    return list.filter((a: AnyObj) => {
      if (actor.userId != null && a.owner_id != null && Number(a.owner_id) === Number(actor.userId)) return true;
      if (actor.chatId && a.telegram_chat_id && String(a.telegram_chat_id) === String(actor.chatId)) return true;
      return false;
    }).length;
  }

  listAccounts(limit = 100): AnyObj[] {
    return (this.data.accounts || []).slice(0, limit).map((a: AnyObj) => ({ ...a }));
  }

  deleteAccount(accId: number): boolean {
    const before = this.data.accounts.length;
    this.data.accounts = this.data.accounts.filter((a: AnyObj) => a.id !== accId);
    const changed = this.data.accounts.length < before;
    if (changed) this.save();
    return changed;
  }

  addLog(level: string, message: string, operationId: number | null = null, ownerId: number | null = null): AnyObj {
    const entry = {
      id: this.nextId('log'),
      operation_id: operationId,
      owner_id: ownerId ?? null,
      level,
      message,
      created_at: nowSec(),
    };
    this.data.logs.push(entry);
    this.data.logs = this.data.logs.slice(-400);
    try {
      fs.appendFileSync(path.join(this.logsDir, 'automation.log'), `${new Date().toISOString()} [${level}] ${message}\n`, 'utf8');
    } catch {
      // ignore
    }
    this.save();
    return { ...entry };
  }

  listLogs(limit = 150): AnyObj[] {
    return (this.data.logs || []).slice(-limit);
  }

  addProxyInternal(norm: AnyObj): AnyObj {
    const existing = (this.data.proxy_pool || []).find((p: AnyObj) => p.url === norm.url);
    if (existing) return { ...existing };
    const pid = this.nextId('proxy');
    const entry: AnyObj = {
      id: pid,
      url: norm.url,
      label: norm.label,
      protocol: norm.protocol,
      host: norm.host,
      port: norm.port,
      status: 'Non testé',
      last_public_ip: '',
      latency_ms: null,
      danael_reachable: null,
      error: '',
      restricted: false,
      accounts_created: 0,
      last_tested_at: null,
      last_used_at: null,
      created_at: nowSec(),
    };
    this.data.proxy_pool.push(entry);
    return { ...entry };
  }

  listProxies(): AnyObj[] {
    return (this.data.proxy_pool || []).map((p: AnyObj) => ({ ...p }));
  }

  setProxies(entries: AnyObj[], replace = true): AnyObj[] {
    if (replace) {
      this.data.proxy_pool = [];
      this.data.proxy_cursor = 0;
    }
    for (const norm of entries) this.addProxyInternal(norm);
    this.save();
    return this.listProxies();
  }

  updateProxy(proxyId: number, fields: AnyObj): AnyObj | null {
    const allowed = new Set([
      'status', 'last_public_ip', 'latency_ms', 'danael_reachable',
      'error', 'restricted', 'accounts_created', 'last_tested_at', 'last_used_at',
    ]);
    for (const p of this.data.proxy_pool || []) {
      if (p.id === proxyId) {
        for (const [k, v] of Object.entries(fields)) {
          if (allowed.has(k)) p[k] = v;
        }
        this.save();
        return { ...p };
      }
    }
    return null;
  }

  markProxyResult(proxyUrl: string, opts: { publicIp?: string; success?: boolean; restricted?: boolean; error?: string }): void {
    if (!proxyUrl) return;
    for (const p of this.data.proxy_pool || []) {
      if (p.url === proxyUrl || (opts.publicIp && p.last_public_ip === opts.publicIp)) {
        p.last_used_at = nowSec();
        if (opts.publicIp) p.last_public_ip = opts.publicIp;
        if (opts.success) {
          p.accounts_created = Number(p.accounts_created || 0) + 1;
          p.restricted = true;
          p.status = 'Utilisé (4j)';
          p.error = '';
        } else if (opts.restricted) {
          p.restricted = true;
          p.status = 'Limite IP (4j)';
        } else if (opts.error) {
          p.status = 'Inaccessible';
          p.error = opts.error;
        }
        this.save();
        return;
      }
    }
  }

  deleteProxy(proxyId: number): boolean {
    const before = this.data.proxy_pool.length;
    this.data.proxy_pool = this.data.proxy_pool.filter((p: AnyObj) => p.id !== proxyId);
    const changed = this.data.proxy_pool.length < before;
    if (changed) this.save();
    return changed;
  }

  clearProxies(): void {
    this.data.proxy_pool = [];
    this.data.proxy_cursor = 0;
    this.save();
  }

  popNextProxy(onlyFresh = false): AnyObj | null {
    const pool = this.data.proxy_pool || [];
    if (!pool.length) return null;
    let candidates = pool
      .map((p: AnyObj, idx: number) => ({ idx, p }))
      .filter(({ p }: { p: AnyObj }) => !p.restricted && !['Inaccessible', 'Utilisé (4j)', 'Limite IP (4j)'].includes(p.status));
    if (!candidates.length) {
      if (onlyFresh) return null;
      candidates = pool.map((p: AnyObj, idx: number) => ({ idx, p })).filter(({ p }: { p: AnyObj }) => p.status !== 'Inaccessible');
    }
    if (!candidates.length) candidates = pool.map((p: AnyObj, idx: number) => ({ idx, p }));
    const cursor = Number(this.data.proxy_cursor || 0) % pool.length;
    let chosen = candidates[0];
    for (const c of candidates) {
      if (c.idx >= cursor) {
        chosen = c;
        break;
      }
    }
    this.data.proxy_cursor = (chosen.idx + 1) % pool.length;
    chosen.p.last_used_at = nowSec();
    this.save();
    return { ...chosen.p };
  }

  getUsedIpsRecent(days = 4): Set<string> {
    const cutoff = nowSec() - days * 86400;
    const used = new Set<string>();
    for (const acc of this.data.accounts || []) {
      const ip = String(acc.public_ip_used || '').trim();
      if (ip && Number(acc.created_at || 0) >= cutoff) used.add(ip);
    }
    for (const p of this.data.proxy_pool || []) {
      const ip = String(p.last_public_ip || '').trim();
      if (ip && (p.restricted || ['Utilisé (4j)', 'Limite IP (4j)'].includes(p.status))) used.add(ip);
    }
    return used;
  }

  isIpRecentlyUsed(ip: string, days = 4): boolean {
    const val = (ip || '').trim();
    return val ? this.getUsedIpsRecent(days).has(val) : false;
  }

  mergeDiscoveredProxies(discovered: AnyObj[], replaceDead = true): AnyObj[] {
    if (replaceDead) {
      this.data.proxy_pool = (this.data.proxy_pool || []).filter(
        (p: AnyObj) => !['Inaccessible', 'Partiel (danael.fun bloqué)'].includes(p.status)
      );
    }
    const byUrl = new Map<string, AnyObj>();
    for (const p of this.data.proxy_pool) byUrl.set(p.url, p);
    for (const item of discovered) {
      const existing = byUrl.get(item.url);
      if (existing) {
        existing.last_public_ip = item.last_public_ip || '';
        existing.latency_ms = item.latency_ms;
        existing.danael_reachable = true;
        if (!existing.restricted) existing.status = 'Disponible';
        existing.error = '';
        existing.last_tested_at = nowSec();
      } else {
        const added = this.addProxyInternal(item);
        const entry = this.data.proxy_pool.find((p: AnyObj) => p.id === added.id);
        if (entry) {
          entry.last_public_ip = item.last_public_ip || '';
          entry.latency_ms = item.latency_ms;
          entry.danael_reachable = true;
          entry.status = 'Disponible';
          entry.last_tested_at = nowSec();
        }
      }
    }
    this.save();
    return this.listProxies();
  }

  async syncAccountToSupabase(account: AnyObj): Promise<boolean> {
    const cfg = this.data.supabase || {};
    if (!cfg.enabled || !cfg.url || !cfg.key) return false;
    try {
      const res = await httpRequest(`${cfg.url}/rest/v1/danael_accounts`, {
        method: 'POST',
        headers: {
          apikey: cfg.key,
          Authorization: `Bearer ${cfg.key}`,
          'Content-Type': 'application/json',
          Prefer: 'return=minimal',
        },
        body: JSON.stringify(account),
        timeoutMs: 8000,
      });
      cfg.last_sync_at = nowSec();
      cfg.last_sync_status = res.status < 300 ? `Synchronisé (HTTP ${res.status})` : `HTTP ${res.status}`;
      this.save();
      return res.status < 300;
    } catch (err: any) {
      cfg.last_sync_status = `Erreur: ${err?.message || err}`;
      this.save();
      return false;
    }
  }
}

export function createDanaelNodeApp(
  appRoot: string,
  pgStore?: PostgresPersistence
): {
  app: express.Express;
  attachWebSocket: (server: http.Server) => void;
  shutdownBot: () => void;
  flushPersistence: () => Promise<void>;
} {
  const store = new JsonStore(appRoot, (data) => pgStore?.scheduleStoreSync(data));
  const youngboy = new YoungBoyManager(store.dataDir);
  const staticDir = path.join(appRoot, 'app', 'static');

  const { requireAuth, requireStaff, requireAdmin, authenticateRequest, verifyToken } = youngboy.getAuthMiddleware();

  function getAuthUser(req: Request): YbUser {
    return (req as any).ybUser as YbUser;
  }

  function redactProxy(p: AnyObj): AnyObj {
    return {
      ...p,
      url: `${p.protocol || 'http'}://${p.host}:${p.port}`,
    };
  }

  function redactSession(s: AnyObj): AnyObj {
    let safeProxy = '';
    if (s.proxy_url) {
      try {
        const u = new URL(normalizeProxyUrl(s.proxy_url));
        safeProxy = `${u.protocol}//${u.hostname}${u.port ? `:${u.port}` : ''}`;
      } catch {
        safeProxy = 'proxy-masqué';
      }
    }
    return {
      ...s,
      proxy_url: safeProxy,
      rotation_url: s.rotation_url ? '***' : '',
    };
  }

  function canAccessRecord(u: YbUser, ownerId: any, allowUnowned = false): boolean {
    if (u.role === 'admin') return true;
    if (ownerId == null) return u.role === 'adjoint' && allowUnowned;
    return Number(ownerId) === u.id;
  }

  function canAccessAccount(u: YbUser, acc: AnyObj): boolean {
    if (u.role === 'admin') return true;
    if (acc.owner_id != null && Number(acc.owner_id) === u.id) return true;
    if (u.telegramChatId && acc.telegram_chat_id && String(acc.telegram_chat_id) === String(u.telegramChatId)) {
      return true;
    }
    return false;
  }

  const wsClients = new Map<WebSocket, { userId: number; role: UserRole; username: string }>();
  let running = false;
  let currentOpId: number | null = null;
  let currentOwnerId: number | null = null;
  let currentStep = 'Inactif';
  let lastBenchmark: AnyObj[] = [];
  let lastBenchmarkAt = 0;
  let lastCreatedAccount: AnyObj | null = null;
  let lastDurationSec: number | null = null;
  let cancelRequested = false;

  let discovering = false;
  let discoverStatus = 'Inactif';
  let discoverCancel = false;
  let discoverPromise: Promise<AnyObj[]> | null = null;
  let lastDiscoveryFinishedAt = 0;
  let autoWaiters: Array<(acc: AnyObj | null) => void> = [];

  function broadcastWs(payload: AnyObj, ownerId: number | null = null): void {
    const msg = JSON.stringify(payload);
    for (const [ws, meta] of wsClients.entries()) {
      if (meta.role === 'public' && ownerId !== meta.userId) continue;
      if (meta.role === 'adjoint' && ownerId != null && meta.userId !== ownerId) continue;
      try {
        if (ws.readyState === 1) ws.send(msg);
      } catch {
        wsClients.delete(ws);
      }
    }
  }

  function emitLog(level: string, message: string, operationId: number | null = null, ownerId: number | null = null): void {
    let effectiveOwner = ownerId;
    if (effectiveOwner == null && operationId != null) {
      const op = (store.data.operations || []).find((o: AnyObj) => o.id === operationId);
      if (op && op.owner_id != null) effectiveOwner = Number(op.owner_id);
    }
    store.addLog(level.toUpperCase(), message, operationId, effectiveOwner);
    broadcastWs(
      {
        type: 'log',
        level: level.toUpperCase(),
        message,
        operation_id: operationId,
        created_at: nowSec(),
        runner: {
          running,
          step: currentStep,
          operation_id: currentOpId,
          last_created_account: null,
          last_duration_sec: lastDurationSec,
        },
      },
      effectiveOwner
    );
  }

  function setStep(opId: number, step: string, extra: AnyObj = {}): void {
    currentStep = step;
    store.updateOperation(opId, { step, ...extra });
  }

  function checkCancelled(): void {
    if (cancelRequested) throw new Error('CANCELLED');
  }

  function parseCandidateLine(line: string, defaultProto: string): string | null {
    const raw = (line || '').trim();
    if (!raw || raw.startsWith('#')) return null;
    const addr = raw.split('://').pop()!.split(/\s+/)[0].trim();
    const idx = addr.lastIndexOf(':');
    if (idx <= 0) return null;
    const host = addr.slice(0, idx).replace(/^\[|\]$/g, '');
    const portStr = addr.slice(idx + 1);
    if (!/^\d+$/.test(portStr)) return null;
    const port = Number(portStr);
    if (port < 1 || port > 65535 || !net.isIP(host)) return null;
    return `${defaultProto}://${host}:${port}`;
  }

  async function fetchPublicCandidates(maxCandidates = 480): Promise<string[]> {
    const priority: string[] = [];
    const fallback: string[] = [];

    const psTask = (async () => {
      try {
        const r = await httpRequest(PROXYSCRAPE_V4_URL, { timeoutMs: 8000, connectTimeoutMs: 5000 });
        if (r.status !== 200) return [] as string[];
        const rows: AnyObj[] = JSON.parse(r.text).proxies || [];
        const alive = rows.filter((x) => x.alive && x.proxy);
        alive.sort((a, b) => Number(a.average_timeout || 9999) - Number(b.average_timeout || 9999));
        const out: string[] = [];
        for (const row of alive.slice(0, 220)) {
          const px = String(row.proxy).trim();
          const proto = px.startsWith('socks5://') ? 'socks5' : 'http';
          const parsed = parseCandidateLine(px, proto);
          if (parsed && (px.startsWith('http://') || px.startsWith('https://') || px.startsWith('socks5://'))) {
            out.push(parsed);
          }
        }
        return out;
      } catch {
        return [] as string[];
      }
    })();

    const srcTasks = PUBLIC_PROXY_SOURCES.map(async (src) => {
      try {
        const r = await httpRequest(src.url, { timeoutMs: 8000, connectTimeoutMs: 5000 });
        if (r.status !== 200) return { name: src.name, items: [] as string[] };
        const items: string[] = [];
        for (const line of r.text.split(/\r?\n/)) {
          const p = parseCandidateLine(line, src.protocol);
          if (p) items.push(p);
        }
        if (src.name.startsWith('proxifly')) {
          for (let i = items.length - 1; i > 0; i--) {
            const j = crypto.randomInt(i + 1);
            [items[i], items[j]] = [items[j], items[i]];
          }
        }
        return { name: src.name, items: items.slice(0, 150) };
      } catch {
        return { name: src.name, items: [] as string[] };
      }
    });

    const [psItems, ...rest] = await Promise.all([psTask, ...srcTasks]);
    priority.push(...psItems);
    for (const r of rest) {
      if (r.name.startsWith('monosans') || r.name.startsWith('vakhov')) priority.push(...r.items);
      else fallback.push(...r.items);
    }

    const seen = new Set<string>();
    const subnets = new Map<string, number>();
    const diverse: string[] = [];
    for (const px of [...priority, ...fallback]) {
      if (seen.has(px)) continue;
      seen.add(px);
      try {
        const host = new URL(px).hostname;
        const prefix = host.includes('.') ? host.split('.').slice(0, 3).join('.') : host;
        if ((subnets.get(prefix) || 0) >= 2) continue;
        subnets.set(prefix, (subnets.get(prefix) || 0) + 1);
        diverse.push(px);
        if (diverse.length >= maxCandidates) break;
      } catch {
        // skip
      }
    }
    return diverse;
  }

  async function probeCandidateForDanael(proxyUrl: string, directIp: string, usedIps: Set<string>): Promise<AnyObj | null> {
    const t0 = performance.now();
    try {
      const [rIp, rTarget] = await Promise.all([
        httpRequest('https://api.ipify.org', { proxyUrl, timeoutMs: 4500, connectTimeoutMs: 2500 }),
        httpRequest(TARGET_CREATE_URL, { proxyUrl, timeoutMs: 5000, connectTimeoutMs: 2500 }),
      ]);
      if (rIp.status !== 200 || rTarget.status !== 200) return null;
      if (!rTarget.text.includes('id="account-form"')) return null;
      const ipStr = rIp.text.trim();
      if (!net.isIP(ipStr)) return null;
      if (directIp && ipStr === directIp) return null;
      if (usedIps.has(ipStr)) return null;

      const parsed = new URL(proxyUrl);
      return {
        url: proxyUrl,
        label: `${parsed.hostname}:${parsed.port}`,
        protocol: parsed.protocol.replace(':', ''),
        host: parsed.hostname,
        port: Number(parsed.port),
        last_public_ip: ipStr,
        latency_ms: Math.round((performance.now() - t0) * 100) / 100,
        danael_reachable: true,
        status: 'Disponible',
      };
    } catch {
      return null;
    }
  }

  async function runDiscovery(targetAlive = 5, maxCandidates = 420, replaceDead = true): Promise<AnyObj[]> {
    if (discovering && discoverPromise) return discoverPromise;
    discovering = true;
    discoverCancel = false;
    discoverStatus = 'Téléchargement des listes publiques...';

    discoverPromise = (async () => {
      const found: AnyObj[] = [];
      const seenIps = new Set<string>();
      const usedIps = store.getUsedIpsRecent();

      try {
        emitLog('INFO', `[Auto-Pool] Recherche rapide (objectif : ${targetAlive} proxy(s) vierges sur danael.fun)...`);
        const [directProbe, candidates] = await Promise.all([
          probeHttpEgress('', '', 1),
          fetchPublicCandidates(maxCandidates),
        ]);
        const directIp = directProbe.ip || '';
        if (!candidates.length) {
          discoverStatus = 'Aucun candidat téléchargé';
          emitLog('WARNING', '[Auto-Pool] Aucun candidat public récupéré.');
          return store.listProxies();
        }

        emitLog('INFO', `[Auto-Pool] ${candidates.length} candidats chargés — scan streaming haute concurrence...`);
        let idx = 0;
        const concurrency = Math.min(120, candidates.length);

        const worker = async () => {
          while (!discoverCancel && found.length < targetAlive) {
            const myIdx = idx++;
            if (myIdx >= candidates.length) break;
            const px = candidates[myIdx];
            const item = await probeCandidateForDanael(px, directIp, usedIps);
            if (item && !seenIps.has(item.last_public_ip) && found.length < targetAlive) {
              seenIps.add(item.last_public_ip);
              found.push(item);
              discoverStatus = `Trouvé ${found.length}/${targetAlive} (${item.last_public_ip} · ${item.latency_ms} ms)`;
              store.mergeDiscoveredProxies([item], false);
            }
          }
        };

        await Promise.all(Array.from({ length: concurrency }, () => worker()));
        found.sort((a, b) => a.latency_ms - b.latency_ms);
        store.mergeDiscoveredProxies(found, replaceDead);
        store.data.auto_pool.last_run_at = nowSec();
        store.data.auto_pool.last_found_count = found.length;
        store.save();

        if (found.length) {
          const summary = found.slice(0, 4).map((p) => `${p.label} (${p.last_public_ip}, ${p.latency_ms} ms)`).join(', ');
          discoverStatus = `Prêt : ${found.length} proxy(s) vivant(s)`;
          emitLog('INFO', `[Auto-Pool] Enregistrés dans data/proxies.json : ${summary}`);
        } else {
          discoverStatus = 'Terminé : 0 proxy public compatible trouvé';
          emitLog('WARNING', '[Auto-Pool] 0 proxy public vierge n\'a passé la vérification HTTPS + danael.fun.');
        }
      } catch (err: any) {
        discoverStatus = `Erreur : ${err?.message || err}`;
        emitLog('ERROR', `[Auto-Pool] Erreur : ${err?.message || err}`);
      } finally {
        discovering = false;
        discoverPromise = null;
        lastDiscoveryFinishedAt = Date.now();
      }
      return store.listProxies();
    })();

    return discoverPromise;
  }

  function schedulePoolTopupIfNeeded(): void {
    const fresh = store
      .listProxies()
      .filter((p) => !p.restricted && p.status === 'Disponible' && !store.isIpRecentlyUsed(p.last_public_ip || ''));
    const cooldownOk = Date.now() - lastDiscoveryFinishedAt > 90_000;
    if (fresh.length < 3 && !discovering && cooldownOk) {
      void runDiscovery(5, 360, true);
    }
  }

  async function executeSessionWorkflow(
    opId: number,
    session: AnyObj,
    customUsername: string,
    customPassword: string,
    preferredServer: string,
    fastMode = true,
    preferredSshHost = DEFAULT_SSH_HOST
  ): Promise<AnyObj | null> {
    const sid = session.id;
    const proxyUrl = session.proxy_url || '';
    const localAddr = session.local_address || '';
    const rotationUrl = session.rotation_url || '';
    const ua = session.user_agent || USER_AGENTS[0];
    let cookies = store.loadSessionCookies(sid);

    try {
      if (rotationUrl) {
        setStep(opId, 'Rotation IP fournisseur');
        emitLog('INFO', `[${session.name}] Déclenchement rotation IP autorisée...`, opId);
        try {
          await httpRequest(rotationUrl, { timeoutMs: 8000 });
          await new Promise((r) => setTimeout(r, 1000));
        } catch (err: any) {
          emitLog('WARNING', `Webhook rotation injoignable : ${err?.message || err}`, opId);
        }
      }

      setStep(opId, `Connexion & IP (${session.name})`);
      const tProbe = performance.now();

      // Concurrent IP check + GET danael.fun (no read timeout limiter on creation requests!)
      const [ipResp, getResp] = await Promise.all([
        httpRequest('https://api.ipify.org?format=json', {
          proxyUrl,
          localAddress: localAddr,
          headers: { 'User-Agent': ua },
          connectTimeoutMs: 10000,
          timeoutMs: 0,
        }),
        httpRequest(TARGET_CREATE_URL, {
          proxyUrl,
          localAddress: localAddr,
          headers: { 'User-Agent': ua },
          cookieHeader: cookies,
          connectTimeoutMs: 10000,
          timeoutMs: 0,
        }),
      ]);
      const probeMs = Math.round((performance.now() - tProbe) * 100) / 100;

      if (ipResp.status !== 200) throw new Error(`Échec vérification IP (HTTP ${ipResp.status})`);
      const publicIp = String(JSON.parse(ipResp.text).ip || '').trim();
      if (!publicIp) throw new Error('IP publique introuvable sur la sortie réseau.');
      if (getResp.status >= 400) throw new Error(`danael.fun HTTP ${getResp.status}`);

      store.saveSessionCookies(sid, getResp.cookies);
      cookies = getResp.cookies.join('; ');
      store.updateSession(sid, {
        last_public_ip: publicIp,
        last_latency_ms: probeMs,
        ip_verified_at: nowSec(),
        connection_state: 'Connecté',
      });
      store.updateOperation(opId, { public_ip: publicIp });
      emitLog('INFO', `[${session.name}] IP vérifiée : ${publicIp} (${probeMs} ms)`, opId);

      if (proxyUrl && store.isIpRecentlyUsed(publicIp)) {
        const msg = `IP ${publicIp} déjà utilisée ces 4 derniers jours — passage au proxy suivant.`;
        store.markProxyResult(proxyUrl, { publicIp, success: false, restricted: true });
        store.updateOperation(opId, {
          status: 'restricted',
          step: 'IP déjà utilisée (4j)',
          provider_notice: msg,
          finished_at: nowSec(),
        });
        emitLog('WARNING', msg, opId);
        return null;
      }

      checkCancelled();

      const { servers, meta } = parseDanaelFormHtml(getResp.text, getResp.url);
      if (meta.hasCaptcha) {
        const msg = 'CAPTCHA / vérification anti-bot détectée. Arrêt par respect des règles du site.';
        store.updateOperation(opId, { status: 'restricted', step: 'CAPTCHA détecté', provider_notice: msg, finished_at: nowSec() });
        store.appendSessionHistory(sid, { op_id: opId, status: 'restricted', detail: msg });
        emitLog('WARNING', msg, opId);
        return null;
      }

      if (!meta.hasForm) {
        const bodyNow = stripTags(getResp.text);
        const restriction = detectProviderRestriction(bodyNow, getResp.text);
        throw new Error(restriction || 'Formulaire #account-form introuvable sur danael.fun.');
      }

      checkCancelled();

      setStep(opId, 'Sélection rapide du meilleur serveur');
      let benchmarked: AnyObj[];
      if (fastMode && lastBenchmark.length && nowSec() - lastBenchmarkAt < 180) {
        const quotaMap = new Map(servers.map((s) => [s.key, [s.weekly_used, s.weekly_limit]]));
        benchmarked = lastBenchmark.map((s) => {
          const [wu, wl] = quotaMap.get(s.key) || [s.weekly_used, s.weekly_limit];
          const qOk = wu == null || !wl ? true : wu < wl;
          return { ...s, weekly_used: wu, weekly_limit: wl, quota_available: qOk, available: Boolean(s.reachable && qOk) };
        });
      } else {
        benchmarked = await benchmarkServers(servers, proxyUrl, fastMode ? 1 : 3, !fastMode);
        lastBenchmark = benchmarked;
        lastBenchmarkAt = nowSec();
      }

      let chosen =
        preferredServer !== 'auto'
          ? benchmarked.find((s) => s.key === preferredServer && s.available) || benchmarked.find((s) => s.available)
          : benchmarked.find((s) => s.available);
      if (!chosen) throw new Error('Aucun serveur disponible (latence ou quota hebdomadaire plein).');

      store.updateOperation(opId, {
        server_selected: `${chosen.name} (${chosen.city})`,
        server_domain: chosen.domain,
        latency_ms: chosen.latency_ms,
        mbps: chosen.mbps ?? null,
      });
      emitLog('INFO', `Serveur : ${chosen.name} (${chosen.city}) — ${chosen.latency_ms} ms`, opId);
      checkCancelled();

      let username = customUsername.replace(/[^a-zA-Z0-9]/g, '').slice(0, 12);
      if (username.length < 3) username = generateValidUsername();
      const password = customPassword.length >= 5 ? customPassword : generateStrongPassword();
      store.updateOperation(opId, { username });

      setStep(opId, `Création du compte sur ${chosen.name}...`);
      emitLog('INFO', `POST ${getResp.url} (user=danaelssh-${username})...`, opId);

      const formBody = new URLSearchParams({
        server_choice: chosen.key,
        username,
        password,
      }).toString();

      // NO read timeout limiter on creation POST
      const postResp = await httpRequest(getResp.url, {
        method: 'POST',
        proxyUrl,
        localAddress: localAddr,
        cookieHeader: cookies,
        headers: {
          'User-Agent': ua,
          'Content-Type': 'application/x-www-form-urlencoded',
          Referer: getResp.url,
          Origin: TARGET_URL,
        },
        body: formBody,
        connectTimeoutMs: 12000,
        timeoutMs: 0,
      });
      store.saveSessionCookies(sid, postResp.cookies);

      const bodyText = stripTags(postResp.text);
      const parsed = parseCreatedCredentials(bodyText, postResp.text, username, password, chosen);
      const restrictionMsg = detectProviderRestriction(bodyText, postResp.text);

      if (!parsed.has_real_credentials) {
        const msg = restrictionMsg || `Réponse HTTP ${postResp.status} sans identifiants générés sur ${postResp.url}.`;
        const statusCode = restrictionMsg ? 'restricted' : 'error';
        store.updateOperation(opId, {
          status: statusCode,
          step: restrictionMsg ? 'Restriction fournisseur' : 'Échec création',
          provider_notice: msg,
          error_message: msg,
          finished_at: nowSec(),
        });
        store.appendSessionHistory(sid, { op_id: opId, status: statusCode, ip: publicIp, detail: msg });
        if (proxyUrl) {
          store.markProxyResult(proxyUrl, {
            publicIp,
            success: false,
            restricted: Boolean(restrictionMsg),
            error: restrictionMsg ? '' : msg,
          });
        }
        emitLog(restrictionMsg ? 'WARNING' : 'ERROR', msg, opId);
        return null;
      }

      const opRow = (store.data.operations || []).find((o: AnyObj) => o.id === opId);
      const effectiveRole: UserRole = (opRow?.owner_role as UserRole) || 'admin';
      const effectiveOwnerId: number | null = opRow?.owner_id ?? session.owner_id ?? null;
      const effectiveChatId: string = opRow?.telegram_chat_id || '';
      const account = store.saveAccount({
        owner_id: effectiveOwnerId,
        owner_name: opRow?.owner_name || session.owner_name || '',
        owner_role: effectiveRole,
        telegram_chat_id: effectiveChatId,
        source: opRow?.source || (effectiveChatId ? 'telegram' : 'web'),
        operation_id: opId,
        session_id: sid,
        session_name: session.name,
        method_type: session.method_type || 'direct_ipv4',
        username: parsed.username,
        full_username: parsed.full_username,
        password: parsed.password,
        uuid: parsed.uuid,
        server_key: chosen.key,
        server_name: chosen.name,
        server_city: chosen.city,
        server_address: parsed.server_address,
        port: parsed.port,
        protocol: parsed.protocol,
        ssh_payload: parsed.ssh_payload,
        vmess_uri: parsed.vmess_uri,
        vmess_ws_uri: parsed.vmess_ws_uri,
        vmess_wss_uri: parsed.vmess_wss_uri,
        vless_uri: parsed.vless_uri,
        vless_ws_uri: parsed.vless_ws_uri,
        vless_wss_uri: parsed.vless_wss_uri,
        raw_response: bodyText.slice(0, 4000),
        expires_at: parsed.expires_at,
        public_ip_used: publicIp,
      });

      const ownerUser = effectiveOwnerId ? youngboy.getUserById(effectiveOwnerId) : null;
      youngboy.recordCreationSuccess({
        role: effectiveRole,
        user: ownerUser,
        chatId: effectiveChatId || undefined,
      });
      try {
        youngboy.autoRegisterAccountConfigs(account as any, ownerUser, preferredSshHost);
      } catch {
        // non-fatal config auto-registration
      }

      await store.syncAccountToSupabase(account);
      void telegramBot.notifyCreation('ssh', account);
      if (proxyUrl) store.markProxyResult(proxyUrl, { publicIp, success: true, restricted: false });

      store.updateOperation(opId, {
        status: 'success',
        step: 'Terminé',
        username: account.full_username,
        finished_at: nowSec(),
      });
      store.appendSessionHistory(sid, {
        op_id: opId,
        status: 'success',
        ip: publicIp,
        account: account.full_username,
        server: account.server_address,
      });
      emitLog('INFO', `Compte créé réellement : ${account.full_username} @ ${account.server_address} (IP ${publicIp})`, opId);
      return account;
    } catch (err: any) {
      if (err?.message === 'CANCELLED') {
        store.updateOperation(opId, {
          status: 'stopped',
          step: 'Arrêté',
          error_message: "Opération arrêtée par l'utilisateur.",
          finished_at: nowSec(),
        });
        emitLog('WARNING', 'Opération interrompue.', opId);
        throw err;
      }
      const errMsg = err?.message || String(err);
      if (proxyUrl) store.markProxyResult(proxyUrl, { error: errMsg });
      store.updateSession(sid, { connection_state: 'Erreur réseau' });
      store.updateOperation(opId, { status: 'error', step: 'Échec', error_message: errMsg, finished_at: nowSec() });
      store.appendSessionHistory(sid, { op_id: opId, status: 'error', detail: errMsg });
      emitLog('ERROR', `Erreur sur ${session.name} : ${errMsg}`, opId);
      return null;
    }
  }

  function startAutoUntilSuccess(
    customUsername: string,
    customPassword: string,
    preferredServer: string,
    owner?: {
      id?: number | null;
      username?: string;
      role?: UserRole;
      telegramChatId?: string;
      preferredSshHost?: string;
    } | null
  ): number {
    if (running) throw new Error('Une automatisation est déjà en cours.');
    cancelRequested = false;
    running = true;
    currentOwnerId = owner?.id ?? null;
    currentStep = 'Préparation des IPs & proxys...';
    const exportHost = normalizeSshHost(owner?.preferredSshHost);
    const firstOpId = store.createOperation(null, 'Auto-création (IP & Proxys)', 'Démarrage rapide', owner);
    store.updateOperation(firstOpId, { method_type: 'auto_ip_proxy_pool' });
    currentOpId = firstOpId;

    void (async () => {
      const tStart = performance.now();
      const triedUrls = new Set<string>();
      let triedIps = store.getUsedIpsRecent();
      let attempt = 0;

      const tryExit = async (label: string, methodType: string, proxyUrl: string, rotationUrl = ''): Promise<AnyObj | null> => {
        checkCancelled();
        attempt += 1;
        const session = store.createSession({
          owner_id: owner?.id ?? null,
          owner_name: owner?.username || '',
          name: `Auto #${attempt} (${label})`,
          method_type: methodType,
          proxy_url: proxyUrl,
          rotation_url: rotationUrl,
          user_agent: USER_AGENTS[crypto.randomInt(USER_AGENTS.length)],
          notes: `Auto-création jusqu'au succès (${label})`,
        });
        const opId =
          attempt === 1
            ? firstOpId
            : store.createOperation(session.id, session.name, `Tentative #${attempt} (${label})`, owner);
        if (attempt === 1) {
          store.updateOperation(opId, { session_id: session.id, session_name: session.name, method_type: methodType });
        }
        currentOpId = opId;
        return executeSessionWorkflow(opId, session, customUsername, customPassword, preferredServer, true, exportHost);
      };

      const collectCandidates = () => {
        const queue: AnyObj[] = [];
        const pool = store.listProxies();
        const freshOk = pool
          .filter(
            (p) =>
              !triedUrls.has(p.url) &&
              !p.restricted &&
              p.status === 'Disponible' &&
              (!p.last_public_ip || !triedIps.has(p.last_public_ip))
          )
          .sort((a, b) => (a.latency_ms ?? 9999) - (b.latency_ms ?? 9999));

        for (const p of freshOk) {
          const proto = p.protocol || 'http';
          queue.push({
            label: p.label,
            method: ['http', 'https', 'socks5'].includes(proto) ? `${proto}_proxy` : 'multi_egress_routing',
            proxy_url: p.url,
            rotation_url: '',
            known_ip: p.last_public_ip || '',
          });
        }

        const cfg = store.data.method_configs || {};
        for (const [key, mtype] of [
          ['socks5_proxy', 'socks5_proxy'],
          ['http_proxy', 'http_proxy'],
          ['https_proxy', 'https_proxy'],
          ['residential_proxy', 'residential_proxy'],
          ['mobile_4g_5g_proxy', 'mobile_4g_5g_proxy'],
          ['rotation_proxy', 'provider_ip_rotation'],
        ]) {
          const px = String(cfg[key] || '').trim();
          if (px && !triedUrls.has(px)) {
            queue.push({
              label: mtype,
              method: mtype,
              proxy_url: px,
              rotation_url: key === 'rotation_proxy' ? cfg.rotation_trigger_url || '' : '',
              known_ip: '',
            });
          }
        }

        const untested = pool.filter(
          (p) =>
            !triedUrls.has(p.url) &&
            !p.restricted &&
            !['Disponible', 'Inaccessible', 'Utilisé (4j)', 'Limite IP (4j)'].includes(p.status)
        );
        for (const p of untested) {
          const proto = p.protocol || 'http';
          queue.push({
            label: p.label,
            method: ['http', 'https', 'socks5'].includes(proto) ? `${proto}_proxy` : 'multi_egress_routing',
            proxy_url: p.url,
            rotation_url: '',
            known_ip: p.last_public_ip || '',
          });
        }
        return queue;
      };

      try {
        emitLog('INFO', "Démarrage création automatique : test des IPs et proxys jusqu'à obtention du compte...", firstOpId);

        // Phase 1: Warm & configured proxies
        for (const cand of collectCandidates()) {
          checkCancelled();
          if (triedUrls.has(cand.proxy_url) || (cand.known_ip && triedIps.has(cand.known_ip))) continue;
          triedUrls.add(cand.proxy_url);
          const acc = await tryExit(cand.label, cand.method, cand.proxy_url, cand.rotation_url);
          if (acc) {
            lastCreatedAccount = acc;
            lastDurationSec = Math.round((performance.now() - tStart) / 10) / 100;
            emitLog('INFO', `Compte généré avec succès en ${lastDurationSec}s : ${acc.full_username}`, currentOpId);
            schedulePoolTopupIfNeeded();
            return;
          }
          triedIps = store.getUsedIpsRecent();
        }

        // Phase 2: Direct IPv4 if unused
        if (!triedUrls.has('direct_ipv4')) {
          triedUrls.add('direct_ipv4');
          const dProbe = await probeHttpEgress('', '', 1);
          if (dProbe.ok && dProbe.ip && !triedIps.has(dProbe.ip)) {
            const acc = await tryExit('Direct IPv4', 'direct_ipv4', '');
            if (acc) {
              lastCreatedAccount = acc;
              lastDurationSec = Math.round((performance.now() - tStart) / 10) / 100;
              emitLog('INFO', `Compte généré avec succès en ${lastDurationSec}s : ${acc.full_username}`, currentOpId);
              schedulePoolTopupIfNeeded();
              return;
            }
          }
        }

        // Phase 3: Fresh public discovery passes until success
        for (let pass = 1; pass <= 3; pass++) {
          checkCancelled();
          currentStep = `Découverte automatique de proxys vierges (passe ${pass}/3)...`;
          emitLog('INFO', `Recherche rapide de nouveaux proxys vierges (passe ${pass}/3)...`, currentOpId);
          await runDiscovery(5, 480, true);
          for (const cand of collectCandidates()) {
            checkCancelled();
            if (triedUrls.has(cand.proxy_url)) continue;
            triedUrls.add(cand.proxy_url);
            const acc = await tryExit(cand.label, cand.method, cand.proxy_url, cand.rotation_url);
            if (acc) {
              lastCreatedAccount = acc;
              lastDurationSec = Math.round((performance.now() - tStart) / 10) / 100;
              emitLog('INFO', `Compte généré avec succès en ${lastDurationSec}s : ${acc.full_username}`, currentOpId);
              schedulePoolTopupIfNeeded();
              return;
            }
          }
        }

        store.updateOperation(firstOpId, {
          status: 'error',
          step: 'Aucun proxy disponible',
          error_message: 'Toutes les IPs/proxys testés ont échoué ou atteint la limite 4 jours. Réessayez ou ajoutez un proxy privé.',
          finished_at: nowSec(),
        });
        emitLog('ERROR', 'Toutes les sorties IP/proxys disponibles ont été testées sans succès.', firstOpId);
      } catch (err: any) {
        if (err?.message === 'CANCELLED') {
          emitLog('WARNING', "Création automatique interrompue par l'utilisateur.");
        }
      } finally {
        const resultAcc = lastCreatedAccount;
        const waiters = autoWaiters.splice(0, autoWaiters.length);
        running = false;
        currentOpId = null;
        currentOwnerId = null;
        currentStep = 'Inactif';
        for (const resolveWaiter of waiters) {
          try {
            resolveWaiter(resultAcc);
          } catch {
            // ignore
          }
        }
      }
    })();

    return firstOpId;
  }

  function autoCreateAndWait(
    customUsername: string,
    customPassword: string,
    preferredServer: string,
    owner?: CreationOwnerContext
  ): Promise<AnyObj | null> {
    const beforeCreatedAt = lastCreatedAccount?.created_at ?? 0;
    return new Promise((resolve) => {
      try {
        autoWaiters.push((acc) => {
          if (acc && acc.created_at !== beforeCreatedAt) resolve(acc);
          else resolve(null);
        });
        startAutoUntilSuccess(customUsername, customPassword, preferredServer, owner);
      } catch {
        autoWaiters.pop();
        resolve(null);
      }
    });
  }

  const telegramBot = new TelegramBotBridge({
    emitLog,
    getRunnerState: () => ({ running, current_step: currentStep, last_created_account: lastCreatedAccount }),
    listAccounts: (limit = 100) => {
      store.purgeExpiredAccounts();
      return store.listAccounts(limit);
    },
    listProxies: () => store.listProxies(),
    runDiscoveryIfLow: () => schedulePoolTopupIfNeeded(),
    autoCreateAndWait,
    resolveActor: (c, isAdm, info) => youngboy.resolveTelegramActor(c, isAdm, info),
    checkSpam: (c, tier) => youngboy.checkTelegramSpam(c, tier),
    checkCreationAllowed: (a) => youngboy.checkCreationAllowed(a),
    getQuotaSummary: (a) => youngboy.getQuotaSummary(a),
    issuePublicWebAccess: (c, info) => youngboy.issuePublicWebAccess(c, info),
    listAdjoints: () => youngboy.listAdjoints(),
    createAdjoint: (u, p, opts, act) => youngboy.createAdjoint(u, p, opts, act),
    updateAdjoint: (id, patch, act) => youngboy.updateAdjoint(id, patch, act),
    deleteAdjoint: (id, act) => youngboy.deleteAdjoint(id, act),
    getPublicSettings: () => youngboy.getPublicSettings(),
    updatePublicSettings: (patch, act) => youngboy.updatePublicSettings(patch, act),
    listPublicUsers: () => youngboy.listPublicUsers(),
    updatePublicUser: (c, patch, act) => youngboy.updatePublicUser(c, patch, act),
    listAuditLogs: (limit) => youngboy.listAuditLogs(limit),
    purgeAllExpired: (actorName) => {
      const profiles = youngboy.purgeExpired();
      const accounts = store.purgeExpiredAccounts();
      if (accounts.length) void telegramBot.notifyAccountExpiration(accounts);
      youngboy.recordAudit({
        actorId: null,
        actorName: actorName || 'admin',
        action: 'manual_purge',
        target: 'all',
        detail: `profiles=${profiles.length}, accounts=${accounts.length}`,
      });
      return { profiles, accounts };
    },
    getYbStats: () => youngboy.getStats(),
  });
  youngboy.setCallbacks({
    resolveAccountById: (accountId, user) => {
      store.purgeExpiredAccounts();
      const acc = store.listAccounts(500).find((a) => Number(a.id) === accountId);
      if (!acc) return undefined;
      if (user && !canAccessAccount(user, acc)) return undefined;
      return acc as any;
    },
    countActiveAccountsForActor: (actor) => store.countActiveAccountsForActor(actor),
    onProfileCreated: (profile) => void telegramBot.notifyCreation('profile', profile),
    onProfilesExpired: (expired) => void telegramBot.notifyExpiration(expired),
    onDataSaved: (data) => pgStore?.scheduleYbSync(data as any),
  });
  if (pgStore?.isConnected()) {
    void pgStore.syncAllNow(store.data, youngboy.getSnapshot());
  }
  void telegramBot.start();

  // Continuous 60s 4-day account expiration check
  setInterval(() => {
    try {
      const expiredAccs = store.purgeExpiredAccounts();
      if (expiredAccs.length) {
        void telegramBot.notifyAccountExpiration(expiredAccs);
      }
    } catch {
      // ignore expiration loop errors
    }
  }, 60_000).unref();

  // Pre-warm pool in background right on startup & maintain continuously every 2 minutes
  setTimeout(() => {
    schedulePoolTopupIfNeeded();
  }, 500).unref();
  setInterval(() => {
    try {
      schedulePoolTopupIfNeeded();
    } catch {
      // ignore keep-alive loop errors
    }
  }, 120_000).unref();

  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use('/static', express.static(staticDir));

  app.get('/', (_req: Request, res: Response) => {
    res.sendFile(path.join(staticDir, 'index.html'));
  });

  app.get('/firebase-applet-config.json', (_req: Request, res: Response) => {
    const cfgPath = path.join(appRoot, 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) {
      res.status(404).json({ detail: 'Firebase config not provisioned' });
      return;
    }
    res.sendFile(cfgPath);
  });

  app.get('/api/ping', (_req: Request, res: Response) => {
    res.json({ ok: true, runtime: 'node', uptime_sec: Math.round(process.uptime()) });
  });

  app.get('/api/health', (req: Request, res: Response) => {
    const u = authenticateRequest(req);
    if (!u) {
      res.json({
        ok: true,
        runtime: 'node',
        authRequired: true,
      });
      return;
    }
    res.json({
      ok: true,
      authRequired: true,
      user: { id: u.id, username: u.username, role: u.role },
      storage: pgStore?.isConnected()
        ? 'postgres+json'
        : fs.existsSync(path.join(appRoot, 'firebase-applet-config.json'))
          ? 'json+firestore'
          : 'json',
      runtime: 'node',
      environment: u.role === 'public' ? null : detectEnvironment(),
      running,
      step: u.role === 'admin' ? currentStep : currentOwnerId === u.id ? currentStep : running ? 'Actif' : 'Prêt',
      telegram: u.role === 'public' ? null : telegramBot.getStatus(),
      postgres: u.role === 'admin' ? pgStore?.getStatus() || null : undefined,
      envConfigured:
        u.role === 'admin'
          ? {
              adminPassword: Boolean((process.env.ADMIN_PASSWORD || '').trim()),
              dataKey: Boolean((process.env.DATA_KEY || '').trim()),
              databaseUrl: Boolean((process.env.DATABASE_URL || process.env.POSTGRES_URL || process.env.SUPABASE_DB_URL || '').trim()),
              telegramBotToken: Boolean((process.env.TELEGRAM_BOT_TOKEN || '').trim()),
              telegramWebhookSecret: Boolean((process.env.TELEGRAM_WEBHOOK_SECRET || '').trim()),
            }
          : undefined,
    });
  });

  app.get('/api/state', requireAuth, (req: Request, res: Response) => {
    store.purgeExpiredAccounts();
    const u = getAuthUser(req);
    const isAdmin = u.role === 'admin';
    const isPublic = u.role === 'public';
    const supa = store.data.supabase || {};
    const fbConfigured = fs.existsSync(path.join(appRoot, 'firebase-applet-config.json'));

    const allAccounts = store.listAccounts(200);
    const scopedAccounts = isAdmin ? allAccounts : allAccounts.filter((a) => canAccessAccount(u, a));

    const allOps = store.listOperations(100);
    const scopedOps = isAdmin ? allOps : allOps.filter((o) => Number(o.owner_id) === u.id);

    const allSessions = isPublic ? [] : store.listSessions();
    const scopedSessions = isAdmin
      ? allSessions
      : isPublic
        ? []
        : allSessions.filter((s) => s.owner_id == null || Number(s.owner_id) === u.id).map(redactSession);

    const allProxies = isPublic ? [] : store.listProxies();
    const scopedProxies = isAdmin ? allProxies : isPublic ? [] : allProxies.map(redactProxy);

    const allLogs = isPublic ? [] : store.listLogs(150);
    const scopedLogs = isAdmin
      ? allLogs
      : isPublic
        ? []
        : allLogs.filter((l) => l.owner_id == null || Number(l.owner_id) === u.id);

    const scopedLastAccount =
      lastCreatedAccount && canAccessAccount(u, lastCreatedAccount) ? lastCreatedAccount : null;

    const visibleStep =
      isAdmin || !running || currentOwnerId === u.id ? currentStep : 'Création en cours pour un autre espace...';

    const quota = youngboy.getQuotaSummary({
      role: u.role,
      user: u,
      chatId: u.telegramChatId,
      channel: 'web',
    });

    res.json({
      current_user: { id: u.id, username: u.username, role: u.role, telegramChatId: u.telegramChatId || '' },
      quota,
      public_settings: isAdmin ? youngboy.getPublicSettings() : null,
      runner: {
        running,
        current_operation_id: isAdmin || currentOwnerId === u.id ? currentOpId : null,
        current_step: visibleStep,
        last_created_account: scopedLastAccount,
        last_duration_sec: scopedLastAccount ? lastDurationSec : null,
      },
      storage_mode: pgStore?.isConnected()
        ? 'PostgreSQL Permanent (Supabase) + JSON'
        : fbConfigured && !isPublic
          ? 'Base Cloud Firestore + JSON local'
          : 'Stockage local JSON',
      firebase_configured: fbConfigured && !isPublic,
      postgres: isAdmin
        ? pgStore?.getStatus() || {
            configured: false,
            connected: false,
            maskedUrl: '',
            host: '',
            database: '',
            lastSyncAt: null,
            lastError: '',
          }
        : null,
      telegram: isPublic ? null : telegramBot.getStatus(),
      environment: isPublic ? null : detectEnvironment(),
      restrictions: PROVIDER_RESTRICTIONS,
      servers: isPublic ? [] : lastBenchmark,
      ip_study: isPublic ? { results: [] } : store.data.ip_study,
      method_configs: isAdmin ? store.data.method_configs : null,
      supabase: isAdmin ? { ...supa, key: supa.key ? '***' : '' } : null,
      sessions: scopedSessions,
      proxies: scopedProxies,
      proxy_discovery: isPublic
        ? { discovering: false, status_text: 'Isolé', config: {} }
        : { discovering, status_text: discoverStatus, config: store.data.auto_pool },
      accounts: scopedAccounts,
      operations: scopedOps,
      logs: scopedLogs,
      ssh_host_presets: SSH_HOST_PRESETS,
      default_ssh_host: DEFAULT_SSH_HOST,
    });
  });

  youngboy.mountRoutes(app);
  telegramBot.mountRoutes(app, requireAuth, requireAdmin, requireStaff);

  app.post('/api/ip-study/run', requireAuth, requireStaff, async (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const isAdmin = u.role === 'admin';
    if (isAdmin && req.body && typeof req.body === 'object' && Object.keys(req.body).length) {
      Object.assign(store.data.method_configs, req.body);
      store.save();
    }
    emitLog('INFO', `Lancement de l'étude réseau réelle sur les méthodes IP (${u.username})...`, null, u.id);
    const cfg = store.data.method_configs;
    const directRes = await probeHttpEgress('', '', 2);
    const directIp = directRes.ip || '';
    const results: AnyObj[] = [];

    const addRow = (row: AnyObj) => results.push(row);
    addRow({
      method_id: 'direct_ipv4',
      method: 'Connexion directe IPv4',
      public_ip: directIp || 'Indisponible',
      latency_ms: directRes.latency_ms,
      stability_pct: directRes.stability_pct,
      availability: directRes.ok ? 'Disponible (24/7)' : 'Inaccessible',
      android_compat: 'Native (Wi-Fi / 4G / 5G)',
      termux_compat: 'Native',
      resource_cost: 'Très faible',
      test_result: directRes.ok ? 'SUCCÈS' : `ÉCHEC (${directRes.error})`,
      details: 'Sortie IPv4 directe sans proxy intermédiaire.',
      danael_reachable: directRes.danael_reachable,
    });

    for (const [key, label] of [
      ['http_proxy', 'Proxy HTTP'],
      ['https_proxy', 'Proxy HTTPS'],
      ['socks5_proxy', 'Proxy SOCKS5'],
      ['residential_proxy', 'Proxy résidentiel'],
      ['mobile_4g_5g_proxy', 'Proxy mobile 4G/5G'],
      ['rotation_proxy', 'Rotation IP fournisseur'],
    ]) {
      const val = String(cfg[key] || '').trim();
      if (!val) {
        addRow({
          method_id: key,
          method: label,
          public_ip: 'Non configuré',
          latency_ms: null,
          stability_pct: null,
          availability: 'Requis URL proxy',
          android_compat: 'Native',
          termux_compat: 'Native',
          resource_cost: 'Faible',
          test_result: 'NON CONFIGURÉ',
          details: 'Renseignez une URL proxy dans le formulaire ci-dessus.',
          danael_reachable: false,
        });
      } else {
        const pr = await probeHttpEgress(val, '', 1);
        const changed = Boolean(pr.ip && directIp && pr.ip !== directIp);
        addRow({
          method_id: key,
          method: label,
          public_ip: pr.ip || 'Échec',
          latency_ms: pr.latency_ms,
          stability_pct: pr.stability_pct,
          availability: pr.ok ? 'Opérationnel' : 'Inaccessible',
          android_compat: 'Native',
          termux_compat: 'Native',
          resource_cost: 'Faible',
          test_result: pr.ok ? (changed ? 'SUCCÈS (IP changée)' : 'SUCCÈS (Même IP)') : `ÉCHEC (${pr.error})`,
          details: isAdmin ? `Sortie ${val}` : `Sortie ${label} (configurée par l'administrateur)`,
          danael_reachable: pr.danael_reachable,
        });
      }
    }

    const poolProxies = store.listProxies().filter((p) => p.status === 'Disponible');
    addRow({
      method_id: 'multi_egress_routing',
      method: 'Multi-sorties réseau (Pool sessions)',
      public_ip: `${poolProxies.length} proxy(s) prêt(s)`,
      latency_ms: poolProxies[0]?.latency_ms ?? null,
      stability_pct: poolProxies.length ? 100 : 0,
      availability: `${poolProxies.length} sortie(s) active(s)`,
      android_compat: 'Native',
      termux_compat: 'Native',
      resource_cost: 'Faible',
      test_result: poolProxies.length >= 2 ? 'SUCCÈS' : poolProxies.length === 1 ? 'DISPONIBLE (1 IP active)' : 'À découvrir',
      details: 'Pool alimenté par ProxyScrape v4, Monosans & Vakhov.',
      danael_reachable: poolProxies.length > 0,
    });

    const eligible = results.filter((r) => r.danael_reachable && !String(r.test_result).startsWith('ÉCHEC'));
    eligible.sort((a, b) => (a.latency_ms ?? 9999) - (b.latency_ms ?? 9999));
    const winner = eligible[0] || null;
    if (winner) {
      results.forEach((r) => {
        r.auto_selected = r.method_id === winner.method_id;
      });
    }
    const study = {
      ran_at: nowSec(),
      environment: detectEnvironment(),
      recommended_method: winner
        ? {
            method_id: winner.method_id,
            method: winner.method,
            score: 100,
            public_ip: winner.public_ip,
            latency_ms: winner.latency_ms,
            stability_pct: winner.stability_pct,
            reason: `Sélectionnée automatiquement : disponible sur danael.fun, latence ${winner.latency_ms} ms.`,
          }
        : null,
      results,
    };
    store.data.ip_study = study;
    store.save();
    res.json(study);
  });

  app.get('/api/servers/test', requireAuth, requireStaff, async (req: Request, res: Response) => {
    try {
      const u = getAuthUser(req);
      const quick = String(req.query.quick) === 'true';
      const sid = req.query.session_id ? Number(req.query.session_id) : null;
      const session = sid ? store.getSession(sid) : store.listSessions()[0];
      if (sid && session && !canAccessRecord(u, session.owner_id, true)) {
        res.status(403).json({ detail: 'Accès interdit à cette session.' });
        return;
      }
      const proxyUrl = session?.proxy_url || '';
      const benchmarked = await benchmarkServers(KNOWN_SERVERS, proxyUrl, quick ? 1 : 2, !quick);
      lastBenchmark = benchmarked;
      lastBenchmarkAt = nowSec();
      const best = benchmarked.find((s) => s.available) || null;
      res.json({ servers: benchmarked, best_server: best, mode: quick ? 'direct_probe' : 'full_probe' });
    } catch (err: any) {
      res.status(500).json({ detail: err?.message || String(err) });
    }
  });

  app.post('/api/bot/auto-create', requireAuth, (req: Request, res: Response) => {
    try {
      const u = getAuthUser(req);
      const gate = youngboy.checkCreationAllowed({
        role: u.role,
        user: u,
        chatId: u.telegramChatId,
        channel: 'web',
      });
      if (!gate.ok) {
        res.status(429).json({ detail: gate.reason, quota: gate.summary });
        return;
      }
      const b = req.body || {};
      const opId = startAutoUntilSuccess(String(b.username || ''), String(b.password || ''), String(b.preferred_server || 'auto'), {
        id: u.id,
        username: u.username,
        role: u.role,
        telegramChatId: u.telegramChatId,
        preferredSshHost: b.sshhost ? normalizeSshHost(b.sshhost) : DEFAULT_SSH_HOST,
      });
      res.json({ ok: true, operation_id: opId });
    } catch (err: any) {
      res.status(409).json({ detail: err?.message || String(err) });
    }
  });

  app.post('/api/bot/start', requireAuth, requireStaff, (req: Request, res: Response) => {
    if (running) {
      res.status(409).json({ detail: 'Une automatisation est déjà en cours.' });
      return;
    }
    const u = getAuthUser(req);
    const gate = youngboy.checkCreationAllowed({
      role: u.role,
      user: u,
      chatId: u.telegramChatId,
      channel: 'web',
    });
    if (!gate.ok) {
      res.status(429).json({ detail: gate.reason, quota: gate.summary });
      return;
    }
    const b = req.body || {};
    const session = store.getSession(Number(b.session_id));
    if (!session) {
      res.status(404).json({ detail: 'Session introuvable.' });
      return;
    }
    if (!canAccessRecord(u, session.owner_id, true)) {
      res.status(403).json({ detail: 'Accès interdit à cette session.' });
      return;
    }
    cancelRequested = false;
    running = true;
    currentOwnerId = u.id;
    const opId = store.createOperation(session.id, session.name, 'Démarrage', {
      id: u.id,
      username: u.username,
      role: u.role,
      telegramChatId: u.telegramChatId,
    });
    store.updateOperation(opId, { method_type: session.method_type || 'direct_ipv4' });
    currentOpId = opId;
    currentStep = 'Démarrage';
    const exportHost = b.sshhost ? normalizeSshHost(b.sshhost) : DEFAULT_SSH_HOST;

    void (async () => {
      const t0 = performance.now();
      try {
        const acc = await executeSessionWorkflow(
          opId,
          session,
          String(b.username || ''),
          String(b.password || ''),
          String(b.preferred_server || 'auto'),
          true,
          exportHost
        );
        if (acc) {
          lastCreatedAccount = acc;
          lastDurationSec = Math.round((performance.now() - t0) / 10) / 100;
        }
      } finally {
        running = false;
        currentOpId = null;
        currentOwnerId = null;
        currentStep = 'Inactif';
      }
    })();

    res.json({ ok: true, operation_id: opId });
  });

  app.post('/api/bot/stop', requireAuth, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    if (!running) {
      res.json({ ok: true, stopped: false });
      return;
    }
    if (u.role !== 'admin' && currentOwnerId !== u.id) {
      res.status(403).json({ detail: "Vous ne pouvez pas interrompre l'opération d'un autre utilisateur." });
      return;
    }
    cancelRequested = true;
    emitLog('WARNING', `Arrêt demandé par ${u.username}.`, currentOpId, currentOwnerId);
    res.json({ ok: true, stopped: true });
  });

  app.post('/api/bot/next-session', requireAuth, requireStaff, async (req: Request, res: Response) => {
    try {
      const u = getAuthUser(req);
      const gate = youngboy.checkCreationAllowed({
        role: u.role,
        user: u,
        chatId: u.telegramChatId,
        channel: 'web',
      });
      if (!gate.ok) {
        res.status(429).json({ detail: gate.reason, quota: gate.summary });
        return;
      }
      const b = req.body || {};
      const opId = startAutoUntilSuccess(String(b.username || ''), String(b.password || ''), String(b.preferred_server || 'auto'), {
        id: u.id,
        username: u.username,
        role: u.role,
        telegramChatId: u.telegramChatId,
        preferredSshHost: b.sshhost ? normalizeSshHost(b.sshhost) : DEFAULT_SSH_HOST,
      });
      res.json({ ok: true, operation_id: opId });
    } catch (err: any) {
      res.status(409).json({ detail: err?.message || String(err) });
    }
  });

  app.post('/api/bot/batch', requireAuth, requireAdmin, (req: Request, res: Response) => {
    if (running) {
      res.status(409).json({ detail: 'Une automatisation est déjà en cours.' });
      return;
    }
    const u = getAuthUser(req);
    const eligible = store.listProxies().filter((p) => !p.restricted && p.status !== 'Inaccessible');
    if (!eligible.length) {
      res.status(400).json({ detail: 'Aucun proxy disponible dans le pool.' });
      return;
    }
    const b = req.body || {};
    const delayMs = Math.max(500, Number(b.delay_seconds || 2) * 1000);
    const prefSrv = String(b.preferred_server || 'auto');

    cancelRequested = false;
    running = true;
    currentOwnerId = u.id;
    const owner = { id: u.id, username: u.username };
    const firstOpId = store.createOperation(null, `Lot Pool (${eligible.length} proxies)`, 'Préparation lot', owner);
    currentOpId = firstOpId;
    currentStep = `Rotation par lot (0/${eligible.length})`;

    void (async () => {
      const tStart = performance.now();
      let created = 0;
      try {
        for (let i = 0; i < eligible.length; i++) {
          checkCancelled();
          const px = eligible[i];
          const session = store.createSession({
            owner_id: u.id,
            owner_name: u.username,
            name: `Pool #${px.id} (${px.label})`,
            method_type: ['http', 'https', 'socks5'].includes(px.protocol) ? `${px.protocol}_proxy` : 'multi_egress_routing',
            proxy_url: px.url,
            user_agent: USER_AGENTS[crypto.randomInt(USER_AGENTS.length)],
            notes: `Session auto-isolée du pool (${px.label})`,
          });
          const opId = i === 0 ? firstOpId : store.createOperation(session.id, session.name, `Proxy ${i + 1}/${eligible.length}`, owner);
          if (i === 0) store.updateOperation(opId, { session_id: session.id, session_name: session.name, method_type: session.method_type });
          currentOpId = opId;
          const acc = await executeSessionWorkflow(opId, session, '', '', prefSrv, true);
          if (acc) {
            created += 1;
            lastCreatedAccount = acc;
            lastDurationSec = Math.round((performance.now() - tStart) / 10) / 100;
          }
          if (i + 1 < eligible.length) await new Promise((r) => setTimeout(r, delayMs));
        }
        emitLog('INFO', `Lot terminé : ${created}/${eligible.length} compte(s) créé(s).`, null, u.id);
      } catch {
        // stopped
      } finally {
        running = false;
        currentOpId = null;
        currentOwnerId = null;
        currentStep = 'Inactif';
      }
    })();

    res.json({ ok: true, operation_id: firstOpId });
  });

  app.get('/api/proxies', requireAuth, requireStaff, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const list = store.listProxies();
    res.json(u.role === 'admin' ? list : list.map(redactProxy));
  });

  app.post('/api/proxies', requireAuth, requireAdmin, (req: Request, res: Response) => {
    const b = req.body || {};
    const entries = parseProxiesInput(String(b.raw_text || ''));
    if (String(b.raw_text || '').trim() && !entries.length) {
      res.status(400).json({ detail: 'Aucun proxy valide détecté.' });
      return;
    }
    const pool = store.setProxies(entries, b.replace !== false);
    emitLog('INFO', `Pool de proxies mis à jour (${pool.length} entrée(s) dans data/proxies.json).`);
    res.json({ ok: true, count: pool.length, proxies: pool });
  });

  app.post('/api/proxies/test', requireAuth, requireStaff, async (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const pool = store.listProxies();
    if (!pool.length) {
      res.status(400).json({ detail: 'Aucun proxy configuré dans le pool.' });
      return;
    }
    emitLog('INFO', `Test réel de connectivité sur ${pool.length} proxy(s)...`, null, u.id);
    const tested = await Promise.all(
      pool.map(async (p) => {
        const pr = await probeHttpEgress(p.url, '', 1);
        const status = pr.ok ? 'Disponible' : pr.ip ? 'Partiel (danael.fun bloqué)' : 'Inaccessible';
        return (
          store.updateProxy(p.id, {
            status,
            last_public_ip: pr.ip || '',
            latency_ms: pr.latency_ms,
            danael_reachable: Boolean(pr.danael_reachable),
            error: pr.error || '',
            last_tested_at: nowSec(),
          }) || p
        );
      })
    );
    const okCount = tested.filter((p) => p.danael_reachable).length;
    res.json({ ok: true, operational: okCount, proxies: u.role === 'admin' ? tested : tested.map(redactProxy) });
  });

  app.delete('/api/proxies', requireAuth, requireAdmin, (_req: Request, res: Response) => {
    store.clearProxies();
    emitLog('INFO', 'Pool de proxies vidé.');
    res.json({ ok: true });
  });

  app.delete('/api/proxies/:proxyId', requireAuth, requireAdmin, (req: Request, res: Response) => {
    if (!store.deleteProxy(Number(req.params.proxyId))) {
      res.status(404).json({ detail: 'Proxy introuvable.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/proxies/discover', requireAuth, requireStaff, (req: Request, res: Response) => {
    if (discovering) {
      res.status(409).json({ detail: 'Une recherche de proxys publics est déjà en cours.' });
      return;
    }
    const b = req.body || {};
    void runDiscovery(Math.max(1, Math.min(25, Number(b.target_alive || 5))), Math.max(60, Math.min(900, Number(b.max_candidates || 360))), b.replace_dead !== false);
    res.json({ ok: true, discovering: true, status_text: discoverStatus });
  });

  app.post('/api/proxies/discover/stop', requireAuth, requireStaff, (_req: Request, res: Response) => {
    discoverCancel = true;
    res.json({ ok: true, stopped: discovering });
  });

  app.post('/api/proxies/auto-refresh', requireAuth, requireAdmin, (req: Request, res: Response) => {
    const b = req.body || {};
    store.data.auto_pool = {
      ...store.data.auto_pool,
      enabled: Boolean(b.enabled),
      interval_seconds: Math.max(60, Number(b.interval_seconds || 300)),
      target_alive: Math.max(1, Math.min(25, Number(b.target_alive || 5))),
      max_candidates: Math.max(60, Math.min(900, Number(b.max_candidates || 360))),
    };
    store.save();
    res.json({ ok: true, config: store.data.auto_pool });
  });

  app.get('/api/sessions', requireAuth, requireStaff, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const list = store.listSessions();
    if (u.role === 'admin') {
      res.json(list);
      return;
    }
    res.json(list.filter((s) => s.owner_id == null || Number(s.owner_id) === u.id).map(redactSession));
  });

  app.post('/api/sessions', requireAuth, requireStaff, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const b = req.body || {};
    if (!b.name) {
      res.status(400).json({ detail: 'Nom requis' });
      return;
    }
    const session = store.createSession({ ...b, owner_id: u.id, owner_name: u.username });
    emitLog('INFO', `Session isolée créée : ${session.name} (${session.method_type})`, null, u.id);
    res.json(u.role === 'admin' ? session : redactSession(session));
  });

  app.post('/api/sessions/:sessionId/check-ip', requireAuth, requireStaff, async (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const sid = Number(req.params.sessionId);
    const s = store.getSession(sid);
    if (!s) {
      res.status(404).json({ detail: 'Session introuvable.' });
      return;
    }
    if (!canAccessRecord(u, s.owner_id, true)) {
      res.status(403).json({ detail: 'Accès interdit à cette session.' });
      return;
    }
    const r = await probeHttpEgress(s.proxy_url || '', s.local_address || '', 1);
    store.updateSession(sid, {
      last_public_ip: r.ip || '',
      last_latency_ms: r.latency_ms,
      ip_verified_at: nowSec(),
      connection_state: r.ok ? 'Connecté' : 'Erreur',
    });
    res.json(r);
  });

  app.get('/api/sessions/:sessionId/history', requireAuth, requireStaff, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const sid = Number(req.params.sessionId);
    const s = store.getSession(sid);
    if (!s) {
      res.status(404).json({ detail: 'Session introuvable.' });
      return;
    }
    if (!canAccessRecord(u, s.owner_id, true)) {
      res.status(403).json({ detail: 'Accès interdit à cette session.' });
      return;
    }
    res.json(store.getSessionHistory(sid));
  });

  app.delete('/api/sessions/:sessionId', requireAuth, requireStaff, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const sid = Number(req.params.sessionId);
    const s = store.getSession(sid);
    if (!s) {
      res.status(404).json({ detail: 'Session introuvable.' });
      return;
    }
    if (!canAccessRecord(u, s.owner_id, false)) {
      res.status(403).json({ detail: 'Accès interdit à cette session.' });
      return;
    }
    if (!store.deleteSession(sid)) {
      res.status(400).json({ detail: 'Impossible de supprimer.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/settings/supabase', requireAuth, requireAdmin, (req: Request, res: Response) => {
    const b = req.body || {};
    store.data.supabase = {
      ...store.data.supabase,
      url: String(b.url || '').trim().replace(/\/+$/, ''),
      key: String(b.key || '').trim(),
      enabled: Boolean(b.enabled && String(b.url || '').trim() && String(b.key || '').trim()),
    };
    store.save();
    res.json({ ...store.data.supabase, key: store.data.supabase.key ? '***' : '' });
  });

  app.get('/api/storage/postgres', requireAuth, requireAdmin, (_req: Request, res: Response) => {
    res.json(
      pgStore?.getStatus() || {
        configured: false,
        connected: false,
        maskedUrl: '',
        host: '',
        database: '',
        lastSyncAt: null,
        lastError: '',
      }
    );
  });

  app.post('/api/storage/postgres/sync', requireAuth, requireAdmin, async (_req: Request, res: Response) => {
    if (!pgStore) {
      res.status(400).json({ detail: 'Module PostgreSQL non initialisé.' });
      return;
    }
    if (!pgStore.isConnected()) {
      await pgStore.bootstrap();
    }
    if (!pgStore.isConnected()) {
      res.status(503).json({
        detail: pgStore.getStatus().lastError || 'DATABASE_URL non configuré ou base injoignable.',
        status: pgStore.getStatus(),
      });
      return;
    }
    const ok = await pgStore.syncAllNow(store.data, youngboy.getSnapshot());
    res.json({ ok, status: pgStore.getStatus() });
  });

  app.get('/api/accounts', requireAuth, (req: Request, res: Response) => {
    store.purgeExpiredAccounts();
    const u = getAuthUser(req);
    const list = store.listAccounts(200);
    res.json(u.role === 'admin' ? list : list.filter((a) => canAccessAccount(u, a)));
  });

  app.post('/api/accounts', requireAuth, async (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const gate = youngboy.checkCreationAllowed({
      role: u.role,
      user: u,
      chatId: u.telegramChatId,
      channel: 'web',
    });
    if (!gate.ok) {
      res.status(429).json({ detail: gate.reason, quota: gate.summary });
      return;
    }
    const acc = store.saveAccount({
      ...(req.body || {}),
      owner_id: u.id,
      owner_name: u.username,
      owner_role: u.role,
      telegram_chat_id: u.telegramChatId || '',
      source: 'web',
    });
    youngboy.recordCreationSuccess({ role: u.role, user: u, chatId: u.telegramChatId });
    await store.syncAccountToSupabase(acc);
    void telegramBot.notifyCreation('ssh', acc);
    emitLog('INFO', `Compte enregistré via API (${u.username}) : ${acc.full_username} @ ${acc.server_address}`, null, u.id);
    res.json(acc);
  });

  app.get('/api/project/export-zip', requireAuth, requireAdmin, (_req: Request, res: Response) => {
    try {
      const zipBuf = buildProjectZip(appRoot);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="youngboy-engine-complete.zip"');
      res.send(zipBuf);
    } catch (err: any) {
      res.status(500).json({ detail: err?.message || 'Erreur génération ZIP' });
    }
  });

  app.get('/api/test-samples/:format', requireAuth, requireStaff, (req: Request, res: Response) => {
    const fmt = String(req.params.format || 'npvs').toLowerCase() === 'dark' ? 'dark' : 'npvs';
    const samplePath = path.join(appRoot, 'test_configs', `test_sample.${fmt}`);
    res.type('application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="test_sample.${fmt}"`);
    if (fs.existsSync(samplePath)) {
      res.sendFile(samplePath);
      return;
    }
    const payload = buildTunnelPayload(
      DEFAULT_FRONT_HOST,
      DEFAULT_DISTRIBUTION_HOST,
      DEFAULT_BACKEND_HOST,
      DEFAULT_SSH_HOST,
      DEFAULT_PAYLOAD_TEMPLATE
    );
    const fallback =
      fmt === 'npvs'
        ? buildNpvsConfig({
            label: 'YoungBoy_Sample',
            sshhost: DEFAULT_SSH_HOST,
            port: 80,
            sshuser: 'danaelssh-sample01',
            sshpass: 'SamplePass1234',
            payload,
          })
        : buildDarkConfig({
            label: 'YoungBoy_Sample',
            sshhost: DEFAULT_SSH_HOST,
            port: 80,
            sshuser: 'danaelssh-sample01',
            sshpass: 'SamplePass1234',
            front: DEFAULT_FRONT_HOST,
            payload,
          });
    res.send(fallback);
  });

  app.get('/api/accounts/export', requireAuth, (req: Request, res: Response) => {
    store.purgeExpiredAccounts();
    const u = getAuthUser(req);
    const fmt = String(req.query.format || 'json');
    const allAccounts = store.listAccounts(500);
    const accounts = u.role === 'admin' ? allAccounts : allAccounts.filter((a) => canAccessAccount(u, a));
    if (fmt === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="danael_accounts.json"');
      res.json(accounts);
      return;
    }
    if (fmt === 'csv') {
      const fields = [
        'id', 'session_name', 'method_type', 'full_username', 'password', 'uuid', 'server_name',
        'server_city', 'server_address', 'port', 'protocol', 'expires_at',
        'public_ip_used', 'ssh_payload', 'vmess_ws_uri', 'vmess_wss_uri',
        'vless_ws_uri', 'vless_wss_uri', 'created_at',
      ];
      const esc = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const csvLines = [fields.join(',')];
      for (const acc of accounts) csvLines.push(fields.map((f) => esc(acc[f])).join(','));
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="danael_accounts.csv"');
      res.send(csvLines.join('\n'));
      return;
    }

    const lines: string[] = [];
    for (const acc of accounts) {
      lines.push(`=== ${acc.full_username} (${acc.server_name} - ${acc.server_city}) ===`);
      lines.push(`Session     : ${acc.session_name || ''} (${acc.method_type || ''})`);
      lines.push(`Login       : ${acc.full_username}`);
      lines.push(`Mot de passe: ${acc.password}`);
      if (acc.uuid) lines.push(`UUID V2Ray  : ${acc.uuid}`);
      lines.push(`Serveur     : ${acc.server_address}`);
      lines.push(`Ports       : ${acc.port}`);
      lines.push(`Protocole   : ${acc.protocol}`);
      lines.push(`Expiration  : ${acc.expires_at}`);
      lines.push(`IP Session  : ${acc.public_ip_used || 'n/d'}`);
      if (acc.ssh_payload) lines.push(`SSH Payload : ${acc.ssh_payload}`);
      if (acc.vless_ws_uri) lines.push(`VLESS WS 80 : ${acc.vless_ws_uri}`);
      if (acc.vless_wss_uri) lines.push(`VLESS WSS 443: ${acc.vless_wss_uri}`);
      if (acc.vmess_ws_uri) lines.push(`VMESS WS 80 : ${acc.vmess_ws_uri}`);
      if (acc.vmess_wss_uri) lines.push(`VMESS WSS 443: ${acc.vmess_wss_uri}`);
      lines.push('');
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="danael_accounts.txt"');
    res.send(lines.join('\n'));
  });

  app.get('/api/accounts/:accountId/export', requireAuth, (req: Request, res: Response) => {
    store.purgeExpiredAccounts();
    const u = getAuthUser(req);
    const accId = Number(req.params.accountId);
    const fmt = String(req.query.format || 'npvs').toLowerCase();
    const rawHost = String(req.query.sshhost || req.query.host || '').trim();
    const rawFront = String(req.query.front || '').trim();
    const sshHostOverride = rawHost ? normalizeSshHost(rawHost) : undefined;
    const frontOverride = rawFront && isValidHostname(rawFront) ? rawFront : undefined;
    const acc = store.listAccounts(500).find((a) => Number(a.id) === accId);
    if (!acc) {
      res.status(404).json({ detail: 'Compte introuvable.' });
      return;
    }
    if (!canAccessAccount(u, acc)) {
      res.status(403).json({ detail: 'Accès interdit à ce compte.' });
      return;
    }
    const safeName = String(acc.full_username || `danael_${acc.id}`).replace(/[^\w-]/g, '_');
    if (fmt === 'dark') {
      res.type('application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeName}.dark"`);
      res.send(buildDarkFromDanaelAccount(acc as any, sshHostOverride, frontOverride));
      return;
    }
    res.type('application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}.npvs"`);
    res.send(buildNpvsFromDanaelAccount(acc as any, sshHostOverride, frontOverride));
  });

  app.delete('/api/accounts/:accountId', requireAuth, (req: Request, res: Response) => {
    const u = getAuthUser(req);
    const accId = Number(req.params.accountId);
    const acc = store.listAccounts(500).find((a) => Number(a.id) === accId);
    if (!acc) {
      res.status(404).json({ detail: 'Compte introuvable.' });
      return;
    }
    if (!canAccessAccount(u, acc)) {
      res.status(403).json({ detail: 'Accès interdit à ce compte.' });
      return;
    }
    store.deleteAccount(accId);
    res.json({ ok: true });
  });

  function attachWebSocket(server: http.Server): void {
    const wss = new WebSocketServer({ noServer: true });
    wss.on('connection', (ws, req) => {
      let authTimeout: NodeJS.Timeout | null = null;
      const cookieUser = authenticateRequest(req as any);

      const registerAuthorized = (user: YbUser) => {
        if (authTimeout) {
          clearTimeout(authTimeout);
          authTimeout = null;
        }
        wsClients.set(ws, { userId: user.id, role: user.role, username: user.username });
        try {
          ws.send(JSON.stringify({ type: 'auth_ok', role: user.role, username: user.username }));
        } catch {
          // ignore
        }
      };

      if (cookieUser) {
        registerAuthorized(cookieUser);
      } else {
        authTimeout = setTimeout(() => {
          if (!wsClients.has(ws)) {
            ws.close(4401, 'Authentification requise');
          }
        }, 5000);
        ws.once('message', (raw) => {
          try {
            const msg = JSON.parse(raw.toString('utf8'));
            if (msg?.type === 'auth' && typeof msg.token === 'string') {
              const user = verifyToken(msg.token);
              if (user) {
                registerAuthorized(user);
                return;
              }
            }
          } catch {
            // ignore
          }
          if (authTimeout) clearTimeout(authTimeout);
          ws.close(4401, 'Jeton invalide');
        });
      }

      ws.on('close', () => {
        if (authTimeout) clearTimeout(authTimeout);
        wsClients.delete(ws);
      });
      ws.on('error', () => {
        if (authTimeout) clearTimeout(authTimeout);
        wsClients.delete(ws);
      });
    });
    server.on('upgrade', (req, socket, head) => {
      if ((req.url || '').startsWith('/ws/logs')) {
        wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
      } else {
        socket.destroy();
      }
    });
  }

  return {
    app,
    attachWebSocket,
    shutdownBot: () => telegramBot.stop(),
    flushPersistence: async () => {
      if (pgStore) {
        await pgStore.flushPending();
        await pgStore.closePool();
      }
    },
  };
}
