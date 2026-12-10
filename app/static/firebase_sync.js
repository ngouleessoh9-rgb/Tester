import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
} from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-auth.js';
import {
  getFirestore,
  collection,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  setDoc,
  query,
  where,
  limit,
  serverTimestamp,
} from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-firestore.js';

const OperationType = {
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write',
};

let app = null;
let auth = null;
let db = null;
let googleProvider = null;
let authReady = false;
let currentUser = null;
const listeners = new Set();

function notifyListeners() {
  const snapshot = getFirebaseStatus();
  for (const fn of listeners) {
    try {
      fn(snapshot);
    } catch {
      // ignore listener errors
    }
  }
}

function handleFirestoreError(error, operationType, path) {
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth?.currentUser?.uid ?? null,
      email: auth?.currentUser?.email ?? null,
      emailVerified: auth?.currentUser?.emailVerified ?? null,
      isAnonymous: auth?.currentUser?.isAnonymous ?? null,
      tenantId: auth?.currentUser?.tenantId ?? null,
      providerInfo:
        auth?.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  if (!db) return;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

async function ensurePrivateProfile(user) {
  if (!db || !user || !user.emailVerified) return;
  const uid = user.uid;
  const profileRef = doc(db, 'users', uid, 'private', 'info');
  try {
    const snap = await getDoc(profileRef);
    const email = String(user.email || 'user@example.com').slice(0, 256);
    const displayName = String(user.displayName || email.split('@')[0] || 'Utilisateur').slice(0, 128);
    if (!snap.exists()) {
      await setDoc(profileRef, {
        uid,
        email,
        displayName,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `users/${uid}/private/info`);
  }
}

function sanitizeDocId(raw) {
  const clean = String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '_');
  return clean.slice(0, 120) || 'doc_1';
}

function isValidHost(h) {
  return typeof h === 'string' && h.length >= 1 && h.length <= 253 && /^[a-zA-Z0-9.-]+$/.test(h);
}

export function getFirebaseStatus() {
  return {
    configured: Boolean(db),
    authReady,
    signedIn: Boolean(currentUser),
    emailVerified: Boolean(currentUser?.emailVerified),
    user: currentUser
      ? {
          uid: currentUser.uid,
          email: currentUser.email || '',
          displayName: currentUser.displayName || '',
        }
      : null,
  };
}

export function onFirebaseStatusChange(cb) {
  listeners.add(cb);
  cb(getFirebaseStatus());
  return () => listeners.delete(cb);
}

export async function signInWithGoogle() {
  if (!auth || !googleProvider) throw new Error('Firebase non initialisé.');
  const res = await signInWithPopup(auth, googleProvider);
  if (res.user) await ensurePrivateProfile(res.user);
  notifyListeners();
  return res.user;
}

export async function signOutFirebase() {
  if (!auth) return;
  await signOut(auth);
  notifyListeners();
}

export async function syncAccountsToFirestore(localAccounts) {
  if (!db || !authReady || !currentUser || !currentUser.emailVerified) {
    return { synced: 0, remoteCount: 0, skipped: true };
  }
  const uid = currentUser.uid;
  const colPath = 'danael_accounts';
  const existingMap = new Map();

  try {
    const q = query(collection(db, colPath), where('ownerId', '==', uid), limit(100));
    const snap = await getDocs(q);
    for (const d of snap.docs) {
      existingMap.set(d.id, d.data());
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, colPath);
  }

  let synced = 0;
  for (const acc of localAccounts || []) {
    const docId = sanitizeDocId(`acc_${uid.slice(0, 12)}_${acc.full_username || acc.id}`);
    if (existingMap.has(docId)) continue;

    const payload = {
      ownerId: uid,
      localId: Number.isInteger(Number(acc.id)) ? Number(acc.id) : 0,
      username: String(acc.username || acc.full_username || 'user').slice(0, 64),
      full_username: String(acc.full_username || 'danaelssh-user').slice(0, 128),
      password: String(acc.password || '******').slice(0, 128),
      uuid: String(acc.uuid || '').slice(0, 64),
      server_key: String(acc.server_key || '').slice(0, 32),
      server_name: String(acc.server_name || '').slice(0, 64),
      server_city: String(acc.server_city || '').slice(0, 64),
      server_address: String(acc.server_address || 'cloudfront.net').slice(0, 253),
      port: String(acc.port || '80 / 443').slice(0, 32),
      protocol: String(acc.protocol || 'SSH WebSocket / VMESS / VLESS').slice(0, 64),
      ssh_payload: String(acc.ssh_payload || '').slice(0, 1024),
      vmess_ws_uri: String(acc.vmess_ws_uri || '').slice(0, 1024),
      vmess_wss_uri: String(acc.vmess_wss_uri || '').slice(0, 1024),
      vless_ws_uri: String(acc.vless_ws_uri || '').slice(0, 1024),
      vless_wss_uri: String(acc.vless_wss_uri || '').slice(0, 1024),
      expires_at: String(acc.expires_at || '').slice(0, 64),
      public_ip_used: String(acc.public_ip_used || '').slice(0, 64),
      source: acc.session_name?.toLowerCase().includes('telegram') ? 'telegram' : 'web',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };

    try {
      await setDoc(doc(db, colPath, docId), payload);
      synced += 1;
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${colPath}/${docId}`);
    }
  }

  return { synced, remoteCount: existingMap.size + synced, skipped: false };
}

export async function syncYoungBoyProfilesToFirestore(profiles) {
  if (!db || !authReady || !currentUser || !currentUser.emailVerified) {
    return { synced: 0, skipped: true };
  }
  const uid = currentUser.uid;
  const colPath = 'youngboy_profiles';
  const existingIds = new Set();

  try {
    const q = query(collection(db, colPath), where('ownerId', '==', uid), limit(100));
    const snap = await getDocs(q);
    for (const d of snap.docs) existingIds.add(d.id);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, colPath);
  }

  let synced = 0;
  for (const p of profiles || []) {
    if (!isValidHost(p.sshhost) || !isValidHost(p.front) || !isValidHost(p.distribution) || !isValidHost(p.backend)) {
      continue;
    }
    const docId = sanitizeDocId(`yb_${uid.slice(0, 12)}_${p.id}`);
    if (existingIds.has(docId)) continue;

    const payload = {
      ownerId: uid,
      localId: String(p.id).slice(0, 64),
      label: String(p.label || 'Config').slice(0, 80),
      app: p.app === 'dark' ? 'dark' : 'npvs',
      sshhost: String(p.sshhost).slice(0, 253),
      port: Math.max(1, Math.min(65535, Math.trunc(Number(p.port || 80)))),
      sshuser: String(p.sshuser || 'user').slice(0, 128),
      front: String(p.front).slice(0, 253),
      distribution: String(p.distribution).slice(0, 253),
      backend: String(p.backend).slice(0, 253),
      status: Number(p.expires || 0) <= Date.now() ? 'expired' : 'active',
      expiresAtMs: Math.trunc(Number(p.expires || Date.now())),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };

    try {
      await setDoc(doc(db, colPath, docId), payload);
      synced += 1;
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${colPath}/${docId}`);
    }
  }
  return { synced, skipped: false };
}

async function initFirebase() {
  try {
    const resp = await fetch('/firebase-applet-config.json');
    if (!resp.ok) {
      authReady = true;
      notifyListeners();
      return;
    }
    const cfg = await resp.json();
    if (!cfg || !cfg.projectId || cfg.projectId === 'remixed-project-id') {
      authReady = true;
      notifyListeners();
      return;
    }
    app = initializeApp(cfg);
    auth = getAuth(app);
    db = getFirestore(app, cfg.firestoreDatabaseId);
    googleProvider = new GoogleAuthProvider();
    if (typeof window !== 'undefined') {
      void testConnection();
    }
    onAuthStateChanged(auth, async (user) => {
      currentUser = user;
      authReady = true;
      if (user) {
        try {
          await ensurePrivateProfile(user);
        } catch {
          // ignore if rules reject unverified user
        }
      }
      notifyListeners();
    });
  } catch {
    authReady = true;
    notifyListeners();
  }
}

window.DanaelFirebase = {
  getStatus: getFirebaseStatus,
  onChange: onFirebaseStatusChange,
  signInWithGoogle,
  signOut: signOutFirebase,
  syncAccountsToFirestore,
  syncYoungBoyProfilesToFirestore,
};

void initFirebase();
