# Déploiement Railway — YoungBoy Engine & Danael Automation Suite

Ce guide décrit étape par étape comment déployer le projet complet sur **Railway** avec **stockage permanent PostgreSQL (Supabase)**, chiffrement AES-256-GCM, rétention 4 jours et bot Telegram toujours actif.

## 1. Préparation du dépôt
1. Téléchargez et décompressez `youngboy-engine-complete.zip` dans un dossier (tous les fichiers sont déjà prêts à la racine).
2. Vérifiez que ces fichiers sont présents à la racine :
   - `Dockerfile`, `railway.json`, `.dockerignore`
   - `package.json`, `tsconfig.json`, `vite.config.ts`
   - `server.ts`, `server_engine.ts`, `youngboy_module.ts`, `telegram_bot.ts`, `postgres_store.ts`, `project_zip.ts`
   - `.env.example`
3. Poussez ce dossier vers votre dépôt GitHub (ou utilisez `railway up` directement depuis le dossier).

## 2. Création du projet sur Railway
1. Connectez-vous sur [railway.app](https://railway.app) → **New Project** → **Deploy from GitHub repo** (ou `railway up` via CLI).
2. Railway lit automatiquement **`railway.json`** et **`Dockerfile`** :
   - Build : `npm install` + `npm run build` (compile `vite` + `dist/server.js`).
   - Start : `node dist/server.js`.
   - Healthcheck : `GET /api/ping`.
   - Railway injecte automatiquement `PORT` ; le serveur écoute sur `0.0.0.0:${PORT || 3000}`.

## 3. Stockage permanent PostgreSQL / Supabase (`DATABASE_URL`)
Pour conserver vos comptes Admin, Adjoints, configurations `.npvs`/`.dark`, comptes SSH, historiques, logs d'audit et utilisateurs publics même après un redémarrage ou redéploiement :

1. Dans Railway → **Variables**, ajoutez **`DATABASE_URL`** avec votre URI PostgreSQL Supabase :
   - Format direct Supabase : `postgresql://postgres:VOTRE_MOT_DE_PASSE@db.<ref>.supabase.co:5432/postgres` (attention : `.supabase.co` avec `:5432/postgres`, pas `.supabase.com`).
   - **Recommandé (IPv4 Railway)** : Dans Supabase → **Connect → Session Pooler** (ou Transaction Pooler), copiez l'URI IPv4 compatible (`postgresql://postgres.<ref>:VOTRE_MOT_DE_PASSE@aws-0-<region>.pooler.supabase.com:5432/postgres`).
2. Dès le démarrage, le moteur crée automatiquement les tables PostgreSQL (`yb_kv_state`, `yb_users`, `yb_accounts`, `yb_profiles`, `yb_public_users`, `yb_history`, `yb_audit_logs`), restaure l'état existant et synchronise chaque modification en temps réel.
3. *(Optionnel)* Vous pouvez aussi monter un volume Railway sur `/app/data` (`DANAEL_DATA_DIR="/app/data"`).

## 4. Variables d'environnement dans Railway (**Variables**)
- `DATABASE_URL` : URI PostgreSQL Supabase pour le stockage permanent.
- `ADMIN_USERNAME` : Identifiant administrateur principal (ex. `jorel`).
- `ADMIN_PASSWORD` : Mot de passe administrateur robuste.
- `DATA_KEY` : Clé secrète aléatoire (32+ caractères) pour le chiffrement AES-256-GCM des mots de passe SSH.
- `SESSION_SECRET` : Clé secrète aléatoire pour la signature de session.
- `APP_URL` : URL publique HTTPS générée par Railway (ex. `https://votre-app.up.railway.app`).
- `TELEGRAM_BOT_TOKEN` : Token fourni par `@BotFather`.
- `TELEGRAM_ADMIN_CHAT_IDS` / `TELEGRAM_ALLOWED_CHAT_IDS` : Chat IDs administrateurs séparés par des virgules (utilisez `/myid`).
- `TELEGRAM_WEBHOOK_SECRET` : Secret aléatoire pour sécuriser `/api/telegram/webhook`.
- `TELEGRAM_MODE` : `webhook` (recommandé sur Railway) ou `auto`.

## 5. Activation du Bot Telegram & Vérification
1. Générez un domaine public dans Railway → **Settings → Networking → Generate Domain**, puis copiez-le dans `APP_URL`.
2. Vérifiez `GET https://<votre-domaine>/api/ping` → doit répondre `{"ok": true, "runtime": "node"}`.
3. Connectez-vous sur l'interface Admin → section **07. Configuration** pour vérifier que **PostgreSQL Permanent** affiche ✅ actif.
