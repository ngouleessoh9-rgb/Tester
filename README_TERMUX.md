# Danael.fun Automation — Installation Termux (Android) & Linux (Python pur + JSON)

Application Python 100 % compatible **Android + Termux** sans Docker, sans PostgreSQL et sans navigateur Chromium requis.

## 1. Installation sur Android Termux

```bash
pkg update -y && pkg upgrade -y
pkg install -y python git openssl libffi
python -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Lancement dans Termux :

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Ouvrez ensuite `http://127.0.0.1:8001` dans Chrome sur votre téléphone Android.

## 2. Stockage local JSON & Supabase facultatif

- Toutes les données (sessions isolées, `cookies.json`, historique par session, comparatif IP, comptes générés, logs) sont enregistrées localement dans `data/store.json` et `data/sessions/session_<id>/`.
- Optionnel : renseignez `SUPABASE_URL` et `SUPABASE_KEY` (ou via l'interface Web) pour synchroniser les comptes via l'API REST Supabase sans installer PostgreSQL.

## 3. Gestion des méthodes IP sur Android + Termux

- **Connexion directe IPv4 / Données mobiles 4G-5G** : fonctionne nativement dans Termux. Sur Android, la bascule Mode Avion change l'IP CGNAT mobile.
- **Proxies HTTP / HTTPS / SOCKS5 / Résidentiel / Rotatif** : support natif via `httpx[socks]` (`socksio`). Chaque session isolée utilise son propre proxy et son propre fichier `cookies.json`.
- **VPN (WireGuard / OpenVPN Android)** : Termux sans root ne peut pas créer `/dev/net/tun` ; lancez l'application Android officielle (WireGuard / OpenVPN) en amont et Termux utilisera automatiquement la route `tun0`.
- **IPv6** : `danael.fun` ne publie pas d'enregistrement DNS `AAAA` (`159.195.15.192` en IPv4 uniquement), donc l'IPv6 pur est incompatible avec la cible.
