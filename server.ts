import 'dotenv/config';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import express from 'express';
import { createDanaelNodeApp } from './server_engine.js';
import { PostgresPersistence } from './postgres_store.js';

const APP_ROOT = process.cwd();
const FASTAPI_PORT = Number(process.env.APP_PORT || 8001);
const PYLIBS_DIR = '/tmp/danael-pylibs';
const USE_PYTHON_BACKEND = process.env.DANAEL_USE_PYTHON === '1';

function resolveListenPort(): number {
  const portArgIdx = process.argv.indexOf('--port');
  if (portArgIdx !== -1 && process.argv[portArgIdx + 1]) {
    const parsed = Number(process.argv[portArgIdx + 1]);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  const eqArg = process.argv.find((a) => a.startsWith('--port='));
  if (eqArg) {
    const parsed = Number(eqArg.split('=')[1]);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  if (
    process.env.NGINX_PORT &&
    process.env.DEFAULT_APP_PORT &&
    process.env.PORT === process.env.NGINX_PORT
  ) {
    const parsed = Number(process.env.DEFAULT_APP_PORT);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  const envPort = Number(process.env.PORT);
  if (Number.isFinite(envPort) && envPort > 0) return envPort;
  return 3000;
}

const listenPort = resolveListenPort();

process.on('uncaughtException', (err) => {
  console.error('[server] Uncaught exception (recovered):', err?.message || err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[server] Unhandled rejection (recovered):', reason);
});

if (!USE_PYTHON_BACKEND) {
  // Fast native Node.js engine (<50ms startup, zero python3 dependency on Cloud Run / Railway)
  const dataDir = process.env.DANAEL_DATA_DIR || path.join(APP_ROOT, 'data');
  const pgStore = new PostgresPersistence(dataDir);

  (async () => {
    try {
      await pgStore.bootstrap();
    } catch (err: any) {
      console.warn('[server] PostgreSQL bootstrap warning:', err?.message || err);
    }

    const { app, attachWebSocket, shutdownBot, flushPersistence } = createDanaelNodeApp(APP_ROOT, pgStore);
    const server = http.createServer(app);
    attachWebSocket(server);
    server.listen(listenPort, '0.0.0.0', () => {
      console.log(`[server] Danael Automation (Native Node engine) listening on http://0.0.0.0:${listenPort}`);
    });

    const shutdown = async (signal: string) => {
      console.log(`[server] Received ${signal}, shutting down...`);
      shutdownBot();
      await flushPersistence().catch(() => {});
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 2500).unref();
    };
    process.on('SIGTERM', () => void shutdown('SIGTERM'));
    process.on('SIGINT', () => void shutdown('SIGINT'));
  })();
} else {
  // Optional Python / FastAPI mode (when DANAEL_USE_PYTHON=1 is set and python3 is present)
  let uvicornProc: ChildProcess | null = null;
  let isShuttingDown = false;
  let fastapiReady = false;
  let bootstrapStatus = 'Initialisation du moteur Python / FastAPI...';
  let bootstrapError = '';

  const pyEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PYTHONPATH: [APP_ROOT, PYLIBS_DIR, process.env.PYTHONPATH || ''].filter(Boolean).join(':'),
    PYTHONUNBUFFERED: '1',
    DANAEL_DATA_DIR: process.env.DANAEL_DATA_DIR || path.join(APP_ROOT, 'data'),
  };

  const checkTcpPort = (port: number): Promise<boolean> =>
    new Promise((resolve) => {
      const s = net.connect({ host: '127.0.0.1', port });
      let done = false;
      const fin = (ok: boolean) => {
        if (done) return;
        done = true;
        s.destroy();
        resolve(ok);
      };
      s.setTimeout(350);
      s.once('connect', () => fin(true));
      s.once('timeout', () => fin(false));
      s.once('error', () => fin(false));
    });

  const startPython = async () => {
    fs.mkdirSync(PYLIBS_DIR, { recursive: true });
    uvicornProc = spawn(
      'python3',
      ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(FASTAPI_PORT)],
      { cwd: APP_ROOT, env: pyEnv, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    uvicornProc.stdout?.on('data', (d: Buffer) => process.stdout.write(`[fastapi] ${d.toString()}`));
    uvicornProc.stderr?.on('data', (d: Buffer) => process.stderr.write(`[fastapi] ${d.toString()}`));
    uvicornProc.on('error', (err) => {
      bootstrapError = err.message;
    });
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline) {
      if (await checkTcpPort(FASTAPI_PORT)) {
        fastapiReady = true;
        bootstrapStatus = 'Prêt';
        return;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`FastAPI failed to start on ${FASTAPI_PORT}`);
  };

  startPython().catch((err) => {
    bootstrapError = String(err?.message || err);
  });

  const app = express();
  app.use((req, res) => {
    if (!fastapiReady) {
      res.status(503).json({ ready: false, status: bootstrapError || bootstrapStatus });
      return;
    }
    const proxyReq = http.request(
      { hostname: '127.0.0.1', port: FASTAPI_PORT, path: req.url || '/', method: req.method || 'GET', headers: req.headers },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    proxyReq.on('error', () => res.status(502).end('Service indisponible'));
    req.pipe(proxyReq);
  });

  const server = http.createServer(app);
  server.on('upgrade', (req, socket, head) => {
    if (!fastapiReady) {
      socket.destroy();
      return;
    }
    const up = net.connect({ host: '127.0.0.1', port: FASTAPI_PORT }, () => {
      const lines = [`${req.method || 'GET'} ${req.url || '/'} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      up.write(`${lines.join('\r\n')}\r\n\r\n`);
      if (head.length) up.write(head);
      up.pipe(socket);
      socket.pipe(up);
    });
    up.on('error', () => socket.destroy());
    socket.on('error', () => up.destroy());
  });

  server.listen(listenPort, '0.0.0.0', () => {
    console.log(`[server] Python proxy mode listening on http://0.0.0.0:${listenPort}`);
  });

  const shutdown = () => {
    isShuttingDown = true;
    if (uvicornProc && uvicornProc.exitCode === null) uvicornProc.kill('SIGTERM');
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
