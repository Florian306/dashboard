import http from 'node:http';
import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_COOKIE = 'da_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const PUBLIC_DIR = path.join(__dirname, 'public');
const DOCKER_SOCKET = '/var/run/docker.sock';
const BACKUP_DIR = '/mysql-backups';
const PROJECTS_FILE = path.join(__dirname, 'projects.json');
const NOTES_FILE = '/data/notes.json';

fs.mkdirSync(path.dirname(NOTES_FILE), { recursive: true });

// Simple in-memory rate limit for login attempts
const loginAttempts = new Map();
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000;

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function isRateLimited(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return false;
  if (Date.now() - rec.first > WINDOW_MS) {
    loginAttempts.delete(ip);
    return false;
  }
  return rec.count >= MAX_ATTEMPTS;
}

function recordFailure(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec || Date.now() - rec.first > WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, first: Date.now() });
  } else {
    rec.count += 1;
  }
}

function clearFailures(ip) {
  loginAttempts.delete(ip);
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken(username) {
  const exp = Date.now() + SESSION_TTL_MS;
  const payload = Buffer.from(JSON.stringify({ u: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySession(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.split(';').map(s => s.trim()).find(s => s.startsWith(`${SESSION_COOKIE}=`));
  if (!match) return null;
  const token = match.slice(SESSION_COOKIE.length + 1);
  const dot = token.indexOf('.');
  if (dot < 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (!safeEqual(sig, expectedSig)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
    return data.u;
  } catch {
    return null;
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 64 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        resolve({});
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function loadProjects() {
  try {
    return JSON.parse(fs.readFileSync(PROJECTS_FILE, 'utf8'));
  } catch {
    return [];
  }
}

function getDockerContainers() {
  return new Promise((resolve) => {
    if (!fs.existsSync(DOCKER_SOCKET)) return resolve([]);
    const req = http.request(
      {
        socketPath: DOCKER_SOCKET,
        path: '/containers/json?all=1',
        method: 'GET',
      },
      (res) => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          try {
            const list = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const mapped = list.map(c => ({
              name: (c.Names && c.Names[0] ? c.Names[0].replace(/^\//, '') : c.Id.slice(0, 12)),
              image: c.Image,
              state: c.State,
              status: c.Status,
            })).sort((a, b) => a.name.localeCompare(b.name));
            resolve(mapped);
          } catch {
            resolve([]);
          }
        });
      }
    );
    req.on('error', () => resolve([]));
    req.setTimeout(2500, () => {
      req.destroy();
      resolve([]);
    });
    req.end();
  });
}

function getSwapInfo() {
  try {
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
    const totalMatch = meminfo.match(/^SwapTotal:\s+(\d+)\s+kB/m);
    const freeMatch = meminfo.match(/^SwapFree:\s+(\d+)\s+kB/m);
    const total = totalMatch ? Number(totalMatch[1]) * 1024 : 0;
    const free = freeMatch ? Number(freeMatch[1]) * 1024 : 0;
    return { total, used: Math.max(0, total - free), free };
  } catch {
    return { total: 0, used: 0, free: 0 };
  }
}

function getDiskInfo(targetPath = '/hostfs') {
  try {
    const statPath = fs.existsSync(targetPath) ? targetPath : '/';
    const s = fs.statfsSync(statPath);
    const total = Number(s.blocks) * Number(s.bsize);
    const free = Number(s.bavail) * Number(s.bsize);
    return { total, used: Math.max(0, total - free), free };
  } catch {
    return { total: 0, used: 0, free: 0 };
  }
}

let prevNet = null;
function getNetworkInfo() {
  try {
    const raw = fs.readFileSync('/proc/net/dev', 'utf8');
    const lines = raw.split('\n').slice(2);
    let rxTotal = 0;
    let txTotal = 0;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('lo:')) continue;
      const parts = trimmed.split(/[:\s]+/);
      if (parts.length < 10) continue;
      rxTotal += Number(parts[1]) || 0;
      txTotal += Number(parts[9]) || 0;
    }
    const now = Date.now();
    let rxRate = 0;
    let txRate = 0;
    if (prevNet && now > prevNet.ts) {
      const dt = (now - prevNet.ts) / 1000;
      rxRate = Math.max(0, (rxTotal - prevNet.rx) / dt);
      txRate = Math.max(0, (txTotal - prevNet.tx) / dt);
    }
    prevNet = { rx: rxTotal, tx: txTotal, ts: now };
    return { rxTotal, txTotal, rxRate, txRate };
  } catch {
    return { rxTotal: 0, txTotal: 0, rxRate: 0, txRate: 0 };
  }
}

function getBackupInfo() {
  try {
    if (!fs.existsSync(BACKUP_DIR)) return { count: 0, latest: null };
    const files = fs.readdirSync(BACKUP_DIR)
      .filter(f => f.endsWith('.sql.gz') || f.endsWith('.gz'))
      .map(f => {
        const st = fs.statSync(path.join(BACKUP_DIR, f));
        return { name: f, size: st.size, mtime: st.mtime.toISOString(), mtimeMs: st.mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
    return {
      count: files.length,
      latest: files[0] || null,
    };
  } catch {
    return { count: 0, latest: null };
  }
}

let sslCache = { ts: 0, data: [] };
function checkSslCert(host) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, timeout: 3000 }, () => {
      try {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || !cert.valid_to) return resolve({ host, ok: false, daysLeft: null });
        const exp = new Date(cert.valid_to).getTime();
        const daysLeft = Math.floor((exp - Date.now()) / (1000 * 60 * 60 * 24));
        resolve({ host, ok: daysLeft > 0, daysLeft, validTo: cert.valid_to });
      } catch {
        resolve({ host, ok: false, daysLeft: null });
      }
    });
    socket.on('error', () => resolve({ host, ok: false, daysLeft: null }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ host, ok: false, daysLeft: null });
    });
  });
}

async function getSslStatus() {
  if (Date.now() - sslCache.ts < 10 * 60 * 1000 && sslCache.data.length > 0) {
    return sslCache.data;
  }
  const hosts = ['mein-digitalarchiv.de', 'lernen.mein-digitalarchiv.de', 'portainer.mein-digitalarchiv.de'];
  const results = await Promise.all(hosts.map(checkSslCert));
  sslCache = { ts: Date.now(), data: results };
  return results;
}

function loadNotes() {
  try {
    if (!fs.existsSync(NOTES_FILE)) return { text: '' };
    return JSON.parse(fs.readFileSync(NOTES_FILE, 'utf8'));
  } catch {
    return { text: '' };
  }
}

function saveNotes(text) {
  fs.writeFileSync(NOTES_FILE, JSON.stringify({ text: String(text || '').slice(0, 10000), updatedAt: new Date().toISOString() }), 'utf8');
}

async function getSystemStats() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = Math.max(0, totalMem - freeMem);
  const swap = getSwapInfo();
  const disk = getDiskInfo('/hostfs');
  const network = getNetworkInfo();
  const backup = getBackupInfo();
  const cpus = os.cpus().length;
  const load = os.loadavg();
  const [containers, ssl] = await Promise.all([getDockerContainers(), getSslStatus()]);

  return {
    hostname: os.hostname(),
    kernel: os.release(),
    uptimeSeconds: Math.floor(os.uptime()),
    cpu: {
      cores: cpus,
      load1: Number(load[0].toFixed(2)),
      load5: Number(load[1].toFixed(2)),
      load15: Number(load[2].toFixed(2)),
      percent: Math.min(100, Math.round((load[0] / Math.max(1, cpus)) * 100)),
    },
    memory: { total: totalMem, used: usedMem, free: freeMem },
    swap,
    disk,
    network,
    backup,
    ssl,
    projects: loadProjects(),
    containers,
    timestamp: new Date().toISOString(),
  };
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function serveFile(res, filename) {
  const filePath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(filePath)) {
    res.writeHead(404);
    res.end('Not Found');
    return;
  }
  const ext = path.extname(filePath);
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Cache-Control': 'no-store',
  });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  const pathname = url.pathname;
  const isSecure = req.headers['x-forwarded-proto'] === 'https';

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (pathname === '/api/login' && req.method === 'POST') {
    const ip = getClientIp(req);
    if (isRateLimited(ip)) {
      return sendJson(res, 429, { error: 'Zu viele Versuche. Bitte 15 Minuten warten.' });
    }
    const body = await readJsonBody(req);
    const userOk = safeEqual(body.username || '', ADMIN_USER);
    const passOk = ADMIN_PASSWORD.length > 0 && safeEqual(body.password || '', ADMIN_PASSWORD);
    if (!userOk || !passOk) {
      recordFailure(ip);
      return sendJson(res, 401, { error: 'Benutzername oder Passwort falsch.' });
    }
    clearFailures(ip);
    const token = createSessionToken(ADMIN_USER);
    const cookieParts = [
      `${SESSION_COOKIE}=${token}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    ];
    if (isSecure) cookieParts.push('Secure');
    return sendJson(res, 200, { ok: true, user: ADMIN_USER }, { 'Set-Cookie': cookieParts.join('; ') });
  }

  if (pathname === '/api/logout' && req.method === 'POST') {
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` }
    );
  }

  if (pathname === '/api/health' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/stats' && req.method === 'GET') {
    const user = verifySession(req);
    if (!user) return sendJson(res, 401, { error: 'Nicht angemeldet.' });
    const stats = await getSystemStats();
    return sendJson(res, 200, { user, ...stats });
  }

  if (pathname === '/api/notes' && req.method === 'GET') {
    const user = verifySession(req);
    if (!user) return sendJson(res, 401, { error: 'Nicht angemeldet.' });
    return sendJson(res, 200, loadNotes());
  }

  if (pathname === '/api/notes' && req.method === 'POST') {
    const user = verifySession(req);
    if (!user) return sendJson(res, 401, { error: 'Nicht angemeldet.' });
    const body = await readJsonBody(req);
    saveNotes(body.text || '');
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/db-login' && req.method === 'GET') {
    const user = verifySession(req);
    if (!user) {
      res.writeHead(302, { Location: '/login' });
      return res.end();
    }
    const target = url.searchParams.get('target') || '';
    const allowed = {
      lernplattform: { username: 'lernplattform', db: 'lernplattform' },
      app: { username: 'appuser', db: 'app' },
      root: { username: 'root', db: '' },
    };
    const meta = allowed[target];
    const ssoSecret = process.env.DB_SSO_SECRET || '';
    if (!meta || !ssoSecret) {
      return sendJson(res, 400, { error: 'Unbekannte Datenbank oder DB_SSO_SECRET fehlt.' });
    }
    const payload = Buffer.from(JSON.stringify({ target, exp: Date.now() + 30000 })).toString('base64url');
    const sig = crypto.createHmac('sha256', ssoSecret).update(payload).digest('base64url');
    const dbParam = meta.db ? `&db=${encodeURIComponent(meta.db)}` : '';
    const location = `https://db.mein-digitalarchiv.de/?server=mysql&username=${encodeURIComponent(meta.username)}${dbParam}&auto_token=${payload}.${sig}`;
    res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
    return res.end();
  }

  const user = verifySession(req);
  if (pathname === '/login') {
    if (user) {
      res.writeHead(302, { Location: '/' });
      return res.end();
    }
    return serveFile(res, 'login.html');
  }

  if (pathname === '/') {
    if (!user) {
      res.writeHead(302, { Location: '/login' });
      return res.end();
    }
    return serveFile(res, 'index.html');
  }

  if (pathname === '/style.css') {
    return serveFile(res, 'style.css');
  }

  res.writeHead(404);
  res.end('Not Found');
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Digitalarchiv Control Center v2 listening on :${PORT}`);
});
