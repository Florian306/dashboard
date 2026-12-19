import http from 'node:http';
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

async function getSystemStats() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = Math.max(0, totalMem - freeMem);
  const swap = getSwapInfo();
  const disk = getDiskInfo('/hostfs');
  const cpus = os.cpus().length;
  const load = os.loadavg();
  const containers = await getDockerContainers();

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

  // Common security headers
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

  if (pathname === '/api/stats' && req.method === 'GET') {
    const user = verifySession(req);
    if (!user) return sendJson(res, 401, { error: 'Nicht angemeldet.' });
    const stats = await getSystemStats();
    return sendJson(res, 200, { user, ...stats });
  }

  if (pathname === '/api/health' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true });
  }

  // Static / HTML routing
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
  console.log(`Digitalarchiv Dashboard listening on :${PORT}`);
});
