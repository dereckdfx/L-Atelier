// L'Atelier — utilidades compartidas de servidor (Vercel Functions).
// Archivo con guion bajo: Vercel no lo expone como ruta.
// Sin dependencias. La clave anon vive solo en variables de entorno de Vercel;
// nunca se envía al navegador desde aquí.
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || '';
const SITE_URL = process.env.SITE_URL || 'https://l-atelier-kohl.vercel.app';

const ACCESS_MAX_AGE = 60 * 60; // 1 hora
const REFRESH_MAX_AGE = 60 * 60 * 24 * 7; // 7 días

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) {
      try { out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }
      catch { out[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }
    }
  });
  return out;
}

function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

function sessionCookies(accessToken, refreshToken) {
  return [
    cookie('latelier_access', accessToken, ACCESS_MAX_AGE),
    cookie('latelier_refresh', refreshToken, REFRESH_MAX_AGE),
  ];
}

function clearSessionCookies() {
  return [cookie('latelier_access', '', 0), cookie('latelier_refresh', '', 0)];
}

function securityHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendError(res, status, code, message, extra) {
  return res.status(status).json({ ok: false, error: code, message, ...(extra || {}) });
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  if (req.headers['x-real-ip']) return String(req.headers['x-real-ip']).trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

// Defensa CSRF además de SameSite=Lax: si el navegador manda Origin o
// Sec-Fetch-Site y no coincide con este sitio, se rechaza la escritura.
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'same-site' && site !== 'none') return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const host = new URL(origin).host;
    return host === req.headers.host;
  } catch { return false; }
}

// Rate limiting en memoria por instancia. No es perfecto entre instancias,
// pero frena el abuso directo; Supabase Auth aplica además sus propios límites.
const buckets = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  if (buckets.size > 5000) {
    for (const [k, v] of buckets) if (v.resetAt <= now) buckets.delete(k);
  }
  let b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    b = { count: 0, resetAt: now + windowMs };
    buckets.set(key, b);
  }
  b.count += 1;
  if (b.count > limit) {
    return { ok: false, retryAfterSec: Math.max(1, Math.ceil((b.resetAt - now) / 1000)) };
  }
  return { ok: true };
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body) {
    try { return JSON.parse(req.body); } catch { return null; }
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 16384) return null; // cuerpos pequeños: auth e historias
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return null; }
}

async function supabase(path, options = {}) {
  const headers = {
    apikey: SUPABASE_ANON_KEY,
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (options.accessToken) headers.Authorization = `Bearer ${options.accessToken}`;
  const res = await fetch(`${SUPABASE_URL}${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  return { status: res.status, data };
}

// Resuelve la sesión desde las cookies HttpOnly. Si el access token venció,
// usa el refresh token y devuelve cookies nuevas para reponerlas.
async function resolveSession(req) {
  const cookies = parseCookies(req);
  const access = cookies.latelier_access;
  const refresh = cookies.latelier_refresh;
  if (!access && !refresh) return null;
  if (access) {
    const check = await supabase('/auth/v1/user', { accessToken: access });
    if (check.status === 200 && check.data && check.data.id) {
      return { user: check.data, accessToken: access, cookiesToSet: null };
    }
  }
  if (refresh) {
    const r = await supabase('/auth/v1/token?grant_type=refresh_token', {
      method: 'POST',
      body: { refresh_token: refresh },
    });
    if (r.status === 200 && r.data && r.data.access_token && r.data.user) {
      return {
        user: r.data.user,
        accessToken: r.data.access_token,
        cookiesToSet: sessionCookies(r.data.access_token, r.data.refresh_token),
      };
    }
  }
  return { user: null, accessToken: null, cookiesToSet: clearSessionCookies() };
}

function decodeJwtPayload(token) {
  try {
    const part = String(token).split('.')[1];
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch { return null; }
}

// Registra un evento en el panel de control (solo servidor).
async function logEvent(actor, kind, detail) {
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!key) return;
  try {
    await fetch(`${SUPABASE_URL}/rest/v1/security_events`, {
      method: 'POST',
      headers: { apikey: key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor: String(actor).slice(0, 120), kind, detail }),
    });
  } catch { /* el evento nunca debe romper la petición */ }
}

module.exports = {
  logEvent,
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SITE_URL,
  parseCookies,
  sessionCookies,
  clearSessionCookies,
  securityHeaders,
  sendError,
  clientIp,
  sameOrigin,
  rateLimit,
  readBody,
  supabase,
  resolveSession,
  decodeJwtPayload,
};
