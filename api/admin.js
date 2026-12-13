// Panel de control privado de L'Atelier.
// Usuario y contraseña únicos, guardados solo en el servidor
// (hash scrypt en la base de datos, RLS sin políticas). La sesión es
// una cookie HttpOnly firmada; nada se guarda en el navegador.
const crypto = require('crypto');
const { securityHeaders, sameOrigin, readBody, parseCookies, clientIp } = require('./_lib');

const SUPABASE_URL = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
const SESSION_MS = 8 * 3600 * 1000;

async function db(method, path, body) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
      'Content-Type': 'application/json',
      Prefer: 'return=representation,resolution=merge-duplicates',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`db ${res.status}`);
  return text ? JSON.parse(text) : null;
}

async function adminConfig() {
  const rows = await db('GET', 'admin_config?id=eq.1&select=*');
  return rows && rows[0] ? rows[0] : null;
}

function sign(secret, exp) {
  return crypto.createHmac('sha256', secret).update(String(exp)).digest('hex');
}

async function isAdmin(req) {
  const cookie = parseCookies(req).latelier_admin;
  if (!cookie) return false;
  const [exp, sig] = cookie.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const cfg = await adminConfig().catch(() => null);
  if (!cfg) return false;
  const expected = sign(cfg.session_secret, exp);
  return sig.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

const loginAttempts = new Map();

module.exports = async (req, res) => {
  securityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  try {
    let body = null;
    if (req.method === 'POST') {
      if (!sameOrigin(req)) { res.status(403).json({ ok: false }); return; }
      body = await readBody(req);
      if (body.action === 'login') {
        const ip = clientIp(req);
        const now = Date.now();
        const attempts = (loginAttempts.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
        if (attempts.length >= 5) {
          res.status(429).json({ ok: false, error: 'Demasiados intentos. Espere 15 minutos.' });
          return;
        }
        const cfg = await adminConfig();
        const userOk = cfg && String(body.username || '').length <= 64 && String(body.username || '') === cfg.username;
        const hash = cfg
          ? crypto.scryptSync(String(body.password || '').slice(0, 128), Buffer.from(cfg.password_salt, 'hex'),
              64, { N: 16384, r: 8, p: 1 }).toString('hex')
          : '';
        const passOk = cfg && hash.length === cfg.password_hash.length &&
          crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(cfg.password_hash));
        if (!userOk || !passOk) {
          attempts.push(now);
          loginAttempts.set(ip, attempts);
          await db('POST', 'security_events', {
            actor: ip, kind: 'panel_login_fallido', detail: 'usuario o contraseña incorrectos',
          }).catch(() => {});
          res.status(401).json({ ok: false, error: 'Usuario o contraseña incorrectos.' });
          return;
        }
        const exp = Date.now() + SESSION_MS;
        res.setHeader('Set-Cookie',
          `latelier_admin=${exp}.${sign(cfg.session_secret, exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`);
        res.status(200).json({ ok: true });
        return;
      }
      if (body.action === 'logout') {
        res.setHeader('Set-Cookie',
          'latelier_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
        res.status(200).json({ ok: true });
        return;
      }
    }

    if (!(await isAdmin(req))) {
      res.status(401).json({ ok: false });
      return;
    }

    if (req.method === 'GET') {
      const [events, blocked, subscribers, links] = await Promise.all([
        db('GET', 'security_events?select=*&order=created_at.desc&limit=100'),
        db('GET', 'blocked_actors?select=*&order=created_at.desc'),
        db('GET', 'whatsapp_subscribers?select=status&limit=1000'),
        db('GET', 'whatsapp_links?select=phone,email,updated_at&order=updated_at.desc&limit=50'),
      ]);
      const counts = {};
      for (const s of subscribers || []) counts[s.status] = (counts[s.status] || 0) + 1;
      res.status(200).json({ ok: true, events, blocked, subscriberCounts: counts, links });
      return;
    }
    if (req.method === 'POST') {
      const actor = String(body.actor || '').trim();
      if (!/^(\d{1,3}(\.\d{1,3}){3}|\d{7,15})$/.test(actor)) {
        res.status(400).json({ ok: false, error: 'Actor no válido: escribe una IP o un número de WhatsApp.' });
        return;
      }
      if (body.action === 'block') {
        const hours = Math.min(Math.max(Number(body.hours) || 24, 1), 24 * 30);
        await db('POST', 'blocked_actors?on_conflict=actor', {
          actor,
          reason: String(body.reason || 'Bloqueo manual').slice(0, 200),
          blocked_until: new Date(Date.now() + hours * 3600 * 1000).toISOString(),
        });
      } else if (body.action === 'unblock') {
        await db('DELETE', `blocked_actors?actor=eq.${encodeURIComponent(actor)}`);
      } else {
        res.status(400).json({ ok: false });
        return;
      }
      res.status(200).json({ ok: true });
      return;
    }
    res.status(405).json({ ok: false });
  } catch {
    res.status(500).json({ ok: false, error: 'No se pudo cargar el panel.' });
  }
};
