// L'Atelier — sesión con cookies HttpOnly puestas por el servidor (Vercel Functions).
// La sesión de Supabase se guarda en cookies HttpOnly + Secure + SameSite=Lax,
// inaccesibles desde JavaScript del navegador.
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || '';
const crypto = require('crypto');
const { logEvent, clientIp } = require('./_lib');

function publicCode(user) {
  if (!user || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(user.id)) return null;
  const id = Buffer.from(user.id.replace(/-/g, ''), 'hex');
  const key = crypto.createHash('sha256').update('latelier:public-link:v1:' + (process.env.LATELIER_SP_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY)).digest();
  const cipher = crypto.createCipheriv('aes-256-ecb', key, null);
  cipher.setAutoPadding(false);
  const block = Buffer.concat([cipher.update(id), cipher.final()]);
  const digest = crypto.createHmac('sha256', key).update(block).digest();
  const format = bytes => bytes.toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
  return [format(block), Date.parse(user.created_at) || 0, format(digest.subarray(0,16))].join('.');
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function supabase(path, options = {}) {
  const res = await fetch(`${SUPABASE_URL}${path}`, {
    ...options,
    headers: { apikey: SUPABASE_ANON_KEY, 'Content-Type': 'application/json', ...(options.headers || {}) },
  });
  const text = await res.text();
  let data = null; try { data = JSON.parse(text); } catch {}
  return { status: res.status, data };
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (!SUPABASE_ANON_KEY) return res.status(500).json({ error: 'config' });
  const cookies = parseCookies(req);

  if (req.method === 'POST') {
    // Guardar sesión: el cliente envía los tokens una sola vez tras iniciar sesión;
    // quedan en cookies HttpOnly y el navegador ya no los expone a JS.
    let body = req.body;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
    const { access_token, refresh_token } = body || {};
    const tokenOk = (t) => typeof t === 'string' && t.length <= 4096 &&
      /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(t);
    if (!tokenOk(access_token) || typeof refresh_token !== 'string' ||
        refresh_token.length > 512 || !/^[A-Za-z0-9._-]+$/.test(refresh_token)) {
      return res.status(400).json({ error: 'tokens' });
    }
    // Verificar que el token es válido antes de guardarlo.
    const check = await supabase('/auth/v1/user', { headers: { Authorization: `Bearer ${access_token}` } });
    if (check.status !== 200) return res.status(401).json({ error: 'invalid' });
    // Dispositivo nuevo en la cuenta: se registra y se avisa.
    try {
      const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
      if (key && check.data && check.data.id) {
        const ip = clientIp(req);
        const hash = crypto.createHash('sha256')
          .update(`${req.headers['user-agent'] || ''}|${ip}`).digest('hex');
        const r = await fetch(`${SUPABASE_URL}/rest/v1/user_devices?on_conflict=user_id,device_hash`, {
          method: 'POST',
          headers: { apikey: key, 'Content-Type': 'application/json',
            Prefer: 'return=representation,resolution=ignore-duplicates' },
          body: JSON.stringify({ user_id: check.data.id, device_hash: hash, ip }),
        });
        const rows = r.ok ? await r.json().catch(() => []) : [];
        if (Array.isArray(rows) && rows.length) {
          await logEvent(check.data.email || check.data.id, 'dispositivo_nuevo',
            `Inicio de sesión desde un dispositivo nuevo (${ip})`);
        }
      }
    } catch { /* nunca bloquea el inicio de sesión */ }
    res.setHeader('Set-Cookie', [
      cookie('latelier_access', access_token, 60 * 60),
      cookie('latelier_refresh', refresh_token, 60 * 60 * 24 * 7),
    ]);
    return res.status(200).json({ ok: true, sp: publicCode(check.data), email: check.data && check.data.email });
  }

  if (req.method === 'GET') {
    const access = cookies.latelier_access;
    const refresh = cookies.latelier_refresh;
    if (!access && !refresh) return res.status(200).json({ user: null });
    if (access) {
      const check = await supabase('/auth/v1/user', { headers: { Authorization: `Bearer ${access}` } });
      if (check.status === 200) return res.status(200).json({ user: { sp: publicCode(check.data), email: check.data.email } });
    }
    if (refresh) {
      const r = await supabase('/auth/v1/token?grant_type=refresh_token', {
        method: 'POST', body: JSON.stringify({ refresh_token: refresh }),
      });
      if (r.status === 200 && r.data && r.data.access_token) {
        res.setHeader('Set-Cookie', [
          cookie('latelier_access', r.data.access_token, 60 * 60),
          cookie('latelier_refresh', r.data.refresh_token, 60 * 60 * 24 * 7),
        ]);
        return res.status(200).json({ user: { sp: publicCode(r.data.user), email: r.data.user && r.data.user.email } });
      }
    }
    res.setHeader('Set-Cookie', [cookie('latelier_access', '', 0), cookie('latelier_refresh', '', 0)]);
    return res.status(200).json({ user: null });
  }

  if (req.method === 'DELETE') {
    res.setHeader('Set-Cookie', [cookie('latelier_access', '', 0), cookie('latelier_refresh', '', 0)]);
    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: 'method' });
};
