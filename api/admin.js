// Panel de control privado de L'Atelier.
// Solo la cuenta administradora, con sesión del servidor, puede ver
// eventos de seguridad, actores bloqueados y bloquear/desbloquear.
// Nadie más: sin sesión o con otra cuenta responde 404.
const { resolveSession, securityHeaders, sameOrigin, readBody } = require('./_lib');

const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || 'stadeereck@gmail.com')
  .split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';

function dbHeaders() {
  return {
    apikey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
    'Content-Type': 'application/json',
    Prefer: 'return=representation,resolution=merge-duplicates',
  };
}

async function db(method, path, body) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    method,
    headers: dbHeaders(),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`db ${res.status}`);
  return text ? JSON.parse(text) : null;
}

module.exports = async (req, res) => {
  securityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  const session = await resolveSession(req).catch(() => null);
  const email = session && session.user && (session.user.email || '').toLowerCase();
  if (!email || !ADMIN_EMAILS.includes(email)) {
    res.status(404).json({ ok: false });
    return;
  }
  try {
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
      if (!sameOrigin(req)) { res.status(403).json({ ok: false }); return; }
      const body = await readBody(req);
      const actor = String(body.actor || '').slice(0, 80);
      if (!actor) { res.status(400).json({ ok: false }); return; }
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
