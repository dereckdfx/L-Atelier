// L'Atelier — historias guardadas del lado servidor (Vercel Function).
// El navegador solo habla con /api/stories usando su cookie HttpOnly;
// este servidor consulta Supabase REST con el token de la sesión, así que
// RLS sigue aplicando: cada cuenta solo ve y toca sus propias historias.
//
// GET    /api/stories                  -> { ok:true, stories:[{id, savedAt}] }
// POST   /api/stories { id }           -> guarda una historia
// POST   /api/stories { stories:[{id, savedAt}, ...] } -> guarda varias (máx. 200)
// DELETE /api/stories { id }  (o ?id=) -> quita una historia
const {
  SUPABASE_ANON_KEY, securityHeaders, sendError, clientIp, sameOrigin,
  rateLimit, readBody, supabase, resolveSession,
} = require('./_lib');

const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,120}$/;

function cleanSlug(value) {
  return typeof value === 'string' && SLUG_RE.test(value.trim()) ? value.trim() : null;
}

function cleanSavedAt(value) {
  const t = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(t) || t <= 0) return new Date().toISOString();
  // Nunca en el futuro: se recorta a ahora.
  return new Date(Math.min(t, Date.now())).toISOString();
}

module.exports = async (req, res) => {
  securityHeaders(res);
  if (!SUPABASE_ANON_KEY) {
    return sendError(res, 500, 'unavailable', 'Tus historias guardadas no están disponibles ahora. Inténtalo en unos minutos.');
  }
  if (req.method !== 'GET' && req.method !== 'POST' && req.method !== 'DELETE') {
    return sendError(res, 405, 'method', 'Esa acción no está disponible aquí.');
  }
  if (req.method !== 'GET' && !sameOrigin(req)) {
    return sendError(res, 403, 'origin', 'No pudimos verificar el origen de la solicitud. Recarga la página e inténtalo de nuevo.');
  }

  const ip = clientIp(req);
  const limit = rateLimit(`stories:${req.method}:${ip}`, 60, 60 * 1000);
  if (!limit.ok) {
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    return sendError(res, 429, 'rate_limit',
      `Demasiadas solicitudes. Espera ${limit.retryAfterSec} segundos y vuelve a intentarlo.`,
      { retryAfterSec: limit.retryAfterSec });
  }

  let session;
  try {
    session = await resolveSession(req);
  } catch {
    return sendError(res, 502, 'network', 'No pudimos conectar ahora. Revisa tu conexión e inténtalo de nuevo.');
  }
  if (session && session.cookiesToSet) res.setHeader('Set-Cookie', session.cookiesToSet);
  if (!session || !session.user) {
    return sendError(res, 401, 'session', 'Inicia sesión para ver y guardar tus historias en tu cuenta.');
  }
  const { user, accessToken } = session;

  try {
    if (req.method === 'GET') {
      const r = await supabase(
        '/rest/v1/saved_stories?select=article_slug,created_at&order=created_at.desc',
        { accessToken }
      );
      if (r.status !== 200 || !Array.isArray(r.data)) {
        return sendError(res, 502, 'load_failed', 'No pudimos cargar tus historias guardadas ahora. Inténtalo de nuevo en un momento.');
      }
      return res.status(200).json({
        ok: true,
        stories: r.data
          .filter((row) => row && cleanSlug(row.article_slug))
          .map((row) => ({ id: row.article_slug, savedAt: Date.parse(row.created_at) || null })),
      });
    }

    const body = await readBody(req);
    if (!body || typeof body !== 'object') {
      return sendError(res, 400, 'body', 'No pudimos leer la solicitud. Recarga la página e inténtalo de nuevo.');
    }

    if (req.method === 'POST') {
      const items = Array.isArray(body.stories)
        ? body.stories
        : [{ id: body.id || body.article_slug, savedAt: body.savedAt }];
      if (!items.length || items.length > 200) {
        return sendError(res, 400, 'stories', 'Envía entre 1 y 200 historias para guardar.');
      }
      const rows = [];
      const seen = new Set();
      for (const item of items) {
        const id = cleanSlug(item && (item.id || item.article_slug));
        if (!id) return sendError(res, 400, 'story', 'Una de las historias no es válida. Recarga la página e inténtalo de nuevo.');
        if (seen.has(id)) continue;
        seen.add(id);
        rows.push({ user_id: user.id, article_slug: id, created_at: cleanSavedAt(item.savedAt || item.created_at) });
      }
      const r = await supabase('/rest/v1/saved_stories?on_conflict=user_id,article_slug', {
        method: 'POST',
        accessToken,
        headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: rows,
      });
      if (r.status >= 400) {
        return sendError(res, 502, 'save_failed', 'Se guardó en este navegador, pero no se pudo sincronizar con tu cuenta ahora. Inténtalo de nuevo en un momento.');
      }
      return res.status(200).json({ ok: true, saved: rows.length });
    }

    // DELETE
    const queryId = (() => {
      try { return new URL(req.url, 'http://localhost').searchParams.get('id'); } catch { return null; }
    })();
    const id = cleanSlug(body.id || body.article_slug || queryId);
    if (!id) {
      return sendError(res, 400, 'story', 'No sabemos qué historia quitar. Recarga la página e inténtalo de nuevo.');
    }
    const r = await supabase(
      `/rest/v1/saved_stories?user_id=eq.${encodeURIComponent(user.id)}&article_slug=eq.${encodeURIComponent(id)}`,
      { method: 'DELETE', accessToken, headers: { Prefer: 'return=minimal' } }
    );
    if (r.status >= 400) {
      return sendError(res, 502, 'delete_failed', 'Se quitó en este navegador, pero no se pudo sincronizar con tu cuenta ahora. Inténtalo de nuevo en un momento.');
    }
    return res.status(200).json({ ok: true });
  } catch {
    return sendError(res, 502, 'network', 'No pudimos conectar ahora. Revisa tu conexión e inténtalo de nuevo.');
  }
};
