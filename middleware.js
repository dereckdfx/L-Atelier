// Protección en el servidor (borde de Vercel), antes de que la
// petición llegue a cualquier función:
// - Rutas de ataque comunes bloqueadas (.env, wp-admin, etc.).
// - Límite de peticiones por IP a las rutas /api contra abuso y DDoS
//   de capa de aplicación. La mitigación de red la hace Vercel.
const buckets = new Map();
const LIMIT = 60; // peticiones por minuto e IP a /api
const WINDOW_MS = 60 * 1000;

const BLOCKED = [
  /^\/\.env/i, /^\/\.git/i, /^\/wp-/i, /^\/wordpress/i,
  /^\/phpmyadmin/i, /^\/admin(\/|$)/i, /^\/panel(\/|$)/i, /^\/api\/admin(\/|$)/i, /\.php$/i,
  /^\/config(\/|$)/i, /^\/backup/i, /\.sql$/i,
];

function report(request, kind, detail) {
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'desconocida';
  const dbUrl = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!key) return;
  fetch(`${dbUrl}/rest/v1/security_events`, {
    method: 'POST',
    headers: { apikey: key, 'Content-Type': 'application/json' },
    body: JSON.stringify({ actor: ip, kind, detail: String(detail).slice(0, 200) }),
  }).catch(() => {});
}

export default function middleware(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (BLOCKED.some((re) => re.test(path))) {
    report(request, 'ruta_bloqueada', path);
    return new Response('No encontrado', { status: 404 });
  }

  // HTML que no existe: el servidor lo detecta, lo reporta a la base
  // de datos (solo servidor) y responde 404 sin mostrar nada.
  const KNOWN = [
    /^\/auth(?:\/initiate)?$/,
    /^\/$/, /^\/index\.html$/, /^\/search(\.html)?$/, /^\/login(\.html)?$/,
    /^\/article\/[a-z0-9-]+$/, /^\/articulo\/[a-z0-9-]+$/,
    /^\/categoria\/[a-z0-9-]+$/, /^\/assets\//, /^\/api\//,
    /^\/favicon\.svg$/, /^\/robots\.txt$/, /^\/sitemap\.xml$/,
  ];
  if (!KNOWN.some((re) => re.test(path))) {
    report(request, 'ruta_inexistente', path);
    return new Response('No encontrado', { status: 404 });
  }

  // Validación de entrada: patrones de inyección SQL/XSS en la ruta o
  // la consulta se rechazan antes de llegar a cualquier función o a
  // la base de datos. Las consultas reales van parametrizadas y con
  // RLS; esto es una capa extra.
  const probe = decodeURIComponent(path + url.search).toLowerCase();
  const INJECTION = [
    /union\s+(all\s+)?select/, /drop\s+table/, /insert\s+into/,
    /delete\s+from/, /update\s+\w+\s+set/, /;\s*(drop|delete|update|insert)/,
    /'\s*or\s*'?1'?\s*=\s*'?1/, /--\s*$/, /\/\*/, /<script/,
    /javascript:/, /on\w+\s*=\s*["']/, /\.\.\//,
  ];
  if (INJECTION.some((re) => re.test(probe))) {
    const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'desconocida';
    const dbUrl = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
    const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (key) {
      fetch(`${dbUrl}/rest/v1/security_events`, {
        method: 'POST',
        headers: { apikey: key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: ip, kind: 'intento_inyeccion', detail: path.slice(0, 200) }),
      }).catch(() => {});
    }
    return new Response('Solicitud no válida', { status: 400 });
  }

  // El webhook de WhatsApp viene de los servidores de Meta (pocas IP
  // para todos los usuarios): no se limita aquí, se valida en la función.
  if (path.startsWith('/api/') && path !== '/api/whatsapp') {
    const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'desconocida';
    const now = Date.now();
    const bucket = buckets.get(ip) || { count: 0, start: now };
    if (now - bucket.start > WINDOW_MS) {
      bucket.count = 0;
      bucket.start = now;
    }
    bucket.count += 1;
    buckets.set(ip, bucket);
    if (buckets.size > 5000) buckets.clear();
    if (bucket.count === LIMIT + 1) {
      // Se registra en el panel de control (sin esperar respuesta).
      const url = process.env.SUPABASE_URL || 'https://mbmjtqtyaxkszsjheaxp.supabase.co';
      const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
      if (key) {
        fetch(`${url}/rest/v1/security_events`, {
          method: 'POST',
          headers: { apikey: key, 'Content-Type': 'application/json' },
          body: JSON.stringify({ actor: ip, kind: 'limite_api', detail: path }),
        }).catch(() => {});
        fetch(`${url}/rest/v1/blocked_actors?on_conflict=actor`, {
          method: 'POST',
          headers: {
            apikey: key, 'Content-Type': 'application/json',
            Prefer: 'resolution=merge-duplicates',
          },
          body: JSON.stringify({
            actor: ip,
            reason: 'Sobrecarga automática del sitio',
            blocked_until: new Date(Date.now() + 3600 * 1000).toISOString(),
          }),
        }).catch(() => {});
      }
    }
    if (bucket.count > LIMIT) {
      return new Response(
        JSON.stringify({ ok: false, error: 'Demasiadas peticiones. Espere un minuto.' }),
        { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '60' } }
      );
    }
  }
}

export const config = {
  matcher: ['/((?!_next/static|_next/image).*)'],
};
