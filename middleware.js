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
  /^\/phpmyadmin/i, /^\/admin(\/|$)/i, /\.php$/i,
  /^\/config(\/|$)/i, /^\/backup/i, /\.sql$/i,
];

export default function middleware(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (BLOCKED.some((re) => re.test(path))) {
    return new Response('No encontrado', { status: 404 });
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
    if (bucket.count > LIMIT) {
      return new Response(
        JSON.stringify({ ok: false, error: 'Demasiadas peticiones. Espere un minuto.' }),
        { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '60' } }
      );
    }
  }
}

export const config = {
  matcher: ['/api/:path*', '/.env', '/.git/:path*', '/wp-admin/:path*', '/wp-login.php', '/phpmyadmin/:path*'],
};
