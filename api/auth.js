// L'Atelier — autenticación del lado servidor (Vercel Function).
// El navegador solo habla con /api/auth; este servidor habla con Supabase Auth.
// Los tokens nunca llegan al JavaScript del navegador: quedan en cookies
// HttpOnly + Secure + SameSite=Lax. Sin dependencias nuevas.
//
// POST /api/auth  { action: "magic" | "password" | "signup" | "logout",
//                   email, password?, captchaToken?, scope? }
// Respuestas: { ok:true, message, user?:{email} }
//             { ok:false, error, message, retryAfterSec? }
// Los mensajes son claros para la persona y sin datos técnicos; tampoco
// revelan si un correo ya tiene cuenta.
const {
  SUPABASE_ANON_KEY, SITE_URL, sessionCookies, clearSessionCookies,
  securityHeaders, sendError, clientIp, sameOrigin, rateLimit, readBody,
  supabase, parseCookies, decodeJwtPayload, logEvent,
} = require('./_lib');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function cleanEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function emailProblem(email) {
  if (!email) return 'Escribe tu correo electrónico para continuar.';
  if (email.length > 254 || !EMAIL_RE.test(email)) {
    return 'Ese correo no se ve completo. Revisa que tenga @ y un dominio, por ejemplo nombre@correo.com.';
  }
  return null;
}

function passwordProblem(password, email) {
  if (!password) return 'Escribe una contraseña para crear tu cuenta.';
  if (password.length < 12) return 'Tu contraseña necesita al menos 12 caracteres.';
  if (password.length > 128) return 'Tu contraseña es demasiado larga; usa máximo 128 caracteres.';
  const missing = [];
  if (!/[a-z]/.test(password)) missing.push('una minúscula');
  if (!/[A-Z]/.test(password)) missing.push('una mayúscula');
  if (!/[0-9]/.test(password)) missing.push('un número');
  if (!/[^A-Za-z0-9]/.test(password)) missing.push('un símbolo');
  if (missing.length) return `A tu contraseña le falta ${missing.join(', ')}.`;
  if (email && password.toLowerCase().includes(email.split('@')[0])) {
    return 'Tu contraseña no debe contener tu correo.';
  }
  return null;
}

function captchaPart(body) {
  const token = typeof body.captchaToken === 'string' ? body.captchaToken.trim() : '';
  return token ? { gotrue_meta_security: { captcha_token: token } } : {};
}

function isRateLimitedBySupabase(status, data) {
  const msg = String((data && (data.msg || data.message || data.error_description)) || '').toLowerCase();
  return status === 429 || msg.includes('rate limit') || msg.includes('too many');
}

module.exports = async (req, res) => {
  securityHeaders(res);
  if (!SUPABASE_ANON_KEY) {
    return sendError(res, 500, 'unavailable', 'El inicio de sesión no está disponible ahora. Inténtalo en unos minutos.');
  }
  if (req.method !== 'POST') {
    return sendError(res, 405, 'method', 'Usa el formulario de la página para iniciar sesión.');
  }
  if (!sameOrigin(req)) {
    return sendError(res, 403, 'origin', 'No pudimos verificar el origen de la solicitud. Recarga la página e inténtalo de nuevo.');
  }

  const body = await readBody(req);
  if (!body || typeof body !== 'object') {
    return sendError(res, 400, 'body', 'No pudimos leer el formulario. Recarga la página e inténtalo de nuevo.');
  }
  // Honeypot anti-bots: si viene lleno, se responde como si todo salió bien.
  if (typeof body.website === 'string' && body.website.trim()) {
    return res.status(200).json({ ok: true, message: 'Listo. Revisa tu correo.' });
  }

  const ip = clientIp(req);
  const action = body.action;

  // --- Cerrar sesión (local o en todos los dispositivos) ---
  if (action === 'logout') {
    const scope = body.scope === 'global' ? 'global' : 'local';
    const access = parseCookies(req).latelier_access;
    if (access) {
      try {
        await supabase(`/auth/v1/logout?scope=${scope}`, { method: 'POST', accessToken: access });
      } catch { /* la cookie se borra igual */ }
    }
    res.setHeader('Set-Cookie', clearSessionCookies());
    return res.status(200).json({ ok: true, message: 'Sesión cerrada.' });
  }

  if (!['magic','password','signup','otp_verify'].includes(action)) {
    return sendError(res, 400, 'action', 'Elige cómo quieres entrar: enlace a tu correo o contraseña.');
  }

  const email = cleanEmail(body.email);
  const problem = emailProblem(email);
  if (problem) return sendError(res, 400, 'email', problem);

  // Límites por IP y por correo, antes de tocar Supabase.
  const ipLimit = rateLimit(`auth:ip:${ip}`, 30, 10 * 60 * 1000);
  if (!ipLimit.ok) {
    res.setHeader('Retry-After', String(ipLimit.retryAfterSec));
    return sendError(res, 429, 'rate_limit',
      `Demasiados intentos. Espera ${ipLimit.retryAfterSec} segundos y vuelve a intentarlo.`,
      { retryAfterSec: ipLimit.retryAfterSec });
  }

  const redirectTo = `${SITE_URL.replace(/\/$/, '')}/`;

  try {
    // --- Enlace mágico ---
    if (action === 'magic') {
      const sendIp = rateLimit(`magic:ip:${ip}`, 5, 60 * 60 * 1000);
      const sendEmail = rateLimit(`magic:email:${email}`, 3, 60 * 60 * 1000);
      const cooldown = rateLimit(`magic:cool:${ip}:${email}`, 1, 60 * 1000);
      const blocked = [cooldown, sendEmail, sendIp].find((r) => !r.ok);
      if (blocked) {
        res.setHeader('Retry-After', String(blocked.retryAfterSec));
        return sendError(res, 429, 'rate_limit',
          `Ya pediste un enlace hace poco. Espera ${blocked.retryAfterSec} segundos para pedir otro.`,
          { retryAfterSec: blocked.retryAfterSec });
      }
      const r = await supabase(`/auth/v1/otp?redirect_to=${encodeURIComponent(redirectTo)}`, {
        method: 'POST',
        body: { email, create_user: true, ...captchaPart(body) },
      });
      if (isRateLimitedBySupabase(r.status, r.data)) {
        return sendError(res, 429, 'rate_limit', 'Se enviaron muchos enlaces. Espera unos minutos y vuelve a intentarlo.');
      }
      if (r.status >= 400) {
        return sendError(res, 502, 'send_failed', 'No pudimos enviar el enlace ahora. Revisa tu correo e inténtalo de nuevo en un minuto.');
      }
      return res.status(200).json({
        ok: true,
        message: `Te enviamos un enlace de acceso a tu correo (${email}). Solo quien abre tu correo puede entrar con él; si no lo ves, revisa la carpeta de spam.`,
      });
    }

    // --- Código de verificación por correo ---
    // El correo lleva enlace y código; solo quien abre su correo
    // puede escribir el código aquí y entrar.
    if (action === 'otp_verify') {
      const token = String(body.token || '').replace(/\D/g, '');
      if (token.length < 6 || token.length > 8) {
        return sendError(res, 400, 'code', 'Escribe el código de verificación que llegó a tu correo.');
      }
      const tryIp = rateLimit(`otp:ip:${ip}`, 10, 10 * 60 * 1000);
      const tryEmail = rateLimit(`otp:email:${email}`, 5, 10 * 60 * 1000);
      const blocked = [tryEmail, tryIp].find((r) => !r.ok);
      if (blocked) {
        res.setHeader('Retry-After', String(blocked.retryAfterSec));
        return sendError(res, 429, 'rate_limit',
          `Demasiados intentos con el código. Espera ${blocked.retryAfterSec} segundos.`,
          { retryAfterSec: blocked.retryAfterSec });
      }
      const r = await supabase('/auth/v1/verify', {
        method: 'POST',
        body: { email, token, type: 'email' },
      });
      if (r.status !== 200 || !r.data || !r.data.access_token) {
        return sendError(res, 401, 'code', 'Ese código no es válido o ya venció. Pide uno nuevo a tu correo.');
      }
      res.setHeader('Set-Cookie', sessionCookies(r.data.access_token, r.data.refresh_token));
      return res.status(200).json({
        ok: true,
        message: 'Código correcto. Ya estás en tu cuenta.',
        user: { email: (r.data.user && r.data.user.email) || email },
      });
    }

    // --- Registro con contraseña ---
    if (action === 'signup') {
      const password = typeof body.password === 'string' ? body.password : '';
      if (password.length > 128) return sendError(res, 400, 'password', 'Esa contraseña es demasiado larga.');
      const pwProblem = passwordProblem(password, email);
      if (pwProblem) return sendError(res, 400, 'password', pwProblem);
      const sendIp = rateLimit(`signup:ip:${ip}`, 5, 60 * 60 * 1000);
      const sendEmail = rateLimit(`signup:email:${email}`, 3, 60 * 60 * 1000);
      const blocked = [sendEmail, sendIp].find((r) => !r.ok);
      if (blocked) {
        res.setHeader('Retry-After', String(blocked.retryAfterSec));
        return sendError(res, 429, 'rate_limit',
          `Demasiados registros desde aquí. Espera ${blocked.retryAfterSec} segundos y vuelve a intentarlo.`,
          { retryAfterSec: blocked.retryAfterSec });
      }
      const r = await supabase(`/auth/v1/signup?redirect_to=${encodeURIComponent(redirectTo)}`, {
        method: 'POST',
        body: { email, password, ...captchaPart(body) },
      });
      if (isRateLimitedBySupabase(r.status, r.data)) {
        return sendError(res, 429, 'rate_limit', 'Se enviaron muchos correos de confirmación. Espera unos minutos y vuelve a intentarlo.');
      }
      if (r.status === 200 && r.data && r.data.id) {
        await logEvent(email, 'cuenta_nueva', `Registro en el sitio desde ${ip}`);
      }
      // Respuesta genérica a propósito: no revela si el correo ya tenía cuenta.
      return res.status(200).json({
        ok: true,
        message: 'Si ese correo puede registrarse, te enviamos un enlace para confirmar tu cuenta y entrar. Revisa tu bandeja y la carpeta de spam.',
      });
    }

    // --- Inicio de sesión con contraseña ---
    const password = typeof body.password === 'string' ? body.password : '';
    if (!password) {
      return sendError(res, 400, 'password', 'Escribe tu contraseña para iniciar sesión, o entra con un enlace a tu correo.');
    }
    if (password.length > 128) {
      return sendError(res, 400, 'password', 'Esa contraseña es demasiado larga. Revísala e inténtalo de nuevo.');
    }
    const tryIp = rateLimit(`password:ip:${ip}`, 10, 10 * 60 * 1000);
    const tryEmail = rateLimit(`password:email:${email}`, 5, 10 * 60 * 1000);
    const blocked = [tryEmail, tryIp].find((r) => !r.ok);
    if (blocked) {
      res.setHeader('Retry-After', String(blocked.retryAfterSec));
      return sendError(res, 429, 'rate_limit',
        `Demasiados intentos. Espera ${blocked.retryAfterSec} segundos y vuelve a intentarlo, o entra con un enlace a tu correo.`,
        { retryAfterSec: blocked.retryAfterSec });
    }
    const r = await supabase('/auth/v1/token?grant_type=password', {
      method: 'POST',
      body: { email, password, ...captchaPart(body) },
    });
    if (isRateLimitedBySupabase(r.status, r.data)) {
      return sendError(res, 429, 'rate_limit', 'Demasiados intentos. Espera unos minutos y vuelve a intentarlo.');
    }
    if (r.status !== 200 || !r.data || !r.data.access_token) {
      const msg = String((r.data && (r.data.msg || r.data.message || r.data.error_description)) || '').toLowerCase();
      if (msg.includes('email not confirmed')) {
        return sendError(res, 401, 'unconfirmed', 'Tu correo aún no está confirmado. Abre el enlace que te enviamos o pide uno nuevo con «Continuar con correo».');
      }
      return sendError(res, 401, 'credentials', 'Correo o contraseña incorrectos. Revísalos o entra con un enlace a tu correo.');
    }
    // Si la cuenta tiene Authenticator activo y esta sesión aún no lo pasó,
    // no se guarda cookie: falta el segundo paso.
    const payload = decodeJwtPayload(r.data.access_token);
    const factors = (r.data.user && r.data.user.factors) || [];
    const hasVerifiedFactor = factors.some((f) => f && f.status === 'verified');
    if (hasVerifiedFactor && (!payload || payload.aal !== 'aal2')) {
      return sendError(res, 401, 'mfa_required', 'Tu cuenta tiene verificación en dos pasos. Completa el código de tu Authenticator para entrar.');
    }
    res.setHeader('Set-Cookie', sessionCookies(r.data.access_token, r.data.refresh_token));
    return res.status(200).json({
      ok: true,
      message: 'Sesión iniciada. Bienvenida a L’Atelier.',
      user: { email: (r.data.user && r.data.user.email) || email },
    });
  } catch {
    return sendError(res, 502, 'network', 'No pudimos conectar ahora. Revisa tu conexión e inténtalo de nuevo.');
  }
};
