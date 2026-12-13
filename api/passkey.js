// L'Atelier — llaves de acceso (passkeys / WebAuthn) validadas solo en servidor.
// El navegador solo habla con /api/passkey; este servidor genera los retos,
// verifica las firmas con crypto de Node y guarda las credenciales en Supabase
// (tabla passkeys, RLS por usuario) usando la sesión de la cookie HttpOnly.
// Sin dependencias nuevas. Attestation "none"; algoritmos ES256 (-7) y RS256 (-257).
//
// POST /api/passkey { action: "status" | "register-options" | "register-verify"
//                           | "login-options" | "login-verify" | "remove", ... }
// register-verify / login-verify reciben { credential } tal como lo entrega
// navigator.credentials (id, rawId, type, response con campos en base64url).
// remove recibe { id } (id de la fila o credential_id).
// Respuestas: { ok:true, ... } | { ok:false, error, message } sin datos técnicos.
//
// Nota de sesión: crear una sesión Supabase tras login-verify requiere la
// clave service_role del servidor (variable SUPABASE_SERVICE_ROLE_KEY en
// Vercel, nunca en el navegador ni en el repo). Sin ella, la firma se verifica
// igual pero se responde que falta configuración del servidor para entrar.
const crypto = require('crypto');
const {
  SUPABASE_URL, SUPABASE_ANON_KEY, SITE_URL, sessionCookies,
  securityHeaders, sendError, clientIp, sameOrigin, rateLimit, readBody,
  supabase, parseCookies, resolveSession,
} = require('./_lib');

const RP_NAME = "L'Atelier";
const RP_ID = process.env.PASSKEY_RP_ID || new URL(SITE_URL).hostname;
const SITE_ORIGIN = new URL(SITE_URL).origin;
const CHALLENGE_COOKIE = 'latelier_passkey_challenge';
const CHALLENGE_MAX_AGE = 5 * 60; // 5 minutos
// Firma del reto: secreto propio si existe; si no, la clave anon del servidor.
// El reto es aleatorio y de un solo uso práctico (vence en 5 min); firmar evita
// que el navegador altere propósito, cuenta o vencimiento.
const CHALLENGE_SECRET = process.env.PASSKEY_SECRET || SUPABASE_ANON_KEY;
const SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';

// ---------- utilidades base64url ----------
function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}
function fromB64u(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null;
  try {
    const buf = Buffer.from(value, 'base64url');
    return buf.length ? buf : null;
  } catch { return null; }
}
function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}
function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

// ---------- reto firmado en cookie HttpOnly ----------
function challengeCookie(purpose, userId) {
  const challenge = b64u(crypto.randomBytes(32));
  const payload = b64u(JSON.stringify({
    c: challenge, p: purpose, u: userId || null,
    exp: Math.floor(Date.now() / 1000) + CHALLENGE_MAX_AGE,
  }));
  const sig = b64u(crypto.createHmac('sha256', CHALLENGE_SECRET).update(payload).digest());
  return {
    challenge,
    header: `${CHALLENGE_COOKIE}=${payload}.${sig}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${CHALLENGE_MAX_AGE}`,
  };
}
function readChallenge(req, purpose, userId) {
  const raw = parseCookies(req)[CHALLENGE_COOKIE];
  if (!raw || typeof raw !== 'string') return null;
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const payload = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  const expected = b64u(crypto.createHmac('sha256', CHALLENGE_SECRET).update(payload).digest());
  if (!timingSafeEqualStr(sig, expected)) return null;
  let data;
  try { data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); }
  catch { return null; }
  if (!data || data.p !== purpose) return null;
  if (typeof data.exp !== 'number' || data.exp < Math.floor(Date.now() / 1000)) return null;
  if (userId && data.u !== userId) return null;
  return typeof data.c === 'string' ? data.c : null;
}
function clearChallengeHeader() {
  return `${CHALLENGE_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

// ---------- CBOR mínimo (solo lo que trae WebAuthn) ----------
// Devuelve [valor, siguienteOffset]. Mapas con claves enteras o texto -> Map.
function cborDecode(buf, offset) {
  if (offset >= buf.length) throw new Error('cbor');
  const first = buf[offset];
  const major = first >> 5;
  let ai = first & 0x1f;
  let pos = offset + 1;
  let arg;
  if (ai < 24) arg = ai;
  else if (ai === 24) { arg = buf[pos]; pos += 1; }
  else if (ai === 25) { arg = buf.readUInt16BE(pos); pos += 2; }
  else if (ai === 26) { arg = buf.readUInt32BE(pos); pos += 4; }
  else if (ai === 27) {
    const big = buf.readBigUInt64BE(pos); pos += 8;
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('cbor');
    arg = Number(big);
  } else if (ai === 31) {
    arg = -1; // longitud indefinida
  } else throw new Error('cbor');

  if (major === 0) return [arg, pos];
  if (major === 1) return [-1 - arg, pos];
  if (major === 2 || major === 3) {
    if (arg >= 0) {
      const slice = buf.subarray(pos, pos + arg);
      if (slice.length !== arg) throw new Error('cbor');
      return [major === 2 ? Buffer.from(slice) : slice.toString('utf8'), pos + arg];
    }
    const parts = [];
    while (buf[pos] !== 0xff) {
      const [part, next] = cborDecode(buf, pos);
      parts.push(part); pos = next;
    }
    pos += 1;
    return [major === 2 ? Buffer.concat(parts) : parts.join(''), pos];
  }
  if (major === 4) {
    const arr = [];
    if (arg >= 0) {
      for (let i = 0; i < arg; i += 1) {
        const [v, next] = cborDecode(buf, pos); arr.push(v); pos = next;
      }
    } else {
      while (buf[pos] !== 0xff) {
        const [v, next] = cborDecode(buf, pos); arr.push(v); pos = next;
      }
      pos += 1;
    }
    return [arr, pos];
  }
  if (major === 5) {
    const map = new Map();
    const readPair = () => {
      const [k, afterK] = cborDecode(buf, pos);
      const [v, afterV] = cborDecode(buf, afterK);
      map.set(k, v); pos = afterV;
    };
    if (arg >= 0) { for (let i = 0; i < arg; i += 1) readPair(); }
    else { while (buf[pos] !== 0xff) readPair(); pos += 1; }
    return [map, pos];
  }
  if (major === 7) {
    if (ai === 20) return [false, pos];
    if (ai === 21) return [true, pos];
    if (ai === 22 || ai === 23) return [null, pos];
    if (ai === 25) return [buf.readFloatBE(pos - 2) /* no usado */, pos];
    if (ai === 26) return [buf.readFloatBE(pos - 4), pos];
    if (ai === 27) return [buf.readDoubleBE(pos - 8), pos];
    return [arg, pos];
  }
  throw new Error('cbor');
}

// COSE_Key -> JWK listo para crypto.createPublicKey. Solo ES256 y RS256.
function coseToJwk(cose) {
  if (!(cose instanceof Map)) return null;
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (kty === 2 && alg === -7) { // EC2 P-256
    if (cose.get(-1) !== 1) return null;
    const x = cose.get(-2); const y = cose.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) return null;
    return { alg, jwk: { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) } };
  }
  if (kty === 3 && alg === -257) { // RSA
    const n = cose.get(-1); const e = cose.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e) || n.length < 256 || !e.length) return null;
    return { alg, jwk: { kty: 'RSA', n: b64u(n), e: b64u(e) } };
  }
  return null;
}

// authenticatorData: rpIdHash(32) flags(1) signCount(4) [attestedCredentialData]
function parseAuthData(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 37) return null;
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const signCount = buf.readUInt32BE(33);
  const out = {
    rpIdHash,
    userPresent: Boolean(flags & 0x01),
    userVerified: Boolean(flags & 0x04),
    hasAttested: Boolean(flags & 0x40),
    signCount,
    credentialId: null,
    publicKey: null, // { alg, jwk }
  };
  if (out.hasAttested) {
    if (buf.length < 37 + 18) return null;
    const credIdLen = buf.readUInt16BE(37 + 16);
    const credIdStart = 37 + 18;
    const credIdEnd = credIdStart + credIdLen;
    if (credIdLen === 0 || credIdLen > 1023 || credIdEnd > buf.length) return null;
    out.credentialId = buf.subarray(credIdStart, credIdEnd);
    try {
      const [cose] = cborDecode(buf, credIdEnd);
      out.publicKey = coseToJwk(cose);
    } catch { return null; }
    if (!out.publicKey) return null;
  }
  return out;
}

// clientDataJSON: tipo, reto y origen deben coincidir con lo que pidió el servidor.
function checkClientData(clientDataBuf, expectedType, expectedChallenge) {
  let data;
  try { data = JSON.parse(clientDataBuf.toString('utf8')); } catch { return false; }
  if (!data || data.type !== expectedType) return false;
  if (typeof data.challenge !== 'string'
    || !timingSafeEqualStr(data.challenge, expectedChallenge)) return false;
  if (data.origin !== SITE_ORIGIN) return false;
  if (data.crossOrigin) return false;
  return true;
}

function checkAuthDataCommon(authData) {
  if (!authData || !authData.userPresent) return false;
  return crypto.timingSafeEqual(authData.rpIdHash, sha256(Buffer.from(RP_ID, 'utf8')));
}

// ---------- Supabase: tabla passkeys ----------
function tableMissing(status, data) {
  const code = String((data && (data.code || '')) || '');
  const msg = String((data && (data.message || '')) || '').toLowerCase();
  return status === 404 || code === '42P01' || code === 'PGRST205'
    || msg.includes('passkeys') && (msg.includes('does not exist') || msg.includes('not find'));
}
function notConfigured(res) {
  return sendError(res, 503, 'not_configured',
    'Las llaves de acceso aún no están activadas en el servidor. Puedes seguir entrando con tu correo o Google.');
}

async function listPasskeys(accessToken) {
  return supabase(
    '/rest/v1/passkeys?select=id,credential_id,device_name,transports,created_at,last_used_at&order=created_at.asc',
    { accessToken },
  );
}

// Busca una credencial sin sesión (login): función RPC de solo lectura exacta.
// Si la RPC no existe, intenta lectura directa (RLS normalmente la bloquea).
async function lookupCredential(credentialId) {
  const rpc = await supabase('/rest/v1/rpc/passkey_lookup', {
    method: 'POST',
    body: { p_credential_id: credentialId },
  });
  if (rpc.status === 200 && Array.isArray(rpc.data) && rpc.data.length) return rpc.data[0];
  if (rpc.status === 200) return null;
  const direct = await supabase(
    `/rest/v1/passkeys?select=user_id,user_email,credential_id,public_key,alg,sign_count&credential_id=eq.${encodeURIComponent(credentialId)}&limit=1`,
  );
  if (direct.status === 200 && Array.isArray(direct.data) && direct.data.length) return direct.data[0];
  return null;
}

// Solo con service_role: enlace mágico generado por el servidor y canjeado
// aquí mismo por una sesión; el enlace nunca llega al navegador.
async function mintSession(email) {
  const headers = { Authorization: `Bearer ${SERVICE_ROLE_KEY}` };
  const gen = await fetch(`${SUPABASE_URL}/auth/v1/admin/generate_link`, {
    method: 'POST',
    headers: { apikey: SERVICE_ROLE_KEY, 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ type: 'magiclink', email }),
  });
  const genData = await gen.json().catch(() => null);
  const tokenHash = genData && (genData.hashed_token
    || (genData.properties && genData.properties.hashed_token));
  if (!gen.ok || !tokenHash) return null;
  const verify = await supabase('/auth/v1/verify', {
    method: 'POST',
    body: { type: 'magiclink', token_hash: tokenHash },
  });
  if (verify.status === 200 && verify.data && verify.data.access_token && verify.data.user) {
    return verify.data;
  }
  return null;
}

function cleanTransports(value) {
  const allowed = ['usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card'];
  if (!Array.isArray(value)) return [];
  return value.filter((t) => allowed.includes(t)).slice(0, 6);
}
function cleanDeviceName(value) {
  if (typeof value !== 'string') return null;
  const name = value.trim().slice(0, 60);
  return name || null;
}

module.exports = async (req, res) => {
  securityHeaders(res);
  if (!SUPABASE_ANON_KEY) {
    return sendError(res, 500, 'unavailable', 'Las llaves de acceso no están disponibles ahora. Inténtalo en unos minutos.');
  }
  if (req.method !== 'POST') {
    return sendError(res, 405, 'method', 'Usa el formulario de la página para tus llaves de acceso.');
  }
  if (!sameOrigin(req)) {
    return sendError(res, 403, 'origin', 'No pudimos verificar el origen de la solicitud. Recarga la página e inténtalo de nuevo.');
  }
  const body = await readBody(req);
  if (!body || typeof body !== 'object') {
    return sendError(res, 400, 'body', 'No pudimos leer la solicitud. Recarga la página e inténtalo de nuevo.');
  }

  const ip = clientIp(req);
  const action = body.action;
  const isLogin = action === 'login-options' || action === 'login-verify';
  const limit = rateLimit(`passkey:${action}:${ip}`, isLogin ? 20 : 30, 5 * 60 * 1000);
  if (!limit.ok) {
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    return sendError(res, 429, 'rate_limit',
      `Demasiados intentos. Espera ${limit.retryAfterSec} segundos y vuelve a intentarlo.`,
      { retryAfterSec: limit.retryAfterSec });
  }

  try {
    // ---------- login sin sesión ----------
    if (action === 'login-options') {
      const { challenge, header } = challengeCookie('login', null);
      res.setHeader('Set-Cookie', header);
      return res.status(200).json({
        ok: true,
        options: {
          challenge,
          rpId: RP_ID,
          timeout: 60000,
          userVerification: 'preferred',
          allowCredentials: [], // llave descubrible: el dispositivo ofrece la suya
        },
      });
    }

    if (action === 'login-verify') {
      const cred = body.credential || {};
      const response = cred.response || {};
      const clientData = fromB64u(response.clientDataJSON);
      const authDataBuf = fromB64u(response.authenticatorData);
      const signature = fromB64u(response.signature);
      const credentialId = typeof cred.id === 'string' ? cred.id : '';
      const expected = readChallenge(req, 'login', null);
      res.setHeader('Set-Cookie', clearChallengeHeader());
      if (!expected || !clientData || !authDataBuf || !signature || !credentialId) {
        return sendError(res, 400, 'passkey', 'No pudimos verificar tu llave de acceso. Inténtalo de nuevo o entra con tu correo.');
      }
      if (!checkClientData(clientData, 'webauthn.get', expected)) {
        return sendError(res, 400, 'passkey', 'La verificación venció o no coincide. Inténtalo de nuevo.');
      }
      const authData = parseAuthData(authDataBuf);
      if (!checkAuthDataCommon(authData)) {
        return sendError(res, 400, 'passkey', 'Esa llave de acceso no corresponde a este sitio.');
      }
      const row = await lookupCredential(credentialId);
      if (!row || !row.public_key) {
        return sendError(res, 401, 'passkey', 'Esa llave de acceso no está registrada en L’Atelier. Entra con tu correo o Google y agrégala desde tu cuenta.');
      }
      let jwk;
      try { jwk = JSON.parse(row.public_key); } catch { jwk = null; }
      if (!jwk) return notConfigured(res);
      let verified = false;
      try {
        const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
        const signed = Buffer.concat([authDataBuf, sha256(clientData)]);
        verified = row.alg === -7
          ? crypto.verify('sha256', signed, { key, dsaEncoding: 'der' }, signature)
          : crypto.verify('sha256', signed, key, signature);
      } catch { verified = false; }
      if (!verified) {
        return sendError(res, 401, 'passkey', 'No pudimos verificar tu llave de acceso. Inténtalo de nuevo o entra con tu correo.');
      }
      // Contador de firmas: muchas llaves de plataforma siempre mandan 0.
      const storedCount = Number(row.sign_count || 0);
      if (authData.signCount > 0 && storedCount > 0 && authData.signCount <= storedCount) {
        return sendError(res, 401, 'passkey', 'Esa llave de acceso no pasó la verificación de seguridad. Entra con tu correo o Google.');
      }
      if (!SERVICE_ROLE_KEY || !row.user_email) {
        return sendError(res, 503, 'not_configured',
          'Tu llave de acceso es válida, pero falta configuración del servidor para iniciar sesión con ella. Por ahora entra con tu correo o Google.',
          { verified: true });
      }
      const session = await mintSession(row.user_email);
      if (!session) {
        return sendError(res, 503, 'not_configured',
          'Tu llave de acceso es válida, pero el servidor no pudo crear tu sesión. Entra con tu correo o Google.',
          { verified: true });
      }
      // Actualiza contador y último uso ya con sesión (RLS por usuario).
      await supabase(`/rest/v1/passkeys?credential_id=eq.${encodeURIComponent(credentialId)}`, {
        method: 'PATCH',
        accessToken: session.access_token,
        headers: { Prefer: 'return=minimal' },
        body: { sign_count: authData.signCount, last_used_at: new Date().toISOString() },
      }).catch(() => null);
      res.setHeader('Set-Cookie', sessionCookies(session.access_token, session.refresh_token));
      return res.status(200).json({
        ok: true,
        message: 'Sesión iniciada con tu llave de acceso.',
        user: { email: session.user.email },
      });
    }

    // ---------- acciones con sesión ----------
    if (!['status', 'register-options', 'register-verify', 'remove'].includes(action)) {
      return sendError(res, 400, 'action', 'Esa acción no está disponible aquí.');
    }
    const session = await resolveSession(req);
    if (session && session.cookiesToSet) res.setHeader('Set-Cookie', session.cookiesToSet);
    if (!session || !session.user) {
      return sendError(res, 401, 'session', 'Inicia sesión para administrar tus llaves de acceso.');
    }
    const { user, accessToken } = session;

    if (action === 'status') {
      const r = await listPasskeys(accessToken);
      if (tableMissing(r.status, r.data)) return notConfigured(res);
      if (r.status !== 200 || !Array.isArray(r.data)) {
        return sendError(res, 502, 'network', 'No pudimos consultar tus llaves de acceso ahora. Inténtalo de nuevo.');
      }
      return res.status(200).json({
        ok: true,
        hasPasskey: r.data.length > 0,
        passkeys: r.data.map((p) => ({
          id: p.id,
          deviceName: p.device_name || null,
          transports: p.transports || [],
          createdAt: p.created_at,
          lastUsedAt: p.last_used_at || null,
        })),
      });
    }

    if (action === 'register-options') {
      const existing = await listPasskeys(accessToken);
      if (tableMissing(existing.status, existing.data)) return notConfigured(res);
      const excludeCredentials = existing.status === 200 && Array.isArray(existing.data)
        ? existing.data.map((p) => ({
          type: 'public-key', id: p.credential_id, transports: p.transports || [],
        }))
        : [];
      const { challenge, header } = challengeCookie('register', user.id);
      res.setHeader('Set-Cookie', header);
      return res.status(200).json({
        ok: true,
        options: {
          challenge,
          rp: { name: RP_NAME, id: RP_ID },
          user: {
            id: b64u(Buffer.from(String(user.id).replace(/-/g, ''), 'hex')),
            name: user.email,
            displayName: user.email,
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 },
          ],
          timeout: 60000,
          attestation: 'none',
          authenticatorSelection: {
            residentKey: 'preferred',
            requireResidentKey: false,
            userVerification: 'preferred',
          },
          excludeCredentials,
        },
      });
    }

    if (action === 'register-verify') {
      const cred = body.credential || {};
      const response = cred.response || {};
      const clientData = fromB64u(response.clientDataJSON);
      const attestationBuf = fromB64u(response.attestationObject);
      const expected = readChallenge(req, 'register', user.id);
      res.setHeader('Set-Cookie', clearChallengeHeader());
      if (!expected || !clientData || !attestationBuf) {
        return sendError(res, 400, 'passkey', 'No pudimos registrar tu llave de acceso. Inténtalo de nuevo.');
      }
      if (!checkClientData(clientData, 'webauthn.create', expected)) {
        return sendError(res, 400, 'passkey', 'La verificación venció o no coincide. Inténtalo de nuevo.');
      }
      let attestation;
      try {
        const [decoded] = cborDecode(attestationBuf, 0);
        attestation = decoded;
      } catch { attestation = null; }
      if (!(attestation instanceof Map) || attestation.get('fmt') !== 'none'
        || !Buffer.isBuffer(attestation.get('authData'))) {
        return sendError(res, 400, 'passkey', 'Ese tipo de llave de acceso no es compatible aquí. Prueba con la huella, el rostro o el PIN de tu dispositivo.');
      }
      const authData = parseAuthData(attestation.get('authData'));
      if (!checkAuthDataCommon(authData) || !authData.hasAttested || !authData.credentialId) {
        return sendError(res, 400, 'passkey', 'No pudimos registrar tu llave de acceso. Inténtalo de nuevo.');
      }
      const credentialId = b64u(authData.credentialId);
      if (typeof cred.id === 'string' && cred.id !== credentialId) {
        return sendError(res, 400, 'passkey', 'No pudimos registrar tu llave de acceso. Inténtalo de nuevo.');
      }
      const insert = await supabase('/rest/v1/passkeys', {
        method: 'POST',
        accessToken,
        headers: { Prefer: 'return=representation' },
        body: {
          user_id: user.id,
          user_email: user.email,
          credential_id: credentialId,
          public_key: JSON.stringify(authData.publicKey.jwk),
          alg: authData.publicKey.alg,
          sign_count: authData.signCount,
          transports: cleanTransports(response.transports || cred.transports),
          device_name: cleanDeviceName(body.deviceName),
        },
      });
      if (tableMissing(insert.status, insert.data)) return notConfigured(res);
      if (insert.status === 409) {
        return sendError(res, 409, 'exists', 'Esa llave de acceso ya está registrada en tu cuenta.');
      }
      if (insert.status !== 201) {
        return sendError(res, 502, 'network', 'No pudimos guardar tu llave de acceso ahora. Inténtalo de nuevo.');
      }
      const saved = Array.isArray(insert.data) ? insert.data[0] : null;
      return res.status(200).json({
        ok: true,
        message: 'Llave de acceso agregada a tu cuenta.',
        passkey: saved ? { id: saved.id, deviceName: saved.device_name || null, createdAt: saved.created_at } : null,
      });
    }

    if (action === 'remove') {
      const id = typeof body.id === 'string' ? body.id.trim() : '';
      if (!id || id.length > 200) {
        return sendError(res, 400, 'passkey', 'Elige qué llave de acceso quieres quitar.');
      }
      const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
      const filter = isUuid ? `id=eq.${id}` : `credential_id=eq.${encodeURIComponent(id)}`;
      const del = await supabase(`/rest/v1/passkeys?${filter}`, {
        method: 'DELETE',
        accessToken,
        headers: { Prefer: 'return=representation' },
      });
      if (tableMissing(del.status, del.data)) return notConfigured(res);
      if (del.status !== 200) {
        return sendError(res, 502, 'network', 'No pudimos quitar esa llave de acceso ahora. Inténtalo de nuevo.');
      }
      if (!Array.isArray(del.data) || !del.data.length) {
        return sendError(res, 404, 'passkey', 'Esa llave de acceso ya no está en tu cuenta.');
      }
      return res.status(200).json({ ok: true, message: 'Llave de acceso eliminada.' });
    }

    return sendError(res, 400, 'action', 'Esa acción no está disponible aquí.');
  } catch {
    return sendError(res, 502, 'network', 'No pudimos conectar ahora. Revisa tu conexión e inténtalo de nuevo.');
  }
};

// Internos para pruebas locales; Vercel solo usa la función exportada.
module.exports._internals = {
  cborDecode, coseToJwk, parseAuthData, checkClientData, RP_ID, SITE_ORIGIN,
};
