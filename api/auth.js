const crypto = require('crypto');
const { getSql, ensureTables } = require('./db');

const COOKIE_NAME = 'mosan_session';

function getSecret() {
  return process.env.AUTH_SECRET || process.env.DATABASE_URL || 'dev-fallback-secret';
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored).split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', getSecret()).update(data).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      result[k] = decodeURIComponent(v);
    }
  }
  return result;
}

function getSessionUser(req) {
  const cookies = parseCookies(req);
  return verifyToken(cookies[COOKIE_NAME]);
}

function setSessionCookie(res, user) {
  const token = signToken({ id: user.id, username: user.username });
  const isProd = process.env.NODE_ENV === 'production';
  const flags = [`${COOKIE_NAME}=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=604800'];
  if (isProd) flags.push('Secure');
  res.setHeader('Set-Cookie', flags.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

async function handler(req, res) {
  if (req.method === 'GET') {
    const user = getSessionUser(req);
    return res.status(200).json({ user: user || null });
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  const { action, username, password } = body;

  if (action === 'logout') {
    clearSessionCookie(res);
    return res.status(200).json({ ok: true });
  }

  const cleanUser = String(username || '').trim();
  const rawPass = String(password || '');

  if (!cleanUser || !rawPass) {
    return res.status(400).json({ error: '請輸入帳號和密碼' });
  }

  try {
    const sql = getSql();
    await ensureTables(sql);

    if (action === 'register') {
      if (rawPass.length < 4) {
        return res.status(400).json({ error: '密碼至少需要 4 個字元' });
      }
      const existing = await sql`SELECT id FROM users WHERE username = ${cleanUser}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個帳號已經被註冊過了' });
      }
      const passwordHash = hashPassword(rawPass);
      const inserted = await sql`
        INSERT INTO users (username, password_hash)
        VALUES (${cleanUser}, ${passwordHash})
        RETURNING id, username
      `;
      const user = inserted[0];
      setSessionCookie(res, user);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`SELECT id, username, password_hash FROM users WHERE username = ${cleanUser}`;
      if (rows.length === 0 || !verifyPassword(rawPass, rows[0].password_hash)) {
        return res.status(401).json({ error: '帳號或密碼錯誤' });
      }
      const user = { id: rows[0].id, username: rows[0].username };
      setSessionCookie(res, user);
      return res.status(200).json({ user });
    }

    return res.status(400).json({ error: '無效的操作' });
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: '伺服器連線資料庫失敗，請確認環境變數 DATABASE_URL 已設定' });
  }
}

module.exports = handler;
module.exports.getSessionUser = getSessionUser;
