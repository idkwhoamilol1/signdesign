#!/usr/bin/env node
/**
 * Citybus Sign Studio — Production Local SQLite Server (Zero External Dependencies, Node.js 22+)
 * Features:
 *  - Clean-slate SQLite 3 database (ZERO seeded fake accounts or fake posts)
 *  - Random immutable Member Numbers (CTB-XXXXXXXX), never user-chosen
 *  - 3-Tier RBAC: guest (LITE read-only) / member (LITE + PRO + Community) / admin (Management & Moderation)
 *  - Mandatory 6-digit Verification Code on Registration + Per-User Optional Login Verification Code (2FA)
 *  - Member Profile, Custom Avatar Upload, Change Password, Session Revocation
 *  - Community Works (Bus Sign Showcases & Pure Text Posts), Edit, Like, Bookmark, Comment, Admin Pinning & Audit Log
 *
 * Run:
 *   node server.js
 *   node server.js --promote-admin CTB-12345678
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT_DIR = __dirname;

// Load optional .env file (zero dependencies; never overrides existing process.env)
function loadDotEnv() {
  const envPath = path.join(ROOT_DIR, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    let v = line.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (!(k in process.env)) process.env[k] = v;
  }
}
loadDotEnv();

const PORT = Number(process.env.PORT || 3880);
const HOST = process.env.HOST || '127.0.0.1';
const DB_PATH = path.resolve(ROOT_DIR, process.env.DB_FILE || 'ctb_studio.db');
const SCHEMA_PATH = path.join(ROOT_DIR, 'schema.sql');
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const SESSION_TTL_DAYS = 30;
const CODE_TTL_SECONDS = 600; // 10 minutes
const CODE_COOLDOWN_SEC = Number(process.env.CODE_COOLDOWN_SEC ?? 15);
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX = Number(process.env.RATE_LIMIT_MAX || 240);
const STRICT_SMTP = process.env.STRICT_SMTP === '1';
const AVATAR_PALETTE = ['#05599c', '#c2193f', '#0d8556', '#d97706', '#7c3aed', '#0f766e', '#be123c', '#1d4ed8'];

// ----------------------------------------------------------------------------
// 1. Initialize SQLite Database (Clean Slate — NO Fake Users / NO Fake Works)
// ----------------------------------------------------------------------------
const db = new DatabaseSync(DB_PATH);
db.exec(fs.readFileSync(SCHEMA_PATH, 'utf8'));

const stmt = {
  countUsers: db.prepare('SELECT COUNT(*) AS cnt FROM users'),
  countActiveAdmins: db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND status = 'active'"),
  userById: db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1'),
  userByCode: db.prepare('SELECT * FROM users WHERE upper(member_code) = upper(?) LIMIT 1'),
  userByEmail: db.prepare('SELECT * FROM users WHERE lower(email) = lower(?) LIMIT 1'),
  userByIdentifier: db.prepare('SELECT * FROM users WHERE upper(member_code) = upper(?) OR lower(email) = lower(?) LIMIT 1'),
  insertUser: db.prepare(`
    INSERT INTO users (member_code, display_name, email, role, status, password_salt, password_hash, avatar_color, avatar_url, bio, require_login_code)
    VALUES (?, ?, ?, ?, 'active', ?, ?, ?, NULL, '', 0)
  `),
  updateProfile: db.prepare(`
    UPDATE users
    SET display_name = ?, bio = ?, avatar_color = ?, avatar_url = ?, updated_at = datetime('now')
    WHERE id = ?
  `),
  updatePassword: db.prepare(`
    UPDATE users
    SET password_salt = ?, password_hash = ?, updated_at = datetime('now')
    WHERE id = ?
  `),
  updateSecurity: db.prepare(`
    UPDATE users
    SET require_login_code = ?, updated_at = datetime('now')
    WHERE id = ?
  `),
  adminUpdateUser: db.prepare(`
    UPDATE users
    SET role = ?, status = ?, updated_at = datetime('now')
    WHERE id = ?
  `),
  adminListUsers: db.prepare(`
    SELECT u.id, u.member_code, u.display_name, u.email, u.role, u.status, u.avatar_color, u.avatar_url,
           u.bio, u.require_login_code, u.created_at,
           (SELECT COUNT(*) FROM works w WHERE w.user_id = u.id) AS works_count
    FROM users u
    ORDER BY u.id ASC
  `),

  insertSession: db.prepare('INSERT INTO sessions (token, user_id, user_agent, ip_addr, expires_at) VALUES (?, ?, ?, ?, ?)'),
  sessionUser: db.prepare(`
    SELECT u.*, s.token AS session_token, s.expires_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ? AND s.expires_at > datetime('now') AND u.status = 'active'
    LIMIT 1
  `),
  deleteSession: db.prepare('DELETE FROM sessions WHERE token = ?'),
  deleteOtherSessions: db.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?'),
  deleteAllUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
  countUserSessions: db.prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND expires_at > datetime('now')"),
  pruneSessions: db.prepare("DELETE FROM sessions WHERE expires_at <= datetime('now')"),

  latestCodeForEmail: db.prepare(`
    SELECT * FROM verification_codes
    WHERE lower(email) = lower(?) AND purpose = ?
    ORDER BY id DESC LIMIT 1
  `),
  insertVCode: db.prepare(`
    INSERT INTO verification_codes (challenge_id, email, user_id, purpose, code_salt, code_hash, max_attempts, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, 5, ?)
  `),
  vCodeByChallenge: db.prepare('SELECT * FROM verification_codes WHERE challenge_id = ? LIMIT 1'),
  incVCodeAttempts: db.prepare('UPDATE verification_codes SET attempts = attempts + 1 WHERE id = ?'),
  markVCodeUsed: db.prepare("UPDATE verification_codes SET used_at = datetime('now') WHERE id = ?"),
  pruneVCodes: db.prepare("DELETE FROM verification_codes WHERE expires_at <= datetime('now')"),

  insertWork: db.prepare(`
    INSERT INTO works (user_id, post_type, title, content, edition, sign_json, preview_svg)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `),
  workById: db.prepare(`
    SELECT w.*, u.member_code, u.display_name, u.avatar_color, u.avatar_url, u.role AS author_role
    FROM works w
    JOIN users u ON u.id = w.user_id
    WHERE w.id = ?
    LIMIT 1
  `),
  updateWork: db.prepare("UPDATE works SET title = ?, content = ?, updated_at = datetime('now') WHERE id = ?"),
  togglePinWork: db.prepare("UPDATE works SET is_pinned = ?, updated_at = datetime('now') WHERE id = ?"),
  deleteWork: db.prepare('DELETE FROM works WHERE id = ?'),

  hasLiked: db.prepare('SELECT 1 FROM work_likes WHERE work_id = ? AND user_id = ? LIMIT 1'),
  insertLike: db.prepare('INSERT OR IGNORE INTO work_likes (work_id, user_id) VALUES (?, ?)'),
  deleteLike: db.prepare('DELETE FROM work_likes WHERE work_id = ? AND user_id = ?'),
  recountLikes: db.prepare('UPDATE works SET likes_count = (SELECT COUNT(*) FROM work_likes WHERE work_id = ?) WHERE id = ?'),
  getLikesCount: db.prepare('SELECT likes_count FROM works WHERE id = ?'),

  hasBookmarked: db.prepare('SELECT 1 FROM work_bookmarks WHERE work_id = ? AND user_id = ? LIMIT 1'),
  insertBookmark: db.prepare('INSERT OR IGNORE INTO work_bookmarks (work_id, user_id) VALUES (?, ?)'),
  deleteBookmark: db.prepare('DELETE FROM work_bookmarks WHERE work_id = ? AND user_id = ?'),
  recountBookmarks: db.prepare('UPDATE works SET bookmarks_count = (SELECT COUNT(*) FROM work_bookmarks WHERE work_id = ?) WHERE id = ?'),
  getBookmarksCount: db.prepare('SELECT bookmarks_count FROM works WHERE id = ?'),

  commentsByWork: db.prepare(`
    SELECT c.id, c.work_id, c.user_id, c.body, c.created_at,
           u.member_code, u.display_name, u.avatar_color, u.avatar_url, u.role AS author_role
    FROM work_comments c
    JOIN users u ON u.id = c.user_id
    WHERE c.work_id = ?
    ORDER BY c.id ASC
  `),
  insertComment: db.prepare('INSERT INTO work_comments (work_id, user_id, body) VALUES (?, ?, ?)'),
  commentById: db.prepare(`
    SELECT c.id, c.work_id, c.user_id, c.body, c.created_at,
           u.member_code, u.display_name, u.avatar_color, u.avatar_url, u.role AS author_role
    FROM work_comments c
    JOIN users u ON u.id = c.user_id
    WHERE c.id = ?
  `),
  deleteComment: db.prepare('DELETE FROM work_comments WHERE id = ?'),
  recountComments: db.prepare('UPDATE works SET comments_count = (SELECT COUNT(*) FROM work_comments WHERE work_id = ?) WHERE id = ?'),
  getCommentsCount: db.prepare('SELECT comments_count FROM works WHERE id = ?'),

  insertAudit: db.prepare(`
    INSERT INTO audit_logs (actor_id, action, target_type, target_id, detail, ip_addr)
    VALUES (?, ?, ?, ?, ?, ?)
  `),
  recentAudit: db.prepare(`
    SELECT a.id, a.actor_id, a.action, a.target_type, a.target_id, a.detail, a.ip_addr, a.created_at,
           u.member_code AS actor_code, u.display_name AS actor_name
    FROM audit_logs a
    LEFT JOIN users u ON u.id = a.actor_id
    ORDER BY a.id DESC
    LIMIT 40
  `),
  stats: db.prepare(`
    SELECT
      (SELECT COUNT(*) FROM users) AS users,
      (SELECT COUNT(*) FROM users WHERE role = 'admin') AS admins,
      (SELECT COUNT(*) FROM users WHERE status = 'suspended') AS suspended,
      (SELECT COUNT(*) FROM sessions WHERE expires_at > datetime('now')) AS activeSessions,
      (SELECT COUNT(*) FROM works) AS works,
      (SELECT COUNT(*) FROM work_comments) AS comments,
      (SELECT COUNT(*) FROM work_likes) AS likes,
      (SELECT COUNT(*) FROM work_bookmarks) AS bookmarks
  `),
};

// Optional CLI helper: `node server.js --promote-admin <memberCode|email>`
const promoteIdx = process.argv.indexOf('--promote-admin');
if (promoteIdx >= 0) {
  const target = (process.argv[promoteIdx + 1] || '').trim();
  if (!target) {
    console.error('Usage: node server.js --promote-admin <CTB-XXXXXXXX | email>');
    process.exit(1);
  }
  const u = stmt.userByIdentifier.get(target, target);
  if (!u) {
    console.error(`Member not found: ${target}`);
    process.exit(1);
  }
  stmt.adminUpdateUser.run('admin', 'active', u.id);
  stmt.insertAudit.run(u.id, 'cli.promote_admin', 'user', String(u.id), `Promoted ${u.member_code} to admin via CLI`, 'cli');
  console.log(`Promoted ${u.display_name} (${u.member_code} / ${u.email}) to admin.`);
  process.exit(0);
}

// ----------------------------------------------------------------------------
// 2. Security, Random Member Code, Verification Code & Sanitization Helpers
// ----------------------------------------------------------------------------
function hashSecret(secret, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(secret), salt, 32).toString('hex');
  return { salt, hash };
}

function verifySecret(secret, saltHex, expectedHex) {
  const actual = crypto.scryptSync(String(secret), String(saltHex), 32);
  const expected = Buffer.from(String(expectedHex), 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function hashVerificationCode(code, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const hash = crypto.createHash('sha256').update(`${salt}:${code}`).digest('hex');
  return { salt, hash };
}

function verifyCodeHash(code, saltHex, expectedHex) {
  const actual = crypto.createHash('sha256').update(`${saltHex}:${code}`).digest();
  const expected = Buffer.from(String(expectedHex), 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function generateUniqueMemberCode() {
  for (let attempt = 0; attempt < 30; attempt++) {
    const num = crypto.randomInt(10000000, 100000000);
    const code = `CTB-${num}`;
    if (!stmt.userByCode.get(code)) return code;
  }
  return `CTB-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function maskEmail(email) {
  const [local, domain] = String(email || '').split('@');
  if (!domain) return '***';
  const head = local.slice(0, Math.min(2, local.length));
  return `${head}***@${domain}`;
}

function sqlDateTimePlusSec(seconds) {
  return new Date(Date.now() + seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

function sanitizeSvg(svg) {
  if (!svg || typeof svg !== 'string') return null;
  const trimmed = svg.trim();
  if (!trimmed.startsWith('<svg') && !trimmed.startsWith('<?xml')) return null;
  if (trimmed.length > 2 * 1024 * 1024) return null;
  return trimmed
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<foreignObject[\s\S]*?<\/foreignObject>/gi, '')
    .replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/javascript\s*:/gi, '');
}

function validateAvatarUrl(avatarUrl) {
  if (avatarUrl === null || avatarUrl === undefined || avatarUrl === '') return null;
  if (typeof avatarUrl !== 'string') throw Object.assign(new Error('頭像格式無效'), { status: 400 });
  if (avatarUrl.length > 140000) throw Object.assign(new Error('頭像圖片過大（請選擇較小圖片）'), { status: 400 });
  if (!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(avatarUrl)) {
    throw Object.assign(new Error('頭像只支援 PNG、JPEG 或 WebP 格式'), { status: 400 });
  }
  return avatarUrl;
}

function validateHexColor(c, fallback = '#05599c') {
  return /^#[0-9a-fA-F]{6}$/.test(String(c || '')) ? c : fallback;
}

function getClientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  if (xf && typeof xf === 'string') return xf.split(',')[0].trim().slice(0, 64);
  return String(req.socket?.remoteAddress || 'local').slice(0, 64);
}

function logAudit(actorId, action, targetType, targetId, detail, req) {
  try {
    stmt.insertAudit.run(actorId || null, action, targetType || '', String(targetId || ''), String(detail || '').slice(0, 300), req ? getClientIp(req) : 'system');
  } catch (_) {}
}

// Issue 6-digit verification code (persisted in SQLite verification_codes table)
function issueVerificationCode({ email, userId = null, purpose }) {
  stmt.pruneVCodes.run();
  if (CODE_COOLDOWN_SEC > 0) {
    const prev = stmt.latestCodeForEmail.get(email, purpose);
    if (prev && !prev.used_at) {
      const createdMs = Date.parse(prev.created_at.replace(' ', 'T') + 'Z');
      const elapsedSec = (Date.now() - createdMs) / 1000;
      if (Number.isFinite(elapsedSec) && elapsedSec >= 0 && elapsedSec < CODE_COOLDOWN_SEC) {
        const waitSec = Math.ceil(CODE_COOLDOWN_SEC - elapsedSec);
        throw Object.assign(new Error(`請稍候 ${waitSec} 秒後再重新發送驗證碼`), { status: 429 });
      }
    }
  }

  const code = String(crypto.randomInt(100000, 1000000));
  const challengeId = crypto.randomBytes(18).toString('hex');
  const { salt, hash } = hashVerificationCode(code);
  const expiresAt = sqlDateTimePlusSec(CODE_TTL_SECONDS);
  stmt.insertVCode.run(challengeId, email, userId, purpose, salt, hash, expiresAt);

  const hasSmtp = Boolean(process.env.SMTP_HOST);
  const exposeDevCode = !hasSmtp && !STRICT_SMTP;
  if (!hasSmtp && process.env.SILENT_VCODE_LOG !== '1') {
    console.log(`[Verification Code] purpose=${purpose} email=${email} code=${code} (expires in ${CODE_TTL_SECONDS}s)`);
  }
  return {
    challengeId,
    maskedEmail: maskEmail(email),
    expiresInSec: CODE_TTL_SECONDS,
    deliveryMode: hasSmtp ? 'smtp' : 'local-preview',
    ...(exposeDevCode ? { devCode: code } : {}),
  };
}

function consumeVerificationCode({ challengeId, code, expectedPurpose, expectedEmail = null }) {
  const cid = String(challengeId || '').trim();
  const cStr = String(code || '').trim();
  if (!cid || !/^\d{6}$/.test(cStr)) {
    throw Object.assign(new Error('請輸入正確的 6 位數驗證碼'), { status: 400 });
  }
  const row = stmt.vCodeByChallenge.get(cid);
  if (!row || row.purpose !== expectedPurpose) {
    throw Object.assign(new Error('驗證碼請求無效，請重新獲取驗證碼'), { status: 400 });
  }
  if (expectedEmail && row.email.toLowerCase() !== expectedEmail.toLowerCase()) {
    throw Object.assign(new Error('驗證碼與電郵地址不符，請重新獲取驗證碼'), { status: 400 });
  }
  if (row.used_at) {
    throw Object.assign(new Error('此驗證碼已使用，請重新獲取'), { status: 400 });
  }
  const expMs = Date.parse(row.expires_at.replace(' ', 'T') + 'Z');
  if (!Number.isFinite(expMs) || Date.now() > expMs) {
    throw Object.assign(new Error('驗證碼已過期，請重新發送'), { status: 400 });
  }
  if (row.attempts >= row.max_attempts) {
    throw Object.assign(new Error('驗證碼錯誤次數過多，請重新獲取驗證碼'), { status: 429 });
  }
  if (!verifyCodeHash(cStr, row.code_salt, row.code_hash)) {
    stmt.incVCodeAttempts.run(row.id);
    const left = Math.max(0, row.max_attempts - (row.attempts + 1));
    throw Object.assign(new Error(`驗證碼不正確（尚餘 ${left} 次嘗試機會）`), { status: 400 });
  }
  stmt.markVCodeUsed.run(row.id);
  return row;
}

function serializeUser(row, includePrivate = true) {
  const base = {
    id: row.id,
    memberCode: row.member_code,
    displayName: row.display_name,
    role: row.role,
    status: row.status,
    avatarColor: row.avatar_color,
    avatarUrl: row.avatar_url || null,
    bio: row.bio || '',
    createdAt: row.created_at,
  };
  if (includePrivate) {
    base.email = row.email;
    base.requireLoginCode = Boolean(row.require_login_code);
  }
  return base;
}

function serializeWork(row, currentUserId = null, includeComments = false) {
  const likedByMe = currentUserId ? Boolean(stmt.hasLiked.get(row.id, currentUserId)) : false;
  const bookmarkedByMe = currentUserId ? Boolean(stmt.hasBookmarked.get(row.id, currentUserId)) : false;
  const comments = includeComments
    ? stmt.commentsByWork.all(row.id).map((c) => ({
        id: c.id,
        workId: c.work_id,
        userId: c.user_id,
        memberCode: c.member_code,
        displayName: c.display_name,
        avatarColor: c.avatar_color,
        avatarUrl: c.avatar_url || null,
        authorRole: c.author_role,
        body: c.body,
        createdAt: c.created_at,
      }))
    : undefined;
  return {
    id: row.id,
    userId: row.user_id,
    memberCode: row.member_code,
    displayName: row.display_name,
    avatarColor: row.avatar_color,
    avatarUrl: row.avatar_url || null,
    authorRole: row.author_role,
    postType: row.post_type,
    title: row.title,
    content: row.content,
    edition: row.edition,
    signJson: row.sign_json || null,
    previewSvg: row.preview_svg || null,
    isPinned: Boolean(row.is_pinned),
    likesCount: Number(row.likes_count || 0),
    commentsCount: Number(row.comments_count || 0),
    bookmarksCount: Number(row.bookmarks_count || 0),
    likedByMe,
    bookmarkedByMe,
    createdAt: row.created_at,
    updatedAt: row.updated_at || row.created_at,
    ...(comments ? { comments } : {}),
  };
}

// ----------------------------------------------------------------------------
// 3. Sliding-Window Rate Limiter & Auth Cookie Helpers
// ----------------------------------------------------------------------------
const rateBuckets = new Map();
function checkRateLimit(ip) {
  if (RATE_LIMIT_MAX <= 0) return true;
  const now = Date.now();
  let b = rateBuckets.get(ip);
  if (!b || now - b.start >= RATE_LIMIT_WINDOW_MS) {
    b = { start: now, count: 0 };
    rateBuckets.set(ip, b);
  }
  b.count++;
  if (rateBuckets.size > 5000) rateBuckets.clear();
  return b.count <= RATE_LIMIT_MAX;
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx < 0) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  });
  return out;
}

function getRequestToken(req) {
  const hdr = req.headers['x-session-token'];
  if (hdr && typeof hdr === 'string' && hdr.trim()) return hdr.trim();
  return parseCookies(req).ctb_session || null;
}

function getAuthSession(req) {
  const token = getRequestToken(req);
  if (!token) return null;
  const row = stmt.sessionUser.get(token);
  if (!row) return null;
  return { token, row, user: serializeUser(row, true) };
}

function createSessionForUser(userId, req) {
  stmt.pruneSessions.run();
  const token = crypto.randomBytes(32).toString('hex');
  const exp = sqlDateTimePlusSec(SESSION_TTL_DAYS * 86400);
  const ua = String(req.headers['user-agent'] || '').slice(0, 180);
  const ip = getClientIp(req);
  stmt.insertSession.run(token, userId, ua, ip, exp);
  return token;
}

function sessionCookieHeader(token, maxAgeSec) {
  return `ctb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'same-origin',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('請求內容過大（上限 4MB）'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (_) {
        reject(Object.assign(new Error('JSON 格式不正確'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

// ----------------------------------------------------------------------------
// 4. HTTP Router
// ----------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    if (pathname.startsWith('/api/') && !checkRateLimit(getClientIp(req))) {
      return sendJson(res, 429, { error: '請求過於頻繁，請稍後再試' });
    }

    // HEALTH
    if (method === 'GET' && pathname === '/api/health') {
      return sendJson(res, 200, {
        ok: true,
        engine: 'sqlite',
        dbFile: path.basename(DB_PATH),
        stats: stmt.stats.get(),
      });
    }

    // AUTH: Send Mandatory Registration Verification Code
    if (method === 'POST' && pathname === '/api/auth/send-register-code') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { error: '請輸入有效的電郵地址' });
      }
      if (stmt.userByEmail.get(email)) {
        return sendJson(res, 409, { error: '此電郵地址已被註冊，請直接登入' });
      }
      const delivery = issueVerificationCode({ email, purpose: 'register' });
      return sendJson(res, 200, { ok: true, ...delivery });
    }

    // AUTH: Register (Requires Verification Code; Auto-Generates Random Immutable Member Number!)
    if (method === 'POST' && pathname === '/api/auth/register') {
      const body = await readJsonBody(req);
      const displayName = String(body.displayName || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const challengeId = body.challengeId;
      const code = body.code;

      if (!displayName || displayName.length < 2 || displayName.length > 32) {
        return sendJson(res, 400, { error: '顯示名稱需為 2–32 個字元' });
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { error: '請輸入有效的電郵地址' });
      }
      if (password.length < 8) {
        return sendJson(res, 400, { error: '密碼長度需至少 8 個字元' });
      }
      if (stmt.userByEmail.get(email)) {
        return sendJson(res, 409, { error: '此電郵地址已被註冊，請直接登入' });
      }

      // Mandatory verification code check before creating account!
      consumeVerificationCode({ challengeId, code, expectedPurpose: 'register', expectedEmail: email });

      const memberCode = generateUniqueMemberCode();
      const isFirstUser = Number(stmt.countUsers.get().cnt || 0) === 0;
      const role = (isFirstUser || (ADMIN_EMAIL && email === ADMIN_EMAIL)) ? 'admin' : 'member';
      const { salt, hash } = hashSecret(password);
      const avatarColor = AVATAR_PALETTE[crypto.randomInt(AVATAR_PALETTE.length)];

      const info = stmt.insertUser.run(memberCode, displayName, email, role, salt, hash, avatarColor);
      const userId = Number(info.lastInsertRowid);
      const token = createSessionForUser(userId, req);
      const userRow = stmt.userById.get(userId);
      logAudit(userId, 'user.register', 'user', userId, `Registered ${memberCode} as ${role}`, req);

      return sendJson(
        res,
        201,
        { token, user: serializeUser(userRow, true), isFirstAdmin: isFirstUser && role === 'admin' },
        { 'Set-Cookie': sessionCookieHeader(token, SESSION_TTL_DAYS * 86400) }
      );
    }

    // AUTH: Login Step 1 (Supports Member Number CTB-XXXXXXXX OR Email; respects user's require_login_code setting!)
    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const identifier = String(body.identifier || body.memberCode || body.email || '').trim();
      const password = String(body.password || '');
      if (!identifier || !password) {
        return sendJson(res, 400, { error: '請輸入會員號碼或電郵，以及密碼' });
      }
      const userRow = stmt.userByIdentifier.get(identifier, identifier);
      if (!userRow || !verifySecret(password, userRow.password_salt, userRow.password_hash)) {
        logAudit(userRow ? userRow.id : null, 'user.login_failed', 'user', userRow ? userRow.id : identifier, 'Invalid credentials', req);
        return sendJson(res, 401, { error: '會員號碼／電郵或密碼不正確' });
      }
      if (userRow.status !== 'active') {
        return sendJson(res, 403, { error: '此會員帳戶已被管理員停用，請聯絡系統管理員' });
      }

      // Check user's login verification code preference!
      if (Number(userRow.require_login_code) === 1) {
        const delivery = issueVerificationCode({ email: userRow.email, userId: userRow.id, purpose: 'login' });
        return sendJson(res, 200, {
          requiresVerification: true,
          ...delivery,
        });
      }

      const token = createSessionForUser(userRow.id, req);
      logAudit(userRow.id, 'user.login', 'user', userRow.id, `Password login (${userRow.role})`, req);
      return sendJson(
        res,
        200,
        { token, user: serializeUser(userRow, true) },
        { 'Set-Cookie': sessionCookieHeader(token, SESSION_TTL_DAYS * 86400) }
      );
    }

    // AUTH: Login Step 2 (Verify 6-digit Login Verification Code when enabled)
    if (method === 'POST' && pathname === '/api/auth/login/verify') {
      const body = await readJsonBody(req);
      const vRow = consumeVerificationCode({
        challengeId: body.challengeId,
        code: body.code,
        expectedPurpose: 'login',
      });
      const userRow = vRow.user_id ? stmt.userById.get(vRow.user_id) : stmt.userByEmail.get(vRow.email);
      if (!userRow || userRow.status !== 'active') {
        return sendJson(res, 403, { error: '會員帳戶不可用或已被停用' });
      }
      const token = createSessionForUser(userRow.id, req);
      logAudit(userRow.id, 'user.login_2fa', 'user', userRow.id, `Verified 2FA login (${userRow.role})`, req);
      return sendJson(
        res,
        200,
        { token, user: serializeUser(userRow, true) },
        { 'Set-Cookie': sessionCookieHeader(token, SESSION_TTL_DAYS * 86400) }
      );
    }

    // AUTH: Logout
    if (method === 'POST' && pathname === '/api/auth/logout') {
      const token = getRequestToken(req);
      if (token) stmt.deleteSession.run(token);
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookieHeader('', 0) });
    }

    // AUTH: Current User (or guest)
    if (method === 'GET' && pathname === '/api/auth/me') {
      const sess = getAuthSession(req);
      return sendJson(res, 200, {
        role: sess ? sess.user.role : 'guest',
        user: sess ? sess.user : null,
        activeSessions: sess ? Number(stmt.countUserSessions.get(sess.user.id).cnt || 1) : 0,
      });
    }

    // ACCOUNT: Update Profile & Avatar (member_code & role strictly immutable!)
    if (method === 'PATCH' && pathname === '/api/account/profile') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const body = await readJsonBody(req);
      const displayName = String(body.displayName ?? sess.row.display_name).trim();
      const bio = String(body.bio ?? sess.row.bio ?? '').trim();
      const avatarColor = validateHexColor(body.avatarColor ?? sess.row.avatar_color, sess.row.avatar_color);
      const avatarUrl = 'avatarUrl' in body ? validateAvatarUrl(body.avatarUrl) : sess.row.avatar_url;

      if (!displayName || displayName.length < 2 || displayName.length > 32) {
        return sendJson(res, 400, { error: '顯示名稱需為 2–32 個字元' });
      }
      if (bio.length > 240) {
        return sendJson(res, 400, { error: '個人簡介最多 240 字' });
      }
      stmt.updateProfile.run(displayName, bio, avatarColor, avatarUrl, sess.user.id);
      const updated = stmt.userById.get(sess.user.id);
      logAudit(sess.user.id, 'user.profile_update', 'user', sess.user.id, 'Updated displayName/avatar/bio', req);
      return sendJson(res, 200, { user: serializeUser(updated, true) });
    }

    // ACCOUNT: Change Password (Requires Current Password + Revokes Other Sessions)
    if (method === 'POST' && pathname === '/api/account/password') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const body = await readJsonBody(req);
      const currentPassword = String(body.currentPassword || '');
      const newPassword = String(body.newPassword || '');
      if (!currentPassword || !verifySecret(currentPassword, sess.row.password_salt, sess.row.password_hash)) {
        return sendJson(res, 400, { error: '目前密碼不正確' });
      }
      if (newPassword.length < 8) {
        return sendJson(res, 400, { error: '新密碼長度需至少 8 個字元' });
      }
      if (newPassword === currentPassword) {
        return sendJson(res, 400, { error: '新密碼不可與目前密碼相同' });
      }
      const { salt, hash } = hashSecret(newPassword);
      stmt.updatePassword.run(salt, hash, sess.user.id);
      stmt.deleteOtherSessions.run(sess.user.id, sess.token);
      logAudit(sess.user.id, 'user.password_change', 'user', sess.user.id, 'Changed password and revoked other sessions', req);
      return sendJson(res, 200, { ok: true, message: '密碼已更新，並已登出其他裝置' });
    }

    // ACCOUNT: Update Login Verification Code Setting (ON / OFF)
    if (method === 'PATCH' && pathname === '/api/account/security') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const body = await readJsonBody(req);
      const requireLoginCode = body.requireLoginCode ? 1 : 0;
      stmt.updateSecurity.run(requireLoginCode, sess.user.id);
      const updated = stmt.userById.get(sess.user.id);
      logAudit(sess.user.id, 'user.security_update', 'user', sess.user.id, `require_login_code=${requireLoginCode}`, req);
      return sendJson(res, 200, { user: serializeUser(updated, true) });
    }

    // ACCOUNT: Revoke Other Active Sessions
    if (method === 'POST' && pathname === '/api/account/sessions/revoke-others') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      stmt.deleteOtherSessions.run(sess.user.id, sess.token);
      logAudit(sess.user.id, 'user.revoke_sessions', 'user', sess.user.id, 'Revoked all other sessions', req);
      return sendJson(res, 200, { ok: true, activeSessions: Number(stmt.countUserSessions.get(sess.user.id).cnt || 1) });
    }

    // WORKS: List Community Feed (Public Read for Guests + Personalized Flags for Members)
    if (method === 'GET' && pathname === '/api/works') {
      const sess = getAuthSession(req);
      const me = sess ? sess.user : null;
      const type = urlObj.searchParams.get('type') || 'all';
      const edition = urlObj.searchParams.get('edition') || 'all';
      const mine = urlObj.searchParams.get('mine') === '1';
      const bookmarked = urlObj.searchParams.get('bookmarked') === '1';
      const q = (urlObj.searchParams.get('q') || '').trim();
      const sort = urlObj.searchParams.get('sort') || 'newest';

      const where = [];
      const params = [];
      let joinExtra = '';
      if (type === 'sign' || type === 'text') { where.push('w.post_type = ?'); params.push(type); }
      if (['citybus', 'cityflyer', 'global'].includes(edition)) { where.push('w.edition = ?'); params.push(edition); }
      if (mine && me) { where.push('w.user_id = ?'); params.push(me.id); }
      if (bookmarked && me) {
        joinExtra = 'JOIN work_bookmarks wb ON wb.work_id = w.id AND wb.user_id = ?';
        params.unshift(me.id);
      }
      if (q) {
        where.push('(w.title LIKE ? OR w.content LIKE ? OR u.display_name LIKE ? OR u.member_code LIKE ?)');
        const pat = `%${q}%`;
        params.push(pat, pat, pat, pat);
      }

      const orderSql = sort === 'popular' ? 'w.is_pinned DESC, w.likes_count DESC, w.id DESC' : 'w.is_pinned DESC, w.id DESC';
      const sql = `
        SELECT w.*, u.member_code, u.display_name, u.avatar_color, u.avatar_url, u.role AS author_role
        FROM works w
        JOIN users u ON u.id = w.user_id
        ${joinExtra}
        ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
        ORDER BY ${orderSql}
        LIMIT 80
      `;
      const rows = db.prepare(sql).all(...params);
      return sendJson(res, 200, {
        works: rows.map((r) => serializeWork(r, me ? me.id : null, true)),
      });
    }

    // WORKS: Publish New Work (Sign or Text) — Members & Admins Only
    if (method === 'POST' && pathname === '/api/works') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員方可發佈作品或文字貼文' });
      const body = await readJsonBody(req);
      const postType = body.postType === 'text' ? 'text' : 'sign';
      const title = String(body.title || '').trim();
      const content = String(body.content || '').trim();
      const edition = ['citybus', 'cityflyer', 'global'].includes(body.edition) ? body.edition : 'global';

      if (!title || title.length > 100) return sendJson(res, 400, { error: '請填寫標題（最多 100 字）' });
      if (postType === 'text' && !content) return sendJson(res, 400, { error: '純文字貼文需填寫內文' });
      if (content.length > 4000) return sendJson(res, 400, { error: '內文上限為 4000 字' });

      let signJson = null;
      let previewSvg = null;
      if (postType === 'sign') {
        if (body.signJson) signJson = typeof body.signJson === 'string' ? body.signJson : JSON.stringify(body.signJson);
        previewSvg = sanitizeSvg(body.previewSvg);
        if (!previewSvg) return sendJson(res, 400, { error: '缺少有效的站牌預覽向量圖' });
      }

      const info = stmt.insertWork.run(sess.user.id, postType, title, content, edition, signJson, previewSvg);
      const workId = Number(info.lastInsertRowid);
      const created = stmt.workById.get(workId);
      return sendJson(res, 201, { work: serializeWork(created, sess.user.id, true) });
    }

    // WORKS: Edit Own Work (or Admin)
    const workIdMatch = pathname.match(/^\/api\/works\/(\d+)$/);
    if (workIdMatch && method === 'PATCH') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const workId = Number(workIdMatch[1]);
      const work = stmt.workById.get(workId);
      if (!work) return sendJson(res, 404, { error: '找不到此作品' });
      if (work.user_id !== sess.user.id && sess.user.role !== 'admin') {
        return sendJson(res, 403, { error: '沒有權限編輯此作品' });
      }
      const body = await readJsonBody(req);
      const title = String(body.title ?? work.title).trim();
      const content = String(body.content ?? work.content).trim();
      if (!title || title.length > 100) return sendJson(res, 400, { error: '標題不可為空（最多 100 字）' });
      if (work.post_type === 'text' && !content) return sendJson(res, 400, { error: '文字貼文內文不可為空' });
      if (content.length > 4000) return sendJson(res, 400, { error: '內文上限 4000 字' });
      stmt.updateWork.run(title, content, workId);
      const updated = stmt.workById.get(workId);
      return sendJson(res, 200, { work: serializeWork(updated, sess.user.id, true) });
    }

    // WORKS: Delete Work (Owner OR Admin)
    if (workIdMatch && method === 'DELETE') {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const workId = Number(workIdMatch[1]);
      const work = stmt.workById.get(workId);
      if (!work) return sendJson(res, 404, { error: '找不到此作品' });
      if (work.user_id !== sess.user.id && sess.user.role !== 'admin') {
        return sendJson(res, 403, { error: '只能刪除自己的作品' });
      }
      stmt.deleteWork.run(workId);
      if (sess.user.role === 'admin' && work.user_id !== sess.user.id) {
        logAudit(sess.user.id, 'admin.delete_work', 'work', workId, `Deleted work "${work.title}" by ${work.member_code}`, req);
      }
      return sendJson(res, 200, { ok: true, id: workId });
    }

    // WORKS: Toggle Like
    const likeMatch = pathname.match(/^\/api\/works\/(\d+)\/like$/);
    if (method === 'POST' && likeMatch) {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員方可點讚（Like）' });
      const workId = Number(likeMatch[1]);
      if (!stmt.workById.get(workId)) return sendJson(res, 404, { error: '找不到此作品' });
      const already = Boolean(stmt.hasLiked.get(workId, sess.user.id));
      if (already) stmt.deleteLike.run(workId, sess.user.id);
      else stmt.insertLike.run(workId, sess.user.id);
      stmt.recountLikes.run(workId, workId);
      const cnt = stmt.getLikesCount.get(workId);
      return sendJson(res, 200, { workId, liked: !already, likesCount: Number(cnt.likes_count || 0) });
    }

    // WORKS: Toggle Bookmark (Favorite)
    const bmMatch = pathname.match(/^\/api\/works\/(\d+)\/bookmark$/);
    if (method === 'POST' && bmMatch) {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員方可收藏作品' });
      const workId = Number(bmMatch[1]);
      if (!stmt.workById.get(workId)) return sendJson(res, 404, { error: '找不到此作品' });
      const already = Boolean(stmt.hasBookmarked.get(workId, sess.user.id));
      if (already) stmt.deleteBookmark.run(workId, sess.user.id);
      else stmt.insertBookmark.run(workId, sess.user.id);
      stmt.recountBookmarks.run(workId, workId);
      const cnt = stmt.getBookmarksCount.get(workId);
      return sendJson(res, 200, { workId, bookmarked: !already, bookmarksCount: Number(cnt.bookmarks_count || 0) });
    }

    // WORKS: Comments List / Create
    const commentMatch = pathname.match(/^\/api\/works\/(\d+)\/comments$/);
    if (commentMatch) {
      const workId = Number(commentMatch[1]);
      if (!stmt.workById.get(workId)) return sendJson(res, 404, { error: '找不到此作品' });
      if (method === 'GET') {
        const rows = stmt.commentsByWork.all(workId);
        return sendJson(res, 200, {
          comments: rows.map((c) => ({
            id: c.id, workId: c.work_id, userId: c.user_id, memberCode: c.member_code,
            displayName: c.display_name, avatarColor: c.avatar_color, avatarUrl: c.avatar_url || null,
            authorRole: c.author_role, body: c.body, createdAt: c.created_at,
          })),
        });
      }
      if (method === 'POST') {
        const sess = getAuthSession(req);
        if (!sess) return sendJson(res, 401, { error: '請先登入會員方可留言（Comment）' });
        const body = await readJsonBody(req);
        const text = String(body.body || '').trim();
        if (!text || text.length > 800) return sendJson(res, 400, { error: '留言不可為空（上限 800 字）' });
        const info = stmt.insertComment.run(workId, sess.user.id, text);
        stmt.recountComments.run(workId, workId);
        const c = stmt.commentById.get(Number(info.lastInsertRowid));
        const cnt = stmt.getCommentsCount.get(workId);
        return sendJson(res, 201, {
          comment: {
            id: c.id, workId: c.work_id, userId: c.user_id, memberCode: c.member_code,
            displayName: c.display_name, avatarColor: c.avatar_color, avatarUrl: c.avatar_url || null,
            authorRole: c.author_role, body: c.body, createdAt: c.created_at,
          },
          commentsCount: Number(cnt.comments_count || 0),
        });
      }
    }

    // COMMENTS: Delete Comment (Comment Author, Work Owner, or Admin)
    const delComMatch = pathname.match(/^\/api\/comments\/(\d+)$/);
    if (method === 'DELETE' && delComMatch) {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '請先登入會員' });
      const cid = Number(delComMatch[1]);
      const c = stmt.commentById.get(cid);
      if (!c) return sendJson(res, 404, { error: '找不到此留言' });
      const w = stmt.workById.get(c.work_id);
      if (c.user_id !== sess.user.id && (!w || w.user_id !== sess.user.id) && sess.user.role !== 'admin') {
        return sendJson(res, 403, { error: '沒有權限刪除此留言' });
      }
      stmt.deleteComment.run(cid);
      stmt.recountComments.run(c.work_id, c.work_id);
      if (sess.user.role === 'admin' && c.user_id !== sess.user.id) {
        logAudit(sess.user.id, 'admin.delete_comment', 'comment', cid, `Deleted comment by ${c.member_code}`, req);
      }
      const cnt = stmt.getCommentsCount.get(c.work_id);
      return sendJson(res, 200, { ok: true, id: cid, workId: c.work_id, commentsCount: Number(cnt.comments_count || 0) });
    }

    // =========================================================================
    // ADMIN-ONLY ENDPOINTS (Strict role === 'admin' RBAC Enforcement!)
    // =========================================================================
    if (pathname.startsWith('/api/admin/')) {
      const sess = getAuthSession(req);
      if (!sess) return sendJson(res, 401, { error: '需要登入管理員帳戶' });
      if (sess.user.role !== 'admin') return sendJson(res, 403, { error: '權限不足：僅限管理員（Admin）存取' });

      if (method === 'GET' && pathname === '/api/admin/overview') {
        return sendJson(res, 200, {
          stats: stmt.stats.get(),
          auditLogs: stmt.recentAudit.all().map((a) => ({
            id: a.id,
            actorCode: a.actor_code || 'SYSTEM',
            actorName: a.actor_name || '系統',
            action: a.action,
            targetType: a.target_type,
            targetId: a.target_id,
            detail: a.detail,
            createdAt: a.created_at,
          })),
        });
      }

      if (method === 'GET' && pathname === '/api/admin/users') {
        return sendJson(res, 200, {
          users: stmt.adminListUsers.all().map((u) => ({
            ...serializeUser(u, true),
            worksCount: Number(u.works_count || 0),
          })),
        });
      }

      const admUserMatch = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
      if (method === 'PATCH' && admUserMatch) {
        const targetId = Number(admUserMatch[1]);
        const target = stmt.userById.get(targetId);
        if (!target) return sendJson(res, 404, { error: '找不到此會員' });
        const body = await readJsonBody(req);
        const nextRole = ['member', 'admin'].includes(body.role) ? body.role : target.role;
        const nextStatus = ['active', 'suspended'].includes(body.status) ? body.status : target.status;

        // Protect against locking out the very last active admin!
        if (target.role === 'admin' && target.status === 'active' && (nextRole !== 'admin' || nextStatus !== 'active')) {
          const adminCnt = Number(stmt.countActiveAdmins.get().cnt || 0);
          if (adminCnt <= 1) {
            return sendJson(res, 400, { error: '不可降級或停用最後一位啟用中的管理員' });
          }
        }
        stmt.adminUpdateUser.run(nextRole, nextStatus, targetId);
        if (nextStatus === 'suspended') stmt.deleteAllUserSessions.run(targetId);
        logAudit(sess.user.id, 'admin.update_user', 'user', targetId, `${target.member_code}: role=${nextRole}, status=${nextStatus}`, req);
        const updated = stmt.userById.get(targetId);
        return sendJson(res, 200, { user: serializeUser(updated, true) });
      }

      const pinMatch = pathname.match(/^\/api\/admin\/works\/(\d+)\/pin$/);
      if (method === 'POST' && pinMatch) {
        const workId = Number(pinMatch[1]);
        const work = stmt.workById.get(workId);
        if (!work) return sendJson(res, 404, { error: '找不到此作品' });
        const nextPinned = work.is_pinned ? 0 : 1;
        stmt.togglePinWork.run(nextPinned, workId);
        logAudit(sess.user.id, nextPinned ? 'admin.pin_work' : 'admin.unpin_work', 'work', workId, work.title, req);
        return sendJson(res, 200, { workId, isPinned: Boolean(nextPinned) });
      }

      return sendJson(res, 404, { error: 'Admin endpoint not found' });
    }

    // Static HTML serving
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html' || pathname === '/ctb-sign-generator.html')) {
      const targetName = pathname === '/ctb-sign-generator.html' && fs.existsSync(path.join(ROOT_DIR, 'ctb-sign-generator.html'))
        ? 'ctb-sign-generator.html'
        : 'index.html';
      const filePath = path.join(ROOT_DIR, targetName);
      if (!fs.existsSync(filePath)) return sendJson(res, 404, { error: 'index.html not found' });
      const html = fs.readFileSync(filePath);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'Referrer-Policy': 'same-origin',
      });
      return res.end(html);
    }

    return sendJson(res, 404, { error: 'Not Found' });
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    return sendJson(res, status, { error: err && err.message ? err.message : '伺服器內部錯誤' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[Citybus Sign Studio] Running on http://${HOST}:${PORT} | SQLite DB: ${DB_PATH}`);
});

function gracefulShutdown() {
  server.close(() => {
    try { db.close(); } catch (_) {}
    process.exit(0);
  });
}
process.on('SIGINT', gracefulShutdown);
process.on('SIGTERM', gracefulShutdown);
