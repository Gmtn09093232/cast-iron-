/**
 * Anonymous Male & Female Chat — complete backend (single file)
 * Node.js + Express + Socket.IO + Supabase (with in-memory fallback for local dev)
 *
 * Run:  npm start   (or: node server.js)
 *
 * This process also serves index.html from the directory it is started in,
 * so the frontend and API share one origin. No config.js, no window.__API_URL__.
 *
 * ── v2 message schema ──────────────────────────────────────────────────────
 *   {
 *     id, chatId, fromUserId, author, text, ts, type,
 *     meta,          // attachments: { name, size, mime, duration?, caption? }
 *     reactions,     // { [emoji]: [userId, ...] }
 *     replyTo,       // { id, author, preview } | null
 *     editedAt,      // timestamp | null
 *     deletedAt,     // timestamp | null   (text cleared, only marker remains)
 *     deliveredTo, readBy, expiresAt
 *   }
 * ───────────────────────────────────────────────────────────────────────────
 */

import 'dotenv/config';
import http from 'node:http';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import express from 'express';
import cors from 'cors';
import { Server } from 'socket.io';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { createClient } from '@supabase/supabase-js';

/* ==================================================================== *
 *  CONFIG
 * ==================================================================== */
const num = (v, d) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Number(v) : d);

const config = {
  port: num(process.env.PORT, 4000),
  nodeEnv: process.env.NODE_ENV || 'development',
  clientOrigins: (process.env.CLIENT_ORIGINS || 'http://localhost:4000,http://localhost:5173')
    .split(',').map((s) => s.trim()).filter(Boolean),
  adminToken: process.env.ADMIN_TOKEN || '',
  jwtSecret: process.env.JWT_SECRET || randomBytes(32).toString('hex'),
  jwtExpiry: process.env.JWT_EXPIRES_IN || '7d',
  supabaseUrl: process.env.SUPABASE_URL || '',
  supabaseKey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
  retentionMs: num(process.env.MESSAGE_RETENTION_MINUTES, 60) * 60_000,
  idleTimeoutMs: num(process.env.IDLE_TIMEOUT_MINUTES, 30) * 60_000,
  reconnectGraceMs: num(process.env.RECONNECT_GRACE_SECONDS, 45) * 1000,
  maxMessageLength: num(process.env.MAX_MESSAGE_LENGTH, 1000),

  maxImageBytes:          num(process.env.MAX_IMAGE_BYTES, 2 * 1024 * 1024),
  maxFileBytes:           num(process.env.MAX_FILE_BYTES,  5 * 1024 * 1024),
  maxAudioBytes:          num(process.env.MAX_AUDIO_BYTES, 3 * 1024 * 1024),
  maxChatAttachmentBytes: num(process.env.MAX_CHAT_ATTACHMENT_BYTES, 30 * 1024 * 1024),
  maxHttpBufferSize:      num(process.env.MAX_HTTP_BUFFER_SIZE, 1e7),

  rateLimits: {
    message:    { capacity: 12, refillPerSec: 2 },
    attachment: { capacity: 6,  refillPerSec: 0.5 },
    event:      { capacity: 80, refillPerSec: 12 },
    report:     { capacity: 5,  refillPerSec: 0.05 },
    registerPerHourPerIp: 10,
    loginPer15MinPerIp: 30,
  },
};

if (config.nodeEnv === 'production' && !process.env.JWT_SECRET) {
  console.error('[config] JWT_SECRET must be set in production.');
  process.exit(1);
}

/* ==================================================================== *
 *  UTILITIES
 * ==================================================================== */
class TokenBucket {
  constructor({ capacity, refillPerSec }) {
    this.capacity = capacity; this.refillPerSec = refillPerSec;
    this.tokens = capacity; this.last = Date.now();
  }
  take(n = 1) {
    const now = Date.now();
    this.tokens = Math.min(this.capacity, this.tokens + ((now - this.last) / 1000) * this.refillPerSec);
    this.last = now;
    if (this.tokens >= n) { this.tokens -= n; return true; }
    return false;
  }
}

const pick = (arr) => arr[randomBytes(4).readUInt32BE(0) % arr.length];
const ADJECTIVES = ['Blue','Silent','Mystery','Shadow','Crimson','Frost','Neon','Silver','Iron','Golden',
  'Cosmic','Lunar','Solar','Crystal','Emerald','Ruby','Amber','Velvet','Storm','Thunder','Phantom','Ivory',
  'Midnight','Frozen','Distant','Hidden','Floating','Quiet','Wild','Electric'];
const NOUNS = ['Eagle','Wolf','Star','Fox','Raven','Comet','Falcon','Lynx','Nomad','Specter','Viper','Orbit',
  'Panda','Tiger','Koi','Hawk','Pulse','Wraith','Cobra','Phoenix','Owl','Dolphin','Jackal','Heron','Bison',
  'Moth','Dragon','Titan','Lark','Sparrow'];
const AVATAR_COLORS = ['#7c5cff','#22d3ee','#f43f5e','#10b981','#f59e0b','#ec4899','#8b5cf6','#06b6d4','#84cc16','#ef4444'];
const AVATAR_EMOJIS = ['😀','😎','🦊','🐺','🦉','🐼','🐯','🦁','🐸','🐨','🦄','👽','🤖','🎃','👾','🐙','🦋','🌙','⭐','🔥','💎','🎭','🎨','🎯','🎲','🎵','🚀','⚡','🌟','🍀'];

function generateDisplayName() {
  if (Math.random() < 0.35) {
    return `${pick(ADJECTIVES)} ${1000 + (randomBytes(2).readUInt16BE(0) % 9000)}`;
  }
  return `${pick(ADJECTIVES)} ${pick(NOUNS)}`;
}

const USERNAME_RE = /^[a-zA-Z0-9_-]{3,20}$/;
const PASSWORD_MIN = 6, PASSWORD_MAX = 100;

function cleanText(input, maxLen = config.maxMessageLength) {
  if (typeof input !== 'string') return '';
  let s = input.normalize('NFKC');
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  s = s.replace(/[\u200B-\u200D\uFEFF\u2060]/g, '');
  s = s.replace(/[ \t]{2,}/g, ' ');
  s = s.replace(/\n{4,}/g, '\n\n\n');
  s = s.trim();
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

function cleanDisplayName(input) {
  if (typeof input !== 'string') return null;
  const s = input.normalize('NFKC').trim();
  if (s.length < 2 || s.length > 30) return null;
  if (/[\u0000-\u001F\u007F]/.test(s)) return null;
  if (!/^[\p{L}\p{N} _-]{2,30}$/u.test(s)) return null;
  return s;
}

/* ---- Attachment helpers ---- */
const IMAGE_MIMES = new Set([
  'image/jpeg', 'image/jpg', 'image/png', 'image/gif',
  'image/webp', 'image/avif', 'image/bmp',
]);
const AUDIO_MIMES = new Set([
  'audio/webm', 'audio/ogg', 'audio/mp4', 'audio/mpeg', 'audio/wav',
  'audio/x-m4a', 'audio/m4a', 'audio/aac',
]);
const BLOCKED_FILE_MIMES = new Set([
  'text/html', 'application/xhtml+xml', 'image/svg+xml',
  'application/javascript', 'text/javascript', 'application/x-javascript',
  'application/x-msdownload', 'application/x-executable', 'application/x-sh',
]);

function parseDataUrl(str) {
  if (typeof str !== 'string') return null;
  if (str.length < 32) return null;
  if (str.length > 15_000_000) return null;
  const m = /^data:([^;,]+)((?:;[^,]*)*),(.*)$/s.exec(str);
  if (!m) return null;
  const mime = m[1].toLowerCase().trim().slice(0, 100);
  if (!mime.includes('/')) return null;
  const params = m[2] || '';
  const data = m[3] || '';
  const isBase64 = params.includes(';base64');
  let size;
  if (isBase64) {
    const padding = (data.match(/=+$/) || [''])[0].length;
    size = Math.floor((data.length * 3) / 4) - padding;
  } else {
    size = Buffer.byteLength(data, 'utf8');
  }
  if (!Number.isFinite(size) || size <= 0) return null;
  return { mime, size, isBase64 };
}

function sanitizeFilename(name) {
  if (typeof name !== 'string') return 'file';
  let s = name.normalize('NFKC').trim();
  s = s.replace(/[\u0000-\u001F\u007F]/g, '');
  s = s.replace(/[/\\]/g, '_');
  if (!s) s = 'file';
  return s.slice(0, 200);
}

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

/* ==================================================================== *
 *  STORE — Supabase when configured, otherwise in-memory (dev only)
 * ==================================================================== */
const dbEnabled = Boolean(config.supabaseUrl && config.supabaseKey);
const supabase = dbEnabled
  ? createClient(config.supabaseUrl, config.supabaseKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  : null;

if (!dbEnabled) {
  console.warn('[db] Supabase not configured — using IN-MEMORY store. DATA IS LOST ON RESTART (dev only).');
}

const mem = { users: new Map(), usersByUsername: new Map(), reports: [], blocks: [] };

const store = {
  async createUser({ username, gender, passwordHash, displayName, avatarColor, avatarEmoji }) {
    if (supabase) {
      const { data, error } = await supabase
        .from('users')
        .insert({
          username, gender, password_hash: passwordHash,
          display_name: displayName, avatar_color: avatarColor, avatar_emoji: avatarEmoji,
        })
        .select()
        .single();
      if (error) throw error;
      return data;
    }
    const user = {
      id: randomUUID(), username, gender, password_hash: passwordHash,
      display_name: displayName, avatar_color: avatarColor, avatar_emoji: avatarEmoji,
      token_version: 0, is_suspended: false,
      created_at: new Date().toISOString(), last_seen: null,
    };
    mem.users.set(user.id, user);
    mem.usersByUsername.set(username, user);
    return user;
  },

  async findUserByUsername(username) {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('*').eq('username', username).maybeSingle();
      if (error) throw error;
      return data;
    }
    return mem.usersByUsername.get(username) || null;
  },

  async getUserById(id) {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('*').eq('id', id).maybeSingle();
      if (error) throw error;
      return data;
    }
    return mem.users.get(id) || null;
  },

  async updateProfile(id, patch) {
    if (supabase) {
      const { error } = await supabase.from('users').update(patch).eq('id', id);
      if (error) throw error;
      return;
    }
    const u = mem.users.get(id);
    if (u) Object.assign(u, patch);
  },

  async bumpTokenVersion(id) {
    const u = await this.getUserById(id);
    if (!u) return;
    const next = (u.token_version || 0) + 1;
    if (supabase) {
      const { error } = await supabase.from('users').update({ token_version: next }).eq('id', id);
      if (error) throw error;
    } else {
      u.token_version = next;
    }
  },

  async setSuspended(id, suspended) {
    if (supabase) {
      const { error } = await supabase.from('users').update({ is_suspended: suspended }).eq('id', id);
      if (error) throw error;
    } else {
      const u = mem.users.get(id);
      if (u) u.is_suspended = suspended;
    }
  },

  async touchLastSeen(id) {
    if (supabase) {
      await supabase.from('users').update({ last_seen: new Date().toISOString() }).eq('id', id);
    } else {
      const u = mem.users.get(id);
      if (u) u.last_seen = new Date().toISOString();
    }
  },

  async insertReport(row) {
    if (supabase) {
      const { data, error } = await supabase.from('reports').insert(row).select('id').single();
      if (error) throw error;
      return data;
    }
    const report = { ...row, id: randomUUID(), created_at: new Date().toISOString() };
    mem.reports.push(report);
    return report;
  },

  async insertBlock(row) {
    if (supabase) {
      const { error } = await supabase.from('block_events').insert(row);
      if (error) throw error;
      return;
    }
    mem.blocks.push({ ...row, created_at: new Date().toISOString() });
  },

  async listReports(status) {
    if (supabase) {
      let q = supabase.from('reports').select('*').order('created_at', { ascending: false }).limit(200);
      if (status) q = q.eq('status', status);
      const { data, error } = await q;
      if (error) throw error;
      return data;
    }
    return status ? mem.reports.filter((r) => r.status === status) : mem.reports.slice(-200).reverse();
  },

  async updateReport(id, status) {
    if (supabase) {
      const { error } = await supabase.from('reports')
        .update({ status, reviewed_at: new Date().toISOString() }).eq('id', id);
      if (error) throw error;
      return;
    }
    const r = mem.reports.find((x) => x.id === id);
    if (r) r.status = status;
  },

  async listUsers(limit = 100, offset = 0) {
    if (supabase) {
      const { data, error } = await supabase
        .from('users')
        .select('id, username, gender, display_name, avatar_color, avatar_emoji, token_version, is_suspended, created_at, last_seen')
        .order('created_at', { ascending: false })
        .range(offset, offset + limit - 1);
      if (error) throw error;
      return data;
    }
    return [...mem.users.values()]
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
      .slice(offset, offset + limit)
      .map(({ password_hash, ...rest }) => rest);
  },

  async countByGender() {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('gender');
      if (error) throw error;
      return {
        male: data.filter((u) => u.gender === 'male').length,
        female: data.filter((u) => u.gender === 'female').length,
      };
    }
    const users = [...mem.users.values()];
    return {
      male: users.filter((u) => u.gender === 'male').length,
      female: users.filter((u) => u.gender === 'female').length,
    };
  },

  async countSuspended() {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('is_suspended');
      if (error) throw error;
      return data.filter((u) => u.is_suspended).length;
    }
    return [...mem.users.values()].filter((u) => u.is_suspended).length;
  },
};

/* ==================================================================== *
 *  RUNTIME STATE
 * ==================================================================== */
const sessions = new Map();
const userSockets = new Map();
const chats = new Map();
const queues = { male: [], female: [] };

const runtime = {
  startedAt: Date.now(),
  connections: 0, messages: 0, attachments: 0, rateLimited: 0,
  reports: 0, blocks: 0, matchesMade: 0, reactions: 0, edits: 0, deletes: 0,
};

let IO = null;

/* ==================================================================== *
 *  JWT
 * ==================================================================== */
const signToken = (user) =>
  jwt.sign(
    { userId: user.id, tokenVersion: user.token_version || 0 },
    config.jwtSecret,
    { expiresIn: config.jwtExpiry },
  );

function verifyToken(token) {
  try { return jwt.verify(token, config.jwtSecret); }
  catch { return null; }
}

/* ==================================================================== *
 *  EXPRESS
 * ==================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '32kb' }));

const origins = config.clientOrigins.length ? config.clientOrigins : true;
app.use(cors({
  origin: origins,
  methods: ['GET', 'POST', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: false,
}));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(self), camera=()');
  next();
});

app.get('/health', (req, res) => {
  res.json({ ok: true, db: dbEnabled, uptime: Math.floor(process.uptime()) });
});

/* ---- Static frontend (index.html lives next to server.js) ----
 * Serves the current directory but blocks files that must never be
 * downloadable: server.js, package.json, node_modules, .git, .env. */
const STATIC_DENY =
  /^\/(?:server\.js|package(?:-lock)?\.json|\.env(?:\..*)?|node_modules(?:\/|$)|\.git(?:\/|$))/i;

app.use((req, res, next) => {
  if (STATIC_DENY.test(req.path)) return res.status(404).json({ error: 'not_found' });
  next();
});

app.use(express.static('.', {
  dotfiles: 'ignore',
  index: 'index.html',
  setHeaders(res) { res.setHeader('Cache-Control', 'no-cache'); },
}));

/* Rate limiters per IP */
const registerBuckets = new Map();
const loginBuckets = new Map();
function ipBucket(map, ip, capacity, refillPerSec) {
  let b = map.get(ip);
  if (!b) { b = new TokenBucket({ capacity, refillPerSec }); map.set(ip, b); }
  return b;
}

/* ---- Auth middleware ---- */
async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const payload = verifyToken(token);
  if (!payload) return res.status(401).json({ error: 'unauthorized' });

  const user = await store.getUserById(payload.userId);
  if (!user) return res.status(401).json({ error: 'unauthorized' });
  if ((user.token_version || 0) !== payload.tokenVersion) {
    return res.status(401).json({ error: 'session_expired' });
  }
  if (user.is_suspended) return res.status(403).json({ error: 'suspended' });

  req.user = user;
  next();
}

/* ---- User projection ---- */
const publicUser = (u) => ({
  id: u.id,
  username: u.username,
  gender: u.gender,
  displayName: u.display_name,
  matchGender: u.gender === 'male' ? 'female' : 'male',
  avatarColor: u.avatar_color || AVATAR_COLORS[0],
  avatarEmoji: u.avatar_emoji || AVATAR_EMOJIS[0],
});

/* ---- Register ---- */
app.post('/auth/register', async (req, res) => {
  try {
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
    if (!ipBucket(registerBuckets, ip, config.rateLimits.registerPerHourPerIp, config.rateLimits.registerPerHourPerIp / 3600).take()) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many registration attempts. Try again later.' });
    }

    const body = req.body || {};
    const username = String(body.username || '').trim();
    const gender = String(body.gender || '').trim().toLowerCase();
    const password = String(body.password || '');
    const confirm = String(body.confirmPassword || '');

    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({ error: 'invalid_username', message: 'Username must be 3–20 chars: letters, numbers, _ or -.' });
    }
    if (gender !== 'male' && gender !== 'female') {
      return res.status(400).json({ error: 'invalid_gender', message: 'Only "male" or "female" are allowed.' });
    }
    if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
      return res.status(400).json({ error: 'invalid_password', message: `Password must be ${PASSWORD_MIN}–${PASSWORD_MAX} characters.` });
    }
    if (password !== confirm) {
      return res.status(400).json({ error: 'password_mismatch', message: 'Passwords do not match.' });
    }

    const existing = await store.findUserByUsername(username);
    if (existing) {
      return res.status(409).json({ error: 'username_taken', message: 'That username is already taken.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const displayName = generateDisplayName();
    const avatarColor = pick(AVATAR_COLORS);
    const avatarEmoji = pick(AVATAR_EMOJIS);
    const user = await store.createUser({ username, gender, passwordHash, displayName, avatarColor, avatarEmoji });

    const token = signToken(user);
    res.json({ token, user: publicUser(user) });
  } catch (e) {
    console.error('[register]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Login ---- */
app.post('/auth/login', async (req, res) => {
  try {
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
    if (!ipBucket(loginBuckets, ip, config.rateLimits.loginPer15MinPerIp, config.rateLimits.loginPer15MinPerIp / 900).take()) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many login attempts. Try again later.' });
    }

    const body = req.body || {};
    const username = String(body.username || '').trim();
    const password = String(body.password || '');

    const user = await store.findUserByUsername(username);
    if (!user) return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid username or password.' });
    if (user.is_suspended) return res.status(403).json({ error: 'suspended', message: 'This account has been suspended.' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid username or password.' });

    const token = signToken(user);
    res.json({ token, user: publicUser(user) });
  } catch (e) {
    console.error('[login]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Me ---- */
app.get('/auth/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

/* ---- Update profile ---- */
app.patch('/auth/profile', requireAuth, async (req, res) => {
  try {
    const patch = {};
    if ('displayName' in req.body) {
      const name = cleanDisplayName(req.body.displayName);
      if (!name) return res.status(400).json({ error: 'invalid_name', message: '2–30 characters: letters, numbers, spaces, _ or -.' });
      patch.display_name = name;
    }
    if ('avatarColor' in req.body) {
      const c = String(req.body.avatarColor || '').trim();
      if (!/^#[0-9a-f]{6}$/i.test(c)) return res.status(400).json({ error: 'invalid_color' });
      patch.avatar_color = c.toLowerCase();
    }
    if ('avatarEmoji' in req.body) {
      const e = String(req.body.avatarEmoji || '').trim();
      if (e.length < 1 || e.length > 16) return res.status(400).json({ error: 'invalid_emoji' });
      patch.avatar_emoji = e;
    }
    if (!Object.keys(patch).length) return res.status(400).json({ error: 'no_changes' });

    await store.updateProfile(req.user.id, patch);

    const updated = await store.getUserById(req.user.id);

    const sockId = userSockets.get(req.user.id);
    if (sockId && IO) {
      const sock = IO.sockets.sockets.get(sockId);
      if (sock) {
        const session = sessions.get(sockId);
        if (session) {
          if (patch.display_name) session.displayName = patch.display_name;
          if (patch.avatar_color) session.avatarColor = patch.avatar_color;
          if (patch.avatar_emoji) session.avatarEmoji = patch.avatar_emoji;
          if (session.activeChatId) {
            const chat = chats.get(session.activeChatId);
            if (chat) broadcastMembers(chat);
          }
        }
        sock.emit('profile:updated', publicUser(updated));
      }
    }

    res.json(publicUser(updated));
  } catch (e) {
    console.error('[profile]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Logout ---- */
app.post('/auth/logout', requireAuth, async (req, res) => {
  try {
    await store.bumpTokenVersion(req.user.id);
    const sockId = userSockets.get(req.user.id);
    if (sockId && IO) {
      const sock = IO.sockets.sockets.get(sockId);
      if (sock) { sock.emit('session:revoked'); sock.disconnect(true); }
    }
    res.json({ ok: true });
  } catch (e) {
    console.error('[logout]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ==================================================================== *
 *  ADMIN
 * ==================================================================== */
function requireAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const expected = config.adminToken;
  if (!expected || token.length !== expected.length) return res.status(401).json({ error: 'unauthorized' });
  if (!timingSafeEqual(Buffer.from(token), Buffer.from(expected))) return res.status(401).json({ error: 'unauthorized' });
  next();
}

app.get('/admin/stats', requireAdmin, async (req, res) => {
  try {
    const [byGender, suspended] = await Promise.all([store.countByGender(), store.countSuspended()]);
    const onlineByGender = { male: 0, female: 0 };
    for (const s of sessions.values()) {
      if (s.connected) onlineByGender[s.gender]++;
    }
    const waitingByGender = { male: queues.male.length, female: queues.female.length };
    const activeChats = [...chats.values()].length;
    const attachmentsInMemory = [...chats.values()].reduce(
      (n, c) => n + c.messages.filter((m) => m.type === 'image' || m.type === 'file' || m.type === 'audio').length, 0);

    res.json({
      system: {
        status: 'operational',
        uptimeSeconds: Math.floor((Date.now() - runtime.startedAt) / 1000),
        database: dbEnabled ? 'connected' : 'in-memory only',
        nodeVersion: process.version,
        memoryMb: Math.round(process.memoryUsage().rss / 1048576),
      },
      counters: runtime,
      registrations: { totalMale: byGender.male, totalFemale: byGender.female, suspended },
      live: {
        onlineMale: onlineByGender.male,
        onlineFemale: onlineByGender.female,
        waitingMale: waitingByGender.male,
        waitingFemale: waitingByGender.female,
        activeChats,
        messagesInMemory: [...chats.values()].reduce((n, c) => n + c.messages.length, 0),
        attachmentsInMemory,
      },
    });
  } catch (e) {
    console.error('[admin/stats]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/admin/users', requireAdmin, async (req, res) => {
  try {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const users = await store.listUsers(limit, offset);
    res.json({ users });
  } catch (e) {
    console.error('[admin/users]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/users/:id/suspend', requireAdmin, async (req, res) => {
  try {
    const suspended = Boolean(req.body?.suspended);
    await store.setSuspended(req.params.id, suspended);
    if (suspended) {
      const sockId = userSockets.get(req.params.id);
      if (sockId && IO) {
        const sock = IO.sockets.sockets.get(sockId);
        if (sock) { sock.emit('session:revoked', { reason: 'suspended' }); sock.disconnect(true); }
      }
      await store.bumpTokenVersion(req.params.id);
    }
    res.json({ ok: true });
  } catch (e) {
    console.error('[admin/suspend]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/admin/reports', requireAdmin, async (req, res) => {
  try {
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const reports = await store.listReports(status);
    res.json({ reports });
  } catch (e) {
    console.error('[admin/reports]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/reports/:id', requireAdmin, async (req, res) => {
  try {
    const status = String(req.body?.status || '');
    if (!['open', 'reviewing', 'actioned', 'dismissed'].includes(status)) {
      return res.status(400).json({ error: 'invalid_status' });
    }
    await store.updateReport(req.params.id, status);
    res.json({ ok: true });
  } catch (e) {
    console.error('[admin/report]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/admin/conversations', requireAdmin, (req, res) => {
  res.status(403).json({
    error: 'forbidden',
    message: 'Message content is not retained or accessible. Only reported excerpts are stored.',
  });
});

/* ==================================================================== *
 *  SOCKET.IO
 * ==================================================================== */
const server = http.createServer(app);
IO = new Server(server, {
  cors: { origin: origins, methods: ['GET', 'POST'] },
  transports: ['websocket', 'polling'],
  pingInterval: 20_000,
  pingTimeout: 25_000,
  maxHttpBufferSize: config.maxHttpBufferSize,
});

IO.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;
    const payload = verifyToken(token);
    if (!payload) return next(new Error('unauthorized'));

    const user = await store.getUserById(payload.userId);
    if (!user) return next(new Error('unauthorized'));
    if ((user.token_version || 0) !== payload.tokenVersion) return next(new Error('session_expired'));
    if (user.is_suspended) return next(new Error('suspended'));

    socket.data.userId = user.id;
    socket.data.gender = user.gender;
    socket.data.displayName = user.display_name;
    socket.data.avatarColor = user.avatar_color || AVATAR_COLORS[0];
    socket.data.avatarEmoji = user.avatar_emoji || AVATAR_EMOJIS[0];
    next();
  } catch (e) {
    console.error('[socket auth]', e);
    next(new Error('unauthorized'));
  }
});

const sockOfUser = (userId) => {
  const sid = userSockets.get(userId);
  return sid ? IO.sockets.sockets.get(sid) : null;
};
const emitToUser = (userId, event, data) => sockOfUser(userId)?.emit(event, data);
const fail = (socket, code, message) => socket.emit('app:error', { code, message: message || code });

/* ---- Chat helpers ---- */
function membersOf(chat, viewerId) {
  return chat.memberIds.map((id) => {
    const s = sessions.get(userSockets.get(id));
    return {
      name: s?.displayName || 'Unknown',
      self: id === viewerId,
      online: Boolean(s?.connected),
      avatarColor: s?.avatarColor || AVATAR_COLORS[0],
      avatarEmoji: s?.avatarEmoji || AVATAR_EMOJIS[0],
    };
  });
}

function serialize(msg, viewerId) {
  const self = msg.fromUserId === viewerId;
  let status;
  if (self && msg.type !== 'system' && !msg.deletedAt) {
    status = msg.readBy.size > 0 ? 'read' : msg.deliveredTo.size > 0 ? 'delivered' : 'sent';
  }
  const out = {
    id: msg.id, chatId: msg.chatId, author: msg.author, self,
    text: msg.deletedAt ? '' : msg.text,
    ts: msg.ts,
    type: msg.deletedAt ? 'deleted' : (msg.type || 'text'),
    status,
  };
  if (msg.meta && !msg.deletedAt) out.meta = msg.meta;
  if (msg.replyTo) out.replyTo = msg.replyTo;
  if (msg.editedAt) out.edited = msg.editedAt;
  if (msg.deletedAt) out.deleted = true;
  if (msg.reactions && Object.keys(msg.reactions).length) {
    out.reactions = Object.entries(msg.reactions)
      .map(([emoji, users]) => ({ emoji, count: users.length, mine: users.includes(viewerId) }))
      .sort((a, b) => b.count - a.count);
  }
  return out;
}

const chatStateFor = (chat, viewerId) => ({
  chatId: chat.chatId,
  members: membersOf(chat, viewerId),
  messages: chat.messages.map((m) => serialize(m, viewerId)),
  retentionMinutes: config.retentionMs / 60_000,
});

function pushSystem(chat, text) {
  const msg = {
    id: randomUUID(), chatId: chat.chatId, fromUserId: null, author: 'system',
    text, ts: Date.now(), type: 'system',
    deliveredTo: new Set(), readBy: new Set(),
    expiresAt: Date.now() + config.retentionMs,
  };
  chat.messages.push(msg);
  return msg;
}

function broadcastMembers(chat) {
  for (const id of chat.memberIds) {
    emitToUser(id, 'chat:members', { chatId: chat.chatId, members: membersOf(chat, id) });
  }
}

function broadcastSystem(chat, text) {
  const msg = pushSystem(chat, text);
  for (const id of chat.memberIds) {
    emitToUser(id, 'chat:message', serialize(msg, id));
  }
}

function closeChat(chat, reason) {
  if (!chats.has(chat.chatId)) return;
  for (const id of chat.memberIds) {
    const sid = userSockets.get(id);
    const s = sid ? sessions.get(sid) : null;
    if (s) {
      if (s.activeChatId === chat.chatId) s.activeChatId = null;
      if (s.graceTimer) { clearTimeout(s.graceTimer); s.graceTimer = null; }
    }
    emitToUser(id, 'chat:ended', { chatId: chat.chatId, reason });
    sockOfUser(id)?.leave(chat.chatId);
  }
  chats.delete(chat.chatId);
}

function leaveChat(userId, reason) {
  const sid = userSockets.get(userId);
  const session = sid ? sessions.get(sid) : null;
  if (!session?.activeChatId) return;
  const chat = chats.get(session.activeChatId);
  if (!chat) { session.activeChatId = null; return; }

  session.activeChatId = null;
  chat.memberIds = chat.memberIds.filter((id) => id !== userId);
  sockOfUser(userId)?.leave(chat.chatId);
  emitToUser(userId, 'chat:left', { chatId: chat.chatId });

  if (chat.memberIds.length === 0) closeChat(chat, 'empty');
  else { broadcastMembers(chat); broadcastSystem(chat, `${session.displayName} left`); }
  if (chat.memberIds.length === 1) closeChat(chat, reason || 'peer_left');
}

/* ---- Matching ---- */
const removeFromQueues = (userId) => {
  queues.male = queues.male.filter((e) => e.userId !== userId);
  queues.female = queues.female.filter((e) => e.userId !== userId);
};

function canMatch(aUserId, aGender, bUserId, bGender) {
  if (aUserId === bUserId) return false;
  if (aGender === bGender) return false;
  if (aGender !== 'male' && aGender !== 'female') return false;
  if (bGender !== 'male' && bGender !== 'female') return false;
  return true;
}

function startChat(userA, userB) {
  const chatId = `c_${randomUUID().replace(/-/g, '')}`;
  const chat = {
    chatId,
    memberIds: [userA.userId, userB.userId],
    createdAt: Date.now(),
    lastActivity: Date.now(),
    messages: [],
  };
  chats.set(chatId, chat);
  runtime.matchesMade++;

  for (const u of [userA, userB]) {
    const s = sessions.get(userSockets.get(u.userId));
    if (s) {
      s.activeChatId = chatId;
      if (s.graceTimer) { clearTimeout(s.graceTimer); s.graceTimer = null; }
    }
    sockOfUser(u.userId)?.join(chatId);
  }

  pushSystem(chat, 'Connected. Messages are deleted automatically after the retention period.');
  emitToUser(userA.userId, 'match:found', chatStateFor(chat, userA.userId));
  emitToUser(userB.userId, 'match:found', chatStateFor(chat, userB.userId));
}

function tryMatchFor(session) {
  const myGender = session.gender;
  const targetGender = myGender === 'male' ? 'female' : 'male';
  const targetQueue = queues[targetGender];

  while (targetQueue.length > 0) {
    const entry = targetQueue.shift();
    const candidateSid = userSockets.get(entry.userId);
    const candidate = candidateSid ? sessions.get(candidateSid) : null;
    if (!candidate || !candidate.connected) continue;
    if (candidate.activeChatId) continue;
    if (candidate.userId === session.userId) continue;
    if (!canMatch(session.userId, myGender, candidate.userId, candidate.gender)) continue;

    startChat(
      { userId: session.userId, gender: session.gender },
      { userId: candidate.userId, gender: candidate.gender },
    );
    return true;
  }
  return false;
}

/* ==================================================================== *
 *  CONNECTION
 * ==================================================================== */
IO.on('connection', (socket) => {
  const userId = socket.data.userId;
  const gender = socket.data.gender;
  runtime.connections++;

  const prevSid = userSockets.get(userId);
  if (prevSid && prevSid !== socket.id) {
    const prev = IO.sockets.sockets.get(prevSid);
    if (prev) { prev.emit('session:replaced'); prev.disconnect(true); }
    sessions.delete(prevSid);
  }

  const session = {
    userId,
    gender,
    displayName: socket.data.displayName,
    avatarColor: socket.data.avatarColor,
    avatarEmoji: socket.data.avatarEmoji,
    socketId: socket.id,
    connected: true,
    activeChatId: null,
    blocked: new Set(),
    graceTimer: null,
    lastActivity: Date.now(),
    createdAt: Date.now(),
    chatsCompleted: 0,
  };
  sessions.set(socket.id, session);
  userSockets.set(userId, socket.id);

  store.touchLastSeen(userId).catch(() => {});

  socket.emit('session:ready', {
    userId,
    displayName: session.displayName,
    gender,
    matchGender: gender === 'male' ? 'female' : 'male',
    avatarColor: session.avatarColor,
    avatarEmoji: session.avatarEmoji,
    retentionMinutes: config.retentionMs / 60_000,
    activeChatId: session.activeChatId,
  });

  if (session.activeChatId) {
    const chat = chats.get(session.activeChatId);
    if (chat && chat.memberIds.includes(userId)) {
      socket.join(chat.chatId);
      socket.emit('chat:state', chatStateFor(chat, userId));
      for (const id of chat.memberIds) {
        if (id !== userId) emitToUser(id, 'chat:peerBack', { chatId: chat.chatId, name: session.displayName });
      }
      broadcastMembers(chat);
    } else {
      session.activeChatId = null;
    }
  }

  socket.data.buckets = {
    message:    new TokenBucket(config.rateLimits.message),
    attachment: new TokenBucket(config.rateLimits.attachment),
    event:      new TokenBucket(config.rateLimits.event),
    report:     new TokenBucket(config.rateLimits.report),
  };

  const allow = (bucket) => {
    if (socket.data.buckets[bucket].take()) return true;
    runtime.rateLimited++;
    fail(socket, 'rate_limited', 'You are doing that too fast.');
    return false;
  };

  /* ---- Match ---- */
  socket.on('match:find', () => {
    if (!allow('event')) return;
    session.lastActivity = Date.now();
    if (session.activeChatId) leaveChat(userId, 'left');
    removeFromQueues(userId);
    if (tryMatchFor(session)) return;
    queues[gender].push({ userId, socketId: socket.id });
    socket.emit('match:waiting');
  });

  socket.on('match:cancel', () => {
    removeFromQueues(userId);
    socket.emit('match:cancelled');
  });

  socket.on('match:next', () => {
    if (!allow('event')) return;
    if (session.activeChatId) { session.chatsCompleted++; leaveChat(userId, 'skipped'); }
    removeFromQueues(userId);
    if (tryMatchFor(session)) return;
    queues[gender].push({ userId, socketId: socket.id });
    socket.emit('match:waiting');
  });

  socket.on('chat:leave', () => {
    if (session.activeChatId) session.chatsCompleted++;
    leaveChat(userId, 'left');
  });

  /* ---- Messages (text + attachments + reply) ---- */
  socket.on('msg:send', (payload) => {
    const rawType = String(payload?.type || 'text').toLowerCase();
    const isAttachment = rawType === 'image' || rawType === 'file' || rawType === 'audio';

    if (isAttachment) {
      if (!allow('attachment')) return;
    } else {
      if (!allow('message')) return;
    }
    session.lastActivity = Date.now();

    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');

    /* --- Validate reply target --- */
    let replyTo = null;
    if (payload?.replyTo) {
      const target = chat.messages.find((m) => m.id === payload.replyTo);
      if (target && !target.deletedAt) {
        let preview;
        if (target.type === 'image') preview = '[Image]';
        else if (target.type === 'file') preview = '[File]';
        else if (target.type === 'audio') preview = '[Voice message]';
        else preview = (target.text || '').slice(0, 100);
        replyTo = {
          id: target.id,
          author: target.author,
          preview,
        };
      }
    }

    /* --- Build message --- */
    let type = 'text';
    let text = '';
    let meta = null;

    if (isAttachment) {
      type = rawType;
      const raw = typeof payload?.text === 'string' ? payload.text : '';
      const parsed = parseDataUrl(raw);
      if (!parsed) return fail(socket, 'attachment_invalid', 'Attachment is not a valid data URL.');

      const sizeLimit =
        type === 'image' ? config.maxImageBytes :
        type === 'audio' ? config.maxAudioBytes :
                           config.maxFileBytes;
      if (parsed.size > sizeLimit) {
        return fail(socket, 'attachment_too_large', `Attachment too large (max ${Math.round(sizeLimit / 1048576)} MB).`);
      }

      if (type === 'image' && !IMAGE_MIMES.has(parsed.mime)) {
        return fail(socket, 'attachment_invalid', `Unsupported image type: ${parsed.mime}.`);
      }
      if (type === 'audio') {
        const base = parsed.mime.split(';')[0].trim().toLowerCase();
        if (!AUDIO_MIMES.has(base) && !base.startsWith('audio/')) {
          return fail(socket, 'attachment_invalid', `Unsupported audio type: ${parsed.mime}.`);
        }
      }
      if (type === 'file' && BLOCKED_FILE_MIMES.has(parsed.mime)) {
        return fail(socket, 'attachment_invalid', `File type not allowed: ${parsed.mime}.`);
      }

      const currentAttachmentBytes = chat.messages.reduce((n, m) => {
        if (m.type === 'image' || m.type === 'file' || m.type === 'audio') return n + (m.text?.length || 0);
        return n;
      }, 0);
      if (currentAttachmentBytes + raw.length > config.maxChatAttachmentBytes) {
        return fail(socket, 'attachment_too_large',
          `Attachment storage limit reached for this chat (${Math.round(config.maxChatAttachmentBytes / 1048576)} MB).`);
      }

      meta = { name: sanitizeFilename(payload?.meta?.name), size: parsed.size, mime: parsed.mime };
      const duration = Number(payload?.meta?.duration);
      if (Number.isFinite(duration) && duration > 0 && duration < 3600) {
        meta.duration = Math.round(duration * 100) / 100;
      }
      const caption = cleanText(payload?.meta?.caption, config.maxMessageLength);
      if (caption) meta.caption = caption;

      text = raw;
      runtime.attachments++;
    } else {
      text = cleanText(payload?.text);
      if (!text) return;
    }

    /* --- Persist --- */
    const msg = {
      id: randomUUID(), chatId, fromUserId: userId, author: session.displayName,
      text, ts: Date.now(), type,
      deliveredTo: new Set(), readBy: new Set(),
      expiresAt: Date.now() + config.retentionMs,
      reactions: {},
      replyTo,
      editedAt: null,
      deletedAt: null,
    };
    if (meta) msg.meta = meta;
    chat.messages.push(msg);
    chat.lastActivity = Date.now();
    runtime.messages++;

    /* --- Deliver --- */
    let deliveredCount = 0;
    for (const peerId of chat.memberIds) {
      if (peerId === userId) continue;
      const peerSid = userSockets.get(peerId);
      const peer = peerSid ? sessions.get(peerSid) : null;
      if (!peer || !peer.connected) continue;
      if (peer.blocked.has(userId)) continue;
      const peerSocket = IO.sockets.sockets.get(peerSid);
      if (!peerSocket) continue;
      msg.deliveredTo.add(peerId);
      deliveredCount++;
      peerSocket.emit('chat:message', serialize(msg, peerId));
    }

    socket.emit('msg:ack', {
      clientId: payload?.clientId ?? null,
      id: msg.id, chatId, ts: msg.ts,
      status: deliveredCount > 0 ? 'delivered' : 'sent',
    });
  });

  /* ---- Reactions ---- */
  socket.on('msg:react', (payload) => {
    if (!allow('event')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');

    const messageId = String(payload?.messageId || '');
    const emoji = String(payload?.emoji || '').slice(0, 16);
    if (!emoji) return;

    const msg = chat.messages.find((m) => m.id === messageId);
    if (!msg || msg.deletedAt) return fail(socket, 'invalid_message', 'Message not found.');

    if (!msg.reactions) msg.reactions = {};
    if (!msg.reactions[emoji]) msg.reactions[emoji] = [];

    const idx = msg.reactions[emoji].indexOf(userId);
    let added;
    if (idx >= 0) {
      msg.reactions[emoji].splice(idx, 1);
      added = false;
    } else {
      msg.reactions[emoji].push(userId);
      added = true;
    }
    if (msg.reactions[emoji].length === 0) delete msg.reactions[emoji];
    runtime.reactions++;

    for (const id of chat.memberIds) {
      emitToUser(id, 'chat:reaction', {
        chatId, messageId, emoji, userId,
        displayName: session.displayName,
        added,
      });
    }
  });

  /* ---- Edit ---- */
  socket.on('msg:edit', (payload) => {
    if (!allow('event')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');

    const messageId = String(payload?.messageId || '');
    const text = cleanText(payload?.text);
    if (!text) return fail(socket, 'invalid_message', 'Message cannot be empty.');

    const msg = chat.messages.find((m) => m.id === messageId);
    if (!msg) return fail(socket, 'invalid_message', 'Message not found.');
    if (msg.fromUserId !== userId) return fail(socket, 'invalid_message', 'You can only edit your own messages.');
    if (msg.deletedAt) return fail(socket, 'invalid_message', 'Cannot edit a deleted message.');
    if (msg.type !== 'text') return fail(socket, 'invalid_message', 'Only text messages can be edited.');

    msg.text = text;
    msg.editedAt = Date.now();
    runtime.edits++;

    for (const id of chat.memberIds) {
      emitToUser(id, 'chat:edit', { chatId, messageId, text, editedAt: msg.editedAt });
    }
  });

  /* ---- Delete ---- */
  socket.on('msg:delete', (payload) => {
    if (!allow('event')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');

    const messageId = String(payload?.messageId || '');
    const msg = chat.messages.find((m) => m.id === messageId);
    if (!msg) return fail(socket, 'invalid_message', 'Message not found.');
    if (msg.fromUserId !== userId) return fail(socket, 'invalid_message', 'You can only delete your own messages.');
    if (msg.deletedAt) return;

    msg.deletedAt = Date.now();
    msg.text = '';
    msg.meta = null;
    msg.reactions = {};
    runtime.deletes++;

    for (const id of chat.memberIds) {
      emitToUser(id, 'chat:delete', { chatId, messageId });
    }
  });

  /* ---- Read receipts ---- */
  socket.on('msg:read', (payload) => {
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return;
    const ids = Array.isArray(payload?.ids) ? payload.ids.slice(0, 200) : [];
    const updated = [];
    for (const m of chat.messages) {
      if (ids.includes(m.id) && m.fromUserId && m.fromUserId !== userId && !m.readBy.has(userId)) {
        m.readBy.add(userId);
        updated.push(m.id);
      }
    }
    if (!updated.length) return;
    const authors = new Set(chat.messages.filter((m) => updated.includes(m.id)).map((m) => m.fromUserId));
    for (const authorId of authors) {
      emitToUser(authorId, 'msg:status', { chatId, ids: updated, status: 'read' });
    }
  });

  /* ---- Typing ---- */
  socket.on('typing', (payload) => {
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return;
    const isTyping = Boolean(payload?.isTyping);
    for (const peerId of chat.memberIds) {
      if (peerId === userId) continue;
      const peerSid = userSockets.get(peerId);
      const peer = peerSid ? sessions.get(peerSid) : null;
      if (peer?.blocked.has(userId)) continue;
      emitToUser(peerId, 'chat:typing', { chatId, name: session.displayName, isTyping });
    }
  });

  /* ---- Block ---- */
  socket.on('user:block', async (payload) => {
    if (!allow('event')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');
    const peerId = chat.memberIds.find((id) => id !== userId);
    if (!peerId) return fail(socket, 'block_failed', 'No peer in this chat.');

    session.blocked.add(peerId);
    runtime.blocks++;
    emitToUser(userId, 'user:blocked', {
      chatId,
      name: sessions.get(userSockets.get(peerId))?.displayName || 'User',
    });
    store.insertBlock({ blocker_id: userId, blocked_id: peerId }).catch(() => {});
    closeChat(chat, 'blocked');
  });

  /* ---- Report ---- */
  socket.on('report:user', async (payload) => {
    if (!allow('report')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.includes(userId)) return fail(socket, 'not_in_chat');

    const reason = cleanText(payload?.reason, 200);
    if (!reason) return fail(socket, 'invalid_report', 'Please describe the problem.');

    const peerId = chat.memberIds.find((id) => id !== userId);
    if (!peerId) return fail(socket, 'invalid_report', 'No peer to report.');

    const messageIds = Array.isArray(payload?.messageIds) ? payload.messageIds : [];
    const excerpt = messageIds
      .map((id) => chat.messages.find((m) => m.id === id))
      .filter((m) => m && m.fromUserId === peerId)
      .slice(0, 10)
      .map((m) => {
        if (m.type === 'image' || m.type === 'file' || m.type === 'audio') {
          const sizeLabel = formatBytes(m.meta?.size || 0);
          const label = m.type === 'image' ? 'Image' : m.type === 'audio' ? 'Voice' : 'File';
          return { ts: m.ts, type: m.type, text: `[${label}] ${m.meta?.name || 'attachment'} (${sizeLabel})` };
        }
        return { ts: m.ts, text: m.text.slice(0, 500) };
      });

    runtime.reports++;
    await store.insertReport({
      reporter_id: userId, reported_id: peerId, chat_id: chatId,
      reason, excerpt, status: 'open',
    }).catch(() => {});

    socket.emit('report:submitted', { ok: true });
  });

  /* ---- Disconnect ---- */
  socket.on('disconnect', () => {
    if (userSockets.get(userId) !== socket.id) return;
    session.connected = false;
    userSockets.delete(userId);
    removeFromQueues(userId);

    if (!session.activeChatId) return;
    const chat = chats.get(session.activeChatId);
    if (!chat) { session.activeChatId = null; return; }

    for (const id of chat.memberIds) {
      if (id !== userId) emitToUser(id, 'chat:peerLeft', { chatId: chat.chatId, name: session.displayName });
    }
    session.graceTimer = setTimeout(() => {
      session.graceTimer = null;
      const stillThere = chats.get(chat.chatId);
      if (stillThere && !session.connected) closeChat(stillThere, 'peer_timeout');
    }, config.reconnectGraceMs);
    session.graceTimer.unref?.();
  });
});

/* ==================================================================== *
 *  CLEANUP
 * ==================================================================== */
const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const chat of chats.values()) {
    if (chat.messages.some((m) => m.expiresAt <= now)) {
      chat.messages = chat.messages.filter((m) => m.expiresAt > now);
    }
  }
  for (const [sid, s] of [...sessions.entries()]) {
    const stale = !s.connected && now - s.lastActivity > config.idleTimeoutMs;
    if (stale) {
      if (s.graceTimer) clearTimeout(s.graceTimer);
      sessions.delete(sid);
    }
  }
  queues.male = queues.male.filter((e) => userSockets.has(e.userId));
  queues.female = queues.female.filter((e) => userSockets.has(e.userId));
}, 15_000);
cleanupTimer.unref?.();

/* ==================================================================== *
 *  START
 * ==================================================================== */
server.listen(config.port, () => {
  console.log(`[server] listening on port ${config.port} (${config.nodeEnv})`);
  console.log(`[server] allowed origins: ${config.clientOrigins.join(', ') || '*'}`);
  console.log(`[server] database: ${dbEnabled ? 'Supabase connected' : 'IN-MEMORY (dev only)'}`);
  console.log(`[server] attachments: images ≤ ${formatBytes(config.maxImageBytes)}, ` +
              `audio ≤ ${formatBytes(config.maxAudioBytes)}, files ≤ ${formatBytes(config.maxFileBytes)}`);
});

const shutdown = () => {
  console.log('[server] shutting down…');
  clearInterval(cleanupTimer);
  IO.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

/* ==================================================================== *
 *  SUPABASE SQL — v2 schema (run once in the Supabase SQL editor)
 * ==================================================================== *
 *
 * -- Migration for existing databases:
 * alter table public.users add column if not exists avatar_color text default '#7c5cff';
 * alter table public.users add column if not exists avatar_emoji text default '😀';
 *
 * -- Fresh install:
 * create extension if not exists "pgcrypto";
 *
 * create table if not exists public.users (
 *   id             uuid primary key default gen_random_uuid(),
 *   username       text unique not null check (username ~ '^[a-zA-Z0-9_-]{3,20}$'),
 *   gender         text not null check (gender in ('male','female')),
 *   password_hash  text not null,
 *   display_name   text not null,
 *   avatar_color   text default '#7c5cff',
 *   avatar_emoji   text default '😀',
 *   token_version  integer not null default 0,
 *   is_suspended   boolean not null default false,
 *   created_at     timestamptz not null default now(),
 *   last_seen      timestamptz
 * );
 *
 * create table if not exists public.reports (
 *   id           uuid primary key default gen_random_uuid(),
 *   reporter_id  uuid not null references public.users(id) on delete cascade,
 *   reported_id  uuid not null references public.users(id) on delete cascade,
 *   chat_id      text,
 *   reason       text not null,
 *   excerpt      jsonb not null default '[]'::jsonb,
 *   status       text not null default 'open'
 *                check (status in ('open','reviewing','actioned','dismissed')),
 *   created_at   timestamptz not null default now(),
 *   reviewed_at  timestamptz
 * );
 *
 * create table if not exists public.block_events (
 *   id          uuid primary key default gen_random_uuid(),
 *   blocker_id  uuid not null references public.users(id) on delete cascade,
 *   blocked_id  uuid not null references public.users(id) on delete cascade,
 *   created_at  timestamptz not null default now()
 * );
 *
 * alter table public.users        enable row level security;
 * alter table public.reports      enable row level security;
 * alter table public.block_events enable row level security;
 *
 * -- The service role key bypasses RLS, so no policies are required.
 */
