/**
 * Anonymous Chat — complete backend (single file)
 * Node.js + Express + Socket.IO + Supabase (optional moderation store)
 *
 * Run:  node server.js
 * Env:  see .env.example below
 */

import 'dotenv/config';
import http from 'node:http';
import { randomBytes, randomUUID, createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import cors from 'cors';
import { Server } from 'socket.io';
import { createClient } from '@supabase/supabase-js';

/* ==================================================================== *
 *  CONFIG
 * ==================================================================== */
const num = (v, d) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Number(v) : d);

const config = {
  port: num(process.env.PORT, 4000),
  nodeEnv: process.env.NODE_ENV || 'development',
  clientOrigins: (process.env.CLIENT_ORIGINS || 'http://localhost:4000,http://localhost:5173,http://localhost:3000')
    .split(',').map((s) => s.trim()).filter(Boolean),
  adminToken: process.env.ADMIN_TOKEN || '',
  hashPepper: process.env.HASH_PEPPER || 'insecure-dev-pepper',
  supabaseUrl: process.env.SUPABASE_URL || '',
  supabaseKey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
  retentionMs: num(process.env.MESSAGE_RETENTION_MINUTES, 60) * 60_000,
  roomTtlMs: num(process.env.ROOM_TTL_MINUTES, 180) * 60_000,
  idleTimeoutMs: num(process.env.IDLE_TIMEOUT_MINUTES, 30) * 60_000,
  reconnectGraceMs: num(process.env.RECONNECT_GRACE_SECONDS, 45) * 1000,
  maxMessageLength: num(process.env.MAX_MESSAGE_LENGTH, 1000),
  maxRoomMembers: num(process.env.MAX_ROOM_MEMBERS, 20),
  powDifficulty: num(process.env.POW_DIFFICULTY, 2),
  rateLimits: {
    message: { capacity: 12, refillPerSec: 2 },
    event: { capacity: 80, refillPerSec: 12 },
    report: { capacity: 5, refillPerSec: 0.05 },
    connectionsPerIpPerMinute: 40,
  },
};

/* ==================================================================== *
 *  UTILITIES
 * ==================================================================== */
const pick = (arr) => arr[randomBytes(4).readUInt32BE(0) % arr.length];

const ADJECTIVES = [
  'Shadow', 'Crimson', 'Silent', 'Neon', 'Iron', 'Frost', 'Ember', 'Nova',
  'Void', 'Echo', 'Quantum', 'Onyx', 'Lunar', 'Cipher', 'Drift', 'Haze',
  'Rogue', 'Solar', 'Ghost', 'Mirage', 'Velvet', 'Static', 'Amber', 'Glacier',
];
const NOUNS = [
  'Fox', 'Raven', 'Wolf', 'Comet', 'Falcon', 'Lynx', 'Nomad', 'Specter',
  'Viper', 'Orbit', 'Panda', 'Tiger', 'Koi', 'Hawk', 'Pulse', 'Wraith',
  'Cobra', 'Otter', 'Phoenix', 'Dolphin', 'Jackal', 'Heron', 'Bison', 'Moth',
];

function generateDisplayName(taken) {
  for (let i = 0; i < 12; i++) {
    const name = `${pick(ADJECTIVES)}-${1000 + (randomBytes(2).readUInt16BE(0) % 9000)}`;
    if (!taken.has(name)) return name;
  }
  return `${pick(ADJECTIVES)}-${randomBytes(3).readUIntBE(0, 3) % 100000}`;
}

const newAnonId = () => `a_${randomUUID().replace(/-/g, '')}`;
const newSecret = () => randomBytes(24).toString('hex');
const makeToken = (anonId, secret) => `${anonId}:${secret}`;

function parseToken(token) {
  if (typeof token !== 'string' || token.length > 200) return null;
  const i = token.lastIndexOf(':');
  if (i <= 0) return null;
  return { anonId: token.slice(0, i), secret: token.slice(i + 1) };
}

const hashId = (v) =>
  createHash('sha256').update(`${config.hashPepper}:${v}`).digest('hex').slice(0, 40);
const newNonce = () => randomBytes(12).toString('hex');

function cleanText(input, maxLen = config.maxMessageLength) {
  if (typeof input !== 'string') return '';
  let s = input.normalize('NFKC');
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  s = s.replace(/[\u200B-\u200D\uFEFF\u2060]/g, '');
  s = s.replace(/[ \t]{2,}/g, ' ');
  s = s.replace(/\n{4,}/g, '\n\n\n');
  s = s.trim();
  if (s.length > maxLen) s = s.slice(0, maxLen);
  return s;
}

const NAME_RE = /^[\p{L}\p{N}][\p{L}\p{N} _-]{2,19}$/u;
function cleanDisplayName(input) {
  if (typeof input !== 'string') return null;
  const s = input.normalize('NFKC').trim();
  return NAME_RE.test(s) ? s : null;
}

const CODE_RE = /^[A-HJ-NP-Z2-9]{6}$/;
function cleanRoomCode(input) {
  if (typeof input !== 'string') return null;
  const s = input.trim().toUpperCase();
  return CODE_RE.test(s) ? s : null;
}

class TokenBucket {
  constructor({ capacity, refillPerSec }) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.tokens = capacity;
    this.last = Date.now();
  }
  take(n = 1) {
    const now = Date.now();
    this.tokens = Math.min(this.capacity, this.tokens + ((now - this.last) / 1000) * this.refillPerSec);
    this.last = now;
    if (this.tokens >= n) { this.tokens -= n; return true; }
    return false;
  }
}

/* ==================================================================== *
 *  SUPABASE (moderation metadata only — no messages, no raw IDs)
 * ==================================================================== */
const dbEnabled = Boolean(config.supabaseUrl && config.supabaseKey);
const db = dbEnabled
  ? createClient(config.supabaseUrl, config.supabaseKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  : null;

if (!dbEnabled) console.warn('[db] Supabase not configured — moderation records stay in memory.');

async function safeDb(label, fn) {
  if (!dbEnabled) return null;
  try { return await fn(); }
  catch (e) { console.error(`[db] ${label}:`, e?.message || e); return null; }
}

const dbInsertReport = (row) => safeDb('insertReport', async () => {
  const { data, error } = await db.from('reports').insert(row).select('id').single();
  if (error) throw error; return data;
});
const dbInsertBlock = (row) => safeDb('insertBlock', async () => {
  const { error } = await db.from('block_events').insert(row);
  if (error) throw error; return true;
});
const dbUpsertRoom = (row) => safeDb('upsertRoom', async () => {
  const { error } = await db.from('rooms').upsert(row, { onConflict: 'code' });
  if (error) throw error; return true;
});
const dbDeleteRoom = (code) => safeDb('deleteRoom', async () => {
  const { error } = await db.from('rooms').delete().eq('code', code);
  if (error) throw error; return true;
});
const dbListReports = (status) => safeDb('listReports', async () => {
  let q = db.from('reports').select('*').order('created_at', { ascending: false }).limit(200);
  if (status) q = q.eq('status', status);
  const { data, error } = await q;
  if (error) throw error; return data;
});
const dbUpdateReport = (id, status) => safeDb('updateReport', async () => {
  const { error } = await db.from('reports')
    .update({ status, reviewed_at: new Date().toISOString() }).eq('id', id);
  if (error) throw error; return true;
});

/* ==================================================================== *
 *  IN-MEMORY STATE
 * ==================================================================== */
const sessions = new Map();        // anonId -> session
const chats = new Map();           // chatId -> chat
const rooms = new Map();           // code -> { code, chatId, createdAt, expiresAt }
const chatByCode = new Map();      // code -> chatId
const reports = [];
const recentPairs = new Map();     // "a|b" -> timestamp (prevents instant rematch)
const runtime = {
  startedAt: Date.now(),
  connections: 0, messages: 0, rateLimited: 0, reports: 0, blocks: 0, rejectedBots: 0,
};

let IO = null;

const ROOM_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const generateRoomCode = () => {
  for (let attempt = 0; attempt < 20; attempt++) {
    let code = '';
    for (let i = 0; i < 6; i++) code += ROOM_ALPHABET[Math.floor(Math.random() * ROOM_ALPHABET.length)];
    if (!rooms.has(code)) return code;
  }
  throw new Error('room_code_exhausted');
};

const pairKey = (a, b) => (a < b ? `${a}|${b}` : `${b}|${a}`);
const markRecent = (a, b) => {
  recentPairs.set(pairKey(a, b), Date.now());
  if (recentPairs.size > 1000) {
    const cutoff = Date.now() - 30_000;
    for (const [k, t] of recentPairs) if (t < cutoff) recentPairs.delete(k);
  }
};
const isRecent = (a, b) => {
  const t = recentPairs.get(pairKey(a, b));
  return t && Date.now() - t < 10_000;
};

/* ==================================================================== *
 *  EXPRESS
 * ==================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '32kb' }));

const origins = config.clientOrigins.length ? config.clientOrigins : true;
app.use(cors({ origin: origins, methods: ['GET', 'POST'], allowedHeaders: ['Content-Type', 'Authorization'], credentials: false }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});

app.get('/health', (req, res) => {
  res.json({ ok: true, db: dbEnabled, uptime: Math.floor(process.uptime()) });
});

/* ---------------- Admin (token-protected) ---------------- */
function requireAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const expected = config.adminToken;
  if (!expected || token.length !== expected.length) return res.status(401).json({ error: 'unauthorized' });
  if (!timingSafeEqual(Buffer.from(token), Buffer.from(expected))) return res.status(401).json({ error: 'unauthorized' });
  next();
}

app.get('/admin/stats', requireAdmin, (req, res) => {
  const all = [...sessions.values()];
  const dms = [...chats.values()].filter((c) => c.type === 'dm');
  const roomChats = [...chats.values()].filter((c) => c.type === 'room');
  res.json({
    system: {
      status: 'operational',
      uptimeSeconds: Math.floor((Date.now() - runtime.startedAt) / 1000),
      database: dbEnabled ? 'connected' : 'in-memory only',
      nodeVersion: process.version,
      memoryMb: Math.round(process.memoryUsage().rss / 1048576),
    },
    counters: runtime,
    live: {
      activeUsers: all.filter((s) => s.connected).length,
      activeDmSessions: dms.length,
      activePrivateRooms: rooms.size,
      roomParticipants: roomChats.reduce((n, c) => n + c.memberIds.size, 0),
      blockedRelations: all.reduce((n, s) => n + s.blocked.size, 0),
      messagesInMemory: [...chats.values()].reduce((n, c) => n + c.messages.length, 0),
    },
    retention: {
      messageRetentionMinutes: config.retentionMs / 60_000,
      roomTtlMinutes: config.roomTtlMs / 60_000,
      idleTimeoutMinutes: config.idleTimeoutMs / 60_000,
    },
  });
});

app.get('/admin/reports', requireAdmin, async (req, res) => {
  const status = typeof req.query.status === 'string' ? req.query.status : undefined;
  let data = reports;
  if (dbEnabled) {
    const fromDb = await dbListReports(status);
    if (fromDb) data = fromDb;
  } else if (status) {
    data = reports.filter((r) => r.status === status);
  }
  res.json({ reports: data });
});

app.post('/admin/reports/:id', requireAdmin, async (req, res) => {
  const status = String(req.body?.status || '');
  if (!['open', 'reviewing', 'actioned', 'dismissed'].includes(status)) {
    return res.status(400).json({ error: 'invalid_status' });
  }
  await dbUpdateReport(req.params.id, status);
  const local = reports.find((r) => r.id === req.params.id);
  if (local) local.status = status;
  res.json({ ok: true });
});

app.get('/admin/conversations', requireAdmin, (req, res) => {
  res.status(403).json({
    error: 'forbidden',
    message: 'Message content is not retained or accessible. Only reported excerpts are stored.',
  });
});

/* ==================================================================== *
 *  SOCKET.IO — core real-time logic
 * ==================================================================== */
const server = http.createServer(app);
IO = new Server(server, {
  cors: { origin: origins, methods: ['GET', 'POST'] },
  transports: ['websocket', 'polling'],
  pingInterval: 20_000,
  pingTimeout: 25_000,
  maxHttpBufferSize: 1e5,
});

const sockOf = (anonId) => {
  const s = sessions.get(anonId);
  if (!s?.socketId) return null;
  return IO.sockets.sockets.get(s.socketId) || null;
};
const emitTo = (anonId, event, data) => sockOf(anonId)?.emit(event, data);
const fail = (socket, code, message) => socket.emit('app:error', { code, message: message || code });

function createSession() {
  const taken = new Set([...sessions.values()].map((s) => s.displayName));
  const anonId = newAnonId();
  const session = {
    anonId,
    secret: newSecret(),
    displayName: generateDisplayName(taken),
    socketId: null,
    connected: false,
    verified: false,
    challengeNonce: newNonce(),
    createdAt: Date.now(),
    lastActivity: Date.now(),
    lastSeen: Date.now(),
    blocked: new Set(),
    activeChatId: null,
    graceTimer: null,
  };
  sessions.set(anonId, session);
  return session;
}

const membersOf = (chat, viewer) =>
  [...chat.memberIds].map((id) => {
    const s = sessions.get(id);
    return { name: s?.displayName || 'Unknown', self: id === viewer, online: Boolean(s?.connected) };
  });

function serialize(msg, viewer) {
  const self = msg.fromAnonId === viewer;
  let status;
  if (self && msg.type !== 'system') {
    status = msg.readBy.size > 0 ? 'read' : msg.deliveredTo.size > 0 ? 'delivered' : 'sent';
  }
  return { id: msg.id, chatId: msg.chatId, author: msg.author, self, text: msg.text, ts: msg.ts, type: msg.type || 'text', status };
}

const chatState = (chat, viewer) => ({
  chatId: chat.chatId,
  type: chat.type,
  code: chat.code || null,
  members: membersOf(chat, viewer),
  messages: chat.messages.map((m) => serialize(m, viewer)),
  retentionMinutes: config.retentionMs / 60_000,
  expiresAt: chat.type === 'room' ? rooms.get(chat.code)?.expiresAt ?? null : null,
});

function pushSystem(chat, text) {
  const msg = {
    id: randomUUID(), chatId: chat.chatId, fromAnonId: null, author: 'system',
    text, ts: Date.now(), type: 'system', deliveredTo: new Set(), readBy: new Set(),
    expiresAt: Date.now() + config.retentionMs,
  };
  chat.messages.push(msg);
  return msg;
}

function broadcastMembers(chat) {
  for (const id of chat.memberIds) {
    emitTo(id, 'chat:members', { chatId: chat.chatId, members: membersOf(chat, id) });
  }
}

function broadcastSystem(chat, text) {
  const msg = pushSystem(chat, text);
  for (const id of chat.memberIds) emitTo(id, 'chat:message', serialize(msg, id));
}

function closeChat(chat, reason) {
  if (!chats.has(chat.chatId)) return;
  for (const id of chat.memberIds) {
    const s = sessions.get(id);
    if (s) {
      if (s.activeChatId === chat.chatId) s.activeChatId = null;
      if (s.graceTimer) { clearTimeout(s.graceTimer); s.graceTimer = null; }
    }
    emitTo(id, 'chat:ended', { chatId: chat.chatId, reason });
    sockOf(id)?.leave(chat.chatId);
  }
  chats.delete(chat.chatId);
  if (chat.type === 'room' && chat.code) {
    rooms.delete(chat.code);
    chatByCode.delete(chat.code);
    dbDeleteRoom(chat.code);
  }
}

function leaveChat(anonId, reason) {
  const session = sessions.get(anonId);
  if (!session?.activeChatId) return;
  const chat = chats.get(session.activeChatId);
  if (!chat) { session.activeChatId = null; return; }

  if (chat.type === 'dm') { closeChat(chat, reason || 'peer_left'); return; }

  chat.memberIds.delete(anonId);
  session.activeChatId = null;
  sockOf(anonId)?.leave(chat.chatId);
  emitTo(anonId, 'chat:left', { chatId: chat.chatId });

  if (chat.memberIds.size === 0) closeChat(chat, 'empty');
  else { broadcastMembers(chat); broadcastSystem(chat, `${session.displayName} left the room`); }
}

/* ---------------- Random matching ---------------- */
const waiting = [];
const removeFromQueue = (anonId) => {
  const i = waiting.indexOf(anonId);
  if (i >= 0) waiting.splice(i, 1);
};

function canMatch(a, b) {
  const sa = sessions.get(a);
  const sb = sessions.get(b);
  if (!sa || !sb || a === b) return false;
  if (!sa.connected || !sb.connected) return false;
  if (!sa.verified || !sb.verified) return false;
  if (sa.activeChatId || sb.activeChatId) return false;
  if (sa.blocked.has(b) || sb.blocked.has(a)) return false;
  if (isRecent(a, b)) return false;
  return true;
}

function startDm(aAnon, bAnon) {
  const chatId = `c_${randomUUID().replace(/-/g, '')}`;
  const chat = {
    chatId, type: 'dm', code: null,
    memberIds: new Set([aAnon, bAnon]),
    createdAt: Date.now(), lastActivity: Date.now(), messages: [],
  };
  chats.set(chatId, chat);
  markRecent(aAnon, bAnon);

  const a = sessions.get(aAnon);
  const b = sessions.get(bAnon);
  a.activeChatId = chatId;
  b.activeChatId = chatId;
  sockOf(aAnon)?.join(chatId);
  sockOf(bAnon)?.join(chatId);

  pushSystem(chat, 'Connected. Messages are deleted automatically after the retention period.');
  emitTo(aAnon, 'match:found', chatState(chat, aAnon));
  emitTo(bAnon, 'match:found', chatState(chat, bAnon));
}

function tryMatch() {
  for (let i = 0; i < waiting.length; i++) {
    for (let j = i + 1; j < waiting.length; j++) {
      const a = waiting[i], b = waiting[j];
      if (!canMatch(a, b)) continue;
      waiting.splice(j, 1);
      waiting.splice(i, 1);
      startDm(a, b);
      return true;
    }
  }
  return false;
}

/* ---------------- Handshake middleware ---------------- */
const ipConnections = new Map();

IO.use((socket, next) => {
  const rawIp =
    (socket.handshake.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    socket.handshake.address || 'unknown';

  // Transient per-IP throttle (never stored, never emitted, never correlated)
  const now = Date.now();
  const hits = (ipConnections.get(rawIp) || []).filter((t) => now - t < 60_000);
  if (hits.length >= config.rateLimits.connectionsPerIpPerMinute) {
    runtime.rejectedBots++;
    return next(new Error('rate_limited'));
  }
  hits.push(now);
  ipConnections.set(rawIp, hits);
  if (ipConnections.size > 10_000) ipConnections.clear();

  let session = null;
  const token = socket.handshake.auth?.token;
  if (typeof token === 'string') {
    const parsed = parseToken(token);
    const candidate = parsed ? sessions.get(parsed.anonId) : null;
    if (candidate && candidate.secret === parsed.secret) session = candidate;
  }
  if (!session) session = createSession();

  socket.data.anonId = session.anonId;
  socket.data.buckets = {
    message: new TokenBucket(config.rateLimits.message),
    event: new TokenBucket(config.rateLimits.event),
    report: new TokenBucket(config.rateLimits.report),
  };
  next();
});

/* ---------------- Connection handler ---------------- */
IO.on('connection', (socket) => {
  const anonId = socket.data.anonId;
  const session = sessions.get(anonId);
  runtime.connections++;

  if (session.socketId && session.socketId !== socket.id) {
    const old = IO.sockets.sockets.get(session.socketId);
    if (old) { old.emit('session:replaced'); old.disconnect(true); }
  }
  session.socketId = socket.id;
  session.connected = true;
  session.lastActivity = Date.now();
  session.lastSeen = Date.now();

  socket.emit('session:ready', {
    token: makeToken(anonId, session.secret),
    displayName: session.displayName,
    challenge: session.verified ? null : { nonce: session.challengeNonce, difficulty: config.powDifficulty },
    retentionMinutes: config.retentionMs / 60_000,
    activeChatId: session.activeChatId,
  });

  // Resume an in-flight chat after reconnect
  if (session.activeChatId) {
    const chat = chats.get(session.activeChatId);
    if (chat && chat.memberIds.has(anonId)) {
      socket.join(chat.chatId);
      socket.emit('chat:state', chatState(chat, anonId));
      if (session.graceTimer) {
        clearTimeout(session.graceTimer);
        session.graceTimer = null;
        for (const id of chat.memberIds) {
          if (id !== anonId) emitTo(id, 'chat:peerBack', { chatId: chat.chatId, name: session.displayName });
        }
        broadcastMembers(chat);
      }
    } else {
      session.activeChatId = null;
    }
  }

  const allow = (bucket) => {
    if (socket.data.buckets[bucket].take()) return true;
    runtime.rateLimited++;
    fail(socket, 'rate_limited', 'You are doing that too fast. Please slow down.');
    return false;
  };
  const requireVerified = () => {
    if (!session.verified) { fail(socket, 'unverified', 'Complete the anti-bot challenge first.'); return false; }
    return true;
  };

  /* ---------------- Proof-of-work ---------------- */
  socket.on('challenge:solve', (payload) => {
    if (session.verified) return socket.emit('challenge:ok', { ok: true });
    const answer = String(payload?.answer ?? '');
    if (!/^\d{1,12}$/.test(answer)) return fail(socket, 'bad_challenge');
    const digest = createHash('sha256').update(`${session.challengeNonce}:${answer}`).digest('hex');
    if (!digest.startsWith('0'.repeat(config.powDifficulty))) return fail(socket, 'bad_challenge');
    session.verified = true;
    socket.emit('challenge:ok', { ok: true });
  });

  /* ---------------- Profile ---------------- */
  socket.on('profile:rename', (payload) => {
    if (!allow('event')) return;
    const name = cleanDisplayName(payload?.name);
    if (!name) return fail(socket, 'invalid_name', 'Names must be 3–20 letters, numbers, spaces or dashes.');
    const taken = new Set([...sessions.values()].filter((s) => s !== session).map((s) => s.displayName));
    if (taken.has(name)) return fail(socket, 'name_taken', 'That name is already in use.');
    session.displayName = name;
    socket.emit('profile:updated', { displayName: name });
    if (session.activeChatId) {
      const chat = chats.get(session.activeChatId);
      if (chat) broadcastMembers(chat);
    }
  });

  /* ---------------- Matching ---------------- */
  socket.on('match:find', () => {
    if (!allow('event') || !requireVerified()) return;
    session.lastActivity = Date.now();
    if (session.activeChatId) leaveChat(anonId, 'left');
    if (!waiting.includes(anonId)) waiting.push(anonId);
    socket.emit('match:waiting');
    tryMatch();
  });

  socket.on('match:cancel', () => {
    removeFromQueue(anonId);
    socket.emit('match:cancelled');
  });

  socket.on('match:next', () => {
    if (!allow('event') || !requireVerified()) return;
    if (session.activeChatId) leaveChat(anonId, 'skipped');
    if (!waiting.includes(anonId)) waiting.push(anonId);
    socket.emit('match:waiting');
    tryMatch();
  });

  /* ---------------- Rooms ---------------- */
  socket.on('room:create', () => {
    if (!allow('event') || !requireVerified()) return;
    session.lastActivity = Date.now();
    if (session.activeChatId) leaveChat(anonId, 'left');

    const code = generateRoomCode();
    const chatId = `c_${randomUUID().replace(/-/g, '')}`;
    const chat = {
      chatId, type: 'room', code,
      memberIds: new Set([anonId]),
      createdAt: Date.now(), lastActivity: Date.now(), messages: [],
    };
    chats.set(chatId, chat);
    rooms.set(code, { code, chatId, createdAt: Date.now(), expiresAt: Date.now() + config.roomTtlMs });
    chatByCode.set(code, chatId);
    session.activeChatId = chatId;
    socket.join(chatId);

    pushSystem(chat, 'Private room created. Share the code to invite others.');
    socket.emit('room:joined', chatState(chat, anonId));
    dbUpsertRoom({
      code,
      created_by_hash: hashId(anonId),
      expires_at: new Date(Date.now() + config.roomTtlMs).toISOString(),
      max_members: config.maxRoomMembers,
    });
  });

  socket.on('room:join', (payload) => {
    if (!allow('event') || !requireVerified()) return;
    const code = cleanRoomCode(payload?.code);
    if (!code) return fail(socket, 'invalid_code', 'That room code is not valid.');

    const chatId = chatByCode.get(code);
    const chat = chatId ? chats.get(chatId) : null;
    if (!chat) return fail(socket, 'room_not_found', 'No room exists with that code.');

    if (chat.memberIds.has(anonId)) {
      session.activeChatId = chat.chatId;
      socket.join(chat.chatId);
      return socket.emit('room:joined', chatState(chat, anonId));
    }
    if (chat.memberIds.size >= config.maxRoomMembers) return fail(socket, 'room_full', 'That room is full.');

    if (session.activeChatId) leaveChat(anonId, 'left');
    chat.memberIds.add(anonId);
    session.activeChatId = chat.chatId;
    socket.join(chat.chatId);

    // New joiners don't receive prior history (privacy by default)
    socket.emit('room:joined', chatState(chat, anonId));
    broadcastMembers(chat);
    broadcastSystem(chat, `${session.displayName} joined the room`);
  });

  socket.on('room:leave', () => leaveChat(anonId, 'left'));

  /* ---------------- Messaging ---------------- */
  socket.on('msg:send', (payload) => {
    if (!allow('message') || !requireVerified()) return;
    session.lastActivity = Date.now();

    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.has(anonId)) return fail(socket, 'not_in_chat');

    const text = cleanText(payload?.text);
    if (!text) return;

    const msg = {
      id: randomUUID(), chatId, fromAnonId: anonId, author: session.displayName,
      text, ts: Date.now(), type: 'text',
      deliveredTo: new Set(), readBy: new Set(),
      expiresAt: Date.now() + config.retentionMs,
    };
    chat.messages.push(msg);
    chat.lastActivity = Date.now();
    runtime.messages++;

    let deliveredCount = 0;
    for (const id of chat.memberIds) {
      if (id === anonId) continue;
      const peer = sessions.get(id);
      if (!peer || !peer.connected) continue;
      if (peer.blocked.has(anonId)) continue;
      const peerSocket = sockOf(id);
      if (!peerSocket) continue;
      msg.deliveredTo.add(id);
      deliveredCount++;
      peerSocket.emit('chat:message', serialize(msg, id));
    }

    socket.emit('msg:ack', {
      clientId: payload?.clientId ?? null,
      id: msg.id, chatId, ts: msg.ts,
      status: deliveredCount > 0 ? 'delivered' : 'sent',
    });
  });

  socket.on('msg:read', (payload) => {
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.has(anonId)) return;
    const ids = Array.isArray(payload?.ids) ? payload.ids.slice(0, 200) : [];
    const updated = [];
    for (const m of chat.messages) {
      if (ids.includes(m.id) && m.fromAnonId && m.fromAnonId !== anonId && !m.readBy.has(anonId)) {
        m.readBy.add(anonId);
        updated.push(m.id);
      }
    }
    if (!updated.length) return;
    const authors = new Set(chat.messages.filter((m) => updated.includes(m.id)).map((m) => m.fromAnonId));
    for (const authorId of authors) emitTo(authorId, 'msg:status', { chatId, ids: updated, status: 'read' });
  });

  /* ---------------- Typing ---------------- */
  socket.on('typing', (payload) => {
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.has(anonId)) return;
    const isTyping = Boolean(payload?.isTyping);
    for (const id of chat.memberIds) {
      if (id === anonId) continue;
      const peer = sessions.get(id);
      if (peer?.blocked.has(anonId)) continue;
      emitTo(id, 'chat:typing', { chatId, name: session.displayName, isTyping });
    }
  });

  /* ---------------- Block ---------------- */
  socket.on('user:block', async (payload) => {
    if (!allow('event')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.has(anonId)) return fail(socket, 'not_in_chat');

    let targetAnonId = null;
    if (payload?.messageId) {
      const msg = chat.messages.find((m) => m.id === payload.messageId);
      if (msg?.fromAnonId && msg.fromAnonId !== anonId) targetAnonId = msg.fromAnonId;
    }
    if (!targetAnonId && chat.type === 'dm') {
      targetAnonId = [...chat.memberIds].find((id) => id !== anonId) || null;
    }
    if (!targetAnonId && chat.type === 'room') {
      const last = [...chat.messages].reverse().find((m) => m.fromAnonId && m.fromAnonId !== anonId);
      if (last) targetAnonId = last.fromAnonId;
    }
    if (!targetAnonId) return fail(socket, 'block_failed', 'Could not identify the user to block.');

    session.blocked.add(targetAnonId);
    runtime.blocks++;
    socket.emit('user:blocked', { chatId, name: sessions.get(targetAnonId)?.displayName || 'User' });
    dbInsertBlock({ blocker_hash: hashId(anonId), blocked_hash: hashId(targetAnonId), chat_type: chat.type });

    if (chat.type === 'dm') closeChat(chat, 'blocked');
    else broadcastSystem(chat, `${session.displayName} blocked a participant`);
  });

  /* ---------------- Report ---------------- */
  socket.on('report:user', async (payload) => {
    if (!allow('report')) return;
    const chatId = String(payload?.chatId || '');
    const chat = chats.get(chatId);
    if (!chat || !chat.memberIds.has(anonId)) return fail(socket, 'not_in_chat');

    const reason = cleanText(payload?.reason, 200);
    if (!reason) return fail(socket, 'invalid_report', 'Please describe the problem.');

    let reported = null;
    if (payload?.messageId) {
      const msg = chat.messages.find((m) => m.id === payload.messageId);
      if (msg?.fromAnonId && msg.fromAnonId !== anonId) reported = msg.fromAnonId;
    }
    if (!reported && chat.type === 'dm') {
      reported = [...chat.memberIds].find((id) => id !== anonId) || null;
    }
    if (!reported && chat.type === 'room') {
      const last = [...chat.messages].reverse().find((m) => m.fromAnonId && m.fromAnonId !== anonId);
      if (last) reported = last.fromAnonId;
    }
    if (!reported) return fail(socket, 'invalid_report', 'Could not identify the reported user.');

    const excerpt = (Array.isArray(payload?.messageIds) ? payload.messageIds : [])
      .map((id) => chat.messages.find((m) => m.id === id))
      .filter((m) => m && m.fromAnonId === reported)
      .slice(0, 10)
      .map((m) => ({ ts: m.ts, text: m.text.slice(0, 500) }));

    const row = {
      reporter_hash: hashId(anonId),
      reported_hash: hashId(reported),
      chat_type: chat.type,
      room_code: chat.code || null,
      reason,
      excerpt,
      status: 'open',
    };
    runtime.reports++;
    reports.push({ ...row, id: randomUUID(), created_at: new Date().toISOString() });
    if (reports.length > 500) reports.splice(0, reports.length - 500);

    await dbInsertReport(row);
    socket.emit('report:submitted', { ok: true });
  });

  /* ---------------- Leave ---------------- */
  socket.on('chat:leave', () => leaveChat(anonId, 'left'));

  /* ---------------- Disconnect ---------------- */
  socket.on('disconnect', () => {
    if (session.socketId !== socket.id) return;
    session.socketId = null;
    session.connected = false;
    session.lastSeen = Date.now();
    removeFromQueue(anonId);

    if (!session.activeChatId) return;
    const chat = chats.get(session.activeChatId);
    if (!chat) { session.activeChatId = null; return; }

    if (chat.type === 'dm') {
      for (const id of chat.memberIds) {
        if (id !== anonId) emitTo(id, 'chat:peerLeft', { chatId: chat.chatId, name: session.displayName });
      }
      session.graceTimer = setTimeout(() => {
        session.graceTimer = null;
        const stillThere = chats.get(chat.chatId);
        if (stillThere && !session.connected) closeChat(stillThere, 'peer_timeout');
      }, config.reconnectGraceMs);
      session.graceTimer.unref?.();
    } else {
      broadcastMembers(chat);
    }
  });
});

/* Exposed for the cleanup job */
function closeChatById(chatId, reason) {
  const chat = chats.get(chatId);
  if (!chat) return;
  for (const id of chat.memberIds) {
    const s = sessions.get(id);
    if (s) {
      if (s.activeChatId === chatId) s.activeChatId = null;
      if (s.graceTimer) { clearTimeout(s.graceTimer); s.graceTimer = null; }
    }
    const sock = s?.socketId ? IO.sockets.sockets.get(s.socketId) : null;
    sock?.emit('chat:ended', { chatId, reason });
    sock?.leave(chatId);
  }
  chats.delete(chatId);
  if (chat.type === 'room' && chat.code) {
    rooms.delete(chat.code);
    chatByCode.delete(chat.code);
    dbDeleteRoom(chat.code);
  }
}

/* ==================================================================== *
 *  CLEANUP JOB — message purge, room expiry, stale sessions
 * ==================================================================== */
const cleanupTimer = setInterval(() => {
  const now = Date.now();

  for (const chat of chats.values()) {
    if (chat.messages.some((m) => m.expiresAt <= now)) {
      chat.messages = chat.messages.filter((m) => m.expiresAt > now);
    }
  }
  for (const room of [...rooms.values()]) {
    if (room.expiresAt <= now) closeChatById(room.chatId, 'room_expired');
  }
  for (const [anonId, s] of [...sessions.entries()]) {
    const stale = !s.connected && now - s.lastSeen > config.idleTimeoutMs;
    const veryOld = now - s.createdAt > 24 * 60 * 60 * 1000;
    if (stale || veryOld) {
      if (s.graceTimer) clearTimeout(s.graceTimer);
      sessions.delete(anonId);
    }
  }
  if (reports.length > 500) reports.splice(0, reports.length - 500);
}, 15_000);
cleanupTimer.unref?.();

/* ==================================================================== *
 *  START
 * ==================================================================== */
server.listen(config.port, () => {
  console.log(`[server] listening on port ${config.port} (${config.nodeEnv})`);
  console.log(`[server] allowed origins: ${config.clientOrigins.join(', ') || '*'}`);
  console.log(`[server] database: ${dbEnabled ? 'connected' : 'in-memory only'}`);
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
 *  SQL SCHEMA — paste into Supabase SQL editor
 * ==================================================================== *
 *
 * create extension if not exists "pgcrypto";
 *
 * create table if not exists public.reports (
 *   id             uuid primary key default gen_random_uuid(),
 *   created_at     timestamptz not null default now(),
 *   reporter_hash  text not null,
 *   reported_hash  text not null,
 *   chat_type      text not null check (chat_type in ('dm','room')),
 *   room_code      text,
 *   reason         text not null check (char_length(reason) between 1 and 500),
 *   excerpt        jsonb not null default '[]'::jsonb,
 *   status         text not null default 'open'
 *                  check (status in ('open','reviewing','actioned','dismissed')),
 *   reviewed_at    timestamptz
 * );
 * create index if not exists reports_status_idx on public.reports (status, created_at desc);
 *
 * create table if not exists public.block_events (
 *   id            uuid primary key default gen_random_uuid(),
 *   created_at    timestamptz not null default now(),
 *   blocker_hash  text not null,
 *   blocked_hash  text not null,
 *   chat_type     text not null check (chat_type in ('dm','room'))
 * );
 *
 * create table if not exists public.rooms (
 *   id              uuid primary key default gen_random_uuid(),
 *   code            text unique not null check (code ~ '^[A-HJ-NP-Z2-9]{6}$'),
 *   created_at      timestamptz not null default now(),
 *   expires_at      timestamptz not null,
 *   created_by_hash text,
 *   max_members     integer not null default 20
 * );
 *
 * alter table public.reports       enable row level security;
 * alter table public.block_events  enable row level security;
 * alter table public.rooms         enable row level security;
 *
 * -- No policies => default deny for anon/authenticated.
 * -- Only the service_role key (used server-side) can read/write.
 */
