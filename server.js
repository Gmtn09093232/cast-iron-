import 'dotenv/config';
import http from 'node:http';
import path from 'node:path';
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

  /* Wallet — integer Stars charged to males */
  messageCostStars:    Math.max(1, Math.round(num(process.env.MESSAGE_COST_STARS, 1))),
  attachmentCostStars: Math.max(1, Math.round(num(process.env.ATTACHMENT_COST_STARS, 3))),
  depositMinStars:     num(process.env.DEPOSIT_MIN_STARS, 10),
  depositMaxStars:     num(process.env.DEPOSIT_MAX_STARS, 10000),
  signupBonusStars:    num(process.env.SIGNUP_BONUS_STARS, 0),

  /* Female earnings + withdrawals */
  femaleMessageSharePct: num(process.env.FEMALE_MESSAGE_SHARE_PCT, 50),
  withdrawMinStars:      num(process.env.WITHDRAW_MIN_STARS, 1000),
  withdrawMaxStars:      num(process.env.WITHDRAW_MAX_STARS, 100000),

  /* Telegram Stars */
  telegramBotToken:           process.env.TELEGRAM_BOT_TOKEN || '',
  telegramBotUsername:        process.env.TELEGRAM_BOT_USERNAME || '',
  telegramWebhookSecret:      process.env.TELEGRAM_WEBHOOK_SECRET || '',
  telegramWebhookUrl:         process.env.TELEGRAM_WEBHOOK_URL || '',
  telegramDropPendingUpdates: String(process.env.TELEGRAM_DROP_PENDING_UPDATES || 'false').toLowerCase() === 'true',

  /* Legacy proof limits (kept for old deposit records / reports) */
  maxProofBytes: num(process.env.MAX_PROOF_BYTES, 5 * 1024 * 1024),

  rateLimits: {
    message:    { capacity: 12, refillPerSec: 2 },
    attachment: { capacity: 6,  refillPerSec: 0.5 },
    event:      { capacity: 80, refillPerSec: 12 },
    report:     { capacity: 5,  refillPerSec: 0.05 },
    registerPerHourPerIp: 10,
    loginPer15MinPerIp: 30,
    invoicePerHourPerIp: 20,
    withdrawPerHourPerIp: 10,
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
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

/* ✦ Stars formatting — supports decimals (0.5, 1.5) */
function formatStars(n) {
  const v = Math.round((Number(n) || 0) * 100) / 100;
  return `${Number.isInteger(v) ? v : String(v)} ⭐`;
}

function roundStars(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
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

const mem = {
  users: new Map(),
  usersByUsername: new Map(),
  reports: [],
  blocks: [],
  transactions: [],
  deposits: [],
  withdrawals: [],
  starPayments: new Map(),
};

const store = {
  /* ---- Users ---- */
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
      star_balance: 0, total_spent_stars: 0,
      telegram_user_id: null, telegram_link_code: null, telegram_link_expires: null,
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

  async setTelegramUser(userId, telegramUserId) {
    if (supabase) {
      const { error } = await supabase.from('users')
        .update({ telegram_user_id: telegramUserId }).eq('id', userId);
      if (error) throw error;
    } else {
      const u = mem.users.get(userId);
      if (u) u.telegram_user_id = telegramUserId;
    }
  },

  async setTelegramLinkCode(userId, code, expires) {
    if (supabase) {
      const { error } = await supabase.from('users')
        .update({ telegram_link_code: code, telegram_link_expires: expires }).eq('id', userId);
      if (error) throw error;
    } else {
      const u = mem.users.get(userId);
      if (u) { u.telegram_link_code = code; u.telegram_link_expires = expires; }
    }
  },

  async findUserByTelegramId(telegramUserId) {
    if (supabase) {
      const { data, error } = await supabase.from('users')
        .select('*').eq('telegram_user_id', telegramUserId).maybeSingle();
      if (error) throw error;
      return data;
    }
    for (const u of mem.users.values()) if (u.telegram_user_id === telegramUserId) return u;
    return null;
  },

  async findUserByTelegramLinkCode(code) {
    if (supabase) {
      const { data, error } = await supabase.from('users')
        .select('*')
        .eq('telegram_link_code', code)
        .gt('telegram_link_expires', new Date().toISOString())
        .maybeSingle();
      if (error) throw error;
      return data;
    }
    for (const u of mem.users.values()) {
      if (u.telegram_link_code === code &&
          u.telegram_link_expires &&
          new Date(u.telegram_link_expires) > new Date()) return u;
    }
    return null;
  },

  /* ---- Reports ---- */
  async insertReport(row) {
    if (supabase) {
      const { data, error } = await supabase.from('reports').insert(row).select('id').single();
      if (error) throw error;
      return data;
    }
    const report = { ...row, id: randomUUID(), created_at: new Date().toISOString(), status: row.status || 'open' };
    mem.reports.push(report);
    return report;
  },

  async updateReportStatus(id, status) {
    if (supabase) {
      const { error } = await supabase.from('reports').update({ status }).eq('id', id);
      if (error) throw error;
      return;
    }
    const r = mem.reports.find((x) => x.id === id);
    if (r) r.status = status;
  },

  async listReports(status) {
    if (supabase) {
      let q = supabase.from('reports').select('*').order('created_at', { ascending: false }).limit(200);
      if (status) q = q.eq('status', status);
      const { data, error } = await q;
      if (error) throw error;
      return data;
    }
    const rows = status ? mem.reports.filter((r) => r.status === status) : mem.reports;
    return rows.slice(-200).reverse();
  },

  /* ---- Blocks ---- */
  async insertBlock(row) {
    if (supabase) {
      const { error } = await supabase.from('block_events').insert(row);
      if (error) throw error;
      return;
    }
    mem.blocks.push({ ...row, id: randomUUID(), created_at: new Date().toISOString() });
  },

  async hasBlock(a, b) {
    if (!UUID_RE.test(a) || !UUID_RE.test(b)) return false;
    if (supabase) {
      const { data, error } = await supabase.from('block_events')
        .select('id')
        .or(`and(blocker_id.eq.${a},blocked_id.eq.${b}),and(blocker_id.eq.${b},blocked_id.eq.${a})`)
        .limit(1);
      if (error) return false;
      return !!(data && data.length);
    }
    return mem.blocks.some((bl) =>
      (bl.blocker_id === a && bl.blocked_id === b) ||
      (bl.blocker_id === b && bl.blocked_id === a));
  },

  /* ---- Admin: users / stats ---- */
  async listUsers(limit = 100) {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('*')
        .order('created_at', { ascending: false }).limit(limit);
      if (error) throw error;
      return data;
    }
    return Array.from(mem.users.values())
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
      .slice(0, limit);
  },

  async countUserStats() {
    if (supabase) {
      const [m, f, s] = await Promise.all([
        supabase.from('users').select('id', { count: 'exact', head: true }).eq('gender', 'male'),
        supabase.from('users').select('id', { count: 'exact', head: true }).eq('gender', 'female'),
        supabase.from('users').select('id', { count: 'exact', head: true }).eq('is_suspended', true),
      ]);
      return {
        totalMale: m.count || 0,
        totalFemale: f.count || 0,
        suspended: s.count || 0,
      };
    }
    let totalMale = 0, totalFemale = 0, suspended = 0;
    for (const u of mem.users.values()) {
      if (u.gender === 'male') totalMale++;
      else if (u.gender === 'female') totalFemale++;
      if (u.is_suspended) suspended++;
    }
    return { totalMale, totalFemale, suspended };
  },

  /* ---- Stars wallet (supports 2-decimal fractional Stars for female shares) ---- */
  async spendStars(userId, stars) {
    const amount = roundStars(stars);
    if (!Number.isFinite(amount) || amount <= 0) return { ok: false, balance: 0 };
    if (supabase) {
      const { data, error } = await supabase.rpc('spend_stars', {
        p_user_id: userId, p_amount: amount,
      });
      if (error) {
        console.error('[spendStars] RPC error:', error);
        const u = await this.getUserById(userId).catch(() => null);
        return { ok: false, balance: roundStars(u?.star_balance || 0) };
      }
      if (!data || !data.length) {
        const u = await this.getUserById(userId).catch(() => null);
        return { ok: false, balance: roundStars(u?.star_balance || 0) };
      }
      return { ok: true, balance: roundStars(data[0].new_balance) };
    }
    const u = mem.users.get(userId);
    const bal = roundStars(u?.star_balance || 0);
    if (!u || bal < amount) {
      return { ok: false, balance: bal };
    }
    u.star_balance = roundStars(bal - amount);
    u.total_spent_stars = roundStars((u.total_spent_stars || 0) + amount);
    return { ok: true, balance: u.star_balance };
  },

  async creditStars(userId, stars) {
    const amount = roundStars(stars);
    if (!Number.isFinite(amount) || amount <= 0) return { ok: false, balance: 0 };
    if (supabase) {
      const { data, error } = await supabase.rpc('credit_stars', {
        p_user_id: userId, p_amount: amount,
      });
      if (error) {
        console.error('[creditStars] RPC error:', error);
        const u = await this.getUserById(userId).catch(() => null);
        return { ok: false, balance: roundStars(u?.star_balance || 0) };
      }
      return { ok: true, balance: roundStars(data?.[0]?.new_balance ?? 0) };
    }
    const u = mem.users.get(userId);
    if (!u) return { ok: false, balance: 0 };
    u.star_balance = roundStars((u.star_balance || 0) + amount);
    return { ok: true, balance: u.star_balance };
  },

  async withdrawStars(userId, stars) {
    const amount = roundStars(stars);
    if (!Number.isFinite(amount) || amount <= 0) return { ok: false, balance: 0 };
    if (supabase) {
      const { data, error } = await supabase.rpc('withdraw_stars', {
        p_user_id: userId, p_amount: amount,
      });
      if (error) {
        console.error('[withdrawStars] RPC error:', error);
        const u = await this.getUserById(userId).catch(() => null);
        return { ok: false, balance: roundStars(u?.star_balance || 0) };
      }
      if (!data || !data.length) {
        const u = await this.getUserById(userId).catch(() => null);
        return { ok: false, balance: roundStars(u?.star_balance || 0) };
      }
      return { ok: true, balance: roundStars(data[0].new_balance) };
    }
    const u = mem.users.get(userId);
    const bal = roundStars(u?.star_balance || 0);
    if (!u || bal < amount) {
      return { ok: false, balance: bal };
    }
    u.star_balance = roundStars(bal - amount);
    return { ok: true, balance: u.star_balance };
  },

  /* ✦ Manual set balance (used by admin for male users) */
  async setStarBalance(userId, stars) {
    const amount = roundStars(stars);
    if (!Number.isFinite(amount) || amount < 0) return { ok: false, balance: 0 };
    if (supabase) {
      const { data, error } = await supabase
        .from('users')
        .update({ star_balance: amount })
        .eq('id', userId)
        .select('star_balance')
        .single();
      if (error) { console.error('[setStarBalance]', error); return { ok: false, balance: 0 }; }
      return { ok: true, balance: roundStars(data?.star_balance ?? amount) };
    }
    const u = mem.users.get(userId);
    if (!u) return { ok: false, balance: 0 };
    u.star_balance = amount;
    return { ok: true, balance: u.star_balance };
  },

  async totalStarBalance() {
    if (supabase) {
      const { data, error } = await supabase.from('users').select('star_balance');
      if (error) return 0;
      return roundStars((data || []).reduce((s, r) => s + Number(r.star_balance || 0), 0));
    }
    let sum = 0;
    for (const u of mem.users.values()) sum += Number(u.star_balance || 0);
    return roundStars(sum);
  },

  async recordStarPayment(chargeId, userId, amount, payload) {
    if (supabase) {
      const { data, error } = await supabase
        .from('star_payments')
        .insert({ charge_id: chargeId, user_id: userId, amount, payload })
        .select('charge_id')
        .single();
      if (error) {
        if (error.code === '23505') return false;
        throw error;
      }
      return !!data;
    }
    if (mem.starPayments.has(chargeId)) return false;
    mem.starPayments.set(chargeId, {
      charge_id: chargeId, user_id: userId, amount, payload,
      created_at: new Date().toISOString(),
    });
    return true;
  },

  async listStarPayments(limit = 200) {
    if (supabase) {
      const { data, error } = await supabase.from('star_payments')
        .select('*').order('created_at', { ascending: false }).limit(limit);
      if (error) throw error;
      return data;
    }
    return Array.from(mem.starPayments.values())
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
      .slice(0, limit);
  },

  async insertTransaction(row) {
    if (supabase) {
      const { error } = await supabase.from('transactions').insert(row);
      if (error) console.error('[insertTransaction]', error);
      return;
    }
    mem.transactions.push({ ...row, id: randomUUID(), created_at: new Date().toISOString() });
  },

  async listTransactions(userId, limit = 50) {
    if (supabase) {
      const { data, error } = await supabase.from('transactions')
        .select('*').eq('user_id', userId)
        .order('created_at', { ascending: false }).limit(limit);
      if (error) throw error;
      return data;
    }
    return mem.transactions
      .filter((t) => t.user_id === userId)
      .slice(-limit).reverse();
  },

  /* ---- Legacy deposits (kept for history) ---- */
  async getDeposit(id) {
    if (!UUID_RE.test(id)) return null;
    if (supabase) {
      const { data, error } = await supabase.from('deposits').select('*').eq('id', id).maybeSingle();
      if (error) throw error;
      return data;
    }
    return mem.deposits.find((d) => d.id === id) || null;
  },

  async decideDeposit(id, status, decidedBy) {
    const patch = { status, decided_at: new Date().toISOString(), decided_by: decidedBy || 'admin' };
    if (supabase) {
      const { data, error } = await supabase.from('deposits').update(patch).eq('id', id).select('*').single();
      if (error) throw error;
      return data;
    }
    const d = mem.deposits.find((x) => x.id === id);
    if (d) Object.assign(d, patch);
    return d;
  },

  async listDeposits(status) {
    if (supabase) {
      let q = supabase.from('deposits').select('*').order('created_at', { ascending: false }).limit(200);
      if (status) q = q.eq('status', status);
      const { data, error } = await q;
      if (error) throw error;
      return data;
    }
    const rows = status ? mem.deposits.filter((d) => d.status === status) : mem.deposits;
    return rows.slice(-200).reverse();
  },

  /* ---- Withdrawals (female only, Telegram username payout) ---- */
  async createWithdrawal({ userId, amountStars, method, account }) {
    const row = {
      user_id: userId,
      amount_cents: 0,
      amount_stars: roundStars(amountStars),
      method: method || 'telegram',
      account: account || null,
      status: 'pending',
    };
    if (supabase) {
      const { data, error } = await supabase.from('withdrawals').insert(row).select('*').single();
      if (error) throw error;
      return data;
    }
    const w = {
      ...row,
      id: randomUUID(),
      created_at: new Date().toISOString(),
      decided_at: null,
      decided_by: null,
    };
    mem.withdrawals.push(w);
    return w;
  },

  async getWithdrawal(id) {
    if (!UUID_RE.test(id)) return null;
    if (supabase) {
      const { data, error } = await supabase.from('withdrawals').select('*').eq('id', id).maybeSingle();
      if (error) throw error;
      return data;
    }
    return mem.withdrawals.find((w) => w.id === id) || null;
  },

  async decideWithdrawal(id, status, decidedBy) {
    const patch = { status, decided_at: new Date().toISOString(), decided_by: decidedBy || 'admin' };
    if (supabase) {
      const { data, error } = await supabase.from('withdrawals').update(patch).eq('id', id).select('*').single();
      if (error) throw error;
      return data;
    }
    const w = mem.withdrawals.find((x) => x.id === id);
    if (w) Object.assign(w, patch);
    return w;
  },

  async listWithdrawals(status, userId) {
    if (supabase) {
      let q = supabase.from('withdrawals').select('*').order('created_at', { ascending: false }).limit(200);
      if (status) q = q.eq('status', status);
      if (userId) q = q.eq('user_id', userId);
      const { data, error } = await q;
      if (error) throw error;
      return data;
    }
    let rows = mem.withdrawals;
    if (status) rows = rows.filter((w) => w.status === status);
    if (userId) rows = rows.filter((w) => w.user_id === userId);
    return rows.slice(-200).reverse();
  },
};

/* ==================================================================== *
 *  LIVE STATE
 * ==================================================================== */
const live = {
  socketsByUser: new Map(),
  onlineUsers: new Map(),
  queue: { male: [], female: [] },
  chats: new Map(),
  activeChatByUser: new Map(),
  counters: { matchesMade: 0, reactions: 0, edits: 0, deletes: 0, reports: 0, blocks: 0 },
  startedAt: Date.now(),
};

let io = null;

const isOnline = (id) => {
  const e = live.onlineUsers.get(id);
  return !!(e && e.sockets.size > 0);
};

function emitToUser(userId, event, payload) {
  io.to(`user:${userId}`).emit(event, payload);
}

function appError(socket, code, message, extra) {
  socket.emit('app:error', { code, message: message || code, ...(extra || {}) });
}

function isMember(chat, userId) {
  return chat.members.some((m) => m.id === userId);
}

function removeFromQueue(userId) {
  for (const g of ['male', 'female']) {
    const i = live.queue[g].indexOf(userId);
    if (i !== -1) live.queue[g].splice(i, 1);
  }
}

/* ---- Serialization ---- */
function serializeMessage(m, viewerId, chat) {
  const peer = chat.members.find((x) => x.id !== viewerId);
  const reactions = Object.entries(m.reactions || {})
    .map(([emoji, ids]) => ({ emoji, count: ids.length, mine: ids.includes(viewerId) }))
    .filter((r) => r.count > 0)
    .sort((a, b) => b.count - a.count);

  const self = m.fromUserId === viewerId;
  let status = 'sent';
  if (self && peer) {
    if (m.readBy.has(peer.id)) status = 'read';
    else if (m.deliveredTo.has(peer.id)) status = 'delivered';
  }

  return {
    id: m.id,
    chatId: m.chatId,
    author: m.author,
    text: m.deletedAt ? '' : m.text,
    ts: m.ts,
    type: m.deletedAt ? 'deleted' : m.type,
    meta: m.deletedAt ? null : m.meta,
    reactions,
    replyTo: m.replyTo || null,
    edited: m.editedAt || null,
    deleted: !!m.deletedAt,
    self,
    status,
  };
}

function membersFor(chat, viewerId) {
  return chat.members.map((m) => ({
    id: m.id,
    self: m.id === viewerId,
    name: m.display_name,
    avatarColor: m.avatar_color,
    avatarEmoji: m.avatar_emoji,
    online: isOnline(m.id),
    gender: m.gender,
  }));
}

function buildChatState(chat, viewerId) {
  return {
    chatId: chat.chatId,
    members: membersFor(chat, viewerId),
    messages: chat.messages.map((m) => serializeMessage(m, viewerId, chat)),
    retentionMinutes: Math.round(config.retentionMs / 60000),
  };
}

function emitMembers(chat) {
  for (const m of chat.members) {
    emitToUser(m.id, 'chat:members', { chatId: chat.chatId, members: membersFor(chat, m.id) });
  }
}

/* ---- Chat lifecycle ---- */
function createChat(a, b) {
  const chatId = randomUUID();
  const chat = {
    chatId,
    members: [a, b],
    messages: [],
    totalAttachmentBytes: 0,
    createdAt: Date.now(),
    lastActivity: Date.now(),
    ended: false,
    peerLeftTimers: {},
  };
  live.chats.set(chatId, chat);
  live.activeChatByUser.set(a.id, chatId);
  live.activeChatByUser.set(b.id, chatId);
  live.counters.matchesMade++;

  emitToUser(a.id, 'match:found', buildChatState(chat, a.id));
  emitToUser(b.id, 'match:found', buildChatState(chat, b.id));
}

function detachFromChat(chat, userId) {
  if (live.activeChatByUser.get(userId) === chat.chatId) {
    live.activeChatByUser.delete(userId);
  }
  if (chat.peerLeftTimers[userId]) {
    clearTimeout(chat.peerLeftTimers[userId]);
    delete chat.peerLeftTimers[userId];
  }
}

function endChatAll(chat, reason) {
  if (chat.ended) return;
  chat.ended = true;
  for (const m of chat.members) detachFromChat(chat, m.id);
  for (const m of chat.members) {
    emitToUser(m.id, 'chat:ended', { chatId: chat.chatId, reason });
  }
  live.chats.delete(chat.chatId);
}

function leaveChat(chatId, userId, reason) {
  const chat = live.chats.get(chatId);
  if (!chat || chat.ended) {
    if (live.activeChatByUser.get(userId) === chatId) live.activeChatByUser.delete(userId);
    return;
  }
  chat.ended = true;
  for (const m of chat.members) detachFromChat(chat, m.id);
  const other = chat.members.find((m) => m.id !== userId);
  emitToUser(userId, 'chat:left');
  if (other) emitToUser(other.id, 'chat:ended', { chatId, reason });
  live.chats.delete(chatId);
}

/* ---- Matching ---- */
async function handleFind(socket) {
  const userId = socket.data.userId;
  const entry = live.onlineUsers.get(userId);
  const user = entry?.user || socket.data.user;
  if (!user) return;
  if (live.activeChatByUser.has(userId)) return;
  if (live.queue[user.gender].includes(userId)) return;

  const wantGender = user.gender === 'male' ? 'female' : 'male';
  const q = live.queue[wantGender];
  let partnerId = null;

  for (let i = 0; i < q.length; i++) {
    const candId = q[i];
    if (candId === userId) continue;
    if (live.activeChatByUser.has(candId)) continue;
    if (!isOnline(candId)) continue;
    if (await store.hasBlock(userId, candId)) continue;
    partnerId = candId;
    q.splice(i, 1);
    break;
  }

  if (partnerId) {
    const partner = live.onlineUsers.get(partnerId)?.user;
    if (partner) {
      createChat(user, partner);
      return;
    }
  }

  live.queue[user.gender].push(userId);
  socket.emit('match:waiting');
}

/* ==================================================================== *
 *  HTTP + SOCKET SERVER
 * ==================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cors({ origin: config.clientOrigins.length ? config.clientOrigins : true, credentials: false }));
app.use(express.json({ limit: '8mb' }));

const httpServer = http.createServer(app);

io = new Server(httpServer, {
  cors: { origin: config.clientOrigins.length ? config.clientOrigins : true, methods: ['GET', 'POST'] },
  maxHttpBufferSize: config.maxHttpBufferSize,
  pingTimeout: 25_000,
  pingInterval: 25_000,
});

/* ---- HTTP rate limiter ---- */
const httpLimits = new Map();
function httpAllow(key, max, windowMs) {
  const now = Date.now();
  let e = httpLimits.get(key);
  if (!e || now > e.resetAt) { e = { count: 0, resetAt: now + windowMs }; httpLimits.set(key, e); }
  e.count++;
  return e.count <= max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, e] of httpLimits) if (now > e.resetAt) httpLimits.delete(k);
}, 60_000).unref();

/* ---- Helpers ---- */
function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    gender: u.gender,
    displayName: u.display_name,
    avatarColor: u.avatar_color,
    avatarEmoji: u.avatar_emoji,
    matchGender: u.gender === 'male' ? 'female' : 'male',
    starBalance: roundStars(u.star_balance || 0),
    canWithdraw: u.gender === 'female',
    telegramLinked: !!u.telegram_user_id,
  };
}

function signToken(user) {
  return jwt.sign({ uid: user.id, tv: user.token_version || 0 }, config.jwtSecret, { expiresIn: config.jwtExpiry });
}

async function authMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!token) return res.status(401).json({ error: 'unauthorized' });
    const payload = jwt.verify(token, config.jwtSecret);
    const user = await store.getUserById(payload.uid);
    if (!user || user.is_suspended || (user.token_version || 0) !== (payload.tv || 0)) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'unauthorized' });
  }
}

function adminAuth(req, res, next) {
  if (!config.adminToken) return res.status(403).json({ error: 'admin_disabled' });
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const a = Buffer.from(token);
  const b = Buffer.from(config.adminToken);
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

function syncProfileToLive(user) {
  const entry = live.onlineUsers.get(user.id);
  if (entry) entry.user = user;
  const sock = live.socketsByUser.get(user.id);
  if (sock) sock.data.user = user;
  for (const chat of live.chats.values()) {
    const idx = chat.members.findIndex((x) => x.id === user.id);
    if (idx !== -1) chat.members[idx] = user;
  }
}

/* ==================================================================== *
 *  TELEGRAM STARS API
 * ==================================================================== */
const TELEGRAM_API = 'https://api.telegram.org';

async function tgCall(method, body) {
  if (!config.telegramBotToken) throw new Error('telegram_not_configured');
  const res = await fetch(`${TELEGRAM_API}/bot${config.telegramBotToken}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw Object.assign(new Error(data.description || 'telegram_error'), { data });
  return data.result;
}

/* ==================================================================== *
 *  AUTO-REGISTER TELEGRAM WEBHOOK ON STARTUP
 * ==================================================================== */
async function registerTelegramWebhook() {
  if (!config.telegramBotToken) {
    console.warn('[tg] TELEGRAM_BOT_TOKEN missing — skipping setWebhook');
    return;
  }
  if (!config.telegramWebhookUrl) {
    console.warn('[tg] TELEGRAM_WEBHOOK_URL missing — skipping setWebhook');
    return;
  }
  if (!config.telegramWebhookUrl.startsWith('https://')) {
    console.warn('[tg] TELEGRAM_WEBHOOK_URL must be HTTPS — skipping setWebhook');
    return;
  }
  if (
    config.telegramWebhookUrl.includes('your-domain.example') ||
    config.telegramWebhookUrl.includes('localhost') ||
    config.telegramWebhookUrl.includes('127.0.0.1')
  ) {
    console.warn('[tg] TELEGRAM_WEBHOOK_URL is a placeholder/local URL — skipping setWebhook');
    return;
  }

  try {
    const body = {
      url: config.telegramWebhookUrl,
      allowed_updates: ['message', 'pre_checkout_query'],
    };

    if (config.telegramWebhookSecret) {
      body.secret_token = config.telegramWebhookSecret;
    }
    if (config.telegramDropPendingUpdates) {
      body.drop_pending_updates = true;
    }

    const result = await tgCall('setWebhook', body);
    console.log(`[tg] webhook registered: ${config.telegramWebhookUrl} → ${result}`);

    try {
      const info = await tgCall('getWebhookInfo', {});
      console.log('[tg] webhook info:', {
        url: info.url,
        pending: info.pending_update_count,
        allowed_updates: info.allowed_updates,
        last_error: info.last_error_message || null,
      });
    } catch (e) {
      console.warn('[tg] getWebhookInfo failed:', e.message);
    }
  } catch (e) {
    console.error('[tg] setWebhook failed:', e.message, e.data || '');
  }
}

/* ==================================================================== *
 *  AUTH ROUTES
 * ==================================================================== */
app.post('/auth/register', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!httpAllow(`reg:${ip}`, config.rateLimits.registerPerHourPerIp, 3_600_000)) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many registrations. Try again later.' });
    }

    const usernameRaw = String(req.body?.username || '').trim();
    const username = usernameRaw.toLowerCase();
    const gender = String(req.body?.gender || '').toLowerCase();
    const password = String(req.body?.password || '');
    const confirmPassword = String(req.body?.confirmPassword || '');

    if (!USERNAME_RE.test(usernameRaw)) {
      return res.status(400).json({ error: 'invalid_username', message: 'Username must be 3–20 chars: letters, numbers, _ or -' });
    }
    if (gender !== 'male' && gender !== 'female') {
      return res.status(400).json({ error: 'invalid_gender', message: 'Gender must be male or female' });
    }
    if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
      return res.status(400).json({ error: 'invalid_password', message: `Password must be ${PASSWORD_MIN}–${PASSWORD_MAX} characters` });
    }
    if (password !== confirmPassword) {
      return res.status(400).json({ error: 'password_mismatch', message: 'Passwords do not match' });
    }

    const existing = await store.findUserByUsername(username);
    if (existing) {
      return res.status(409).json({ error: 'username_taken', message: 'That username is already taken' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const displayName = generateDisplayName();
    const avatarColor = pick(AVATAR_COLORS);
    const avatarEmoji = pick(AVATAR_EMOJIS);

    const user = await store.createUser({
      username, gender, passwordHash, displayName, avatarColor, avatarEmoji,
    });

    if (config.signupBonusStars > 0) {
      const { balance } = await store.creditStars(user.id, config.signupBonusStars);
      await store.insertTransaction({
        user_id: user.id, kind: 'admin_credit',
        amount_cents: 0, amount_stars: config.signupBonusStars, ref: null,
        meta: { reason: 'signup_bonus' },
      });
      user.star_balance = balance;
    }

    const token = signToken(user);
    res.json({ token, user: publicUser(user) });
  } catch (e) {
    console.error('[register]', e);
    res.status(500).json({ error: 'server_error', message: 'Registration failed' });
  }
});

app.post('/auth/login', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!httpAllow(`login:${ip}`, config.rateLimits.loginPer15MinPerIp, 15 * 60_000)) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many login attempts. Try again later.' });
    }

    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    const user = await store.findUserByUsername(username);
    if (!user) return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid username or password' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid username or password' });

    if (user.is_suspended) {
      return res.status(403).json({ error: 'suspended', message: 'This account has been suspended' });
    }

    const token = signToken(user);
    res.json({ token, user: publicUser(user) });
  } catch (e) {
    console.error('[login]', e);
    res.status(500).json({ error: 'server_error', message: 'Login failed' });
  }
});

app.get('/auth/me', authMiddleware, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

app.post('/auth/logout', authMiddleware, async (req, res) => {
  try {
    await store.bumpTokenVersion(req.user.id);
    const sock = live.socketsByUser.get(req.user.id);
    if (sock) {
      sock.emit('session:revoked', { reason: 'logout' });
      sock.disconnect(true);
    }
    removeFromQueue(req.user.id);
    res.json({ ok: true });
  } catch (e) {
    console.error('[logout]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.patch('/auth/profile', authMiddleware, async (req, res) => {
  try {
    const displayName = cleanDisplayName(req.body?.displayName);
    if (!displayName) {
      return res.status(400).json({ error: 'invalid_display_name', message: 'Display name must be 2–30 letters, numbers, spaces, _ or -' });
    }
    const avatarColor = AVATAR_COLORS.includes(req.body?.avatarColor) ? req.body.avatarColor : req.user.avatar_color;
    const avatarEmoji = AVATAR_EMOJIS.includes(req.body?.avatarEmoji) ? req.body.avatarEmoji : req.user.avatar_emoji;

    await store.updateProfile(req.user.id, {
      display_name: displayName,
      avatar_color: avatarColor,
      avatar_emoji: avatarEmoji,
    });

    const updated = await store.getUserById(req.user.id);
    syncProfileToLive(updated);

    emitToUser(req.user.id, 'profile:updated', {
      displayName: updated.display_name,
      avatarColor: updated.avatar_color,
      avatarEmoji: updated.avatar_emoji,
    });

    const chatId = live.activeChatByUser.get(req.user.id);
    if (chatId) {
      const chat = live.chats.get(chatId);
      if (chat) emitMembers(chat);
    }

    res.json({
      displayName: updated.display_name,
      avatarColor: updated.avatar_color,
      avatarEmoji: updated.avatar_emoji,
    });
  } catch (e) {
    console.error('[profile]', e);
    res.status(500).json({ error: 'server_error', message: 'Update failed' });
  }
});

/* ---- Telegram account linking ---- */
app.post('/auth/telegram/link', authMiddleware, async (req, res) => {
  try {
    if (!config.telegramBotUsername) {
      return res.status(500).json({ error: 'telegram_not_configured', message: 'Telegram bot is not configured.' });
    }
    const code = randomBytes(12).toString('hex').slice(0, 16).toUpperCase();
    const expires = new Date(Date.now() + 15 * 60_000).toISOString();
    await store.setTelegramLinkCode(req.user.id, code, expires);

    res.json({
      code,
      expiresAt: expires,
      botUrl: `https://t.me/${config.telegramBotUsername}?start=${code}`,
    });
  } catch (e) {
    console.error('[telegram/link]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ==================================================================== *
 *  TELEGRAM WEBHOOK  (Stars invoice flow)
 * ==================================================================== */
app.post('/telegram/webhook', async (req, res) => {
  const secret = req.headers['x-telegram-bot-api-secret-token'] || '';
  if (config.telegramWebhookSecret && secret !== config.telegramWebhookSecret) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  try {
    const update = req.body || {};

    /* ---- 1) Pre-checkout — must answer within 10 seconds ---- */
    if (update.pre_checkout_query) {
      const q = update.pre_checkout_query;
      try {
        await tgCall('answerPreCheckoutQuery', {
          pre_checkout_query_id: q.id,
          ok: true,
        });
      } catch (e) {
        console.error('[tg answerPreCheckout]', e);
      }
      return res.json({ ok: true });
    }

    /* ---- 2) /start <code> — link Telegram account ---- */
    const msg = update.message;
    if (msg?.text && msg.text.startsWith('/start')) {
      const parts = msg.text.split(/\s+/);
      const code = parts[1];
      const chatId = msg.chat?.id;
      const telegramUserId = msg.from?.id;

      if (code && chatId && telegramUserId) {
        const veilUser = await store.findUserByTelegramLinkCode(code).catch(() => null);
        if (veilUser) {
          await store.setTelegramUser(veilUser.id, telegramUserId).catch((e) => console.error('[tg link]', e));
          tgCall('sendMessage', {
            chat_id: chatId,
            text: '✅ Your Veil account is linked. Return to the app to top up with Stars.',
          }).catch(() => {});
        } else {
          tgCall('sendMessage', {
            chat_id: chatId,
            text: '❌ Link code invalid or expired. Please generate a new one from Veil.',
          }).catch(() => {});
        }
      } else if (chatId) {
        tgCall('sendMessage', {
          chat_id: chatId,
          text: 'To link your Veil account, use the "Link Telegram" button inside the Veil app.',
        }).catch(() => {});
      }
      return res.json({ ok: true });
    }

    /* ---- 3) successful_payment — credit Stars exactly once ---- */
    const sp = msg?.successful_payment;
    if (sp) {
      const chargeId = sp.telegram_payment_charge_id;
      const amount = Number(sp.total_amount); // Stars, integer from Telegram
      const payload = sp.invoice_payload || ''; // "veil:<userId>:<orderId>"

      const m = /^veil:([0-9a-f-]{36}):(.+)$/i.exec(payload);
      if (!m) {
        console.error('[tg payment] bad payload', payload);
        return res.json({ ok: true });
      }
      const [, veilUserId] = m;

      const inserted = await store.recordStarPayment(chargeId, veilUserId, amount, payload);
      if (!inserted) {
        console.log('[tg payment] duplicate charge ignored', chargeId);
        return res.json({ ok: true });
      }

      const { balance } = await store.creditStars(veilUserId, amount);
      await store.insertTransaction({
        user_id: veilUserId,
        kind: 'deposit',
        amount_cents: 0,
        amount_stars: amount,
        ref: chargeId,
        meta: { method: 'telegram_stars', chargeId },
      });

      emitToUser(veilUserId, 'wallet:update', {
        starBalance: balance,
        deltaStars: amount,
        reason: 'deposit',
      });

      tgCall('sendMessage', {
        chat_id: msg.chat?.id,
        text: `✅ Top-up received: ${amount} ⭐`,
      }).catch(() => {});

      return res.json({ ok: true });
    }

    res.json({ ok: true });
  } catch (e) {
    console.error('[telegram/webhook]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ==================================================================== *
 *  WALLET ROUTES
 * ==================================================================== */
app.get('/wallet/me', authMiddleware, async (req, res) => {
  try {
    const u = await store.getUserById(req.user.id);
    res.json({
      starBalance: roundStars(u.star_balance || 0),
      totalSpentStars: roundStars(u.total_spent_stars || 0),
      messageCostStars: config.messageCostStars,
      attachmentCostStars: config.attachmentCostStars,
      depositMinStars: config.depositMinStars,
      depositMaxStars: config.depositMaxStars,
      gender: u.gender,
      canWithdraw: u.gender === 'female',
      femaleMessageSharePct: config.femaleMessageSharePct,
      withdrawMinStars: config.withdrawMinStars,
      withdrawMaxStars: config.withdrawMaxStars,
      telegramLinked: !!u.telegram_user_id,
    });
  } catch (e) {
    console.error('[wallet/me]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/wallet/transactions', authMiddleware, async (req, res) => {
  try {
    const limit = Math.min(200, Math.max(1, num(req.query.limit, 50)));
    const transactions = await store.listTransactions(req.user.id, limit);
    res.json({ transactions });
  } catch (e) {
    console.error('[wallet/transactions]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Create a Telegram Stars invoice (deposit) ---- */
app.post('/wallet/stars/invoice', authMiddleware, async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!httpAllow(`inv:${ip}`, config.rateLimits.invoicePerHourPerIp, 3_600_000)) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many invoice requests.' });
    }

    const amountStars = Math.trunc(Number(req.body?.amountStars));
    if (!Number.isInteger(amountStars) ||
        amountStars < config.depositMinStars ||
        amountStars > config.depositMaxStars) {
      return res.status(400).json({
        error: 'invalid_amount',
        message: `Amount must be between ${config.depositMinStars} and ${config.depositMaxStars} Stars.`,
      });
    }

    const u = await store.getUserById(req.user.id);
    if (!u.telegram_user_id) {
      return res.status(400).json({
        error: 'telegram_not_linked',
        message: 'Link your Telegram account first to top up with Stars.',
      });
    }

    const orderId = randomUUID();
    const payload = `veil:${req.user.id}:${orderId}`;

    const invoiceUrl = await tgCall('createInvoiceLink', {
      title: 'Veil Stars',
      description: `Top up ${amountStars} Stars for Veil. All sales final.`,
      payload,
      provider_token: '',
      currency: 'XTR',
      prices: [{ label: 'Veil Stars', amount: amountStars }],
    });

    res.json({ invoiceUrl, orderId, amountStars });
  } catch (e) {
    console.error('[wallet/stars/invoice]', e);
    res.status(500).json({ error: 'server_error', message: e.message || 'Could not create invoice' });
  }
});

/* ---- Withdrawals (female only, Telegram username) ---- */
app.post('/wallet/withdraw', authMiddleware, async (req, res) => {
  try {
    if (req.user.gender !== 'female') {
      return res.status(403).json({
        error: 'withdraw_female_only',
        message: 'Withdrawals are available for female accounts only.',
      });
    }

    const ip = req.ip || 'unknown';
    if (!httpAllow(`wd:${ip}`, config.rateLimits.withdrawPerHourPerIp, 3_600_000)) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many withdrawal requests.' });
    }

    const amountStars = roundStars(req.body?.amountStars);
    if (
      !Number.isFinite(amountStars) ||
      amountStars < config.withdrawMinStars ||
      amountStars > config.withdrawMaxStars
    ) {
      return res.status(400).json({
        error: 'invalid_amount',
        message: `Amount must be between ${config.withdrawMinStars} and ${config.withdrawMaxStars} Stars.`,
      });
    }

    const method = String(req.body?.method || 'telegram').slice(0, 32);
    let account = cleanText(req.body?.account, 120);
    if (!account) {
      return res.status(400).json({ error: 'invalid_account', message: 'Telegram username is required.' });
    }
    if (!account.startsWith('@')) account = '@' + account;

    const debit = await store.withdrawStars(req.user.id, amountStars);
    if (!debit.ok) {
      return res.status(400).json({
        error: 'insufficient_balance',
        message: 'Insufficient balance.',
        starBalance: debit.balance,
      });
    }

    const withdrawal = await store.createWithdrawal({
      userId: req.user.id, amountStars, method, account,
    });

    await store.insertTransaction({
      user_id: req.user.id,
      kind: 'withdrawal',
      amount_cents: 0,
      amount_stars: -amountStars,
      ref: withdrawal.id,
      meta: { method, account },
    });

    emitToUser(req.user.id, 'wallet:update', {
      starBalance: debit.balance,
      deltaStars: -amountStars,
      reason: 'withdrawal',
    });

    res.json({ withdrawal, starBalance: debit.balance });
  } catch (e) {
    console.error('[wallet/withdraw]', e);
    res.status(500).json({ error: 'server_error', message: 'Withdrawal failed' });
  }
});

app.get('/wallet/withdrawals', authMiddleware, async (req, res) => {
  try {
    if (req.user.gender !== 'female') {
      return res.status(403).json({ error: 'withdraw_female_only' });
    }
    const status = req.query.status ? String(req.query.status) : undefined;
    const withdrawals = await store.listWithdrawals(status, req.user.id);
    res.json({ withdrawals });
  } catch (e) {
    console.error('[wallet/withdrawals]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ==================================================================== *
 *  ADMIN ROUTES
 * ==================================================================== */
app.get('/admin/stats', adminAuth, async (req, res) => {
  try {
    const counts = await store.countUserStats();

    let onlineMale = 0, onlineFemale = 0;
    for (const entry of live.onlineUsers.values()) {
      if (!entry.sockets.size) continue;
      if (entry.user.gender === 'male') onlineMale++;
      else onlineFemale++;
    }

    const waitingMale = live.queue.male.filter(isOnline).length;
    const waitingFemale = live.queue.female.filter(isOnline).length;

    let messagesInMemory = 0, attachmentsInMemory = 0;
    for (const chat of live.chats.values()) {
      for (const m of chat.messages) {
        messagesInMemory++;
        if (m.type === 'image' || m.type === 'file' || m.type === 'audio') attachmentsInMemory++;
      }
    }

    const pendingWithdrawals = (await store.listWithdrawals('pending')).length;
    const totalStarBalance = await store.totalStarBalance();

    res.json({
      registrations: {
        totalMale: counts.totalMale,
        totalFemale: counts.totalFemale,
        suspended: counts.suspended,
      },
      live: {
        onlineMale,
        onlineFemale,
        waitingMale,
        waitingFemale,
        activeChats: live.chats.size,
        messagesInMemory,
        attachmentsInMemory,
      },
      counters: { ...live.counters },
      wallet: {
        pendingWithdrawals,
        totalStarBalance,
      },
      system: {
        uptimeSeconds: Math.floor((Date.now() - live.startedAt) / 1000),
        database: dbEnabled ? 'supabase' : 'memory',
      },
    });
  } catch (e) {
    console.error('[admin/stats]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/admin/reports', adminAuth, async (req, res) => {
  try {
    const status = req.query.status ? String(req.query.status) : undefined;
    const reports = await store.listReports(status);
    res.json({ reports });
  } catch (e) {
    console.error('[admin/reports]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/reports/:id', adminAuth, async (req, res) => {
  try {
    const status = String(req.body?.status || '');
    if (!['open', 'reviewing', 'actioned', 'dismissed'].includes(status)) {
      return res.status(400).json({ error: 'invalid_status' });
    }
    await store.updateReportStatus(req.params.id, status);
    res.json({ ok: true });
  } catch (e) {
    console.error('[admin/report]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/admin/users', adminAuth, async (req, res) => {
  try {
    const limit = Math.min(500, Math.max(1, num(req.query.limit, 100)));
    const users = await store.listUsers(limit);
    res.json({ users });
  } catch (e) {
    console.error('[admin/users]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/users/:id/suspend', adminAuth, async (req, res) => {
  try {
    const suspended = !!req.body?.suspended;
    await store.setSuspended(req.params.id, suspended);

    if (suspended) {
      const sock = live.socketsByUser.get(req.params.id);
      if (sock) {
        sock.emit('session:revoked', { reason: 'suspended' });
        sock.disconnect(true);
      }
      removeFromQueue(req.params.id);
      const chatId = live.activeChatByUser.get(req.params.id);
      if (chatId) {
        const chat = live.chats.get(chatId);
        if (chat) endChatAll(chat, 'blocked');
      }
    }
    res.json({ ok: true });
  } catch (e) {
    console.error('[admin/suspend]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/users/:id/credit', adminAuth, async (req, res) => {
  try {
    const amountStars = roundStars(req.body?.amountStars);
    if (!Number.isFinite(amountStars) || amountStars <= 0 || amountStars > 1_000_000) {
      return res.status(400).json({ error: 'invalid_amount' });
    }
    const { balance } = await store.creditStars(req.params.id, amountStars);
    await store.insertTransaction({
      user_id: req.params.id, kind: 'admin_credit',
      amount_cents: 0, amount_stars: amountStars, ref: null, meta: { by: 'admin' },
    });
    emitToUser(req.params.id, 'wallet:update', {
      starBalance: balance, deltaStars: amountStars, reason: 'admin_credit',
    });
    res.json({ ok: true, starBalance: balance });
  } catch (e) {
    console.error('[admin/credit]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ✦ Manual set balance for MALE users only */
app.post('/admin/users/:id/balance', adminAuth, async (req, res) => {
  try {
    const target = await store.getUserById(req.params.id);
    if (!target) return res.status(404).json({ error: 'not_found' });
    if (target.gender !== 'male') {
      return res.status(400).json({ error: 'male_only', message: 'Manual balance update is for male users only.' });
    }

    const newBalance = roundStars(req.body?.starBalance);
    if (!Number.isFinite(newBalance) || newBalance < 0 || newBalance > 1_000_000) {
      return res.status(400).json({ error: 'invalid_amount' });
    }

    const oldBalance = roundStars(target.star_balance || 0);
    const delta = roundStars(newBalance - oldBalance);

    const { balance } = await store.setStarBalance(req.params.id, newBalance);

    if (delta !== 0) {
      await store.insertTransaction({
        user_id: req.params.id,
        kind: 'admin_credit',
        amount_cents: 0,
        amount_stars: delta,
        ref: null,
        meta: { by: 'admin', manual_set: true, oldBalance, newBalance },
      });
    }

    const updated = await store.getUserById(req.params.id);
    if (updated) syncProfileToLive(updated);

    emitToUser(req.params.id, 'wallet:update', {
      starBalance: balance,
      deltaStars: delta,
      reason: 'admin_credit',
    });

    res.json({ ok: true, starBalance: balance });
  } catch (e) {
    console.error('[admin/balance]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Stars payments ---- */
app.get('/admin/star-payments', adminAuth, async (req, res) => {
  try {
    const limit = Math.min(500, Math.max(1, num(req.query.limit, 200)));
    const payments = await store.listStarPayments(limit);
    res.json({ payments });
  } catch (e) {
    console.error('[admin/star-payments]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Legacy deposits (history only) ---- */
app.get('/admin/deposits', adminAuth, async (req, res) => {
  try {
    const status = req.query.status ? String(req.query.status) : undefined;
    const deposits = await store.listDeposits(status);
    res.json({ deposits });
  } catch (e) {
    console.error('[admin/deposits]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ---- Admin withdrawals ---- */
async function settleWithdrawal(id, decision, decidedBy) {
  const w = await store.getWithdrawal(id);
  if (!w) return null;
  if (w.status !== 'pending') return w;
  const updated = await store.decideWithdrawal(id, decision, decidedBy);

  if (decision === 'rejected') {
    const starsToRefund = roundStars(w.amount_stars || 0);
    if (starsToRefund > 0) {
      const { balance } = await store.creditStars(w.user_id, starsToRefund);
      await store.insertTransaction({
        user_id: w.user_id,
        kind: 'withdrawal_refund',
        amount_cents: 0,
        amount_stars: starsToRefund,
        ref: w.id,
        meta: { decidedBy },
      });
      emitToUser(w.user_id, 'wallet:update', {
        starBalance: balance,
        deltaStars: starsToRefund,
        reason: 'withdrawal_refund',
      });
    }
  } else {
    emitToUser(w.user_id, 'withdrawal:update', {
      id: w.id, status: 'approved', amountStars: roundStars(w.amount_stars || 0),
    });
  }
  return updated;
}

app.get('/admin/withdrawals', adminAuth, async (req, res) => {
  try {
    const status = req.query.status ? String(req.query.status) : undefined;
    const withdrawals = await store.listWithdrawals(status);
    res.json({ withdrawals });
  } catch (e) {
    console.error('[admin/withdrawals]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/withdrawals/:id/approve', adminAuth, async (req, res) => {
  try {
    const w = await settleWithdrawal(req.params.id, 'approved', 'admin');
    if (!w) return res.status(404).json({ error: 'not_found' });
    res.json({ withdrawal: w });
  } catch (e) {
    console.error('[admin/withdrawal approve]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/admin/withdrawals/:id/reject', adminAuth, async (req, res) => {
  try {
    const w = await settleWithdrawal(req.params.id, 'rejected', 'admin');
    if (!w) return res.status(404).json({ error: 'not_found' });
    res.json({ withdrawal: w });
  } catch (e) {
    console.error('[admin/withdrawal reject]', e);
    res.status(500).json({ error: 'server_error' });
  }
});

/* ==================================================================== *
 *  STATIC
 * ==================================================================== */
app.get('/health', (req, res) => res.json({ ok: true }));
app.get('/', (req, res) => res.sendFile(path.join(process.cwd(), 'index.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(process.cwd(), 'admin.html')));
app.get('/admin.html', (req, res) => res.sendFile(path.join(process.cwd(), 'admin.html')));

/* ==================================================================== *
 *  SOCKET.IO
 * ==================================================================== */
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;
    if (!token) return next(new Error('unauthorized'));
    const payload = jwt.verify(token, config.jwtSecret);
    const user = await store.getUserById(payload.uid);
    if (!user) return next(new Error('session_expired'));
    if (user.is_suspended) return next(new Error('suspended'));
    if ((user.token_version || 0) !== (payload.tv || 0)) return next(new Error('session_expired'));
    socket.data.user = user;
    socket.data.userId = user.id;
    next();
  } catch {
    next(new Error('unauthorized'));
  }
});

function on(socket, event, handler) {
  socket.on(event, async (...args) => {
    if (!socket.data.buckets.event.take()) return appError(socket, 'rate_limited');
    try { await handler(...args); }
    catch (e) { console.error(`[socket:${event}]`, e); appError(socket, 'error', 'Server error'); }
  });
}

io.on('connection', (socket) => {
  const userId = socket.data.userId;
  let user = socket.data.user;

  socket.data.buckets = {
    event: new TokenBucket(config.rateLimits.event),
    message: new TokenBucket(config.rateLimits.message),
    attachment: new TokenBucket(config.rateLimits.attachment),
    report: new TokenBucket(config.rateLimits.report),
  };

  socket.join(`user:${userId}`);

  const existing = live.socketsByUser.get(userId);
  if (existing && existing.id !== socket.id) {
    existing.emit('session:replaced');
    existing.disconnect(true);
  }
  live.socketsByUser.set(userId, socket);

  let entry = live.onlineUsers.get(userId);
  if (!entry) { entry = { user, sockets: new Set() }; live.onlineUsers.set(userId, entry); }
  entry.user = user;
  entry.sockets.add(socket);

  store.touchLastSeen(userId).catch(() => {});

  socket.emit('session:ready', {
    displayName: user.display_name,
    gender: user.gender,
    matchGender: user.gender === 'male' ? 'female' : 'male',
    avatarColor: user.avatar_color,
    avatarEmoji: user.avatar_emoji,
    starBalance: roundStars(user.star_balance || 0),
    messageCostStars: config.messageCostStars,
    attachmentCostStars: config.attachmentCostStars,
    depositMinStars: config.depositMinStars,
    depositMaxStars: config.depositMaxStars,
    canWithdraw: user.gender === 'female',
    femaleMessageSharePct: config.femaleMessageSharePct,
    withdrawMinStars: config.withdrawMinStars,
    withdrawMaxStars: config.withdrawMaxStars,
    telegramLinked: !!user.telegram_user_id,
  });

  const activeChatId = live.activeChatByUser.get(userId);
  if (activeChatId) {
    const chat = live.chats.get(activeChatId);
    if (chat && !chat.ended) {
      socket.emit('chat:state', buildChatState(chat, userId));
      if (chat.peerLeftTimers[userId]) {
        clearTimeout(chat.peerLeftTimers[userId]);
        delete chat.peerLeftTimers[userId];
      }
      const other = chat.members.find((m) => m.id !== userId);
      if (other) emitToUser(other.id, 'chat:peerBack', { chatId: chat.chatId, name: user.display_name });
      emitMembers(chat);
    } else {
      live.activeChatByUser.delete(userId);
    }
  }

  /* ---------------- Matching ---------------- */
  on(socket, 'match:find', async () => {
    await handleFind(socket);
  });

  on(socket, 'match:cancel', () => {
    removeFromQueue(userId);
    socket.emit('match:cancelled');
  });

  on(socket, 'match:next', async () => {
    const chatId = live.activeChatByUser.get(userId);
    if (chatId) {
      const chat = live.chats.get(chatId);
      if (chat && !chat.ended) {
        chat.ended = true;
        for (const m of chat.members) detachFromChat(chat, m.id);
        const other = chat.members.find((m) => m.id !== userId);
        if (other) emitToUser(other.id, 'chat:ended', { chatId, reason: 'skipped' });
        live.chats.delete(chatId);
      } else {
        live.activeChatByUser.delete(userId);
      }
    }
    await handleFind(socket);
  });

  on(socket, 'chat:leave', () => {
    const chatId = live.activeChatByUser.get(userId);
    if (!chatId) { socket.emit('chat:left'); return; }
    leaveChat(chatId, userId, 'peer_left');
  });

  /* ---------------- Messages (Stars wallet-aware) ---------------- */
  on(socket, 'msg:send', async (payload) => {
    const chatId = payload?.chatId;
    const chat = live.chats.get(chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) {
      return appError(socket, 'not_in_chat');
    }

    const type = ['text', 'image', 'file', 'audio'].includes(payload?.type) ? payload.type : 'text';
    const clientId = typeof payload?.clientId === 'string' ? payload.clientId.slice(0, 64) : null;

    let text = '';
    let meta = null;
    let parsedForAttachment = null;

    /* ---- Validate content FIRST ---- */
    if (type === 'text') {
      if (!socket.data.buckets.message.take()) return appError(socket, 'rate_limited');
      text = cleanText(payload?.text);
      if (!text) return appError(socket, 'invalid_message', 'Message is empty');
    } else {
      if (!socket.data.buckets.attachment.take()) return appError(socket, 'rate_limited');
      const parsed = parseDataUrl(payload?.text);
      if (!parsed) return appError(socket, 'attachment_invalid', 'Unsupported attachment');

      const limit = type === 'image' ? config.maxImageBytes
                  : type === 'audio' ? config.maxAudioBytes
                  : config.maxFileBytes;

      if (parsed.size > limit) {
        return appError(socket, 'attachment_too_large', `Max ${formatBytes(limit)}`);
      }
      if (type === 'image' && !IMAGE_MIMES.has(parsed.mime)) {
        return appError(socket, 'attachment_invalid', 'Unsupported image type');
      }
      if (type === 'audio' && !AUDIO_MIMES.has(parsed.mime)) {
        return appError(socket, 'attachment_invalid', 'Unsupported audio type');
      }
      if (type === 'file' && BLOCKED_FILE_MIMES.has(parsed.mime)) {
        return appError(socket, 'attachment_invalid', 'File type not allowed');
      }
      if (chat.totalAttachmentBytes + parsed.size > config.maxChatAttachmentBytes) {
        return appError(socket, 'attachment_too_large', 'Chat attachment limit reached');
      }

      text = payload.text;
      meta = {
        name: sanitizeFilename(payload?.meta?.name),
        size: parsed.size,
        mime: parsed.mime,
      };
      if (type === 'audio' && Number.isFinite(Number(payload?.meta?.duration))) {
        meta.duration = Math.max(0, Math.min(600, Number(payload.meta.duration)));
      }
      if (payload?.meta?.caption) {
        const cap = cleanText(payload.meta.caption, 500);
        if (cap) meta.caption = cap;
      }
      parsedForAttachment = parsed;
    }

    /* ---- Charge sender ----
       ✦ FEMALE: free
       ✦ MALE: text = messageCostStars (1), attachment/file/image/audio = attachmentCostStars (3) */
    const costStars = user.gender === 'female'
      ? 0
      : (type === 'text' ? config.messageCostStars : config.attachmentCostStars);

    if (costStars > 0) {
      const spend = await store.spendStars(userId, costStars);
      if (!spend.ok) {
        return appError(socket, 'insufficient_balance',
          `Insufficient balance (need ${formatStars(costStars)}). Please top up to send ${type === 'text' ? 'messages' : 'attachments'}.`,
          { clientId, requiredStars: costStars, balanceStars: spend.balance });
      }
      socket.emit('wallet:update', {
        starBalance: spend.balance,
        deltaStars: -costStars,
        reason: type === 'text' ? 'message' : 'attachment',
      });
    }

    /* ---- Resolve reply target ---- */
    let replySnapshot = null;
    if (payload?.replyTo) {
      const orig = chat.messages.find((m) => m.id === payload.replyTo);
      if (orig) {
        replySnapshot = {
          id: orig.id,
          author: orig.author,
          preview: orig.deletedAt ? '[Deleted]'
            : orig.type === 'image' ? '[Image]'
            : orig.type === 'audio' ? '[Voice message]'
            : orig.type === 'file' ? '[File]'
            : orig.text.slice(0, 100),
        };
      }
    }

    /* ---- Store message ---- */
    const msg = {
      id: randomUUID(),
      chatId: chat.chatId,
      fromUserId: userId,
      author: user.display_name,
      text,
      ts: Date.now(),
      type,
      meta,
      reactions: {},
      replyTo: replySnapshot,
      editedAt: null,
      deletedAt: null,
      deliveredTo: new Set(),
      readBy: new Set(),
      expiresAt: Date.now() + config.retentionMs,
    };

    chat.messages.push(msg);
    chat.lastActivity = Date.now();
    if (parsedForAttachment) chat.totalAttachmentBytes += parsedForAttachment.size;

    /* ---- Ledger row for sender ---- */
    if (costStars > 0) {
      store.insertTransaction({
        user_id: userId,
        kind: type === 'text' ? 'message' : 'attachment',
        amount_cents: 0,
        amount_stars: -costStars,
        ref: msg.id,
        meta: { chatId: chat.chatId, type },
      }).catch(() => {});
    }

    /* ---- ✦ Female earning: 50% of EVERY male message charge
            text 1 ⭐ => 0.5 ⭐
            file/image/audio 3 ⭐ => 1.5 ⭐ ---- */
    if (
      user.gender === 'male' &&
      config.femaleMessageSharePct > 0 &&
      costStars > 0
    ) {
      const female = chat.members.find((m) => m.id !== userId && m.gender === 'female');
      if (female) {
        const shareStars = roundStars((costStars * config.femaleMessageSharePct) / 100);
        if (shareStars > 0) {
          const credit = await store.creditStars(female.id, shareStars);
          if (credit.ok) {
            store.insertTransaction({
              user_id: female.id,
              kind: 'earning',
              amount_cents: 0,
              amount_stars: shareStars,
              ref: msg.id,
              meta: {
                chatId: chat.chatId,
                fromUserId: userId,
                msgType: type,
                sharePct: config.femaleMessageSharePct,
              },
            }).catch(() => {});

            emitToUser(female.id, 'wallet:update', {
              starBalance: credit.balance,
              deltaStars: shareStars,
              reason: 'female_earning',
            });
          }
        }
      }
    }

    /* ---- Ack + fanout ---- */
    socket.emit('msg:ack', {
      chatId: chat.chatId,
      clientId,
      id: msg.id,
      ts: msg.ts,
      status: 'sent',
    });

    for (const m of chat.members) {
      emitToUser(m.id, 'chat:message', serializeMessage(msg, m.id, chat));
    }

    /* ---- Delivery receipt ---- */
    const other = chat.members.find((m) => m.id !== userId);
    if (other && isOnline(other.id)) {
      msg.deliveredTo.add(other.id);
      emitToUser(userId, 'msg:status', { chatId: chat.chatId, ids: [msg.id], status: 'delivered' });
    }
  });

  on(socket, 'msg:read', (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return;
    const ids = Array.isArray(payload?.ids) ? payload.ids.slice(0, 50) : [];
    const changed = [];
    for (const id of ids) {
      const m = chat.messages.find((x) => x.id === id);
      if (m && !m.readBy.has(userId)) {
        m.readBy.add(userId);
        changed.push(id);
      }
    }
    if (changed.length) {
      const other = chat.members.find((m) => m.id !== userId);
      if (other) emitToUser(other.id, 'msg:status', { chatId: chat.chatId, ids: changed, status: 'read' });
    }
  });

  on(socket, 'msg:react', (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return appError(socket, 'not_in_chat');
    const m = chat.messages.find((x) => x.id === payload?.messageId);
    if (!m || m.deletedAt) return;
    const emoji = typeof payload?.emoji === 'string' ? payload.emoji.slice(0, 16) : '';
    if (!emoji) return;

    const arr = m.reactions[emoji] || [];
    const i = arr.indexOf(userId);
    let added;
    if (i === -1) { arr.push(userId); added = true; }
    else { arr.splice(i, 1); added = false; }

    if (arr.length) m.reactions[emoji] = arr; else delete m.reactions[emoji];

    live.counters.reactions++;
    chat.lastActivity = Date.now();

    for (const mem of chat.members) {
      emitToUser(mem.id, 'chat:reaction', {
        chatId: chat.chatId,
        messageId: m.id,
        emoji,
        added,
        userId,
      });
    }
  });

  on(socket, 'msg:edit', (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return appError(socket, 'not_in_chat');
    const m = chat.messages.find((x) => x.id === payload?.messageId);
    if (!m || m.fromUserId !== userId || m.deletedAt || m.type !== 'text') return;
    const text = cleanText(payload?.text);
    if (!text) return appError(socket, 'invalid_message', 'Message is empty');

    m.text = text;
    m.editedAt = Date.now();
    live.counters.edits++;
    chat.lastActivity = Date.now();

    for (const mem of chat.members) {
      emitToUser(mem.id, 'chat:edit', {
        chatId: chat.chatId,
        messageId: m.id,
        text,
        editedAt: m.editedAt,
      });
    }
  });

  on(socket, 'msg:delete', (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return appError(socket, 'not_in_chat');
    const m = chat.messages.find((x) => x.id === payload?.messageId);
    if (!m || m.fromUserId !== userId || m.deletedAt) return;

    if (m.meta?.size) chat.totalAttachmentBytes = Math.max(0, chat.totalAttachmentBytes - m.meta.size);
    m.deletedAt = Date.now();
    m.text = '';
    m.type = 'deleted';
    m.meta = null;
    m.reactions = {};
    live.counters.deletes++;
    chat.lastActivity = Date.now();

    for (const mem of chat.members) {
      emitToUser(mem.id, 'chat:delete', { chatId: chat.chatId, messageId: m.id });
    }
  });

  on(socket, 'typing', (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return;
    const other = chat.members.find((m) => m.id !== userId);
    if (other) {
      emitToUser(other.id, 'chat:typing', {
        chatId: chat.chatId,
        name: user.display_name,
        isTyping: !!payload?.isTyping,
      });
    }
  });

  /* ---------------- Safety ---------------- */
  on(socket, 'user:block', async (payload) => {
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return appError(socket, 'not_in_chat');
    const other = chat.members.find((m) => m.id !== userId);
    if (!other) return;

    await store.insertBlock({ blocker_id: userId, blocked_id: other.id });
    live.counters.blocks++;

    socket.emit('user:blocked', { name: other.display_name });
    endChatAll(chat, 'blocked');
  });

  on(socket, 'report:user', async (payload) => {
    if (!socket.data.buckets.report.take()) return appError(socket, 'rate_limited');
    const chat = live.chats.get(payload?.chatId);
    if (!chat || chat.ended || !isMember(chat, userId)) return appError(socket, 'not_in_chat');
    const other = chat.members.find((m) => m.id !== userId);
    if (!other) return appError(socket, 'invalid_report', 'No user to report');

    const reason = cleanText(payload?.reason, 300);
    if (!reason) return appError(socket, 'invalid_report', 'Please describe the problem');

    const ids = Array.isArray(payload?.messageIds) ? payload.messageIds.slice(-5) : [];
    const excerpt = chat.messages
      .filter((m) => ids.includes(m.id))
      .map((m) => ({ id: m.id, text: (m.text || '').slice(0, 300) }));

    await store.insertReport({
      reporter_id: userId,
      reported_id: other.id,
      reason,
      excerpt,
      status: 'open',
    });
    live.counters.reports++;
    socket.emit('report:submitted');
  });

  /* ---------------- Disconnect ---------------- */
  socket.on('disconnect', () => {
    const e = live.onlineUsers.get(userId);
    if (e) {
      e.sockets.delete(socket);
      if (e.sockets.size === 0) live.onlineUsers.delete(userId);
    }
    if (live.socketsByUser.get(userId) === socket) live.socketsByUser.delete(userId);

    removeFromQueue(userId);

    const chatId = live.activeChatByUser.get(userId);
    if (!chatId) return;
    const chat = live.chats.get(chatId);
    if (!chat || chat.ended) return;

    const other = chat.members.find((m) => m.id !== userId);
    if (other) emitToUser(other.id, 'chat:peerLeft', { chatId, name: user.display_name });
    emitMembers(chat);

    if (chat.peerLeftTimers[userId]) clearTimeout(chat.peerLeftTimers[userId]);
    chat.peerLeftTimers[userId] = setTimeout(() => {
      if (chat.ended) return;
      if (isOnline(userId)) return;
      endChatAll(chat, 'peer_timeout');
    }, config.reconnectGraceMs);
  });
});

/* ==================================================================== *
 *  HOUSEKEEPING
 * ==================================================================== */
setInterval(() => {
  const now = Date.now();

  for (const chat of live.chats.values()) {
    if (!chat.messages.length) continue;
    let removedBytes = 0;
    chat.messages = chat.messages.filter((m) => {
      if (m.expiresAt && m.expiresAt <= now) {
        if (m.meta?.size) removedBytes += m.meta.size;
        return false;
      }
      return true;
    });
    if (removedBytes) chat.totalAttachmentBytes = Math.max(0, chat.totalAttachmentBytes - removedBytes);
  }

  for (const chat of live.chats.values()) {
    if (chat.ended) continue;
    if (now - chat.lastActivity > config.idleTimeoutMs) {
      endChatAll(chat, 'empty');
    }
  }
}, 30_000).unref();

/* ==================================================================== *
 *  START
 * ==================================================================== */
httpServer.listen(config.port, async () => {
  console.log(`[veil] listening on http://localhost:${config.port}`);
  console.log(`[veil] database: ${dbEnabled ? 'supabase' : 'in-memory (dev only)'}`);
  console.log(`[veil] FEMALE: text/image/file/audio FREE · MALE: text ${formatStars(config.messageCostStars)}, attachments ${formatStars(config.attachmentCostStars)}`);
  console.log(`[veil] female share of male charges: ${config.femaleMessageSharePct}%`);
  console.log(`[veil] withdrawals: FEMALE ONLY · min ${formatStars(config.withdrawMinStars)} · max ${formatStars(config.withdrawMaxStars)}`);
  console.log(`[veil] deposit range: ${formatStars(config.depositMinStars)} – ${formatStars(config.depositMaxStars)} via Telegram Stars`);
  console.log(`[veil] telegram bot: ${config.telegramBotToken ? (config.telegramBotUsername || 'configured') : 'NOT CONFIGURED'}`);
  console.log(`[veil] webhook secret: ${config.telegramWebhookSecret ? 'set' : 'NOT SET (webhook unauthenticated)'}`);
  console.log(`[veil] admin dashboard: http://localhost:${config.port}/admin`);

  if (!config.telegramBotToken) {
    console.warn('[veil] ⚠  TELEGRAM_BOT_TOKEN is missing — /wallet/stars/invoice will fail until set.');
  }
  if (!config.telegramBotUsername) {
    console.warn('[veil] ⚠  TELEGRAM_BOT_USERNAME is missing — /auth/telegram/link will fail until set.');
  }

  await registerTelegramWebhook();
});

process.on('SIGTERM', () => {
  console.log('[veil] shutting down…');
  io.close(() => httpServer.close(() => process.exit(0)));
});
