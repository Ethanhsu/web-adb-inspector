import { createServer } from 'http';
import { randomBytes, timingSafeEqual } from 'crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'fs';
import { dirname } from 'path';
import { WebSocketServer, WebSocket } from 'ws';

const HOST = process.env.HOST || '127.0.0.1';
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 8080;
const MAX_CONNECTIONS = process.env.MAX_CONNECTIONS ? parseInt(process.env.MAX_CONNECTIONS, 10) : 100;
const MAX_CONNECTIONS_PER_IP = process.env.MAX_CONNECTIONS_PER_IP ? parseInt(process.env.MAX_CONNECTIONS_PER_IP, 10) : 10;
const MAX_PAYLOAD_BYTES = process.env.MAX_PAYLOAD_BYTES ? parseInt(process.env.MAX_PAYLOAD_BYTES, 10) : 16 * 1024 * 1024;
const MAX_TOPICS_PER_CLIENT = process.env.MAX_TOPICS_PER_CLIENT ? parseInt(process.env.MAX_TOPICS_PER_CLIENT, 10) : 5;
const SUBSCRIBE_TIMEOUT_MS = process.env.SUBSCRIBE_TIMEOUT_MS ? parseInt(process.env.SUBSCRIBE_TIMEOUT_MS, 10) : 10000;
const VIEWER_TICKET_TTL_MS = process.env.VIEWER_TICKET_TTL_MS ? parseInt(process.env.VIEWER_TICKET_TTL_MS, 10) : 12 * 60 * 60 * 1000;
const MAX_VIEWER_TICKETS = 500;
const TOPIC_PREFIX = process.env.TOPIC_PREFIX ?? 'webadb-';
const LEGACY_RELAY_TOKEN = (process.env.RELAY_TOKEN || '').trim();
const TOKENS_FILE = (process.env.TOKENS_FILE || '').trim();
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const TRAFFIC_LOG_PATH = process.env.TRAFFIC_LOG_PATH || '';
const PING_INTERVAL_MS = 25000;

const CSV_HEADER =
  'record_type,start_time,end_time,duration_sec,topic,token_name,client_ip,peer_ips,origin,user_agent,msgs_in,msgs_out,bytes_in,bytes_out\n';

function csvEscape(val) {
  const s = val == null ? '' : String(val);
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function appendTrafficRow(fields) {
  if (!TRAFFIC_LOG_PATH) return;
  try {
    if (!existsSync(TRAFFIC_LOG_PATH)) {
      mkdirSync(dirname(TRAFFIC_LOG_PATH), { recursive: true });
      appendFileSync(TRAFFIC_LOG_PATH, CSV_HEADER, 'utf8');
    }
    appendFileSync(TRAFFIC_LOG_PATH, fields.map(csvEscape).join(',') + '\n', 'utf8');
  } catch (err) {
    console.error('[relay] failed to write traffic log:', err.message);
  }
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

// Hot-reloaded host token store: array of { name, buf }
let cachedTokens = [];
let cachedTokensMtimeMs = -1;

// Room-scoped short-lived viewer tickets: ticket -> { topic, ownerName, expiresAt }
const viewerTickets = new Map();

function pruneExpiredTickets() {
  const now = Date.now();
  for (const [ticket, info] of viewerTickets) {
    if (info.expiresAt <= now) viewerTickets.delete(ticket);
  }
}

function loadTokens() {
  if (TOKENS_FILE) {
    try {
      const st = statSync(TOKENS_FILE);
      if (st.mtimeMs !== cachedTokensMtimeMs) {
        const parsed = JSON.parse(readFileSync(TOKENS_FILE, 'utf8'));
        const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.tokens) ? parsed.tokens : []);
        cachedTokens = list
          .filter((e) => e && typeof e.token === 'string' && e.token.trim().length > 0 && e.revoked !== true)
          .map((e) => ({
            name: typeof e.name === 'string' && e.name.trim() ? e.name.trim() : 'unnamed',
            buf: Buffer.from(e.token.trim(), 'utf8'),
          }));
        cachedTokensMtimeMs = st.mtimeMs;
        console.log(`[relay] loaded ${cachedTokens.length} active host token(s) from ${TOKENS_FILE}`);
      }
      return { authEnabled: true, entries: cachedTokens };
    } catch (err) {
      console.error(`[relay] failed to read TOKENS_FILE (${TOKENS_FILE}):`, err.message);
      return { authEnabled: true, entries: [] };
    }
  }
  if (LEGACY_RELAY_TOKEN) {
    if (cachedTokens.length === 0) {
      cachedTokens = [{ name: 'default', buf: Buffer.from(LEGACY_RELAY_TOKEN, 'utf8') }];
    }
    return { authEnabled: true, entries: cachedTokens };
  }
  return { authEnabled: false, entries: [] };
}

// Host-only token verification (never accepts viewer tickets)
function authenticateHostToken(tokenStr) {
  const { authEnabled, entries } = loadTokens();
  if (!authEnabled) return { ok: true, name: 'open' };
  if (typeof tokenStr !== 'string' || !tokenStr.trim()) return { ok: false, name: '' };
  const providedBuf = Buffer.from(tokenStr.trim(), 'utf8');
  for (const entry of entries) {
    if (providedBuf.length === entry.buf.length && timingSafeEqual(providedBuf, entry.buf)) {
      return { ok: true, name: entry.name };
    }
  }
  return { ok: false, name: '' };
}

// WebSocket auth: accepts either a host token (any webadb-* topic) OR a valid viewer ticket (one room only)
function authenticateWsToken(tokenStr) {
  const hostAuth = authenticateHostToken(tokenStr);
  if (hostAuth.ok) {
    return { ok: true, role: 'host', name: hostAuth.name, allowedTopic: null, ticket: null };
  }
  const t = typeof tokenStr === 'string' ? tokenStr.trim() : '';
  if (t.startsWith('vt_')) {
    const info = viewerTickets.get(t);
    if (info && info.expiresAt > Date.now()) {
      return {
        ok: true,
        role: 'viewer',
        name: info.ownerName + ':viewer',
        allowedTopic: info.topic,
        ticket: t,
      };
    }
    if (info) viewerTickets.delete(t);
  }
  return { ok: false, role: '', name: '', allowedTopic: null, ticket: null };
}

function extractTokenFromReq(req) {
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    return url.searchParams.get('token') || '';
  } catch (_) {
    return '';
  }
}

// topic -> Set<WebSocket>
const topics = new Map();
// topic -> { startTime, ips: Set<string>, tokenNames: Set<string>, msgs: number, bytes: number }
const roomStats = new Map();
// ip -> active socket count
const connectionsByIp = new Map();

function isOriginAllowed(origin) {
  if (ALLOWED_ORIGINS.length === 0) return true;
  if (!origin) return false;
  return ALLOWED_ORIGINS.some((allowed) => origin === allowed || origin.startsWith(allowed + ':'));
}

function isValidTopic(topic) {
  return (
    typeof topic === 'string' &&
    topic.length > TOPIC_PREFIX.length &&
    topic.length <= 128 &&
    topic.startsWith(TOPIC_PREFIX)
  );
}

function flushRoomIfEmpty(topic) {
  const subs = topics.get(topic);
  if (subs && subs.size > 0) return;
  topics.delete(topic);
  const stats = roomStats.get(topic);
  if (stats) {
    roomStats.delete(topic);
    const endTime = new Date();
    const durationSec = Math.max(0, Math.round((endTime - stats.startTime) / 1000));
    const ips = Array.from(stats.ips);
    appendTrafficRow([
      'room',
      stats.startTime.toISOString(),
      endTime.toISOString(),
      durationSec,
      topic,
      Array.from(stats.tokenNames).join(';'),
      ips[0] || '',
      ips.join(' <-> '),
      '',
      '',
      stats.msgs,
      stats.msgs,
      stats.bytes,
      stats.bytes,
    ]);
  }
}

function cleanupClient(ws) {
  if (ws._cleanedUp) return;
  ws._cleanedUp = true;
  if (ws._subTimer) {
    clearTimeout(ws._subTimer);
    ws._subTimer = null;
  }

  const prevIpCount = connectionsByIp.get(ws._clientIp) || 0;
  if (prevIpCount <= 1) connectionsByIp.delete(ws._clientIp);
  else connectionsByIp.set(ws._clientIp, prevIpCount - 1);

  const endTime = new Date();
  const durationSec = Math.max(0, Math.round((endTime - ws._startTime) / 1000));
  const joinedTopics = Array.from(ws._topics);
  const peerIps = new Set();
  for (const topic of joinedTopics) {
    const rs = roomStats.get(topic);
    if (rs) {
      for (const ip of rs.ips) {
        if (ip !== ws._clientIp) peerIps.add(ip);
      }
    }
  }

  appendTrafficRow([
    'client',
    ws._startTime.toISOString(),
    endTime.toISOString(),
    durationSec,
    joinedTopics.join(';'),
    ws._tokenName,
    ws._clientIp,
    Array.from(peerIps).join(';'),
    ws._origin,
    ws._userAgent,
    ws._msgsIn,
    ws._msgsOut,
    ws._bytesIn,
    ws._bytesOut,
  ]);

  for (const topic of joinedTopics) {
    const subs = topics.get(topic);
    if (subs) {
      subs.delete(ws);
      flushRoomIfEmpty(topic);
    }
  }
  ws._topics.clear();
}

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_PAYLOAD_BYTES,
});

function buildCorsHeaders(origin) {
  const headers = { 'content-type': 'application/json', 'cache-control': 'no-store' };
  if (origin && isOriginAllowed(origin)) {
    headers['access-control-allow-origin'] = origin;
    headers['vary'] = 'Origin';
  }
  return headers;
}

const httpServer = createServer((req, res) => {
  const origin = req.headers.origin || '';
  const url = new URL(req.url || '/', 'http://localhost');

  if (url.pathname === '/admin/status') {
    // Strictly localhost-only: block anything proxied via Tailscale Funnel (x-forwarded-for / origin)
    const remote = req.socket?.remoteAddress || '';
    const isDirectLoopback = (remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1')
      && !req.headers['x-forwarded-for']
      && !req.headers.origin;
    if (!isDirectLoopback) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'localhost_only' }));
      return;
    }
    pruneExpiredTickets();
    const now = Date.now();
    const clients = [];
    for (const ws of wss.clients) {
      if (ws.readyState !== WebSocket.OPEN) continue;
      clients.push({
        role: ws._allowedTopic ? 'viewer' : 'host',
        tokenName: ws._tokenName || 'unknown',
        ip: ws._clientIp || '',
        topics: Array.from(ws._topics || []),
        connectedSec: Math.max(0, Math.round((now - (ws._startTime?.getTime() || now)) / 1000)),
        msgsIn: ws._msgsIn || 0,
        msgsOut: ws._msgsOut || 0,
        bytesIn: ws._bytesIn || 0,
        bytesOut: ws._bytesOut || 0,
      });
    }
    const rooms = [];
    for (const [topic, subs] of topics) {
      const rs = roomStats.get(topic);
      rooms.push({
        topic,
        participants: subs.size,
        tokenNames: rs ? Array.from(rs.tokenNames) : [],
        ips: rs ? Array.from(rs.ips) : [],
        durationSec: rs ? Math.max(0, Math.round((now - rs.startTime.getTime()) / 1000)) : 0,
        msgs: rs ? rs.msgs : 0,
        bytes: rs ? rs.bytes : 0,
      });
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({
      ok: true,
      uptimeSec: Math.round(process.uptime()),
      clientCount: clients.length,
      topicCount: rooms.length,
      viewerTicketCount: viewerTickets.size,
      clients,
      rooms,
    }));
    return;
  }

  if (url.pathname === '/auth/verify' || url.pathname === '/auth/room-ticket' || url.pathname === '/auth/revoke-ticket') {
    const headers = buildCorsHeaders(origin);
    if (req.method === 'OPTIONS') {
      headers['access-control-allow-methods'] = 'GET, POST, OPTIONS';
      res.writeHead(204, headers);
      res.end();
      return;
    }
    if (origin && !isOriginAllowed(origin)) {
      res.writeHead(403, headers);
      res.end(JSON.stringify({ ok: false, error: 'origin_not_allowed' }));
      return;
    }
    const auth = authenticateHostToken(url.searchParams.get('token') || '');
    if (!auth.ok) {
      console.warn(`[relay] ${url.pathname} rejected ip=${getClientIp(req)}`);
      res.writeHead(401, headers);
      res.end(JSON.stringify({ ok: false, error: 'invalid_token' }));
      return;
    }

    if (url.pathname === '/auth/verify') {
      res.writeHead(200, headers);
      res.end(JSON.stringify({ ok: true, name: auth.name }));
      return;
    }

    if (url.pathname === '/auth/room-ticket') {
      const roomId = (url.searchParams.get('roomId') || '').trim();
      if (!/^[a-zA-Z0-9_-]{6,64}$/.test(roomId)) {
        res.writeHead(400, headers);
        res.end(JSON.stringify({ ok: false, error: 'invalid_room_id' }));
        return;
      }
      pruneExpiredTickets();
      if (viewerTickets.size >= MAX_VIEWER_TICKETS) {
        const oldestKey = viewerTickets.keys().next().value;
        if (oldestKey) viewerTickets.delete(oldestKey);
      }
      const ticket = 'vt_' + randomBytes(18).toString('hex');
      const topic = 'webadb-fallback-' + roomId;
      viewerTickets.set(ticket, {
        topic,
        ownerName: auth.name,
        expiresAt: Date.now() + VIEWER_TICKET_TTL_MS,
      });
      res.writeHead(200, headers);
      res.end(JSON.stringify({ ok: true, ticket, name: auth.name, expiresInSec: Math.round(VIEWER_TICKET_TTL_MS / 1000) }));
      return;
    }

    if (url.pathname === '/auth/revoke-ticket') {
      const ticket = (url.searchParams.get('ticket') || '').trim();
      if (ticket) {
        viewerTickets.delete(ticket);
        // Disconnect any viewer currently using this ticket
        for (const ws of wss.clients) {
          if (ws._ticket === ticket) {
            cleanupClient(ws);
            try { ws.close(4001, 'ticket revoked'); } catch (_) {}
          }
        }
      }
      res.writeHead(200, headers);
      res.end(JSON.stringify({ ok: true }));
      return;
    }
  }

  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('web-adb-inspector relay: ok\n');
});

httpServer.on('upgrade', (req, socket, head) => {
  const ip = getClientIp(req);
  if (wss.clients.size >= MAX_CONNECTIONS) {
    socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  if ((connectionsByIp.get(ip) || 0) >= MAX_CONNECTIONS_PER_IP) {
    console.warn(`[relay] rejected per-ip limit ip=${ip}`);
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const auth = authenticateWsToken(extractTokenFromReq(req));
  if (!auth.ok) {
    console.warn(`[relay] rejected invalid/missing token ip=${ip}`);
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const origin = req.headers.origin;
  if (!isOriginAllowed(origin)) {
    console.warn(`[relay] rejected origin=${origin || '(none)'} ip=${ip}`);
    socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  req._auth = auth;
  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req);
  });
});

wss.on('connection', (ws, req) => {
  const ip = getClientIp(req);
  connectionsByIp.set(ip, (connectionsByIp.get(ip) || 0) + 1);

  const auth = req._auth || {};
  ws._isAlive = true;
  ws._cleanedUp = false;
  ws._topics = new Set();
  ws._startTime = new Date();
  ws._clientIp = ip;
  ws._tokenName = auth.name || 'unknown';
  ws._allowedTopic = auth.allowedTopic || null;
  ws._ticket = auth.ticket || null;
  ws._origin = req.headers.origin || '';
  ws._userAgent = (req.headers['user-agent'] || '').slice(0, 120);
  ws._msgsIn = 0;
  ws._msgsOut = 0;
  ws._bytesIn = 0;
  ws._bytesOut = 0;

  ws._subTimer = setTimeout(() => {
    if (ws._topics.size === 0) {
      cleanupClient(ws);
      try { ws.close(1008, 'subscribe timeout'); } catch (_) {}
    }
  }, SUBSCRIBE_TIMEOUT_MS);

  ws.on('pong', () => {
    ws._isAlive = true;
  });

  ws.on('message', (raw) => {
    const rawBytes = Buffer.isBuffer(raw) ? raw.length : Buffer.byteLength(String(raw));
    ws._msgsIn++;
    ws._bytesIn += rawBytes;

    let msg;
    try {
      msg = JSON.parse(raw.toString('utf8'));
    } catch (_) {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    const { type, topic, payload } = msg;
    if (!isValidTopic(topic)) return;
    // Viewer tickets are strictly locked to their single assigned room topic
    if (ws._allowedTopic && topic !== ws._allowedTopic) return;

    if (type === 'subscribe') {
      if (ws._topics.has(topic)) return;
      if (ws._topics.size >= MAX_TOPICS_PER_CLIENT) return;
      ws._topics.add(topic);
      if (ws._subTimer) {
        clearTimeout(ws._subTimer);
        ws._subTimer = null;
      }
      let subs = topics.get(topic);
      if (!subs) {
        subs = new Set();
        topics.set(topic, subs);
      }
      subs.add(ws);
      let rs = roomStats.get(topic);
      if (!rs) {
        rs = { startTime: new Date(), ips: new Set(), tokenNames: new Set(), msgs: 0, bytes: 0 };
        roomStats.set(topic, rs);
      }
      rs.ips.add(ws._clientIp);
      rs.tokenNames.add(ws._tokenName);
      return;
    }

    if (type === 'unsubscribe') {
      ws._topics.delete(topic);
      const subs = topics.get(topic);
      if (subs) {
        subs.delete(ws);
        flushRoomIfEmpty(topic);
      }
      return;
    }

    if (type === 'publish' && payload !== undefined) {
      const subs = topics.get(topic);
      if (!subs || subs.size === 0) return;
      const out = JSON.stringify({ topic, payload });
      const outBytes = Buffer.byteLength(out);
      const rs = roomStats.get(topic);
      if (rs) {
        rs.msgs++;
        rs.bytes += outBytes;
      }
      for (const client of subs) {
        if (client !== ws && client.readyState === WebSocket.OPEN) {
          client.send(out);
          client._msgsOut++;
          client._bytesOut += outBytes;
        }
      }
    }
  });

  ws.on('close', () => cleanupClient(ws));
  ws.on('error', () => cleanupClient(ws));
});

const pingTimer = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws._isAlive) {
      cleanupClient(ws);
      ws.terminate();
      continue;
    }
    ws._isAlive = false;
    try { ws.ping(); } catch (_) {}
  }
}, PING_INTERVAL_MS);

const statsTimer = setInterval(() => {
  pruneExpiredTickets();
  console.log(`[relay] clients=${wss.clients.size} topics=${topics.size} viewerTickets=${viewerTickets.size}`);
}, 60000);

const initialAuth = loadTokens();
httpServer.listen(PORT, HOST, () => {
  console.log(
    `[relay] listening on ${HOST}:${PORT} (auth=${initialAuth.authEnabled ? `tokens:${initialAuth.entries.length}` : 'open'}, maxConn=${MAX_CONNECTIONS}, maxPerIp=${MAX_CONNECTIONS_PER_IP}, trafficLog=${TRAFFIC_LOG_PATH || 'disabled'})`
  );
});

function shutdown() {
  clearInterval(pingTimer);
  clearInterval(statsTimer);
  for (const ws of wss.clients) {
    cleanupClient(ws);
    try { ws.close(1001, 'server shutting down'); } catch (_) {}
  }
  httpServer.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
