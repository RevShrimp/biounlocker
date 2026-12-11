'use strict';

const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = parseInt(process.env.PORT || '8080', 10);
const RELAY_TOKEN = process.env.RELAY_TOKEN || '';
const MAX_PAYLOAD_BYTES = 16 * 1024; // 16 KB max per message
const HEARTBEAT_INTERVAL_MS = 25_000;

/**
 * Active rooms keyed by deviceId:
 *   deviceId -> { laptop: WebSocket | null, phones: Set<WebSocket> }
 */
const rooms = new Map();

function getRoom(deviceId) {
  let room = rooms.get(deviceId);
  if (!room) {
    room = { laptop: null, phones: new Set() };
    rooms.set(deviceId, room);
  }
  return room;
}

function cleanupRoom(deviceId) {
  const room = rooms.get(deviceId);
  if (!room) return;
  if (!room.laptop && room.phones.size === 0) {
    rooms.delete(deviceId);
  }
}

function sendJson(ws, obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

function broadcastStatusToPhones(deviceId) {
  const room = rooms.get(deviceId);
  if (!room) return;
  const online = Boolean(room.laptop && room.laptop.readyState === WebSocket.OPEN);
  for (const phone of room.phones) {
    sendJson(phone, { type: 'laptop_status', deviceId, online });
  }
}

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        status: 'ok',
        rooms: rooms.size,
        uptimeSeconds: Math.floor(process.uptime()),
      })
    );
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('BioUnlock Zero-Trust WebSocket Relay Server is running.\n');
});

const wss = new WebSocketServer({
  server,
  maxPayload: MAX_PAYLOAD_BYTES,
});

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.meta = { registered: false, role: null, deviceId: null };

  // Optional shared relay token via query (?token=...) or header (x-relay-token)
  if (RELAY_TOKEN) {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const token = url.searchParams.get('token') || req.headers['x-relay-token'] || '';
    if (token !== RELAY_TOKEN) {
      sendJson(ws, { type: 'error', code: 'UNAUTHORIZED', message: 'Invalid relay token' });
      ws.close(4001, 'Unauthorized');
      return;
    }
  }

  ws.on('pong', () => {
    ws.isAlive = true;
  });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString('utf8'));
    } catch {
      sendJson(ws, { type: 'error', code: 'BAD_JSON', message: 'Invalid JSON payload' });
      return;
    }

    if (!msg || typeof msg.type !== 'string') {
      sendJson(ws, { type: 'error', code: 'INVALID_MSG', message: 'Missing message type' });
      return;
    }

    if (msg.type === 'ping') {
      sendJson(ws, { type: 'pong', ts: Date.now() });
      return;
    }

    // 1. Client registration: { type: 'register', role: 'laptop'|'phone', deviceId: '...' }
    if (msg.type === 'register') {
      const { role, deviceId } = msg;
      if ((role !== 'laptop' && role !== 'phone') || typeof deviceId !== 'string' || deviceId.length < 8 || deviceId.length > 128) {
        sendJson(ws, { type: 'error', code: 'BAD_REGISTER', message: 'Invalid role or deviceId' });
        return;
      }

      // Detach from any previous registration
      detachClient(ws);

      const room = getRoom(deviceId);
      ws.meta = { registered: true, role, deviceId };

      if (role === 'laptop') {
        if (room.laptop && room.laptop !== ws && room.laptop.readyState === WebSocket.OPEN) {
          room.laptop.close(4002, 'Replaced by newer laptop session');
        }
        room.laptop = ws;
        sendJson(ws, { type: 'registered', role, deviceId });
        broadcastStatusToPhones(deviceId);
      } else {
        room.phones.add(ws);
        const laptopOnline = Boolean(room.laptop && room.laptop.readyState === WebSocket.OPEN);
        sendJson(ws, { type: 'registered', role, deviceId, laptopOnline });
      }
      return;
    }

    if (!ws.meta.registered) {
      sendJson(ws, { type: 'error', code: 'NOT_REGISTERED', message: 'Register first' });
      return;
    }

    const { role, deviceId } = ws.meta;
    const room = rooms.get(deviceId);
    if (!room) return;

    // 2. Relay messages between phone and laptop (server does not inspect crypto payload)
    const PHONE_TO_LAPTOP = new Set(['pair_request', 'unlock_init', 'unlock_response']);
    const LAPTOP_TO_PHONE = new Set(['pair_ok', 'pair_error', 'unlock_challenge', 'unlock_result', 'unlock_prompt']);

    if (role === 'phone' && PHONE_TO_LAPTOP.has(msg.type)) {
      if (!room.laptop || room.laptop.readyState !== WebSocket.OPEN) {
        sendJson(ws, { type: 'error', code: 'LAPTOP_OFFLINE', message: 'Laptop is currently offline' });
        return;
      }
      // Attach an ephemeral phone session tag so laptop responses route back accurately
      msg._phoneId = ws.phoneId || (ws.phoneId = Math.random().toString(36).slice(2, 10));
      msg.deviceId = deviceId;
      sendJson(room.laptop, msg);
      return;
    }

    if (role === 'laptop' && LAPTOP_TO_PHONE.has(msg.type)) {
      const targetPhoneId = msg._phoneId;
      for (const phone of room.phones) {
        if (!targetPhoneId || phone.phoneId === targetPhoneId) {
          sendJson(phone, msg);
        }
      }
      return;
    }

    sendJson(ws, { type: 'error', code: 'UNSUPPORTED_TYPE', message: `Unsupported message type: ${msg.type}` });
  });

  ws.on('close', () => {
    detachClient(ws);
  });

  ws.on('error', () => {
    detachClient(ws);
  });
});

function detachClient(ws) {
  if (!ws.meta || !ws.meta.registered) return;
  const { role, deviceId } = ws.meta;
  const room = rooms.get(deviceId);
  if (room) {
    if (role === 'laptop' && room.laptop === ws) {
      room.laptop = null;
      broadcastStatusToPhones(deviceId);
    } else if (role === 'phone') {
      room.phones.delete(ws);
    }
    cleanupRoom(deviceId);
  }
  ws.meta = { registered: false, role: null, deviceId: null };
}

// Heartbeat to drop dead mobile / Wi-Fi NAT connections promptly
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, HEARTBEAT_INTERVAL_MS);

wss.on('close', () => {
  clearInterval(heartbeat);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[BioUnlock Relay] Listening on port ${PORT} (auth=${RELAY_TOKEN ? 'enabled' : 'disabled'})`);
});
