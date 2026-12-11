/**
 * Sony SNC-RZ25P — Multi-Camera Management Server
 * AES-256 encrypted camera store, watchdog, event log
 */

'use strict';

const express    = require('express');
const axios      = require('axios');
const crypto     = require('crypto');
const fs         = require('fs');
const path       = require('path');
const readline   = require('readline');

// ── Constants ─────────────────────────────────────────────────────────────────
const PORT         = 3000;
const DATA_FILE    = path.join(__dirname, 'cameras.enc');
const LOG_FILE     = path.join(__dirname, 'events.log');
const ALGORITHM    = 'aes-256-gcm';
const PING_INTERVAL= 15000;   // ms between watchdog pings
const MAX_LOG_LINES= 500;

// ── Runtime state ─────────────────────────────────────────────────────────────
let MASTER_KEY  = null;   // 32-byte Buffer, set at startup
let SESSION_TOKEN = crypto.randomBytes(32).toString('hex');
let cameras     = {};     // { id: { id, name, ip, user, pass } }
let camStatus   = {};     // { id: { online, lastSeen, latency } }
let eventLog    = [];     // [ { ts, level, msg } ]

// ── Logging ───────────────────────────────────────────────────────────────────
function log(level, msg, camId = null) {
  const entry = { ts: new Date().toISOString(), level, msg, camId };
  eventLog.unshift(entry);
  if (eventLog.length > MAX_LOG_LINES) eventLog.pop();
  const line = `[${entry.ts}] [${level}]${camId ? ' ['+camId+']' : ''} ${msg}\n`;
  fs.appendFileSync(LOG_FILE, line);
  if (level !== 'DEBUG') console.log(line.trim());
}

// ── Crypto ────────────────────────────────────────────────────────────────────
function deriveKey(password) {
  return crypto.scryptSync(password, 'sony-cam-salt-v1', 32);
}

function encrypt(plaintext, key) {
  const iv  = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString('base64');
}

function decrypt(b64, key) {
  const buf = Buffer.from(b64, 'base64');
  const iv  = buf.slice(0, 12);
  const tag = buf.slice(12, 28);
  const enc = buf.slice(28);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
}

// Encrypt only sensitive fields for storage
function encryptCamera(cam, key) {
  return {
    id:   cam.id,
    name: cam.name,
    enc:  encrypt(JSON.stringify({ ip: cam.ip, user: cam.user, pass: cam.pass }), key)
  };
}

function decryptCamera(stored, key) {
  const sensitive = JSON.parse(decrypt(stored.enc, key));
  return { id: stored.id, name: stored.name, ...sensitive };
}

// ── Persistence ───────────────────────────────────────────────────────────────
function saveCameras() {
  const payload = Object.values(cameras).map(c => encryptCamera(c, MASTER_KEY));
  fs.writeFileSync(DATA_FILE, JSON.stringify(payload, null, 2), 'utf8');
}

function loadCameras(key) {
  if (!fs.existsSync(DATA_FILE)) return {};
  try {
    const stored = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    const result = {};
    for (const s of stored) {
      const cam = decryptCamera(s, key);
      result[cam.id] = cam;
    }
    return result;
  } catch (e) {
    throw new Error('No se pudo descifrar — clave incorrecta o archivo corrupto');
  }
}

// ── Camera CGI proxy ──────────────────────────────────────────────────────────
async function cgiGet(cam, cgPath, params = {}) {
  const qs  = Object.entries(params).map(([k,v]) => `${k}=${encodeURIComponent(v)}`).join('&');
  const url = `http://${cam.ip}${cgPath}${qs ? '?' + qs : ''}`;
  const res = await axios.get(url, {
    auth:         { username: cam.user, password: cam.pass },
    timeout:      5000,
    responseType: 'text',
  });
  return res.data;
}

function parseInquiry(raw) {
  const result = {};
  if (!raw) return result;
  for (const line of raw.split('\n')) {
    const t = line.trim().replace(/^var\s+/, '').replace(/;$/, '').replace(/"/g, '');
    const i = t.indexOf('=');
    if (i > 0) result[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return result;
}

function getCam(id) {
  const cam = cameras[id];
  if (!cam) throw new Error('Camara no encontrada: ' + id);
  return cam;
}

// ── Watchdog ──────────────────────────────────────────────────────────────────
async function pingCamera(cam) {
  const start = Date.now();
  try {
    await cgiGet(cam, '/inquiry.cgi', { inqjs: 'system' });
    const latency = Date.now() - start;
    const wasOffline = camStatus[cam.id] && !camStatus[cam.id].online;
    camStatus[cam.id] = { online: true, lastSeen: new Date().toISOString(), latency };
    if (wasOffline) {
      log('INFO', `Camara reconectada (${latency}ms)`, cam.id);
    }
  } catch (e) {
    const wasOnline = !camStatus[cam.id] || camStatus[cam.id].online;
    camStatus[cam.id] = {
      online:   false,
      lastSeen: camStatus[cam.id]?.lastSeen || null,
      latency:  null,
      error:    e.message
    };
    if (wasOnline) {
      log('WARN', `Camara DESCONECTADA: ${e.message}`, cam.id);
    }
  }
}

function startWatchdog() {
  const tick = () => {
    for (const cam of Object.values(cameras)) pingCamera(cam);
  };
  tick();
  setInterval(tick, PING_INTERVAL);
  log('INFO', `Watchdog iniciado (intervalo ${PING_INTERVAL/1000}s)`);
}

// ── Session token middleware ───────────────────────────────────────────────────
function requireToken(req, res, next) {
  const tok = req.headers['x-session-token'];
  if (tok !== SESSION_TOKEN) {
    return res.status(401).json({ ok: false, error: 'Token invalido' });
  }
  next();
}

// ── Express app ───────────────────────────────────────────────────────────────
const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Public: get session token (only from localhost)
app.get('/api/session', (req, res) => {
  const ip = req.ip || req.connection.remoteAddress;
  if (!ip.includes('127.0.0.1') && !ip.includes('::1') && !ip.includes('localhost')) {
    return res.status(403).json({ ok: false, error: 'Solo acceso local' });
  }
  res.json({ ok: true, token: SESSION_TOKEN });
});

// All other /api routes require token
app.use('/api', requireToken);

// ── Camera CRUD ───────────────────────────────────────────────────────────────
app.get('/api/cameras', (req, res) => {
  const list = Object.values(cameras).map(c => ({
    id:     c.id,
    name:   c.name,
    ip:     c.ip,           // IP shown in UI (trusted local network)
    status: camStatus[c.id] || { online: false, lastSeen: null, latency: null }
  }));
  res.json({ ok: true, cameras: list });
});

app.post('/api/cameras', (req, res) => {
  const { name, ip, user, pass } = req.body;
  if (!name || !ip || !user || !pass)
    return res.status(400).json({ ok: false, error: 'Faltan campos' });
  const id = 'cam_' + crypto.randomBytes(4).toString('hex');
  cameras[id] = { id, name, ip, user, pass };
  camStatus[id] = { online: false, lastSeen: null, latency: null };
  saveCameras();
  pingCamera(cameras[id]);
  log('INFO', `Camara añadida: ${name} (${ip})`);
  res.json({ ok: true, id });
});

app.put('/api/cameras/:id', (req, res) => {
  const cam = cameras[req.params.id];
  if (!cam) return res.status(404).json({ ok: false, error: 'No encontrada' });
  const { name, ip, user, pass } = req.body;
  if (name) cam.name = name;
  if (ip)   cam.ip   = ip;
  if (user) cam.user = user;
  if (pass) cam.pass = pass;
  saveCameras();
  log('INFO', `Camara editada: ${cam.name}`);
  res.json({ ok: true });
});

app.delete('/api/cameras/:id', (req, res) => {
  const cam = cameras[req.params.id];
  if (!cam) return res.status(404).json({ ok: false, error: 'No encontrada' });
  const name = cam.name;
  delete cameras[req.params.id];
  delete camStatus[req.params.id];
  saveCameras();
  log('INFO', `Camara eliminada: ${name}`);
  res.json({ ok: true });
});

// ── Status & log ──────────────────────────────────────────────────────────────
app.get('/api/status', (req, res) => {
  res.json({ ok: true, status: camStatus });
});

app.get('/api/log', (req, res) => {
  const limit = parseInt(req.query.limit) || 100;
  res.json({ ok: true, log: eventLog.slice(0, limit) });
});

// ── Inquiry ───────────────────────────────────────────────────────────────────
app.post('/api/:camId/inquiry/:type', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    const raw = await cgiGet(cam, '/inquiry.cgi', { inqjs: req.params.type });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── PTZ ───────────────────────────────────────────────────────────────────────
app.post('/api/:camId/ptz/move', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    const { pan, tilt, zoom } = req.body;
    await cgiGet(cam, '/command/ptzf.cgi', {
      ContinuousPanTiltZoom: `${pan||0},${tilt||0},${zoom||0}`
    });
    log('DEBUG', `PTZ move ${pan},${tilt},${zoom}`, req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/stop', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    await cgiGet(cam, '/command/ptzf.cgi', { ContinuousPanTiltZoom: '0,0,0' });
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/home', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    await cgiGet(cam, '/command/ptzf.cgi', { Move: 'home' });
    log('INFO', 'PTZ home', req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/preset/:action', async (req, res) => {
  try {
    const cam    = getCam(req.params.camId);
    const action = req.params.action; // save | recall
    const { slot, name } = req.body;
    const params = action === 'save'
      ? { PresetSet: slot, ...(name ? { PresetName: name } : {}) }
      : { PresetCall: slot };
    await cgiGet(cam, '/command/presetposition.cgi', params);
    log('INFO', `Preset ${action} slot ${slot}`, req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Image & Network ───────────────────────────────────────────────────────────
app.post('/api/:camId/image/set', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    await cgiGet(cam, '/command/camera.cgi', req.body.params);
    log('INFO', `Imagen: ${JSON.stringify(req.body.params)}`, req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/network/set', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    await cgiGet(cam, '/command/network.cgi', req.body.params);
    log('INFO', `Red: ${JSON.stringify(req.body.params)}`, req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Snapshot proxy ────────────────────────────────────────────────────────────
app.get('/api/:camId/snapshot', async (req, res) => {
  try {
    const cam = getCam(req.params.camId);
    const response = await axios.get(`http://${cam.ip}/image`, {
      auth:         { username: cam.user, password: cam.pass },
      responseType: 'arraybuffer',
      timeout:      5000,
    });
    res.set('Content-Type', response.headers['content-type'] || 'image/jpeg');
    res.set('Cache-Control', 'no-store');
    res.send(response.data);
  } catch(e) {
    res.status(502).json({ error: e.message });
  }
});

// ── Startup: ask master key ───────────────────────────────────────────────────
async function askMasterKey() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const question = (q) => new Promise(resolve => rl.question(q, resolve));

  console.log('\n============================================');
  console.log(' Sony SNC-RZ25P — Multi-Camera Server');
  console.log('============================================\n');

  if (!fs.existsSync(DATA_FILE)) {
    console.log(' Primera ejecucion: define tu clave maestra.');
    console.log(' Esta clave protege IPs y credenciales en disco.');
    console.log(' GUARDALA en un lugar seguro — sin ella no hay acceso.\n');
    const k1 = await question(' Nueva clave maestra: ');
    const k2 = await question(' Confirmar clave: ');
    if (k1 !== k2 || k1.length < 8) {
      console.log('\n [ERROR] Las claves no coinciden o son muy cortas (min 8 chars).');
      rl.close(); process.exit(1);
    }
    MASTER_KEY = deriveKey(k1);
    cameras    = {};
    saveCameras();
    log('INFO', 'Archivo de camaras creado (nuevo)');
  } else {
    const k = await question(' Clave maestra: ');
    MASTER_KEY = deriveKey(k);
    try {
      cameras = loadCameras(MASTER_KEY);
      log('INFO', `${Object.keys(cameras).length} camara(s) cargadas`);
    } catch(e) {
      console.log('\n [ERROR] ' + e.message);
      rl.close(); process.exit(1);
    }
  }

  rl.close();

  // Init status map
  for (const id of Object.keys(cameras)) {
    camStatus[id] = { online: false, lastSeen: null, latency: null };
  }
}

// ── Main ──────────────────────────────────────────────────────────────────────
(async () => {
  await askMasterKey();
  startWatchdog();
  app.listen(PORT, '127.0.0.1', () => {
    log('INFO', `Servidor iniciado en http://localhost:${PORT}`);
    console.log(`\n Abre tu navegador en: http://localhost:${PORT}\n`);
  });
})();
