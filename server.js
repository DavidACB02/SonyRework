/**
 * Sony SNC-RZ25P — Multi-Camera Management Server v3
 * AES-256 encrypted camera store, watchdog, event log,
 * web login with session timeout + brute-force lockout
 */

'use strict';

const express  = require('express');
const axios    = require('axios');
const crypto   = require('crypto');
const fs       = require('fs');
const path     = require('path');
const readline = require('readline');

const PORT              = 3000;
const DATA_FILE         = path.join(__dirname, 'cameras.enc');
const AUTH_FILE         = path.join(__dirname, 'auth.enc');
const LOG_FILE          = path.join(__dirname, 'events.log');
const ALGORITHM         = 'aes-256-gcm';
const PING_INTERVAL     = 15000;
const MAX_LOG_LINES     = 500;
const LOG_FILE_MAX_BYTES= 2 * 1024 * 1024;  // 2 MB — rota el archivo de log
const SESSION_TIMEOUT   = 30 * 60 * 1000;
const MAX_FAIL_ATTEMPTS = 5;
const LOCKOUT_DURATION  = 5 * 60 * 1000;
const CGI_TIMEOUT       = 7000;   // ms — timeout CGI hacia la cámara (configurable)
const MAX_BACKUPS_PER_CAM = 20;   // máximo backups guardados por cámara

let MASTER_KEY    = null;
let WEB_PASS_HASH = null;
let cameras       = {};
let camStatus     = {};
let eventLog      = [];

const sessions      = new Map();
const loginAttempts = new Map();

// ── Logging ───────────────────────────────────────────────────────────────────
function log(level, msg, camId) {
  const entry = { ts: new Date().toISOString(), level, msg, camId: camId || null };
  eventLog.unshift(entry);
  if (eventLog.length > MAX_LOG_LINES) eventLog.pop();
  const line = '[' + entry.ts + '] [' + level + ']' + (camId ? ' [' + camId + ']' : '') + ' ' + msg + '\n';
  // Rotate log file if it exceeds LOG_FILE_MAX_BYTES
  try {
    if (fs.existsSync(LOG_FILE) && fs.statSync(LOG_FILE).size > LOG_FILE_MAX_BYTES) {
      const old = fs.readFileSync(LOG_FILE, 'utf8').split('\n');
      // Keep last 500 lines
      fs.writeFileSync(LOG_FILE, old.slice(-500).join('\n') + '\n');
    }
    fs.appendFileSync(LOG_FILE, line);
  } catch (e) { /* log write failure is non-fatal */ }
  if (level !== 'DEBUG') console.log(line.trim());
}

// ── Crypto ────────────────────────────────────────────────────────────────────
function deriveKey(pw)     { return crypto.scryptSync(pw, 'sony-cam-salt-v1', 32); }
function hashPassword(pw)  { return crypto.createHash('sha256').update(pw + 'sony-web-salt-v1').digest('hex'); }

function encrypt(pt, key) {
  const iv = crypto.randomBytes(12);
  const c  = crypto.createCipheriv(ALGORITHM, key, iv);
  const e  = Buffer.concat([c.update(pt, 'utf8'), c.final()]);
  const t  = c.getAuthTag();
  return Buffer.concat([iv, t, e]).toString('base64');
}

function decrypt(b64, key) {
  const buf = Buffer.from(b64, 'base64');
  const iv  = buf.slice(0, 12);
  const tag = buf.slice(12, 28);
  const enc = buf.slice(28);
  const d   = crypto.createDecipheriv(ALGORITHM, key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
}

// ── Auth file ─────────────────────────────────────────────────────────────────
function saveAuth()  { fs.writeFileSync(AUTH_FILE, encrypt(JSON.stringify({ webPassHash: WEB_PASS_HASH }), MASTER_KEY)); }
function loadAuth()  {
  if (!fs.existsSync(AUTH_FILE)) return null;
  try { return JSON.parse(decrypt(fs.readFileSync(AUTH_FILE, 'utf8'), MASTER_KEY)); }
  catch (e) { return null; }
}

// ── Camera persistence ────────────────────────────────────────────────────────
function saveCameras() {
  const payload = Object.values(cameras).map(c => ({
    id: c.id, name: c.name,
    enc: encrypt(JSON.stringify({ ip: c.ip, user: c.user, pass: c.pass }), MASTER_KEY)
  }));
  fs.writeFileSync(DATA_FILE, JSON.stringify(payload, null, 2));
}

function loadCameras() {
  if (!fs.existsSync(DATA_FILE)) return {};
  try {
    const stored = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    const result = {};
    for (const s of stored) {
      const sens = JSON.parse(decrypt(s.enc, MASTER_KEY));
      result[s.id] = { id: s.id, name: s.name, ...sens };
    }
    return result;
  } catch (e) { throw new Error('No se pudo descifrar — clave incorrecta o archivo corrupto'); }
}

// ── Session management ────────────────────────────────────────────────────────
function createSession(ip) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { createdAt: Date.now(), lastActivity: Date.now(), ip });
  return token;
}

function validateSession(token) {
  const s = sessions.get(token);
  if (!s) return false;
  if (Date.now() - s.lastActivity > SESSION_TIMEOUT) {
    sessions.delete(token);
    log('INFO', 'Sesion expirada por inactividad (IP: ' + s.ip + ')');
    return false;
  }
  s.lastActivity = Date.now();
  return true;
}

setInterval(() => {
  const now = Date.now();
  for (const [token, s] of sessions) {
    if (now - s.lastActivity > SESSION_TIMEOUT) {
      sessions.delete(token);
      log('INFO', 'Sesion expirada (IP: ' + s.ip + ')');
    }
  }
}, 60000);

// ── Brute-force protection ────────────────────────────────────────────────────
function getIp(req) { return req.ip || (req.connection && req.connection.remoteAddress) || 'unknown'; }

function isLocked(ip) {
  const a = loginAttempts.get(ip);
  if (!a || !a.lockedUntil) return false;
  if (Date.now() < a.lockedUntil) return true;
  loginAttempts.delete(ip);
  return false;
}

function recordFail(ip) {
  const a = loginAttempts.get(ip) || { fails: 0, lockedUntil: null };
  a.fails++;
  if (a.fails >= MAX_FAIL_ATTEMPTS) {
    a.lockedUntil = Date.now() + LOCKOUT_DURATION;
    log('WARN', 'IP bloqueada: ' + ip + ' (' + a.fails + ' intentos)');
  }
  loginAttempts.set(ip, a);
  return a.fails;
}

function recordSuccess(ip) { loginAttempts.delete(ip); }

// ── Camera CGI ────────────────────────────────────────────────────────────────
async function cgiGet(cam, cgPath, params) {
  params = params || {};
  const qs  = Object.entries(params).map(function(e) { return e[0] + '=' + encodeURIComponent(e[1]); }).join('&');
  const url = 'http://' + cam.ip + cgPath + (qs ? '?' + qs : '');
  const res = await axios.get(url, { auth: { username: cam.user, password: cam.pass }, timeout: CGI_TIMEOUT, responseType: 'text' });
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
    const latency    = Date.now() - start;
    const wasOffline = camStatus[cam.id] && !camStatus[cam.id].online;
    camStatus[cam.id] = { online: true, lastSeen: new Date().toISOString(), latency: latency };
    if (wasOffline) log('INFO', 'Camara reconectada (' + latency + 'ms)', cam.id);
  } catch (e) {
    const wasOnline = !camStatus[cam.id] || camStatus[cam.id].online;
    camStatus[cam.id] = { online: false, lastSeen: (camStatus[cam.id] && camStatus[cam.id].lastSeen) || null, latency: null, error: e.message };
    if (wasOnline) log('WARN', 'Camara DESCONECTADA: ' + e.message, cam.id);
  }
}

function startWatchdog() {
  var tick = function() { Object.values(cameras).forEach(pingCamera); };
  tick();
  setInterval(tick, PING_INTERVAL);
  log('INFO', 'Watchdog iniciado (' + (PING_INTERVAL / 1000) + 's)');
}

// ── Middleware ────────────────────────────────────────────────────────────────
function requireSession(req, res, next) {
  const token = req.headers['x-session-token'];
  if (!token || !validateSession(token)) {
    return res.status(401).json({ ok: false, error: 'Sesion invalida o expirada', code: 'SESSION_EXPIRED' });
  }
  next();
}

// ── App ───────────────────────────────────────────────────────────────────────
const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── Auth routes ───────────────────────────────────────────────────────────────
app.post('/auth/login', function(req, res) {
  const ip       = getIp(req);
  const password = (req.body || {}).password;

  if (isLocked(ip)) {
    const remaining = Math.ceil((loginAttempts.get(ip).lockedUntil - Date.now()) / 1000);
    return res.status(429).json({ ok: false, error: 'Demasiados intentos. Espera ' + remaining + ' segundos.', code: 'LOCKED' });
  }

  if (!password || hashPassword(password) !== WEB_PASS_HASH) {
    const fails     = recordFail(ip);
    const remaining = MAX_FAIL_ATTEMPTS - fails;
    return res.status(401).json({
      ok: false,
      error: remaining > 0
        ? 'Contrasena incorrecta. ' + remaining + ' intento(s) restante(s).'
        : 'Acceso bloqueado por ' + (LOCKOUT_DURATION / 60000) + ' minutos.',
      code: 'WRONG_PASSWORD'
    });
  }

  recordSuccess(ip);
  const token = createSession(ip);
  log('INFO', 'Login exitoso desde ' + ip);
  res.json({ ok: true, token: token, expiresAt: Date.now() + SESSION_TIMEOUT, sessionTimeout: SESSION_TIMEOUT });
});

app.post('/auth/logout', function(req, res) {
  const token = req.headers['x-session-token'];
  if (token) { sessions.delete(token); log('INFO', 'Logout desde ' + getIp(req)); }
  res.json({ ok: true });
});

app.get('/auth/status', function(req, res) {
  const token = req.headers['x-session-token'];
  if (!token || !validateSession(token)) return res.status(401).json({ ok: false, code: 'SESSION_EXPIRED' });
  const s = sessions.get(token);
  res.json({ ok: true, expiresAt: s.lastActivity + SESSION_TIMEOUT, sessionTimeout: SESSION_TIMEOUT });
});

// ── Protected API ─────────────────────────────────────────────────────────────
app.use('/api', requireSession);

app.get('/api/cameras', function(req, res) {
  const list = Object.values(cameras).map(function(c) {
    return { id: c.id, name: c.name, ip: c.ip, status: camStatus[c.id] || { online: false, lastSeen: null, latency: null } };
  });
  res.json({ ok: true, cameras: list });
});

// Validate IP address or hostname format
function isValidHost(host) {
  if (!host || host.length > 253) return false;
  // IPv4
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
    return host.split('.').every(function(n) { return parseInt(n) >= 0 && parseInt(n) <= 255; });
  }
  // Hostname (letters, digits, hyphens, dots)
  return /^[a-zA-Z0-9][a-zA-Z0-9\.\-]{0,252}$/.test(host);
}

app.post('/api/cameras', function(req, res) {
  const b = req.body;
  if (!b.name || !b.ip || !b.user || !b.pass) return res.status(400).json({ ok: false, error: 'Faltan campos' });
  if (!isValidHost(b.ip)) return res.status(400).json({ ok: false, error: 'IP o hostname invalido: ' + b.ip });
  const id = 'cam_' + crypto.randomBytes(4).toString('hex');
  cameras[id] = { id: id, name: b.name, ip: b.ip, user: b.user, pass: b.pass };
  camStatus[id] = { online: false, lastSeen: null, latency: null };
  saveCameras();
  pingCamera(cameras[id]);
  log('INFO', 'Camara añadida: ' + b.name + ' (' + b.ip + ')');
  res.json({ ok: true, id: id });
});

app.put('/api/cameras/:id', function(req, res) {
  const cam = cameras[req.params.id];
  if (!cam) return res.status(404).json({ ok: false, error: 'No encontrada' });
  const b = req.body;
  if (b.ip && !isValidHost(b.ip)) return res.status(400).json({ ok: false, error: 'IP o hostname invalido: ' + b.ip });
  if (b.name) cam.name = b.name;
  if (b.ip)   cam.ip   = b.ip;
  if (b.user) cam.user = b.user;
  if (b.pass) cam.pass = b.pass;
  saveCameras();
  log('INFO', 'Camara editada: ' + cam.name);
  res.json({ ok: true });
});

app.delete('/api/cameras/:id', function(req, res) {
  const cam = cameras[req.params.id];
  if (!cam) return res.status(404).json({ ok: false, error: 'No encontrada' });
  const name = cam.name;
  delete cameras[req.params.id];
  delete camStatus[req.params.id];
  saveCameras();
  log('INFO', 'Camara eliminada: ' + name);
  res.json({ ok: true });
});

app.get('/api/status',  function(req, res) { res.json({ ok: true, status: camStatus }); });
app.get('/api/log',     function(req, res) { res.json({ ok: true, log: eventLog.slice(0, parseInt(req.query.limit) || 100) }); });

app.post('/api/:camId/inquiry/:type', async function(req, res) {
  try { const cam = getCam(req.params.camId); res.json({ ok: true, data: parseInquiry(await cgiGet(cam, '/inquiry.cgi', { inqjs: req.params.type })) }); }
  catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/move', async function(req, res) {
  try {
    const cam = getCam(req.params.camId);
    const b   = req.body;
    await cgiGet(cam, '/command/ptzf.cgi', { ContinuousPanTiltZoom: (b.pan || 0) + ',' + (b.tilt || 0) + ',' + (b.zoom || 0) });
    res.json({ ok: true });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/stop', async function(req, res) {
  try { await cgiGet(getCam(req.params.camId), '/command/ptzf.cgi', { ContinuousPanTiltZoom: '0,0,0' }); res.json({ ok: true }); }
  catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/home', async function(req, res) {
  try { await cgiGet(getCam(req.params.camId), '/command/ptzf.cgi', { Move: 'home' }); log('INFO', 'PTZ home', req.params.camId); res.json({ ok: true }); }
  catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/ptz/preset/:action', async function(req, res) {
  try {
    const cam    = getCam(req.params.camId);
    const b      = req.body;
    const params = req.params.action === 'save'
      ? Object.assign({ PresetSet: b.slot }, b.name ? { PresetName: b.name } : {})
      : { PresetCall: b.slot };
    await cgiGet(cam, '/command/presetposition.cgi', params);
    log('INFO', 'Preset ' + req.params.action + ' slot ' + b.slot, req.params.camId);
    res.json({ ok: true });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/image/set', async function(req, res) {
  try { await cgiGet(getCam(req.params.camId), '/command/camera.cgi', req.body.params); log('INFO', 'Imagen: ' + JSON.stringify(req.body.params), req.params.camId); res.json({ ok: true }); }
  catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.post('/api/:camId/network/set', async function(req, res) {
  try { await cgiGet(getCam(req.params.camId), '/command/network.cgi', req.body.params); log('INFO', 'Red: ' + JSON.stringify(req.body.params), req.params.camId); res.json({ ok: true }); }
  catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.get('/api/:camId/snapshot', async function(req, res) {
  try {
    const cam  = getCam(req.params.camId);
    const resp = await axios.get('http://' + cam.ip + '/image', { auth: { username: cam.user, password: cam.pass }, responseType: 'arraybuffer', timeout: CGI_TIMEOUT });
    res.set('Content-Type', resp.headers['content-type'] || 'image/jpeg');
    res.set('Cache-Control', 'no-store');
    res.send(resp.data);
  } catch (e) { res.status(502).json({ error: e.message }); }
});

// ── FTP client config ─────────────────────────────────────────────────────────
// GET current FTP config from camera
app.post('/api/:camId/ftp/get', async function(req, res) {
  try {
    const cam = getCam(req.params.camId);
    const raw = await cgiGet(cam, '/inquiry.cgi', { inqjs: 'ftpclient' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// SET FTP server config on camera
app.post('/api/:camId/ftp/set', async function(req, res) {
  try {
    const cam    = getCam(req.params.camId);
    const params = req.body.params;
    await cgiGet(cam, '/command/ftpclient.cgi', params);
    log('INFO', 'FTP config: ' + JSON.stringify(params), req.params.camId);
    res.json({ ok: true });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// Test FTP connection (trigger a manual upload)
app.post('/api/:camId/ftp/test', async function(req, res) {
  try {
    const cam = getCam(req.params.camId);
    await cgiGet(cam, '/command/ftpclient.cgi', { FtpSendTrigger: '1' });
    log('INFO', 'FTP test upload disparado', req.params.camId);
    res.json({ ok: true });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// Preset recall WITH FTP snapshot trigger:
// 1. Move to preset
// 2. Wait for camera to settle (configurable delay)
// 3. Trigger FTP upload
app.post('/api/:camId/ptz/preset/recall-ftp', async function(req, res) {
  try {
    const cam   = getCam(req.params.camId);
    const slot  = req.body.slot;
    const delay = parseInt(req.body.delay) || 2000; // ms to wait after move

    // Step 1: move to preset
    await cgiGet(cam, '/command/presetposition.cgi', { PresetCall: slot });
    log('INFO', 'Preset recall+FTP: moviendo a slot ' + slot, req.params.camId);

    // Step 2: wait for pan/tilt to settle
    await new Promise(function(resolve) { setTimeout(resolve, delay); });

    // Step 3: trigger FTP send
    await cgiGet(cam, '/command/ftpclient.cgi', { FtpSendTrigger: '1' });
    log('INFO', 'FTP snapshot enviado desde preset ' + slot, req.params.camId);

    res.json({ ok: true });
  } catch (e) {
    log('WARN', 'Preset+FTP fallido: ' + e.message, req.params.camId);
    res.status(502).json({ ok: false, error: e.message });
  }
});

// Active patrol tracker: { camId -> true }
const activePatrols = new Set();

// Run full patrol: go through all enabled presets, trigger FTP at each one
app.post('/api/:camId/ftp/patrol', async function(req, res) {
  try {
    const cam     = getCam(req.params.camId);
    const slots   = req.body.slots;
    const delay   = parseInt(req.body.delay) || 2000;

    if (!slots || !slots.length) return res.status(400).json({ ok: false, error: 'Sin slots' });

    // Fix 4: Prevent concurrent patrols on same camera
    if (activePatrols.has(cam.id)) {
      return res.status(409).json({ ok: false, error: 'Ya hay una patrulla en curso para esta camara' });
    }

    // Send response before starting loop
    res.json({ ok: true, message: 'Patrulla FTP iniciada (' + slots.length + ' posiciones)' });

    activePatrols.add(cam.id);
    try {
      for (var i = 0; i < slots.length; i++) {
        const slot = slots[i];
        try {
          await cgiGet(cam, '/command/presetposition.cgi', { PresetCall: slot });
          await new Promise(function(resolve) { setTimeout(resolve, delay); });
          await cgiGet(cam, '/command/ftpclient.cgi', { FtpSendTrigger: '1' });
          log('INFO', 'Patrulla FTP: slot ' + slot + ' OK', cam.id);
        } catch (e) {
          log('WARN', 'Patrulla FTP: slot ' + slot + ' fallo - ' + e.message, cam.id);
        }
      }
      log('INFO', 'Patrulla FTP completada (' + slots.length + ' posiciones)', cam.id);
    } finally {
      activePatrols.delete(cam.id);
    }
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Backup / Restore ──────────────────────────────────────────────────────────
const BACKUP_DIR = path.join(__dirname, 'backups');
if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR);

// Full camera config backup: reads ALL inquiry sections and saves to disk
app.post('/api/:camId/backup/create', async function(req, res) {
  try {
    const cam = getCam(req.params.camId);

    // Fix 2: Enforce max backups per camera — delete oldest if exceeded
    const existing = fs.readdirSync(BACKUP_DIR)
      .filter(function(f) { return f.startsWith('backup_' + cam.id + '_') && f.endsWith('.json'); })
      .sort();
    if (existing.length >= MAX_BACKUPS_PER_CAM) {
      const toDelete = existing.slice(0, existing.length - MAX_BACKUPS_PER_CAM + 1);
      toDelete.forEach(function(f) {
        try { fs.unlinkSync(path.join(BACKUP_DIR, f)); } catch(e) {}
      });
      log('INFO', 'Backup: ' + toDelete.length + ' backup(s) antiguos eliminados (limite ' + MAX_BACKUPS_PER_CAM + ')', cam.id);
    }

    const sections = ['system','camera','network','ftpclient','ptz','presetposition','imagememory','alarmout','trigger','schedule'];
    const backup   = { meta: { camId: cam.id, camName: cam.name, camIp: cam.ip, ts: new Date().toISOString(), version: '1.0' }, config: {} };

    for (const section of sections) {
      try {
        const raw  = await cgiGet(cam, '/inquiry.cgi', { inqjs: section });
        backup.config[section] = parseInquiry(raw);
      } catch (e) {
        backup.config[section] = { _error: e.message };
      }
    }

    const filename = 'backup_' + cam.id + '_' + Date.now() + '.json';
    const filepath = path.join(BACKUP_DIR, filename);
    fs.writeFileSync(filepath, JSON.stringify(backup, null, 2));
    log('INFO', 'Backup creado: ' + filename, cam.id);
    res.json({ ok: true, filename: filename, backup: backup });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// List backups for a camera
app.get('/api/:camId/backup/list', function(req, res) {
  try {
    const files = fs.readdirSync(BACKUP_DIR)
      .filter(function(f) { return f.startsWith('backup_' + req.params.camId + '_') && f.endsWith('.json'); })
      .sort().reverse()
      .map(function(f) {
        const content = JSON.parse(fs.readFileSync(path.join(BACKUP_DIR, f)));
        return { filename: f, ts: content.meta.ts, camName: content.meta.camName };
      });
    res.json({ ok: true, backups: files });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

// Download a backup file
app.get('/api/backup/download/:filename', function(req, res) {
  const filename = req.params.filename.replace(/[^a-zA-Z0-9_.\-]/g, '');
  const filepath = path.join(BACKUP_DIR, filename);
  if (!fs.existsSync(filepath)) return res.status(404).json({ ok: false, error: 'No encontrado' });
  res.setHeader('Content-Disposition', 'attachment; filename="' + filename + '"');
  res.setHeader('Content-Type', 'application/json');
  res.sendFile(filepath);
});

// Delete a backup
app.delete('/api/backup/:filename', function(req, res) {
  const filename = req.params.filename.replace(/[^a-zA-Z0-9_.\-]/g, '');
  const filepath = path.join(BACKUP_DIR, filename);
  if (!fs.existsSync(filepath)) return res.status(404).json({ ok: false, error: 'No encontrado' });
  fs.unlinkSync(filepath);
  log('INFO', 'Backup eliminado: ' + filename);
  res.json({ ok: true });
});

// Restore config from backup to camera
app.post('/api/:camId/backup/restore', async function(req, res) {
  try {
    const cam      = getCam(req.params.camId);
    const filename = (req.body.filename || '').replace(/[^a-zA-Z0-9_.\-]/g, '');
    const filepath = path.join(BACKUP_DIR, filename);
    if (!fs.existsSync(filepath)) return res.status(404).json({ ok: false, error: 'Backup no encontrado' });

    const backup  = JSON.parse(fs.readFileSync(filepath));
    const results = {};

    // Restore camera image params
    if (backup.config.camera) {
      const safe = filterRestorableParams(backup.config.camera, CAMERA_RESTORE_PARAMS);
      if (Object.keys(safe).length) {
        try { await cgiGet(cam, '/command/camera.cgi', safe); results.camera = 'ok'; }
        catch (e) { results.camera = 'error: ' + e.message; }
      }
    }
    // Restore FTP client
    if (backup.config.ftpclient) {
      const safe = filterRestorableParams(backup.config.ftpclient, FTP_RESTORE_PARAMS);
      if (Object.keys(safe).length) {
        try { await cgiGet(cam, '/command/ftpclient.cgi', safe); results.ftpclient = 'ok'; }
        catch (e) { results.ftpclient = 'error: ' + e.message; }
      }
    }
    // NOTE: network params are intentionally excluded from restore to avoid locking out

    log('INFO', 'Restore aplicado desde: ' + filename + ' — ' + JSON.stringify(results), cam.id);
    res.json({ ok: true, results: results });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// Import backup from uploaded JSON body
app.post('/api/:camId/backup/import', async function(req, res) {
  try {
    getCam(req.params.camId);
    const backup   = req.body.backup;
    if (!backup || !backup.meta || !backup.config) return res.status(400).json({ ok: false, error: 'Formato invalido' });
    const filename = 'backup_' + req.params.camId + '_import_' + Date.now() + '.json';
    fs.writeFileSync(path.join(BACKUP_DIR, filename), JSON.stringify(backup, null, 2));
    log('INFO', 'Backup importado: ' + filename, req.params.camId);
    res.json({ ok: true, filename: filename });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

// Export ALL cameras config (app-level backup)
app.get('/api/backup/export-all', function(req, res) {
  const payload = {
    meta: { ts: new Date().toISOString(), version: '1.0', cameraCount: Object.keys(cameras).length },
    cameras: Object.values(cameras).map(function(c) {
      return { id: c.id, name: c.name, ip: c.ip };  // no credentials in export
    })
  };
  res.setHeader('Content-Disposition', 'attachment; filename="sony-monitor-export-' + Date.now() + '.json"');
  res.setHeader('Content-Type', 'application/json');
  res.json(payload);
});

// Params safe to restore (exclude network/IP params to avoid lockout)
const CAMERA_RESTORE_PARAMS = [
  'Brightness','Contrast','Sharpness','ChromaSuppress','WhiteBalance',
  'ExposureMode','AutoExposureMode','ExposureCompensation',
  'VideoFormat','ImageSize','FrameRate','BitRate',
  'Flip','Mirror','IRCutFilter','DayNightMode',
  'MotionDetection','MotionDetectionSensitivity','MotionDetectionThreshold',
  'AudioVolume','AudioInputVolume'
];
const FTP_RESTORE_PARAMS = [
  'FtpServer','FtpPort','FtpUser','FtpPasswd','FtpDir',
  'FtpFilenamePrefix','FtpPassiveMode','FtpImageSize','FtpNotification'
];

function filterRestorableParams(obj, allowed) {
  var result = {};
  allowed.forEach(function(k) { if (obj[k] !== undefined && obj[k] !== '' && !obj[k].startsWith('_')) result[k] = obj[k]; });
  return result;
}

// ── Full config: read/write all params per section ────────────────────────────
// Generic inquiry: any section
app.post('/api/:camId/config/get', async function(req, res) {
  try {
    const cam     = getCam(req.params.camId);
    const section = req.body.section;
    const raw     = await cgiGet(cam, '/inquiry.cgi', { inqjs: section });
    res.json({ ok: true, data: parseInquiry(raw), raw: raw });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// Generic set: any CGI endpoint + params object
app.post('/api/:camId/config/set', async function(req, res) {
  try {
    const cam      = getCam(req.params.camId);
    const endpoint = req.body.endpoint;  // e.g. '/command/camera.cgi'
    const params   = req.body.params;
    const raw      = await cgiGet(cam, endpoint, params);
    log('INFO', '[' + endpoint + '] ' + JSON.stringify(params), cam.id);
    res.json({ ok: true, raw: raw });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── SMTP ──────────────────────────────────────────────────────────────────────
app.post('/api/:camId/smtp/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'smtp' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/smtp/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/smtp.cgi', req.body.params);
    log('INFO', 'SMTP config: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/smtp/test', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/smtp.cgi', { SmtpSendTrigger: '1' });
    log('INFO', 'SMTP test email disparado', req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Alarm Buffer ──────────────────────────────────────────────────────────────
app.post('/api/:camId/alarmbuffer/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'alarmbuffer' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/alarmbuffer/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/alarmbuffer.cgi', req.body.params);
    log('INFO', 'AlarmBuffer: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Image Memory (CF) ─────────────────────────────────────────────────────────
app.post('/api/:camId/imagememory/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'imagememory' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/imagememory/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/imagememory.cgi', req.body.params);
    log('INFO', 'ImageMemory: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Trigger ───────────────────────────────────────────────────────────────────
app.post('/api/:camId/trigger/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'trigger' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/trigger/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/trigger.cgi', req.body.params);
    log('INFO', 'Trigger: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Schedule ──────────────────────────────────────────────────────────────────
app.post('/api/:camId/schedule/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'schedule' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/schedule/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/schedule.cgi', req.body.params);
    log('INFO', 'Schedule: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Tour (native camera patrol) ───────────────────────────────────────────────
app.post('/api/:camId/tour/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'tour' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/tour/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/tour.cgi', req.body.params);
    log('INFO', 'Tour: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Users ─────────────────────────────────────────────────────────────────────
app.post('/api/:camId/users/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'userauth' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/users/set', async function(req, res) {
  try {
    const b = req.body;
    // Params: UserName, UserPass, UserLevel (admin/full/pantiltlight/view)
    await cgiGet(getCam(req.params.camId), '/command/userauth.cgi', b.params);
    log('INFO', 'Users: ' + JSON.stringify(b.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── IP Filtering ──────────────────────────────────────────────────────────────
app.post('/api/:camId/ipfilter/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'ipfilter' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/ipfilter/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/ipfilter.cgi', req.body.params);
    log('INFO', 'IPFilter: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── SNMP full ─────────────────────────────────────────────────────────────────
app.post('/api/:camId/snmp/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/snmpdconf/inquiry.cgi', { inqjs: 'snmp' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/snmp/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/snmpdconf/snmpdconf.cgi', req.body.params);
    log('INFO', 'SNMP: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Bandwidth ─────────────────────────────────────────────────────────────────
app.post('/api/:camId/bandwidth/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'bandwidth' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/bandwidth/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/bandwidth.cgi', req.body.params);
    log('INFO', 'Bandwidth: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Sensor Input ──────────────────────────────────────────────────────────────
app.post('/api/:camId/sensorin/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'sensorin' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/sensorin/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/sensorin.cgi', req.body.params);
    log('INFO', 'SensorIn: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── PPPoE ─────────────────────────────────────────────────────────────────────
app.post('/api/:camId/pppoe/get', async function(req, res) {
  try {
    const raw = await cgiGet(getCam(req.params.camId), '/inquiry.cgi', { inqjs: 'pppoe' });
    res.json({ ok: true, data: parseInquiry(raw) });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.post('/api/:camId/pppoe/set', async function(req, res) {
  try {
    await cgiGet(getCam(req.params.camId), '/command/pppoe.cgi', req.body.params);
    log('INFO', 'PPPoE: ' + JSON.stringify(req.body.params), req.params.camId);
    res.json({ ok: true });
  } catch(e) { res.status(502).json({ ok: false, error: e.message }); }
});

// ── Startup ───────────────────────────────────────────────────────────────────
async function startup() {
  const rl  = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = function(q) { return new Promise(function(resolve) { rl.question(q, resolve); }); };

  console.log('\n============================================');
  console.log(' Sony SNC-RZ25P  Multi-Camera Server v3');
  console.log('============================================\n');

  const isNew = !fs.existsSync(DATA_FILE);

  if (isNew) {
    console.log(' Primera ejecucion: configura tus claves.\n');
    const k1 = await ask(' [1/2] Nueva clave maestra (min 8 chars): ');
    const k2 = await ask('       Confirmar clave maestra: ');
    if (k1 !== k2 || k1.length < 8) { console.log('\n [ERROR] Claves no coinciden o muy cortas.'); rl.close(); process.exit(1); }
    MASTER_KEY = deriveKey(k1);
    cameras    = {};
    saveCameras();

    console.log('');
    const w1 = await ask(' [2/2] Nueva contrasena web (min 6 chars): ');
    const w2 = await ask('       Confirmar contrasena web: ');
    if (w1 !== w2 || w1.length < 6) { console.log('\n [ERROR] Contrasenas no coinciden o muy cortas.'); rl.close(); process.exit(1); }
    WEB_PASS_HASH = hashPassword(w1);
    saveAuth();
    log('INFO', 'Configuracion inicial completada');
  } else {
    const k = await ask(' Clave maestra: ');
    MASTER_KEY = deriveKey(k);
    try { cameras = loadCameras(); } catch (e) { console.log('\n [ERROR] ' + e.message); rl.close(); process.exit(1); }
    const auth = loadAuth();
    if (!auth) { console.log('\n [ERROR] No se pudo cargar auth.enc'); rl.close(); process.exit(1); }
    WEB_PASS_HASH = auth.webPassHash;
    log('INFO', Object.keys(cameras).length + ' camara(s) cargadas');
  }

  rl.close();
  Object.keys(cameras).forEach(function(id) { camStatus[id] = { online: false, lastSeen: null, latency: null }; });
  startWatchdog();

  app.listen(PORT, '127.0.0.1', function() {
    log('INFO', 'Servidor iniciado — http://localhost:' + PORT);
    console.log('\n Abre tu navegador en: http://localhost:' + PORT);
    console.log(' Timeout de sesion: ' + (SESSION_TIMEOUT / 60000) + ' min');
    console.log(' Bloqueo tras: ' + MAX_FAIL_ATTEMPTS + ' intentos fallidos\n');
  });
}

startup();

// ── Graceful shutdown ─────────────────────────────────────────────────────────
function gracefulShutdown(signal) {
  console.log('\n [' + signal + '] Cerrando servidor...');
  log('INFO', 'Servidor detenido (' + signal + ')');
  process.exit(0);
}
process.on('SIGTERM', function() { gracefulShutdown('SIGTERM'); });
process.on('SIGINT',  function() { gracefulShutdown('SIGINT');  });
process.on('uncaughtException', function(err) {
  log('ERR', 'Excepcion no capturada: ' + err.message);
  console.error(err);
});
process.on('unhandledRejection', function(reason) {
  log('ERR', 'Promise rechazada: ' + (reason && reason.message ? reason.message : String(reason)));
});
