require('dotenv').config();

const express  = require('express');
const session  = require('express-session');
const path     = require('path');
const fs       = require('fs');
const https    = require('https');
const bcrypt   = require('bcrypt');
const crypto   = require('crypto');
const db       = require('./db/db');

// Fingerprint Node SDK — exact implementation from docs
// https://docs.fingerprint.com/docs/sealed-client-results
let unsealEventsResponse, DecryptionAlgorithm;
try {
  const fpSdk = require('@fingerprint/node-sdk');
  unsealEventsResponse = fpSdk.unsealEventsResponse;
  DecryptionAlgorithm  = fpSdk.DecryptionAlgorithm;
  if (!unsealEventsResponse) throw new Error('unsealEventsResponse not found in exports');
  console.log('✅  @fingerprint/node-sdk loaded — sealed results enabled');
} catch(e) {
  console.warn('⚠️  @fingerprint/node-sdk not loaded:', e.message);
  console.warn('    Run: npm install @fingerprint/node-sdk\n');
}

const app  = express();
const PORT = process.env.PORT || 3000;

if (!process.env.FP_PUBLIC_KEY)  console.warn('\n⚠️  FP_PUBLIC_KEY not set in .env\n');
if (!process.env.FP_SEALED_KEY)  console.warn('⚠️  FP_SEALED_KEY not set — sealed results will fail\n');
if (!process.env.DATABASE_URL)   console.warn('⚠️  DATABASE_URL not set — database features will not work\n');

// ─────────────────────────────────────────────────────────────────────────────
// CONFIGURATION
// ─────────────────────────────────────────────────────────────────────────────
const CONFIG = {
  SIGNAL_TTL_MINUTES:   10,   // Server API cache window
  SUSPECT_THRESHOLD:    12,   // Suspect score step-up trigger
  VIDEO_LIMIT:          3,    // Free videos per device
  HEARTBEAT_TTL_MINS:   5,    // Session considered dead after 5 min no heartbeat
};

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret:            process.env.SESSION_SECRET || 'fp-university-dev-secret',
  resave:            false,
  saveUninitialized: false,
  cookie:            { maxAge: 24 * 60 * 60 * 1000 },
}));

function requireAuth(req, res, next) {
  if (req.session.email && req.session.visitorId) return next();
  res.status(401).json({ ok: false, error: 'Not authenticated' });
}

// ── Single-session + heartbeat middleware ─────────────────────────────────────
async function requireValidSession(req, res, next) {
  const clientToken = req.headers['x-session-token'];
  const visitorId   = req.session.visitorId;

  if (!clientToken || !visitorId) return next();

  try {
    const dev = await getDevice(visitorId);

    if (dev?.active_session_token && dev.active_session_token !== clientToken) {
      return res.status(401).json({
        ok: false, reason: 'session_displaced',
        error: 'You have been signed in on another window or device. This session has ended.',
      });
    }

    if (dev?.session_last_seen_at) {
      const staleMins = (Date.now() - new Date(dev.session_last_seen_at).getTime()) / 60000;
      if (staleMins > CONFIG.HEARTBEAT_TTL_MINS) {
        return res.status(401).json({
          ok: false, reason: 'session_expired',
          error: 'Your session has expired due to inactivity. Please sign in again.',
        });
      }
    }

    if (req.session.email) {
      const { rows } = await db.query(
        'SELECT active_visitor_id FROM users WHERE email = $1', [req.session.email]);
      const activeVid = rows[0]?.active_visitor_id;
      if (activeVid && activeVid !== visitorId) {
        return res.status(401).json({
          ok: false, reason: 'session_displaced',
          error: 'You have signed in from a different device. This session has ended.',
        });
      }
    }
  } catch(e) {
    console.error('[session check]', e.message);
  }
  next();
}

function requireAuthAndSession(req, res, next) {
  if (!req.session.email || !req.session.visitorId) {
    return res.status(401).json({ ok: false, error: 'Not authenticated' });
  }
  requireValidSession(req, res, next);
}

function serveWithKey(res, filename) {
  const html = fs.readFileSync(path.join(__dirname, 'public', filename), 'utf8')
    .replace(/__FP_PUBLIC_KEY__/g, process.env.FP_PUBLIC_KEY || '');
  res.setHeader('Content-Type', 'text/html');
  res.send(html);
}

// ── Pages ─────────────────────────────────────────────────────────────────────
app.get('/',          (req, res) => { if (req.session.email) return res.redirect('/videos'); serveWithKey(res, 'login.html'); });
app.get('/videos',    (req, res) => {
  if (!req.session.email) return res.redirect('/');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  serveWithKey(res, 'videos.html');
});
app.get('/contact',   (req, res) => serveWithKey(res, 'contact.html'));
app.get('/admin',     (req, res) => { if (!req.session.email) return res.redirect('/'); serveWithKey(res, 'admin.html'); });
app.get('/reset-password', (req, res) => serveWithKey(res, 'reset-password.html'));
app.use(express.static(path.join(__dirname, 'public')));

// ─────────────────────────────────────────────────────────────────────────────
// DATABASE HELPERS
// ─────────────────────────────────────────────────────────────────────────────

async function upsertDevice(visitorId, fields = {}) {
  const { activeEmail, suspectScore, vpn, highActivity, fpSignals, lastApiCallAt,
          activeSessionToken, sessionStartedAt, sessionLastSeenAt } = fields;
  await db.query(`
    INSERT INTO devices
      (visitor_id, active_email, suspect_score, vpn, high_activity, fp_signals,
       last_api_call_at, active_session_token, session_started_at, session_last_seen_at, updated_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())
    ON CONFLICT (visitor_id) DO UPDATE SET
      active_email          = COALESCE($2,  devices.active_email),
      suspect_score         = COALESCE($3,  devices.suspect_score),
      vpn                   = COALESCE($4,  devices.vpn),
      high_activity         = COALESCE($5,  devices.high_activity),
      fp_signals            = COALESCE($6,  devices.fp_signals),
      last_api_call_at      = COALESCE($7,  devices.last_api_call_at),
      active_session_token  = COALESCE($8,  devices.active_session_token),
      session_started_at    = COALESCE($9,  devices.session_started_at),
      session_last_seen_at  = COALESCE($10, devices.session_last_seen_at),
      updated_at            = NOW()
  `, [visitorId, activeEmail ?? null, suspectScore ?? null, vpn ?? null, highActivity ?? null,
      fpSignals ? JSON.stringify(fpSignals) : null, lastApiCallAt ?? null,
      activeSessionToken ?? null, sessionStartedAt ?? null, sessionLastSeenAt ?? null]);
}

async function getDevice(visitorId) {
  const { rows } = await db.query('SELECT * FROM devices WHERE visitor_id = $1', [visitorId]);
  return rows[0] || null;
}

function signalsAreFresh(dev) {
  if (!dev?.last_api_call_at) return false;
  const ageMinutes = (Date.now() - new Date(dev.last_api_call_at).getTime()) / 60000;
  return ageMinutes < CONFIG.SIGNAL_TTL_MINUTES;
}

async function getVideoViews(visitorId, userId) {
  const { rows } = await db.query(`
    SELECT DISTINCT vv.video_id
    FROM video_views vv
    WHERE vv.visitor_id IN (
      SELECT il.visitor_id FROM identity_links il
      WHERE il.user_id = $2
      UNION SELECT $1
    )
  `, [visitorId, userId]);
  return rows.map(r => r.video_id);
}

async function getCert(visitorId, userId) {
  const { rows } = await db.query(`
    SELECT * FROM certifications
    WHERE visitor_id IN (
      SELECT il.visitor_id FROM identity_links il WHERE il.user_id = $2
      UNION SELECT $1
    ) ORDER BY submitted_at DESC NULLS LAST LIMIT 1
  `, [visitorId, userId]);
  return rows[0] || null;
}

async function getReview(visitorId, userId) {
  const { rows } = await db.query(`
    SELECT * FROM reviews
    WHERE visitor_id IN (
      SELECT il.visitor_id FROM identity_links il WHERE il.user_id = $2
      UNION SELECT $1
    ) ORDER BY submitted_at DESC NULLS LAST LIMIT 1
  `, [visitorId, userId]);
  return rows[0] || null;
}

// ─────────────────────────────────────────────────────────────────────────────
// FINGERPRINT HELPERS
// ─────────────────────────────────────────────────────────────────────────────

async function logFpApiCall(event, visitorId, uiTrigger, signals = {}) {
  try {
    await db.query(
      `INSERT INTO fp_api_log (visitor_id, event, ui_trigger, signals) VALUES ($1,$2,$3,$4)`,
      [visitorId || null, event, uiTrigger || null, JSON.stringify(signals)]
    );
  } catch (e) { console.error('[FP log]', e.message); }
}

async function saveSmartSignals(visitorId, requestId, uiTrigger, products) {
  const p = products || {}; const id = p.identification?.data || {};
  const bot = p.botd?.data?.bot || {}; const vpnD = p.vpn?.data || {};
  const ip4 = p.ipInfo?.data?.v4 || {}; const geo = ip4.geolocation || {};
  try {
    await db.query(`
      INSERT INTO smart_signals (
        visitor_id,request_id,ui_trigger,confidence,first_seen_at,last_seen_at,
        incognito,vpn,proxy,tor,tampering,high_activity,location_spoofing,
        bot_result,bot_type,suspect_score,ip_v4_address,ip_country,ip_city,ip_timezone,vpn_origin_country,raw
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
      [ visitorId, requestId, uiTrigger || null, id.confidence?.score??null, id.firstSeenAt?.global??null, id.lastSeenAt?.global??null,
        p.incognito?.data?.result??null, vpnD.result??null, p.proxy?.data?.result??null,
        p.tor?.data?.result??null, p.tampering?.data?.result??null, p.highActivity?.data?.result??null,
        p.locationSpoofing?.data?.result??null, bot.result??null, bot.type??null,
        p.suspectScore?.data?.result??null, ip4.address??null, geo.country?.name??null,
        geo.city?.name??null, geo.timezone??null, vpnD.originCountry??null, JSON.stringify(products) ]
    );
  } catch (e) { console.error('[saveSmartSignals]', e.message); }
}

function fpServerApiGet(apiPath) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: 'ap.api.fpjs.io', path: apiPath, method: 'GET',
      headers: { 'Auth-API-Key': process.env.FP_API_KEY, 'Accept': 'application/json' },
    }, (res) => {
      let data = ''; res.on('data', c => data += c);
      res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(data) }); } catch(e) { reject(e); } });
    });
    req.on('error', reject); req.end();
  });
}

async function fetchAndCacheSignals(visitorId, requestId, uiTrigger) {
  if (!process.env.FP_API_KEY) return null;
  const { status, body } = await fpServerApiGet(`/events/${requestId}`);
  if (status !== 200) {
    await logFpApiCall('smart-signals — ERROR', visitorId, uiTrigger, { status, error: body?.error?.message });
    return null;
  }
  const p = body.products || {};
  const freshScore = p.suspectScore?.data?.result ?? null;
  const freshVpn = p.vpn?.data?.result === true;
  const now = new Date();

  await upsertDevice(visitorId, {
    suspectScore: freshScore, vpn: freshVpn, lastApiCallAt: now,
    fpSignals: { suspectScore: freshScore, vpn: freshVpn, lastApiCallAt: now.toISOString() },
  });
  await logFpApiCall('smart-signals (Server API)', visitorId, uiTrigger, {
    incognito: p.incognito?.data?.result, vpn: p.vpn?.data?.result,
    bot: p.botd?.data?.bot?.result, suspectScore: freshScore,
  });
  await saveSmartSignals(visitorId, requestId, uiTrigger, body.products);
  return { products: p, freshScore, freshVpn, raw: body };
}

async function unsealResult(sealedResultBase64) {
  if (!unsealEventsResponse || !DecryptionAlgorithm) {
    throw new Error('@fingerprint/node-sdk not available — run: npm install @fingerprint/node-sdk');
  }
  if (!process.env.FP_SEALED_KEY) throw new Error('FP_SEALED_KEY not set in .env');

  const unsealedData = await unsealEventsResponse(
    Buffer.from(sealedResultBase64, 'base64'),
    [{ key: Buffer.from(process.env.FP_SEALED_KEY.trim(), 'base64'), algorithm: DecryptionAlgorithm.Aes256Gcm }]
  );
  console.log('[FP] ✅ Sealed result unsealed successfully');
  return unsealedData;
}

function extractSignalsFromProducts(p) {
  if (!p) return {};
  if (p.identification && p.identification.visitor_id !== undefined) {
    const id  = p.identification; const geo = p.ip_info?.v4?.geolocation || {};
    const toISO = ms => ms ? new Date(ms).toISOString() : null;
    return {
      visitorId:        id.visitor_id          || null,
      requestId:        p.event_id             || null,
      confidence:       id.confidence?.score   ?? null,
      firstSeenAt:      toISO(id.first_seen_at),
      lastSeenAt:       toISO(id.last_seen_at),
      incognito:        p.incognito            ?? null,
      bot:              p.bot                  ?? null,
      botType:          null,
      vpn:              p.vpn                  ?? null,
      proxy:            p.proxy                ?? null,
      tor:              p.ip_blocklist?.tor_node ?? null,
      tampering:        p.tampering            ?? null,
      highActivity:     p.high_activity_device ?? null,
      locationSpoofing: null,
      suspectScore:     p.suspect_score        ?? null,
      vpnMethods:       p.vpn_methods          ?? null,
      originCountry:    null,
      ipInfo:           { v4: p.ip_info?.v4, v6: p.ip_info?.v6 },
      ipTimezone:       geo.timezone           || null,
      ipCountry:        geo.country_name       || null,
      ipCity:           geo.city_name          || null,
      ipAddress:        p.ip_address           || null,
    };
  }
  if (p.identification?.data) {
    const id = p.identification.data; const bot = p.botd?.data?.bot || {};
    const vpnD = p.vpn?.data || {}; const ip4 = p.ipInfo?.data?.v4 || {}; const geo = ip4.geolocation || {};
    return {
      visitorId:        id.visitorId                    || null,
      requestId:        id.requestId                    || null,
      confidence:       id.confidence?.score            ?? null,
      firstSeenAt:      id.firstSeenAt?.global          ?? null,
      lastSeenAt:       id.lastSeenAt?.global           ?? null,
      incognito:        p.incognito?.data?.result       ?? null,
      bot:              bot.result                      ?? null,
      botType:          bot.type                        ?? null,
      vpn:              vpnD.result                     ?? null,
      vpnMethods:       vpnD.methods                    ?? null,
      originCountry:    vpnD.originCountry              ?? null,
      proxy:            p.proxy?.data?.result           ?? null,
      tor:              p.tor?.data?.result             ?? null,
      tampering:        p.tampering?.data?.result       ?? null,
      highActivity:     p.highActivity?.data?.result    ?? null,
      locationSpoofing: p.locationSpoofing?.data?.result ?? null,
      suspectScore:     p.suspectScore?.data?.result    ?? null,
      ipInfo:           { v4: ip4, v6: p.ipInfo?.data?.v6 },
      ipTimezone:       geo.timezone                    ?? null,
      ipCountry:        geo.country?.name               ?? null,
      ipCity:           geo.city?.name                  ?? null,
      ipAddress:        ip4.address                     ?? null,
    };
  }
  return {};
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────────────────────────────────────────

app.post('/api/signup', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password || !name) return res.status(400).json({ ok: false, error: 'Email, password and name are required.' });
  if (password.length < 6) return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters.' });
  try {
    const existing = await db.query('SELECT id FROM users WHERE email = $1', [email.toLowerCase().trim()]);
    if (existing.rows.length) return res.status(409).json({ ok: false, error: 'An account with that email already exists.' });
    const hash = await bcrypt.hash(password, 10);
    await db.query('INSERT INTO users (email, password_hash, name) VALUES ($1,$2,$3)', [email.toLowerCase().trim(), hash, name.trim()]);
    res.json({ ok: true });
  } catch (e) {
    console.error('[signup]', e.message); res.status(500).json({ ok: false, error: 'Sign up failed. Please try again.' });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ ok: false, error: 'Email and password are required.' });
  try {
    const { rows } = await db.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase().trim()]);
    if (!rows.length) return res.status(401).json({ ok: false, error: 'Invalid email or password.' });
    const match = await bcrypt.compare(password, rows[0].password_hash);
    if (!match) return res.status(401).json({ ok: false, error: 'Invalid email or password.' });
    req.session.email  = rows[0].email; req.session.userId = rows[0].id;
    res.json({ ok: true, name: rows[0].name });
  } catch (e) {
    console.error('[login]', e.message); res.status(500).json({ ok: false, error: 'Login failed. Please try again.' });
  }
});

app.post('/api/logout', async (req, res) => {
  const vid = req.session.visitorId; const email = req.session.email;
  try {
    if (vid) await db.query(`UPDATE devices SET active_session_token = NULL, active_email = NULL, session_last_seen_at = NULL WHERE visitor_id = $1`, [vid]);
    if (email) await db.query('UPDATE users SET active_visitor_id = NULL WHERE email = $1', [email]);
  } catch(e) {}
  req.session.destroy(); res.json({ ok: true });
});

app.post('/api/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ ok: false, error: 'Email is required.' });
  res.json({ ok: true, message: 'If that email exists, a reset link has been sent.' });
  try {
    const { rows } = await db.query('SELECT id FROM users WHERE email = $1', [email.toLowerCase().trim()]);
    if (!rows.length) return;
    await db.query('UPDATE password_resets SET used = TRUE WHERE email = $1', [email]);
    const token = crypto.randomBytes(32).toString('hex');
    await db.query('INSERT INTO password_resets (email, token, expires_at) VALUES ($1,$2,$3)', [email.toLowerCase().trim(), token, new Date(Date.now() + 3600000)]);
    const resetUrl = `${process.env.APP_URL || 'http://localhost:3000'}/reset-password?token=${token}`;
    console.log(`\n🔑 Password reset link for ${email}:\n   ${resetUrl}\n`);
  } catch (e) { console.error('[forgot-password]', e.message); }
});

app.post('/api/reset-password', async (req, res) => {
  const { token, password } = req.body;
  if (!token || !password) return res.status(400).json({ ok: false, error: 'Token and password required.' });
  if (password.length < 6) return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters.' });
  try {
    const { rows } = await db.query(`SELECT * FROM password_resets WHERE token = $1 AND used = FALSE AND expires_at > NOW()`, [token]);
    if (!rows.length) return res.status(400).json({ ok: false, error: 'Reset link is invalid or has expired.' });
    const hash = await bcrypt.hash(password, 10);
    await db.query('UPDATE users SET password_hash = $1 WHERE email = $2', [hash, rows[0].email]);
    await db.query('UPDATE password_resets SET used = TRUE WHERE token = $1', [token]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ ok: false, error: 'Reset failed.' }); }
});

// ─────────────────────────────────────────────────────────────────────────────
// FINGERPRINT ROUTES - STRICTLY SEALED
// ─────────────────────────────────────────────────────────────────────────────

app.post('/api/fp/identify', async (req, res) => {
  if (!req.session.email) return res.status(401).json({ ok: false, error: 'Login first.' });
  const { sealed_result_base64 } = req.body;
  
  if (!sealed_result_base64) {
    return res.status(400).json({ ok: false, error: 'Sealed payload is required. Ensure your dashboard has sealed results active.' });
  }

  try {
    const unsealed = await unsealResult(sealed_result_base64);
    const signals = extractSignalsFromProducts(unsealed);
    const visitorId = signals.visitorId;
    const requestId = signals.requestId;

    const sessionToken = crypto.randomUUID();
    const now          = new Date();

    const freshScore = signals.suspectScore ?? 0;
    const freshVpn   = signals.vpn ?? false;

    const fpSignals = {
      source:       'sealed',
      cachedAt:     Date.now(),
      requestId:    requestId,
      visitorId:    visitorId,
      confidence:   signals.confidence,
      incognito:    signals.incognito,
      bot:          signals.bot,
      vpn:          freshVpn,
      suspectScore: freshScore,
      ipTimezone:   signals.ipTimezone,
      ipCountry:    signals.ipCountry,
      ipCity:       signals.ipCity,
      ipAddress:    signals.ipAddress,
    };

    await upsertDevice(visitorId, {
      activeEmail:         req.session.email,
      suspectScore:        freshScore,
      vpn:                 freshVpn,
      highActivity:        signals.highActivity ?? false,
      fpSignals,
      activeSessionToken:  sessionToken,
      sessionStartedAt:    now,
      sessionLastSeenAt:   now,
      lastApiCallAt:       now,
    });

    await db.query('UPDATE users SET active_visitor_id = $1 WHERE email = $2', [visitorId, req.session.email]);
    req.session.visitorId = visitorId;

    try {
      await db.query(`INSERT INTO identity_links (user_id, visitor_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [req.session.userId, visitorId]);
    } catch(e) {}

    try {
      await db.query(`
        INSERT INTO smart_signals (
          visitor_id, request_id, ui_trigger, confidence, first_seen_at, last_seen_at,
          incognito, vpn, proxy, tor, tampering, high_activity, location_spoofing,
          bot_result, bot_type, suspect_score, ip_v4_address, ip_country, ip_city, ip_timezone, vpn_origin_country, raw
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
        [ visitorId, requestId, 'sign-in-sealed', signals.confidence, signals.firstSeenAt, signals.lastSeenAt,
          signals.incognito, signals.vpn, signals.proxy, signals.tor, signals.tampering, signals.highActivity,
          signals.locationSpoofing, signals.bot, signals.botType, signals.suspectScore, signals.ipAddress, signals.ipCountry,
          signals.ipCity, signals.ipTimezone, signals.originCountry, JSON.stringify(unsealed || {}) ]);
    } catch(e) {}

    await logFpApiCall('identify (sealed result)', visitorId, 'sign-in-button', { email: req.session.email, suspectScore: freshScore, vpn: freshVpn, incognito: signals.incognito, bot: signals.bot, usedSealed: true });

    res.json({ ok: true, visitorId, sessionToken, usedSealed: true, suspectScore: freshScore, signals });
  } catch (e) {
    console.error('[fp/identify]', e.message);
    res.status(400).json({ ok: false, error: 'Failed to verify device authenticity. Invalid sealed payload.' });
  }
});

app.post('/api/fp/signals', requireAuthAndSession, async (req, res) => {
  const { sealed_result_base64, uiTrigger } = req.body;
  if (!sealed_result_base64) return res.status(400).json({ ok: false, error: 'sealed_result_base64 required.' });

  const vid = req.session.visitorId;

  try {
    const unsealed = await unsealResult(sealed_result_base64);
    const signals = extractSignalsFromProducts(unsealed);

    if (vid) {
      await upsertDevice(vid, {
        suspectScore: signals.suspectScore ?? 0,
        vpn:          signals.vpn ?? false,
        fpSignals: {
          source: 'sealed', cachedAt: Date.now(), requestId: signals.requestId, visitorId: signals.visitorId,
          confidence: signals.confidence, incognito: signals.incognito, bot: signals.bot, vpn: signals.vpn, suspectScore: signals.suspectScore,
          ipTimezone: signals.ipTimezone, ipCountry: signals.ipCountry, ipCity: signals.ipCity, ipAddress: signals.ipAddress,
        },
        lastApiCallAt: new Date(),
      }).catch(e => console.error('[upsertDevice signals]', e.message));
    }

    await logFpApiCall(`signals/sealed (${uiTrigger})`, vid || signals.visitorId, uiTrigger || 'unknown', { suspectScore: signals.suspectScore, vpn: signals.vpn, incognito: signals.incognito, bot: signals.bot });

    res.json({ ok: true, signals, updatedSuspectScore: signals.suspectScore, usedSealed: true, fallback: false });
  } catch(e) {
    console.error(`[FP /signals] Sealed unseal failed (${uiTrigger}):`, e.message);
    res.status(500).json({ ok: false, error: 'Device validation failed.', usedSealed: false, fallback: true });
  }
});

app.post('/api/fp/signals/public', async (req, res) => {
  const { sealed_result_base64, uiTrigger } = req.body;
  if (!sealed_result_base64) return res.status(400).json({ ok: false, error: 'sealed_result_base64 required.' });

  try {
    const unsealed = await unsealResult(sealed_result_base64);
    const signals = extractSignalsFromProducts(unsealed);

    await logFpApiCall('signals/public (sealed)', signals.visitorId, uiTrigger || 'contact-form', { suspectScore: signals.suspectScore, vpn: signals.vpn, incognito: signals.incognito, bot: signals.bot });

    res.json({ ok: true, signals, updatedSuspectScore: signals.suspectScore, usedSealed: true, fallback: false });
  } catch(e) {
    console.error(`[FP /signals/public] Sealed unseal failed:`, e.message);
    res.status(500).json({ ok: false, error: 'Device validation failed.', usedSealed: false, fallback: true });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GENERAL ROUTES
// ─────────────────────────────────────────────────────────────────────────────

app.post('/api/session/heartbeat', requireAuthAndSession, async (req, res) => {
  const vid = req.session.visitorId;
  if (!vid) return res.json({ ok: true }); 
  try {
    await db.query('UPDATE devices SET session_last_seen_at = NOW() WHERE visitor_id = $1', [vid]);
    res.json({ ok: true, ts: new Date().toISOString() });
  } catch(e) { res.json({ ok: true }); }
});

app.get('/api/me', async (req, res) => {
  if (!req.session.email) return res.status(401).json({ ok: false });
  const clientToken = req.headers['x-session-token'];
  const vid         = req.session.visitorId;
  if (clientToken && vid) {
    try {
      const dev = await getDevice(vid);
      if (dev?.active_session_token && dev.active_session_token !== clientToken) {
        return res.status(401).json({ ok: false, reason: 'session_displaced', error: 'You have been signed in on another window or device. This session has ended.' });
      }
    } catch(e) {}
  }
  try {
    const { rows: userRows } = await db.query('SELECT name FROM users WHERE email = $1', [req.session.email]);
    if (!userRows.length) return res.status(401).json({ ok: false });
    if (!vid) {
      return res.json({ ok: true, email: req.session.email, name: userRows[0].name, visitorId: null, freeLimit: CONFIG.VIDEO_LIMIT, videosWatched: 0, remaining: CONFIG.VIDEO_LIMIT, watchedIds: [], certified: false, certAttempts: 0, certScore: null, certSubmittedAt: null, suspectScore: 0 });
    }
    const [dev, watchedIds, cert] = await Promise.all([ getDevice(vid), getVideoViews(vid, req.session.userId), getCert(vid, req.session.userId) ]);
    const fpSigs = dev?.fp_signals || {};
    res.json({
      ok: true, email: req.session.email, name: userRows[0].name, visitorId: vid, freeLimit: CONFIG.VIDEO_LIMIT, videosWatched: watchedIds.length, remaining: Math.max(0, CONFIG.VIDEO_LIMIT - watchedIds.length), watchedIds,
      certified: cert?.passed || false, certAttempts: cert?.attempts || 0, certScore: cert?.score ?? null, certSubmittedAt: cert?.submitted_at || null,
      suspectScore: dev?.suspect_score || 0, signalsFresh: signalsAreFresh(dev), lastApiCallAt: dev?.last_api_call_at || null,
      cachedSignals: { visitorId: vid, confidence: fpSigs.confidence ?? null, incognito: fpSigs.incognito ?? null, vpn: fpSigs.vpn ?? null, bot: fpSigs.bot ?? null, suspectScore: dev?.suspect_score ?? 0, _ipTimezone: fpSigs.ipTimezone || null, _ipCountry: fpSigs.ipCountry || null, _ipCity: fpSigs.ipCity || null, _ipAddress: fpSigs.ipAddress || null, _lastServerApiCallAt: dev?.last_api_call_at ? new Date(dev.last_api_call_at).getTime() : null },
    });
  } catch (e) { res.status(500).json({ ok: false, error: 'Failed to load profile.' }); }
});

app.get('/api/smart-signals', requireAuthAndSession, async (req, res) => {
  const vid       = req.session.visitorId;
  const dev       = await getDevice(vid);
  const requestId = req.query.requestId || dev?.fp_signals?.requestId;
  const uiTrigger = req.query.uiTrigger || 'unknown';

  if (!requestId) return res.status(400).json({ ok: false, error: 'No requestId on record.' });
  if (!process.env.FP_API_KEY) return res.status(503).json({ ok: false, error: 'FP_API_KEY not configured.' });

  const isOnDemand = !!req.query.requestId;
  if (!isOnDemand && signalsAreFresh(dev)) {
    return res.json({ ok: true, cached: true, signals: { visitorId: vid, suspectScore: dev.suspect_score, vpn: dev.vpn, incognito: dev.fp_signals?.incognito, bot: dev.fp_signals?.bot, confidence: dev.fp_signals?.confidence }, requestId, updatedSuspectScore: dev.suspect_score, updatedVpn: dev.vpn });
  }

  try {
    const result = await fetchAndCacheSignals(vid, requestId, uiTrigger);
    if (!result) return res.status(503).json({ ok: false, error: 'Server API unavailable.' });
    const { products: p, freshScore, freshVpn } = result;
    const flat = {
      visitorId: p.identification?.data?.visitorId, confidence: p.identification?.data?.confidence?.score, firstSeenAt: p.identification?.data?.firstSeenAt?.global, lastSeenAt: p.identification?.data?.lastSeenAt?.global,
      incognito: p.incognito?.data?.result, bot: p.botd?.data?.bot?.result, botType: p.botd?.data?.bot?.type, vpn: p.vpn?.data?.result, vpnMethods: p.vpn?.data?.methods, originCountry: p.vpn?.data?.originCountry, proxy: p.proxy?.data?.result, tor: p.tor?.data?.result, tampering: p.tampering?.data?.result, highActivity: p.highActivity?.data?.result, locationSpoofing: p.locationSpoofing?.data?.result, suspectScore: freshScore, ipInfo: { v4: p.ipInfo?.data?.v4, v6: p.ipInfo?.data?.v6 },
    };
    res.json({ ok: true, cached: false, signals: flat, requestId, updatedSuspectScore: freshScore, updatedVpn: freshVpn });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.post('/api/fp/suspect', requireAuthAndSession, async (req, res) => {
  const { suspectScore, vpn, highActivity, tab } = req.body;
  try {
    const dev = await getDevice(req.session.visitorId);
    await upsertDevice(req.session.visitorId, { suspectScore: suspectScore ?? dev?.suspect_score, vpn: vpn !== undefined ? vpn : dev?.vpn, highActivity: highActivity !== undefined ? highActivity : dev?.high_activity, fpSignals: { ...dev?.fp_signals, lastCheckedTab: tab, lastCheckedAt: Date.now() } });
    res.json({ ok: true, suspectScore: suspectScore ?? dev?.suspect_score });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.get('/api/smart-signals/public', async (req, res) => {
  const { requestId, uiTrigger } = req.query;
  if (!requestId) return res.status(400).json({ ok: false, error: 'requestId required.' });
  if (!process.env.FP_API_KEY) return res.status(503).json({ ok: false, error: 'FP_API_KEY not configured.' });
  try {
    const { status, body } = await fpServerApiGet(`/events/${requestId}`);
    if (status !== 200) return res.status(status).json({ ok: false, error: body?.error?.message || 'Server API error' });
    const p = body.products || {}; const freshScore = p.suspectScore?.data?.result ?? null; const freshVpn = p.vpn?.data?.result === true; const ipV4 = p.ipInfo?.data?.v4 || {}; const geo = ipV4.geolocation || {};
    await logFpApiCall('smart-signals/public (Server API)', null, uiTrigger || 'contact-form', { suspectScore: freshScore, vpn: freshVpn, incognito: p.incognito?.data?.result, bot: p.botd?.data?.bot?.result });
    res.json({ ok: true, updatedSuspectScore: freshScore, updatedVpn: freshVpn, signals: { visitorId: p.identification?.data?.visitorId || null, confidence: p.identification?.data?.confidence?.score ?? null, incognito: p.incognito?.data?.result ?? null, bot: p.botd?.data?.bot?.result ?? null, botType: p.botd?.data?.bot?.type ?? null, vpn: p.vpn?.data?.result ?? null, proxy: p.proxy?.data?.result ?? null, tor: p.tor?.data?.result ?? null, tampering: p.tampering?.data?.result ?? null, suspectScore: freshScore, ipInfo: { v4: { address: ipV4.address || null, geolocation: { timezone: geo.timezone || null, country_name: geo.country?.name || null, city_name: geo.city?.name || null, country: geo.country || null, city: geo.city || null } } } } });
  } catch(e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.post('/api/contact', async (req, res) => {
  const { name, email, company, teamSize, message, visitorId, requestId, confidence, incognito, bot, vpn, suspectScore, ipCountry, ipTimezone, ipCity, ipAddress, rawSignals } = req.body;
  if (!name || !email) return res.status(400).json({ ok: false, error: 'Name and email are required.' });
  try {
    let isDuplicate = false; let flagReason = null;
    if (visitorId) {
      const { rows: byDevice } = await db.query('SELECT id, email FROM contact_enquiries WHERE visitor_id = $1', [visitorId]);
      if (byDevice.length) { isDuplicate = true; flagReason = `Device already enquired (previous email: ${byDevice[0].email})`; }
    }
    if (!isDuplicate) {
      const { rows: byEmail } = await db.query('SELECT id FROM contact_enquiries WHERE LOWER(email) = LOWER($1)', [email]);
      if (byEmail.length) { isDuplicate = true; flagReason = 'Email already used in a previous enquiry'; }
    }
    const isSuspicious = (suspectScore >= CONFIG.SUSPECT_THRESHOLD) || (vpn === true) || (bot === 'bad');
    if (!flagReason && isSuspicious) { flagReason = [ vpn && 'VPN detected', bot === 'bad' && 'Bot detected', (suspectScore >= CONFIG.SUSPECT_THRESHOLD) && `Suspect score ${suspectScore}` ].filter(Boolean).join(', '); }
    const status = isDuplicate ? 'spam' : isSuspicious ? 'flagged' : 'new';
    await db.query(`
      INSERT INTO contact_enquiries (visitor_id, request_id, confidence, incognito, vpn, bot_result, suspect_score, ip_country, ip_timezone, name, email, company, team_size, message, status, flag_reason, is_duplicate, raw_signals)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
    `, [ visitorId || null, requestId || null, confidence ?? null, incognito ?? null, vpn ?? null, bot || null, suspectScore ?? null, ipCountry || rawSignals?.ipCountry || rawSignals?._ipCountry || null, ipTimezone || rawSignals?.ipTimezone || rawSignals?._ipTimezone || null, name.trim(), email.toLowerCase().trim(), company || null, teamSize || null, message || null, status, flagReason || null, isDuplicate, JSON.stringify(rawSignals || {}) ]);
    if (visitorId) { await logFpApiCall('contact-enquiry submitted', visitorId, 'contact-form', { email, status, flagReason, suspectScore, vpn, bot, ipCountry, ipTimezone }); }
    res.json({ ok: true, status, message: isDuplicate ? 'Thank you — we already have your details on file and will be in touch.' : 'Thank you! A member of our team will reach out within 1 business day.' });
  } catch (e) { res.status(500).json({ ok: false, error: 'Submission failed. Please try again.' }); }
});

app.get('/api/contact/count', async (req, res) => {
  const { visitorId } = req.query;
  if (!visitorId) return res.json({ ok: true, count: 0 });
  try {
    const { rows } = await db.query('SELECT COUNT(*) FROM contact_enquiries WHERE visitor_id = $1', [visitorId]);
    res.json({ ok: true, count: parseInt(rows[0].count, 10) });
  } catch(e) { res.json({ ok: true, count: 0 }); }
});

app.post('/api/video/watch', requireAuthAndSession, async (req, res) => {
  const { videoId } = req.body; const vid = req.session.visitorId; const userId = req.session.userId;
  try {
    const watchedIds = await getVideoViews(vid, userId);
    if (watchedIds.includes(videoId)) return res.json({ ok: true, rewatch: true, videoId, watched: watchedIds.length, limit: CONFIG.VIDEO_LIMIT, remaining: Math.max(0, CONFIG.VIDEO_LIMIT - watchedIds.length), watchedIds });
    if (watchedIds.length >= CONFIG.VIDEO_LIMIT) return res.status(403).json({ ok: false, reason: 'limit_reached', watched: watchedIds.length, limit: CONFIG.VIDEO_LIMIT });
    await db.query(`INSERT INTO video_views (visitor_id, video_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [vid, videoId]);
    const newWatched = [...watchedIds, videoId];
    res.json({ ok: true, rewatch: false, videoId, watched: newWatched.length, limit: CONFIG.VIDEO_LIMIT, remaining: CONFIG.VIDEO_LIMIT - newWatched.length, watchedIds: newWatched });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.post('/api/cert/submit', requireAuthAndSession, async (req, res) => {
  const { answers, visitorIdAtSubmission } = req.body; const vid = req.session.visitorId; const userId = req.session.userId;
  try {
    const cert = await getCert(vid, userId);
    if (cert?.passed) return res.json({ ok: true, alreadyCertified: true, score: cert.score });
    if (cert?.attempts >= 1) return res.status(403).json({ ok: false, reason: 'no_attempts', message: 'No attempts remaining for this device or account.' });
    if (visitorIdAtSubmission && visitorIdAtSubmission !== vid) return res.status(403).json({ ok: false, reason: 'visitor_id_mismatch', error: 'Device mismatch detected. Please log out and log in again.' });
    const CORRECT = [1, 0, 2, 1, 3]; const score = answers.reduce((n, a, i) => n + (a === CORRECT[i] ? 1 : 0), 0); const passed = score >= 4; const now = new Date();
    await db.query(`
      INSERT INTO certifications (visitor_id, attempts, passed, score, submitted_at) VALUES ($1, 1, $2, $3, $4)
      ON CONFLICT (visitor_id) DO UPDATE SET attempts = certifications.attempts + 1, passed = $2, score = $3, submitted_at = $4
    `, [vid, passed, score, now]);
    res.json({ ok: true, passed, score, total: 5, submittedAt: now.toISOString() });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.post('/api/review/submit', requireAuthAndSession, async (req, res) => {
  const { email, rating, subject, body: reviewBody, visitorIdAtSubmission, suspectScore, vpn } = req.body;
  const vid = req.session.visitorId; const userId = req.session.userId;
  if (!email) return res.status(400).json({ ok: false, error: 'Email is required.' });
  try {
    const byDevice = await getReview(vid, userId);
    if (byDevice) return res.status(403).json({ ok: false, reason: 'device_already_submitted', error: `This device or account has already submitted a review from: ${byDevice.email}`, submittedEmail: byDevice.email });
    const { rows: byGiftEmail } = await db.query('SELECT visitor_id FROM reviews WHERE LOWER(email) = LOWER($1)', [email]);
    if (byGiftEmail.length) return res.status(403).json({ ok: false, reason: 'email_already_used', error: 'This email address has already been used to claim a gift card.' });
    if (visitorIdAtSubmission && visitorIdAtSubmission !== vid) return res.status(403).json({ ok: false, reason: 'visitor_id_mismatch', error: 'Device mismatch detected. Please log out and log in again.' });
    const isFlagged = (suspectScore >= CONFIG.SUSPECT_THRESHOLD) || (vpn === true); const status = isFlagged ? 'flagged' : 'approved'; const now = new Date();
    await db.query(`
      INSERT INTO reviews (visitor_id, email, rating, subject, body, status, suspect_score_at_submission, vpn_at_submission, visitor_id_at_submission, submitted_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
    `, [vid, email.toLowerCase().trim(), rating || null, subject || null, reviewBody || null, status, suspectScore ?? null, vpn ?? null, visitorIdAtSubmission || vid, now]);
    await logFpApiCall('review submitted', vid, 'review-submit-button', { email, suspectScore, vpn, status });
    res.json({ ok: true, giftCardEmail: status === 'approved' ? email : null, giftCardGranted: status === 'approved', status, submittedAt: now.toISOString(), flagReason: isFlagged ? (vpn ? 'VPN usage detected' : `Suspect score ${suspectScore} above threshold`) : null });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.get('/api/review/status', requireAuthAndSession, async (req, res) => {
  try {
    const review = await getReview(req.session.visitorId, req.session.userId);
    if (review) return res.json({ ok: true, submitted: true, email: review.email, status: review.status, submittedAt: review.submitted_at });
    res.json({ ok: true, submitted: false });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.get('/api/report', requireAuthAndSession, async (req, res) => {
  const vid = req.session.visitorId;
  try {
    const [dev, watchedIds, cert, review] = await Promise.all([ getDevice(vid), getVideoViews(vid), getCert(vid), getReview(vid) ]);
    res.json({ ok: true, visitorId: vid, activeEmail: dev?.active_email, videosWatched: watchedIds.length, watchedIds, certAttempts: cert?.attempts||0, certified: cert?.passed||false, certScore: cert?.score??null, suspectScore: dev?.suspect_score||0, vpn: dev?.vpn||false, highActivity: dev?.high_activity||false, fpSignals: dev?.fp_signals||null, signalsFresh: signalsAreFresh(dev), review: review ? { email: review.email, status: review.status, submittedAt: review.submitted_at } : null });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

app.get('/api/fp-log', requireAuthAndSession, async (req, res) => {
  try {
    const { rows } = await db.query(`SELECT id, visitor_id, event, ui_trigger, signals, called_at FROM fp_api_log ORDER BY called_at DESC LIMIT 200`);
    res.json({ ok: true, log: rows.map(r => ({ ts: r.called_at, event: r.event, visitorId: r.visitor_id, uiTrigger: r.ui_trigger, ...(r.signals || {}) })) });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

// ─────────────────────────────────────────────────────────────────────────────
app.listen(PORT, () => console.log(`\n🎓  Fingerprint University → http://localhost:${PORT}\n`));
