import crypto from 'node:crypto';
import {
  adminEmail, safeEqual, hashOtp, makeSession, currentSession, sessionVersion,
  bumpSessionVersion, setSessionCookie, readJson, writeJson, clientIp, ipHash,
  rateLimited, noStore, requireSameOrigin, logActivity,
  SESSION_SECONDS, OTP_SECONDS, OTP_RESEND_COOLDOWN_SECONDS,
} from './_auth.js';

// Login: email + password -> 6-digit OTP emailed to admin -> verify ->
// signed httpOnly session cookie, 30-min server-enforced expiry.
// OTP stored only as HMAC hash, 5-min expiry, single-use, resend cooldown.
export default async function handler(req, res) {
  noStore(res);
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  if (!requireSameOrigin(req, res)) return;
  if (!process.env.ADMIN_PASSWORD || !process.env.BLOB_READ_WRITE_TOKEN) {
    return res.status(503).json({ error: 'Admin login is not configured yet.' });
  }
  const b = req.body || {};
  const action = String(b.action || '');

  if (action === 'me') {
    const s = await currentSession(req);
    return res.status(200).json(s
      ? { ok: true, email: s.sub, issuedAt: s.iat * 1000, expiresAt: s.exp * 1000 }
      : { ok: false });
  }
  if (action === 'logout') {
    if (await currentSession(req)) await logActivity('logout', { ip: ipHash(req) });
    setSessionCookie(res, '', 0);
    return res.status(200).json({ ok: true });
  }
  if (action === 'logout-all') {
    if (!(await currentSession(req))) return res.status(401).json({ error: 'Session expired. Please log in again.' });
    await bumpSessionVersion(); // revokes every existing session server-side
    await logActivity('logout.all', { ip: ipHash(req) });
    setSessionCookie(res, '', 0);
    return res.status(200).json({ ok: true });
  }

  if (action === 'login') {
    if (!process.env.RESEND_API_KEY) {
      return res.status(503).json({ error: 'OTP email is not configured yet (RESEND_API_KEY missing in Vercel).' });
    }
    if (await rateLimited('login:' + clientIp(req), 5, 15 * 60 * 1000)) {
      await logActivity('login.rate_limited', { ip: ipHash(req) });
      return res.status(429).json({ error: 'Too many attempts. Try again after 15 minutes.' });
    }
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (email !== adminEmail() || !safeEqual(password, process.env.ADMIN_PASSWORD)) {
      await logActivity('login.failed', { ip: ipHash(req), reason: 'invalid_credentials' });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const existing = await readJson('auth/otp.json');
    if (existing && existing.hash && existing.exp > Date.now() && existing.sentAt) {
      const wait = OTP_RESEND_COOLDOWN_SECONDS - Math.floor((Date.now() - existing.sentAt) / 1000);
      if (wait > 0) {
        return res.status(429).json({ error: `OTP already sent. Resend available in ${wait} seconds.`, retryAfter: wait });
      }
    }
    const otp = String(crypto.randomInt(100000, 1000000));
    await writeJson('auth/otp.json', { // replaces any previous OTP (replay-safe)
      hash: hashOtp(otp), exp: Date.now() + OTP_SECONDS * 1000, attempts: 0, sentAt: Date.now(),
    });
    const from = process.env.OTP_FROM_EMAIL || 'AS Patil & Associates <onboarding@resend.dev>';
    const mail = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from, to: [adminEmail()],
        subject: 'Admin portal login OTP — AS Patil & Associates',
        text: `Your admin portal OTP is ${otp}. It is valid for 5 minutes. If you did not request this, ignore this email and change the admin password.`,
      }),
    });
    if (!mail.ok) {
      await writeJson('auth/otp.json', { hash: '', exp: 0, attempts: 0 });
      await logActivity('otp.send_failed', { ip: ipHash(req) });
      return res.status(502).json({ error: 'Could not send OTP email. Please try again.' });
    }
    await logActivity('otp.sent', { ip: ipHash(req) });
    return res.status(200).json({ ok: true, step: 'otp', resendCooldown: OTP_RESEND_COOLDOWN_SECONDS });
  }

  if (action === 'verify') {
    if (await rateLimited('verify:' + clientIp(req), 10, 15 * 60 * 1000)) {
      return res.status(429).json({ error: 'Too many attempts. Try again after 15 minutes.' });
    }
    const record = await readJson('auth/otp.json');
    if (!record || !record.hash || record.exp < Date.now()) {
      await logActivity('otp.verify_failed', { ip: ipHash(req), reason: 'expired' });
      return res.status(401).json({ error: 'OTP expired. Please log in again.' });
    }
    if (record.attempts >= 5) {
      await writeJson('auth/otp.json', { hash: '', exp: 0, attempts: 0 });
      await logActivity('otp.verify_failed', { ip: ipHash(req), reason: 'attempt_limit' });
      return res.status(429).json({ error: 'Too many wrong OTP attempts. Please log in again.' });
    }
    const otp = String(b.otp || '').trim();
    if (!/^\d{6}$/.test(otp) || !safeEqual(hashOtp(otp), record.hash)) {
      record.attempts += 1;
      await writeJson('auth/otp.json', record);
      await logActivity('otp.verify_failed', { ip: ipHash(req), reason: 'wrong_otp' });
      return res.status(401).json({ error: 'Wrong OTP.' });
    }
    await writeJson('auth/otp.json', { hash: '', exp: 0, attempts: 0 }); // single use
    const version = await sessionVersion();
    setSessionCookie(res, makeSession(version), SESSION_SECONDS); // fresh session id (rotation)
    await logActivity('login.success', { ip: ipHash(req) });
    return res.status(200).json({ ok: true, expiresAt: Date.now() + SESSION_SECONDS * 1000 });
  }

  return res.status(400).json({ error: 'Unknown action.' });
}
