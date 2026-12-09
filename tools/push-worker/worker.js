// Atelier Logy phone notifications, like WhatsApp, with no extra app and no paid plan (Dec 2026).
// A free Cloudflare Worker that keeps each manager phone's push subscription and sends Web Push messages to it.
// Deploy with `NODE_USE_ENV_PROXY=1 node tools/push-worker/deploy.mjs` (see HANDOVER.md).
//
// The Worker never sees the shop's numbers: the phone that records a sale encrypts the notification text with the
// shop key (the same AES-GCM key as recs/*), and only a shop member's phone can open it (sw.js). The Worker only
// passes {kind, iv, e, at} along.
//
// Who is who: the caller sends its Firebase ID token. The Worker reads members/{uid} from Firestore with that same
// token (the rules let each account read only its own member record), so Firestore checks the token and the Worker
// learns whether the account is active and whether it is a manager. Nothing secret is written in this file.
// Storage (KV namespace SUBS): "u:<uid>" -> {role, name, kinds:[...], subs:[{endpoint,keys,at,ua}]}
// Routes: GET /vapid · POST /diag (no sign-in; why «شغّل» failed on a phone, kept 7 days)
//         POST /subscribe {sub, device, kinds} · POST /prefs {kinds} · POST /unsubscribe {endpoint}
//         POST /send {kind, iv, e}   -> every manager phone except the sender's, that wants this kind
//         POST /send {kind:'test'}  -> the caller's own phones (the «جرّب» button)
// Secret VAPID_PRIVATE_JWK (set by deploy.mjs, never in the repo); VAPID_PUBLIC is a plain variable.

const PROJECT = 'atelier-logy';
const FS = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/`;
const SUBJECT = 'https://maltaha91115.github.io/';
const MAX_SUBS = 6;
const KINDS = ['sale', 'rent', 'hand', 'pay', 'exp', 'buy'];
const STALE = 120 * 86400 * 1000;   // a phone not seen for 120 days is dropped

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '86400' };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...CORS } });

const enc = new TextEncoder();
const b64u = buf => { let s = ''; new Uint8Array(buf).forEach(b => s += String.fromCharCode(b)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = str => { const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4)); const a = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; };
const cat = (...arrs) => { const n = arrs.reduce((a, x) => a + x.length, 0); const out = new Uint8Array(n); let o = 0; arrs.forEach(x => { out.set(x, o); o += x.length; }); return out; };
const cleanKinds = k => Array.isArray(k) ? KINDS.filter(x => k.includes(x)) : null;

// ---------- who is calling ----------
function tokenUid(tok) {
    try {
        const p = JSON.parse(new TextDecoder().decode(unb64u(tok.split('.')[1])));
        if (p.aud !== PROJECT || p.iss !== 'https://securetoken.google.com/' + PROJECT) return null;
        if (!p.exp || p.exp * 1000 < Date.now()) return null;
        return p.user_id || p.sub || null;
    } catch (e) { return null; }
}
async function whoIs(req) {
    const tok = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    const uid = tok && tokenUid(tok);
    if (!uid || !/^[\w-]{1,128}$/.test(uid)) return null;
    // Firestore checks the token's signature; a forged or foreign token gets 401/403 here
    const r = await fetch(FS + 'members/' + uid, { headers: { Authorization: 'Bearer ' + tok } });
    if (!r.ok) return null;
    const f = ((await r.json()) || {}).fields || {};
    if (!(f.active && f.active.booleanValue === true)) return null;
    return { uid, role: f.role && f.role.stringValue === 'manager' ? 'manager' : 'seller', name: (f.name && f.name.stringValue || '').slice(0, 40) };
}

// ---------- Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) ----------
async function hkdf(salt, ikm, info, len) {
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, len * 8));
}
async function encrypt(sub, payload) {
    const uaPub = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
    const local = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', local.publicKey));
    const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, local.privateKey, 256));
    const ikm = await hkdf(auth, shared, cat(enc.encode('WebPush: info\0'), uaPub, asPub), 32);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
    const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
    const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, cat(enc.encode(payload), new Uint8Array([2]))));
    const rs = new Uint8Array(4); new DataView(rs.buffer).setUint32(0, 4096);
    return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}
let vapidKey = null;
async function vapidAuth(env, endpoint) {
    if (!vapidKey) vapidKey = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE_JWK), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const u = new URL(endpoint);
    const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
    const body = b64u(enc.encode(JSON.stringify({ aud: u.origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT })));
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, vapidKey, enc.encode(head + '.' + body));
    return `vapid t=${head}.${body}.${b64u(sig)}, k=${env.VAPID_PUBLIC}`;
}
async function pushOne(env, sub, payload) {
    const body = await encrypt(sub, payload);
    const r = await fetch(sub.endpoint, { method: 'POST', body, headers: { Authorization: await vapidAuth(env, sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high' } });
    return r.status;
}
// sends to every phone of one person; drops phones the push service says are gone (404/410)
async function pushUser(env, key, rec, payload) {
    const res = await Promise.all(rec.subs.map(s => pushOne(env, s, payload).catch(() => 0)));
    const keep = rec.subs.filter((s, i) => res[i] !== 404 && res[i] !== 410);
    if (keep.length !== rec.subs.length) await putUser(env, key, { ...rec, subs: keep });
    return { phones: rec.subs.length, sent: res.filter(c => c >= 200 && c < 300).length };
}

// ---------- storage ----------
async function getUser(env, key) { try { return JSON.parse(await env.SUBS.get(key)) || null; } catch (e) { return null; } }
const putUser = (env, key, rec) => rec.subs.length ? env.SUBS.put(key, JSON.stringify(rec)) : env.SUBS.delete(key);
async function allUsers(env) {
    const out = []; let cursor;
    do {
        const l = await env.SUBS.list({ prefix: 'u:', cursor });
        for (const k of l.keys) { const rec = await getUser(env, k.name); if (rec) out.push([k.name, rec]); }
        cursor = l.list_complete ? null : l.cursor;
    } while (cursor);
    return out;
}
const goodSub = s => s && typeof s.endpoint === 'string' && /^https:\/\//.test(s.endpoint) && s.endpoint.length < 1000 && s.keys && typeof s.keys.p256dh === 'string' && typeof s.keys.auth === 'string';
const b64ok = (s, max) => typeof s === 'string' && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);

export default {
    async fetch(req, env) {
        if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
        const path = new URL(req.url).pathname;
        if (req.method === 'GET' && path === '/vapid') return json({ key: env.VAPID_PUBLIC });
        if (req.method !== 'POST') return json({ error: 'not-found' }, 404);
        if (path === '/diag') {
            const t = (await req.text()).slice(0, 600);
            await env.SUBS.put('diag:' + new Date().toISOString(), t, { expirationTtl: 7 * 86400 });
            return json({ ok: true });
        }
        let data; try { data = await req.json(); } catch (e) { return json({ error: 'bad-json' }, 400); }
        const who = await whoIs(req);
        if (!who) return json({ error: 'not-allowed' }, 403);
        const key = 'u:' + who.uid;

        if (path === '/subscribe') {
            const s = data.sub;
            if (!goodSub(s)) return json({ error: 'bad-sub' }, 400);
            const old = await getUser(env, key) || { subs: [] };
            const clean = { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh.slice(0, 200), auth: s.keys.auth.slice(0, 100) }, at: Date.now(), ua: String(data.device || '').slice(0, 60) };
            const subs = [clean, ...old.subs.filter(x => x.endpoint !== s.endpoint)].slice(0, MAX_SUBS);
            const kinds = cleanKinds(data.kinds) || old.kinds || ['sale', 'rent', 'hand'];
            await putUser(env, key, { role: who.role, name: who.name, kinds, subs });
            return json({ ok: true, role: who.role, phones: subs.length, kinds });
        }
        if (path === '/prefs') {
            const old = await getUser(env, key);
            const kinds = cleanKinds(data.kinds);
            if (!old || !kinds) return json({ error: 'no-phone' }, 400);
            await putUser(env, key, { ...old, role: who.role, name: who.name, kinds });
            return json({ ok: true, kinds });
        }
        if (path === '/unsubscribe') {
            const old = await getUser(env, key);
            if (old) await putUser(env, key, { ...old, subs: old.subs.filter(x => x.endpoint !== data.endpoint) });
            return json({ ok: true });
        }
        if (path === '/send') {
            const at = Date.now();
            if (data.kind === 'test') {
                const me = await getUser(env, key);
                if (!me || !me.subs.length) return json({ ok: true, phones: 0, sent: 0 });
                return json({ ok: true, ...await pushUser(env, key, me, JSON.stringify({ kind: 'test', at })) });
            }
            if (!KINDS.includes(data.kind)) return json({ error: 'bad-kind' }, 400);
            if (!b64ok(data.iv, 24) || !b64ok(data.e, 2400)) return json({ error: 'bad-body' }, 400);
            const payload = JSON.stringify({ kind: data.kind, iv: data.iv, e: data.e, at });
            let phones = 0, sent = 0;
            for (const [k, rec] of await allUsers(env)) {
                const fresh = rec.subs.filter(s => at - (s.at || 0) < STALE);
                if (fresh.length !== rec.subs.length) { rec.subs = fresh; await putUser(env, k, rec); }
                if (k === key || rec.role !== 'manager' || !rec.subs.length || !(rec.kinds || []).includes(data.kind)) continue;
                const r = await pushUser(env, k, rec, payload);
                phones += r.phones; sent += r.sent;
            }
            return json({ ok: true, phones, sent });
        }
        return json({ error: 'not-found' }, 404);
    }
};
