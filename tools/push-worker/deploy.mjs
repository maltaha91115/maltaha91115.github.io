// Deploys tools/push-worker/worker.js to Cloudflare as «logy-push» (free Workers plan, no card needed).
// Run from a cloud session (NODE_USE_ENV_PROXY=1 so node's fetch uses the proxy) whose environment has a Network secret for api.cloudflare.com (the proxy adds the
// API key; nothing secret is in this file):  NODE_USE_ENV_PROXY=1 node tools/push-worker/deploy.mjs
// First run: makes the KV namespace, a new VAPID key pair (private key → Worker secret only), and turns on
// https://logy-push.<subdomain>.workers.dev. Later runs keep the keys and the stored phones, and only upload the code.
// Add --new-keys to make new VAPID keys (every phone must then press «شغّل الإشعارات» again).
import fs from 'fs';
import path from 'path';
import { webcrypto as crypto } from 'crypto';

const API = 'https://api.cloudflare.com/client/v4';
const NAME = 'logy-push';
const here = path.dirname(new URL(import.meta.url).pathname);
const H = { Authorization: 'Bearer from-proxy' };

async function cf(method, p, body, headers = {}) {
    const r = await fetch(API + p, { method, headers: { ...H, ...(body && !(body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}), ...headers }, body: body && !(body instanceof FormData) ? JSON.stringify(body) : body });
    const d = await r.json().catch(() => ({}));
    if (!d.success) throw new Error(`${method} ${p}: ${r.status} ${JSON.stringify(d.errors || d)}`);
    return d.result;
}

const acct = (await cf('GET', '/accounts'))[0].id;
// a new Cloudflare account has no workers.dev name yet: pick one (atelier-logy, or with a number if it is taken)
let sub = null;
try { sub = (await cf('GET', `/accounts/${acct}/workers/subdomain`)).subdomain; } catch (e) {}
for (const want of ['atelier-logy', 'atelier-logy-shop', 'logy-' + Date.now().toString(36)]) {
    if (sub) break;
    try { sub = (await cf('PUT', `/accounts/${acct}/workers/subdomain`, { subdomain: want })).subdomain; } catch (e) { console.log('subdomain', want, 'not free:', e.message); }
}
if (!sub) throw new Error('could not get a workers.dev name');
const url = `https://${NAME}.${sub}.workers.dev`;

// KV namespace
let ns = (await cf('GET', `/accounts/${acct}/storage/kv/namespaces?per_page=100`)).find(n => n.title === 'logy-push-subs');
if (!ns) ns = await cf('POST', `/accounts/${acct}/storage/kv/namespaces`, { title: 'logy-push-subs' });

// VAPID keys: keep the live public key unless --new-keys
let pub = null, priv = null;
if (!process.argv.includes('--new-keys')) {
    try { const b = (await cf('GET', `/accounts/${acct}/workers/scripts/${NAME}/settings`)).bindings || []; pub = (b.find(x => x.name === 'VAPID_PUBLIC') || {}).text || null; } catch (e) {}
}
if (!pub) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    pub = Buffer.from(await crypto.subtle.exportKey('raw', kp.publicKey)).toString('base64url');
    priv = JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey));
    console.log('new VAPID keys');
}

const fd = new FormData();
fd.append('metadata', new Blob([JSON.stringify({
    main_module: 'worker.js', compatibility_date: '2026-11-01',
    bindings: [{ type: 'kv_namespace', name: 'SUBS', namespace_id: ns.id }, { type: 'plain_text', name: 'VAPID_PUBLIC', text: pub }],
    keep_bindings: priv ? [] : ['secret_text']
})], { type: 'application/json' }));
fd.append('worker.js', new Blob([fs.readFileSync(path.join(here, 'worker.js'), 'utf8')], { type: 'application/javascript+module' }), 'worker.js');
await cf('PUT', `/accounts/${acct}/workers/scripts/${NAME}`, fd);
if (priv) await cf('PUT', `/accounts/${acct}/workers/scripts/${NAME}/secrets`, { name: 'VAPID_PRIVATE_JWK', text: priv, type: 'secret_text' });
await cf('POST', `/accounts/${acct}/workers/scripts/${NAME}/subdomain`, { enabled: true, previews_enabled: false });
console.log('deployed', url);
