// XK Distribution order and account service (Cloudflare Worker "xk-orders").
// Buyers sign up on phones.xkdistributions.com; the owner approves them in the Device Ledger.
// Approved buyers sign in to see prices and place orders.
// Bindings: KV namespace ORDERS, secret READ_KEY (owner key, used by the ledger sync task).
// Optional secret PAYMENT_INFO: payment instructions text, sent only to approved signed-in buyers.
// Prices are not public: the daily stock refresh publishes them sealed in /prices.txt on the
// website, and only this service can open them (key derived from READ_KEY).
const SITE = 'https://phones.xkdistributions.com';
const ORIGINS = [SITE, 'https://xkdistributions.com', 'https://www.xkdistributions.com'];
const cors = o => ({ 'Access-Control-Allow-Origin': ORIGINS.includes(o) ? o : ORIGINS[0], 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Max-Age': '86400', 'Vary': 'Origin' });
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } });
const clip = (v, n) => String(v == null ? '' : v).slice(0, n).trim();
const num = v => (v === null || v === '' || v === undefined || !Number.isFinite(+v)) ? null : +v;
const enc = new TextEncoder();
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
const b64 = u8 => btoa(String.fromCharCode(...u8));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u8 => [...u8].map(x => x.toString(16).padStart(2, '0')).join('');
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hmac(keyBytes, data) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, typeof data === 'string' ? enc.encode(data) : data));
}
async function hashPassword(pw, saltHex) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const salt = Uint8Array.from(saltHex.match(/../g), h => parseInt(h, 16));
  return hex(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, k, 256)));
}

// Sealed price file: base64(nonce16 | ciphertext | tag32). Keystream = HMAC(kEnc, nonce|counter), tag = HMAC(kMac, nonce|ct).
async function openPrices(env) {
  const pk = await hmac(enc.encode(env.READ_KEY), 'xk-prices-v1');
  const r = await fetch(SITE + '/prices.txt', { cf: { cacheTtl: 120, cacheEverything: true } });
  if (!r.ok) throw new Error('prices ' + r.status);
  const raw = unb64((await r.text()).trim());
  const nonce = raw.slice(0, 16), ct = raw.slice(16, raw.length - 32), tag = raw.slice(raw.length - 32);
  const kEnc = await hmac(pk, 'enc'), kMac = await hmac(pk, 'mac');
  const want = await hmac(kMac, new Uint8Array([...nonce, ...ct]));
  if (hex(want) !== hex(tag)) throw new Error('price file does not verify');
  const pt = new Uint8Array(ct.length);
  for (let i = 0; i * 32 < ct.length; i++) {
    const ctr = new Uint8Array([...nonce, (i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]);
    const ks = await hmac(kEnc, ctr);
    for (let j = 0; j < 32 && i * 32 + j < ct.length; j++) pt[i * 32 + j] = ct[i * 32 + j] ^ ks[j];
  }
  return JSON.parse(new TextDecoder().decode(pt)); // {v: updated stamp, pr: [price or null per unit]}
}

const publicAccount = a => ({ email: a.email, name: a.name, business: a.business, phone: a.phone, whatsapp: a.whatsapp, country: a.country, address: a.address });
const adminAccount = a => ({ ...publicAccount(a), taxid: a.taxid, status: a.status, at: a.at, decidedAt: a.decidedAt || '', ip: a.ip || '', ipCountry: a.ipCountry || '' });

async function limit(env, key, max, ttl) {
  const n = parseInt(await env.ORDERS.get(key) || '0', 10);
  if (n >= max) return false;
  await env.ORDERS.put(key, String(n + 1), { expirationTtl: ttl });
  return true;
}
// Payment instructions live only in the PAYMENT_INFO secret (set in the dashboard), never in this file or the website.
const payInfo = env => String(env.PAYMENT_INFO || '').slice(0, 1500);
// Units held by open orders, so two buyers cannot order the same unit. One KV entry: [{k: unit signature, n, o: order key, at}].
const sigOf = x => [x.d, x.m, x.c, x.p, x.g, x.b == null ? '' : x.b, x.gt || 0, x.i || ''].join('|').toLowerCase();
async function heldLoad(env) { let a = []; try { a = JSON.parse(await env.ORDERS.get('held') || '[]'); } catch (e) {} const cut = Date.now() - 30 * 86400e3; return a.filter(h => h && Date.parse(h.at) > cut); }
const heldMap = a => { const m = {}; for (const h of a) m[h.k] = (m[h.k] || 0) + h.n; return m; };
async function buyer(req, env) { // signed-in, approved account or null
  const m = /^Bearer (xks_[A-Za-z0-9]+)$/.exec(req.headers.get('Authorization') || '');
  if (!m) return null;
  const email = await env.ORDERS.get('s:' + m[1]);
  if (!email) return null;
  const a = JSON.parse(await env.ORDERS.get('a:' + email) || 'null');
  return a && a.status === 'approved' ? a : null;
}
const isKey = (req, env) => env.READ_KEY && same(req.headers.get('Authorization') || '', 'Bearer ' + env.READ_KEY);
async function isAdmin(req, env) { // the sync task's key, or the owner signed in on the admin page
  if (isKey(req, env)) return true;
  const m = /^Bearer (xka_[a-f0-9]+)$/.exec(req.headers.get('Authorization') || '');
  return !!(m && await env.ORDERS.get('as:' + m[1]));
}
// One small KV entry that changes whenever orders, accounts or intake change, so the ledger can poll cheaply (one read) and fetch everything only after a change.
const bump = env => env.ORDERS.put('rev', Date.now().toString(36) + randHex(3));
async function listAll(env, prefix, max, map) { const out = []; let cursor; do { const r = await env.ORDERS.list({ prefix, cursor }); for (const k of r.keys) { const v = await env.ORDERS.get(k.name); if (v) out.push(map(JSON.parse(v), k.name)); } cursor = r.list_complete ? null : r.cursor; } while (cursor && out.length < max); return out; }
async function setAccountStatus(env, emailRaw, status) {
  const email = clip(emailRaw, 120).toLowerCase();
  if (!['approved', 'rejected', 'pending'].includes(status)) return { error: 'bad status', code: 400 };
  const a = JSON.parse(await env.ORDERS.get('a:' + email) || 'null');
  if (!a) return { error: 'no such account', code: 404 };
  a.status = status; a.decidedAt = new Date().toISOString();
  await env.ORDERS.put('a:' + email, JSON.stringify(a)); await bump(env);
  return { ok: true, account: adminAccount(a) };
}
async function setOrderStatus(env, key, st, inv) {
  key = String(key || ''); st = String(st || '');
  if (!key.startsWith('o:') || !['new', 'confirmed', 'cancelled', 'invoiced'].includes(st)) return { error: 'bad request', code: 400 };
  const o = JSON.parse(await env.ORDERS.get(key) || 'null');
  if (!o) return { error: 'no such order', code: 404 };
  o.st = st; o.stAt = new Date().toISOString(); if (inv != null) o.inv = clip(inv, 40);
  await env.ORDERS.put(key, JSON.stringify(o), { expirationTtl: 90 * 86400 });
  let held = (await heldLoad(env)).filter(x => x.o !== key); // a cancelled order lets its units go; any other state holds them
  if (st !== 'cancelled') for (const x of o.items || []) held.push({ k: sigOf(x), n: x.n, o: key, at: o.at });
  await env.ORDERS.put('held', JSON.stringify(held)); await bump(env);
  return { ok: true };
}
// ---- connector for the Device Ledger (MCP over HTTP, stateless). The link itself is the key: /mcp/<token>. ----
const MCP_TOOLS = [
  { name: 'changes', description: 'Website orders, buyer sign-ups and intake phones for the Device Ledger. Pass the rev from the last answer; when nothing changed the answer is just {rev, changed:false}.', inputSchema: { type: 'object', properties: { rev: { type: 'string', description: 'rev from the previous answer, or empty' } } }, annotations: { readOnlyHint: true } },
  { name: 'decide', description: 'Record a decision made in the Device Ledger: an order state (kind "order", key, st new|confirmed|cancelled|invoiced, optional inv) or a sign-up decision (kind "account", email, status approved|rejected|pending).', inputSchema: { type: 'object', properties: { kind: { type: 'string', enum: ['order', 'account'] }, key: { type: 'string' }, st: { type: 'string' }, inv: { type: 'string' }, email: { type: 'string' }, status: { type: 'string' } }, required: ['kind'] } },
];
async function mcpCall(env, name, a) {
  a = a && typeof a === 'object' ? a : {};
  if (name === 'changes') {
    let rev = await env.ORDERS.get('rev'); if (!rev) { await bump(env); rev = await env.ORDERS.get('rev'); }
    if (a.rev && a.rev === rev) return { rev, changed: false };
    return { rev, changed: true,
      orders: await listAll(env, 'o:', 500, (o, k) => ({ ...o, key: k })),
      accounts: await listAll(env, 'a:', 2000, o => { const x = adminAccount(o); delete x.ip; return x; }),
      intake: await listAll(env, 'i:', 1000, o => o) };
  }
  if (name === 'decide') {
    if (a.kind === 'order') return setOrderStatus(env, a.key, a.st, a.inv);
    if (a.kind === 'account') return setAccountStatus(env, a.email, String(a.status || ''));
    return { error: 'bad kind' };
  }
  return null;
}
async function mcpHandle(req, env) {
  const J = (o, status = 200) => new Response(o == null ? null : JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  if (req.method !== 'POST') return J({ jsonrpc: '2.0', error: { code: -32000, message: 'POST only' }, id: null }, 405);
  let m; try { m = await body(req, 20000); } catch (e) { return J({ jsonrpc: '2.0', error: { code: -32700, message: 'parse error' }, id: null }, 400); }
  const one = async q => {
    if (!q || typeof q !== 'object' || q.id === undefined || q.id === null) return null; // notification
    const ok = result => ({ jsonrpc: '2.0', id: q.id, result });
    if (q.method === 'initialize') return ok({ protocolVersion: (q.params && q.params.protocolVersion) || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'xk-orders', version: '1.0.0' } });
    if (q.method === 'ping') return ok({});
    if (q.method === 'tools/list') return ok({ tools: MCP_TOOLS });
    if (q.method === 'tools/call') {
      let r; try { r = await mcpCall(env, q.params && q.params.name, q.params && q.params.arguments); } catch (e) { r = { error: 'failed' }; }
      if (r === null) return { jsonrpc: '2.0', id: q.id, error: { code: -32602, message: 'unknown tool' } };
      return ok({ content: [{ type: 'text', text: JSON.stringify(r) }], isError: !!r.error });
    }
    return { jsonrpc: '2.0', id: q.id, error: { code: -32601, message: 'method not found' } };
  };
  if (Array.isArray(m)) { const out = (await Promise.all(m.map(one))).filter(Boolean); return out.length ? J(out) : J(null, 202); }
  const r = await one(m); return r ? J(r) : J(null, 202);
}
async function body(req, max = 20000) {
  const t = await req.text();
  if (t.length > max) throw new Error('too large');
  return JSON.parse(t);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), origin = req.headers.get('Origin') || '', h = cors(origin), P = url.pathname, M = req.method;
    if (M === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    if (P.startsWith('/.well-known/')) return json({ error: 'not found' }, 404, h);
    if (P.startsWith('/mcp/') && P !== '/mcp/key') { // the Device Ledger's connector
      const tok = P.slice(5), want = await env.ORDERS.get('mcp:key');
      if (!want || !same(tok, want)) return json({ error: 'not found' }, 404, h);
      return mcpHandle(req, env);
    }
    if (P === '/mcp/key') { // owner: GET shows the connector link, POST makes a new one (the old link stops working)
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      let k = await env.ORDERS.get('mcp:key');
      if (M === 'POST' || !k) { k = 'xkm_' + randHex(24); await env.ORDERS.put('mcp:key', k); }
      return json({ ok: true, url: url.origin + '/mcp/' + k }, 200, h);
    }

    // ---- buyer: sign up ----
    if (P === '/signup' && M === 'POST') {
      let b; try { b = await body(req); } catch (e) { return json({ error: 'Something went wrong. Please try again.' }, 400, h); }
      if (b.website) return json({ ok: true }, 200, h); // hidden field only bots fill in
      const f = { name: clip(b.name, 80), business: clip(b.business, 120), email: clip(b.email, 120).toLowerCase(), phone: clip(b.phone, 40), whatsapp: clip(b.whatsapp, 40), country: clip(b.country, 60), address: clip(b.address, 400), taxid: clip(b.taxid, 80) };
      const pw = String(b.password || '');
      const miss = [['name', 'your name'], ['business', 'your business name'], ['email', 'your email'], ['phone', 'your phone number'], ['country', 'your country'], ['address', 'your shipping address'], ['taxid', 'your resale certificate or tax ID']].find(([k]) => !f[k]);
      if (miss) return json({ error: 'Please enter ' + miss[1] + '.' }, 400, h);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.email)) return json({ error: 'That email looks incomplete.' }, 400, h);
      if (pw.length < 8 || pw.length > 200) return json({ error: 'Please choose a password of at least 8 characters.' }, 400, h);
      if (!await limit(env, 'rls:' + ip, 5, 3600)) return json({ error: 'Too many sign-ups from your connection. Please try again later or message us on WhatsApp.' }, 429, h);
      const old = JSON.parse(await env.ORDERS.get('a:' + f.email) || 'null');
      if (old && old.status !== 'rejected') return json({ error: old.status === 'approved' ? 'There is already an account for that email. Please sign in.' : 'We already have a sign-up for that email. We will be in touch once it is reviewed.' }, 409, h);
      const salt = randHex(16);
      const a = { ...f, salt, hash: await hashPassword(pw, salt), status: 'pending', at: new Date().toISOString(), ip, ipCountry: req.headers.get('CF-IPCountry') || '' };
      await env.ORDERS.put('a:' + f.email, JSON.stringify(a)); await bump(env);
      return json({ ok: true }, 200, h);
    }

    // ---- buyer: sign in ----
    if (P === '/login' && M === 'POST') {
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'Something went wrong. Please try again.' }, 400, h); }
      const email = clip(b.email, 120).toLowerCase(), pw = String(b.password || '');
      if (!await limit(env, 'rll:' + ip, 20, 900)) return json({ error: 'Too many tries. Please wait 15 minutes.' }, 429, h);
      const a = JSON.parse(await env.ORDERS.get('a:' + email) || 'null');
      if (!a || !same(await hashPassword(pw, a.salt), a.hash)) return json({ error: 'That email and password do not match.' }, 401, h);
      if (a.status === 'pending') return json({ error: 'Your account is waiting for approval. We will contact you once it is approved.' }, 403, h);
      if (a.status !== 'approved') return json({ error: 'Your account is not active. Please contact us.' }, 403, h);
      const token = 'xks_' + randHex(24);
      await env.ORDERS.put('s:' + token, a.email, { expirationTtl: 30 * 86400 });
      return json({ ok: true, token, account: publicAccount(a) }, 200, h);
    }

    // ---- buyer: who am I + prices ----
    if (P === '/me' && M === 'GET') {
      const a = await buyer(req, env);
      if (!a) return json({ error: 'signed out' }, 401, h);
      let prices = null; try { prices = await openPrices(env); } catch (e) { prices = null; }
      return json({ ok: true, account: publicAccount(a), prices, pay: payInfo(env) }, 200, h);
    }
    if (P === '/logout' && M === 'POST') {
      const m = /^Bearer (xks_[A-Za-z0-9]+)$/.exec(req.headers.get('Authorization') || '');
      if (m) await env.ORDERS.delete('s:' + m[1]);
      return json({ ok: true }, 200, h);
    }

    // ---- buyer: place order (signed in) ----
    if (P === '/order' && M === 'POST') {
      const a = await buyer(req, env);
      if (!a) return json({ error: 'Please sign in to place an order.' }, 401, h);
      let b; try { b = await body(req, 40000); } catch (e) { return json({ error: 'That order is too large. Please send it on WhatsApp.' }, 413, h); }
      const note = clip(b.note, 1000);
      const items = (Array.isArray(b.items) ? b.items : []).slice(0, 150).map(x => ({
        d: clip(x.d, 80), m: clip(x.m, 20), c: clip(x.c, 40), p: clip(x.p, 30), g: clip(x.g, 20),
        b: num(x.b), i: clip(x.i, 8), pr: num(x.pr), gt: [0, 1, 2].includes(+x.gt) ? +x.gt : 0,
        n: Math.max(1, Math.min(100, parseInt(x.n, 10) || 1)), q: Math.max(0, parseInt(x.q, 10) || 0),
      })).filter(x => x.d);
      if (!items.length) return json({ error: 'Your list is empty.' }, 400, h);
      if (!await limit(env, 'rl:' + a.email, 10, 3600)) return json({ error: 'Too many orders in the last hour. Please message us on WhatsApp.' }, 429, h);
      const held = await heldLoad(env), hm = heldMap(held);
      const taken = items.filter(x => x.q && (hm[sigOf(x)] || 0) + x.n > x.q);
      if (taken.length) return json({ error: 'Some units on your list were just ordered by another buyer. They have been removed from your list. Please check it and send again.', taken: taken.map(sigOf) }, 409, h);
      for (const x of items) delete x.q;
      const stamp = new Date().toISOString();
      const id = 'W' + stamp.slice(2, 10).replace(/-/g, '') + '-' + Math.random().toString(36).slice(2, 6).toUpperCase();
      const order = { id, at: stamp, name: a.name, phone: a.phone, email: a.email, company: a.business, note, items,
        whatsapp: a.whatsapp, address: a.address, customerCountry: a.country, account: a.email,
        units: items.reduce((s, x) => s + x.n, 0), total: items.reduce((s, x) => s + (x.pr || 0) * x.n, 0),
        country: req.headers.get('CF-IPCountry') || '' };
      await env.ORDERS.put('o:' + stamp + ':' + id, JSON.stringify(order), { expirationTtl: 90 * 86400 });
      for (const x of items) held.push({ k: sigOf(x), n: x.n, o: 'o:' + stamp + ':' + id, at: stamp });
      await env.ORDERS.put('held', JSON.stringify(held)); await bump(env);
      return json({ ok: true, id }, 200, h);
    }

    if (P === '/my/orders' && M === 'GET') { // a signed-in buyer's own orders, newest first
      const a = await buyer(req, env);
      if (!a) return json({ error: 'signed out' }, 401, h);
      const out = []; let cursor;
      do {
        const r = await env.ORDERS.list({ prefix: 'o:', cursor });
        for (const k of r.keys) { const v = await env.ORDERS.get(k.name); if (!v) continue; const o = JSON.parse(v); if (o.account === a.email) out.push({ id: o.id, at: o.at, units: o.units, total: o.total, st: o.st || 'new', inv: o.inv || '', items: o.items }); }
        cursor = r.list_complete ? null : r.cursor;
      } while (cursor);
      return json({ ok: true, orders: out.reverse().slice(0, 50) }, 200, h);
    }
    if (P === '/held' && M === 'GET') return json({ ok: true, held: heldMap(await heldLoad(env)) }, 200, h); // public: which listed units are on hold (no prices, no buyer details)

    // ---- owner (READ_KEY): orders, accounts, approvals ----
    if (P === '/orders' && M === 'GET') {
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      const since = url.searchParams.get('since') || '';
      const out = []; let cursor;
      do {
        const r = await env.ORDERS.list({ prefix: 'o:', cursor });
        for (const k of r.keys) {
          if (since && k.name <= 'o:' + since) continue;
          const v = await env.ORDERS.get(k.name);
          if (v) out.push({ ...JSON.parse(v), key: k.name });
        }
        cursor = r.list_complete ? null : r.cursor;
      } while (cursor && out.length < 500);
      return json({ orders: out }, 200, h);
    }
    if (P === '/accounts' && M === 'GET') {
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      const out = []; let cursor;
      do {
        const r = await env.ORDERS.list({ prefix: 'a:', cursor });
        for (const k of r.keys) { const v = await env.ORDERS.get(k.name); if (v) out.push(adminAccount(JSON.parse(v))); }
        cursor = r.list_complete ? null : r.cursor;
      } while (cursor && out.length < 2000);
      return json({ accounts: out }, 200, h);
    }
    if (P === '/accounts/status' && M === 'POST') { // {email, status: approved|rejected|pending}
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'bad body' }, 400, h); }
      const r = await setAccountStatus(env, b.email, String(b.status || ''));
      return r.error ? json({ error: r.error }, r.code, h) : json(r, 200, h);
    }
    if (P === '/accounts/password' && M === 'POST') { // owner sets a temporary password: {email, password}
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'bad body' }, 400, h); }
      const email = clip(b.email, 120).toLowerCase(), pw = String(b.password || '');
      const a = JSON.parse(await env.ORDERS.get('a:' + email) || 'null');
      if (!a) return json({ error: 'no such account' }, 404, h);
      if (pw.length < 8) return json({ error: 'password too short' }, 400, h);
      a.salt = randHex(16); a.hash = await hashPassword(pw, a.salt);
      await env.ORDERS.put('a:' + email, JSON.stringify(a));
      return json({ ok: true }, 200, h);
    }

    // ---- phone intake: the intake PC posts each phone it reads; the ledger sync collects them for review ----
    if (P === '/intake/key' && M === 'POST') { // sync key only: issue the key the intake PC uses (replaces the old one)
      if (!isKey(req, env)) return json({ error: 'unauthorized' }, 401, h);
      const key = 'xki_' + randHex(20);
      await env.ORDERS.put('intake:key', key);
      return json({ ok: true, key }, 200, h);
    }
    if (P === '/intake' && M === 'POST') { // intake key (or owner): one read phone
      const auth = req.headers.get('Authorization') || '', ik = await env.ORDERS.get('intake:key');
      if (!((ik && same(auth, 'Bearer ' + ik)) || await isAdmin(req, env))) return json({ error: 'unauthorized' }, 401, h);
      let b; try { b = await body(req, 8000); } catch (e) { return json({ error: 'bad body' }, 400, h); }
      const digits = v => String(v || '').replace(/\D/g, '').slice(0, 17);
      const imei = digits(b.imei), serial = clip(b.serial, 40).toUpperCase().replace(/[^A-Z0-9]/g, '');
      const ident = imei || serial;
      if (!ident || (imei && imei.length < 14)) return json({ error: 'need an IMEI or serial' }, 400, h);
      const num = v => (v === '' || v == null || isNaN(+v)) ? null : +v;
      const rec = { id: 'in_' + ident, at: new Date().toISOString(), device: clip(b.device, 80), memory: clip(b.memory, 20), color: clip(b.color, 40),
        imei, imei2: digits(b.imei2), serial, modelNumber: clip(b.modelNumber, 30), productType: clip(b.productType, 30), os: clip(b.os, 40),
        activation: clip(b.activation, 40), battery: num(b.battery), cycles: num(b.cycles), carrier: clip(b.carrier, 60), check: clip(b.check, 600),
        grade: clip(b.grade, 20), notes: clip(b.notes, 300), flags: clip(Array.isArray(b.flags) ? b.flags.join(', ') : b.flags, 400), review: !!b.review,
        deviceType: clip(b.deviceType, 20), carrierCheck: b.carrierCheck && typeof b.carrierCheck === 'object' ? clip(JSON.stringify(b.carrierCheck), 1500) : clip(b.carrierCheck, 1500),
        locked: !!b.locked, platform: clip(b.platform, 20), station: clip(b.station, 40) };
      await env.ORDERS.put('i:' + ident, JSON.stringify(rec)); await bump(env);
      return json({ ok: true, id: rec.id }, 200, h);
    }
    if (P === '/intake' && M === 'GET') {
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      const since = url.searchParams.get('since') || '';
      const out = []; let cursor;
      do {
        const r = await env.ORDERS.list({ prefix: 'i:', cursor });
        for (const k of r.keys) { const v = await env.ORDERS.get(k.name); if (v) { const o = JSON.parse(v); if (!since || o.at > since) out.push(o); } }
        cursor = r.list_complete ? null : r.cursor;
      } while (cursor && out.length < 1000);
      return json({ intake: out }, 200, h);
    }

    // ---- owner sign-in for the admin page ----
    if (P === '/admin/setup-code' && M === 'POST') { // sync key only: issue a one-time code so the owner can choose a password
      if (!isKey(req, env)) return json({ error: 'unauthorized' }, 401, h);
      const code = randHex(6);
      await env.ORDERS.put('adm:setup', code, { expirationTtl: 86400 });
      return json({ ok: true, code }, 200, h);
    }
    if (P === '/admin/state' && M === 'GET') return json({ ok: true, hasPassword: !!(await env.ORDERS.get('adm:pw')) }, 200, h);
    if (P === '/admin/setup' && M === 'POST') { // {code, password}: owner chooses the admin password
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'Something went wrong.' }, 400, h); }
      if (!await limit(env, 'rla:' + ip, 10, 900)) return json({ error: 'Too many tries. Please wait 15 minutes.' }, 429, h);
      const code = await env.ORDERS.get('adm:setup'), pw = String(b.password || '');
      if (!code || !same(String(b.code || '').trim().toLowerCase(), code)) return json({ error: 'That setup code is not valid or has expired.' }, 403, h);
      if (pw.length < 10 || pw.length > 200) return json({ error: 'Please choose a password of at least 10 characters.' }, 400, h);
      const salt = randHex(16);
      await env.ORDERS.put('adm:pw', JSON.stringify({ salt, hash: await hashPassword(pw, salt) }));
      await env.ORDERS.delete('adm:setup');
      const token = 'xka_' + randHex(24);
      await env.ORDERS.put('as:' + token, '1', { expirationTtl: 30 * 86400 });
      return json({ ok: true, token }, 200, h);
    }
    if (P === '/admin/login' && M === 'POST') {
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'Something went wrong.' }, 400, h); }
      if (!await limit(env, 'rla:' + ip, 10, 900)) return json({ error: 'Too many tries. Please wait 15 minutes.' }, 429, h);
      const rec = JSON.parse(await env.ORDERS.get('adm:pw') || 'null');
      if (!rec || !same(await hashPassword(String(b.password || ''), rec.salt), rec.hash)) return json({ error: 'That password is not right.' }, 401, h);
      const token = 'xka_' + randHex(24);
      await env.ORDERS.put('as:' + token, '1', { expirationTtl: 30 * 86400 });
      return json({ ok: true, token }, 200, h);
    }
    if (P === '/admin/logout' && M === 'POST') {
      const m = /^Bearer (xka_[a-f0-9]+)$/.exec(req.headers.get('Authorization') || '');
      if (m) await env.ORDERS.delete('as:' + m[1]);
      return json({ ok: true }, 200, h);
    }
    if (P === '/orders/status' && M === 'POST') { // {key, st: new|confirmed|cancelled} — the admin page's own marker
      if (!await isAdmin(req, env)) return json({ error: 'unauthorized' }, 401, h);
      let b; try { b = await body(req, 2000); } catch (e) { return json({ error: 'bad body' }, 400, h); }
      const r = await setOrderStatus(env, b.key, b.st, b.inv);
      return r.error ? json({ error: r.error }, r.code, h) : json(r, 200, h);
    }

    return json({ ok: true, service: 'XK Distribution orders' }, 200, h);
  },
};
