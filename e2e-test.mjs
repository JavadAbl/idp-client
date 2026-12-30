#!/usr/bin/env node
/**
 * End-to-end test suite for the IdP test client (idp-client).
 *
 * Drives every feature documented in README.md against a live IdP
 * (http://localhost:3000) and a live client backend (http://localhost:3001):
 *
 *   Dashboard assets + security headers + host/origin guards
 *   OIDC SSO login (code + PKCE via the client's /login → /callback)
 *   Session view, UserInfo, JWKS relay, protected route (401 / 403 / 200)
 *   Refresh rotation + claims-updated broker event flag
 *   Service API: users, catalog, roles, claims, user roles, pagination,
 *                validation errors, untrusted-write 403
 *   RabbitMQ: publish catalog + iam.user.claims.updated + iam.session.revoked
 *   Back-channel logout delivery (IdP → client) + malformed requests
 *   Logout redirect to IdP end-session, confirm ("yes" → IdP session + grants
 *   gone, registry/audit/broker/back-channel reconciled; "no" → survives)
 *
 * Usage: node e2e-test.mjs
 * Requires the client to be running (npm start). The IdP defaults to
 * http://localhost:3000; set E2E_IDP (e.g. https://idp.atie-sazan.com) to run
 * the suite against a deployed IdP.
 */
import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';

const CLIENT = process.env.E2E_CLIENT ?? 'http://localhost:3001';
const IDP = process.env.E2E_IDP ?? 'http://localhost:3000';
const ADMIN_USER = process.env.IDP_ADMIN_USERNAME ?? 'admin';
const ADMIN_PASS = process.env.IDP_ADMIN_PASSWORD ?? 'admin';
const CLIENT_ID = 'test-client';
const NAMESPACE = 'testclient';
const REQUIRED_CLAIM = NAMESPACE + '.demo.read';
const BACKCHANNEL_URI = CLIENT + '/backchannel-logout';

const results = [];
let currentSection = '';
function section(name) {
  currentSection = name;
  console.log('\n── ' + name + ' ──');
}
function ok(label, cond, detail = '') {
  results.push({ section: currentSection, label, ok: !!cond });
  console.log(`${cond ? '✅' : '❌'} ${label}${detail ? ' — ' + detail : ''}`);
  return !!cond;
}
function must(cond, label, detail) {
  if (!ok(label, cond, detail)) throw new Error('FATAL: ' + label + (detail ? ' — ' + detail : ''));
}
const json = async (res) => { try { return await res.json(); } catch { return undefined; } };

// ── cookie jar (browser-like; shared across ports on localhost) ────────────
function newJar() {
  const cookies = new Map(); // key name|path → { value, path }
  return {
    store(res, url) {
      const lines = res.headers.getSetCookie?.() ?? [];
      for (const line of lines) {
        const [pair, ...attrs] = line.split(';').map((s) => s.trim());
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        let path = '/';
        for (const attr of attrs) {
          if (/^path=/i.test(attr)) path = attr.slice(5) || '/';
        }
        if (value === '' || /max-age=0/i.test(line)) cookies.delete(name + '|' + path);
        else cookies.set(name + '|' + path, { name, value, path });
      }
      return res;
    },
    header(url) {
      const pathname = new URL(url).pathname;
      return [...cookies.values()]
        .filter((c) => pathname.startsWith(c.path))
        .map((c) => c.name + '=' + c.value)
        .join('; ');
    },
    clear() { cookies.clear(); },
    entries() { return [...cookies.entries()]; },
  };
}

async function request(jar, method, url, { form, jsonBody, headers = {}, redirect = 'manual' } = {}) {
  const h = { ...headers };
  const cookie = jar.header(url);
  if (cookie) h.cookie = cookie;
  let body;
  if (form) {
    h['content-type'] = 'application/x-www-form-urlencoded';
    body = new URLSearchParams(form).toString();
  } else if (jsonBody !== undefined) {
    h['content-type'] = 'application/json';
    body = JSON.stringify(jsonBody);
  }
  const res = await fetch(url, { method, headers: h, body, redirect });
  jar.store(res, url);
  return res;
}

function rawRequest(method, url, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    req.end();
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, timeout = 5000, step = 200) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    try { if (await fn()) return true; } catch {}
    await sleep(step);
  }
  return false;
}

// ── IdP admin helpers ──────────────────────────────────────────────────────
let adminToken;
async function admin(method, path, body) {
  if (!adminToken) throw new Error('no admin token');
  const res = await fetch(IDP + path, {
    method,
    headers: {
      authorization: 'Bearer ' + adminToken,
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data; try { data = text ? JSON.parse(text) : undefined; } catch { data = text; }
  return { status: res.status, data };
}

async function getClientRow() {
  const list = await admin('GET', '/api/Clients');
  const rows = Array.isArray(list.data) ? list.data : Array.isArray(list.data?.items) ? list.data.items : [];
  return rows.find((c) => c.clientId === CLIENT_ID);
}

// ── OIDC login through the client (browser-like, manual redirects) ──────────
async function ssoLogin(jar, username, password, { force = false } = {}) {
  const start = await request(jar, 'POST', CLIENT + (force ? '/login?reauth=1' : '/login'), {
    headers: { origin: CLIENT },
  });
  if (start.status !== 303) return { error: 'start', status: start.status, body: await start.text() };
  const authUrl = start.headers.get('location');
  if (!authUrl) return { error: 'no auth location' };

  let res = await request(jar, 'GET', authUrl);
  let location = res.headers.get('location');
  if (res.status !== 303 || !location) return { error: 'auth', status: res.status };

  // IdP may redirect straight to the callback (silent SSO) or to /interaction/:uid.
  let lastUrl = new URL(location, IDP).href;
  if (lastUrl.includes('/interaction/')) {
    // GET the login page (or silent SSO auto-finish)
    res = await request(jar, 'GET', lastUrl);
    location = res.headers.get('location');
    if (res.status === 303 && location) {
      lastUrl = new URL(location, IDP).href;
    } else {
      // login form rendered → submit credentials on the SAME interaction URL
      const submit = await request(jar, 'POST', lastUrl, {
        form: { username, password },
        headers: { origin: IDP },
      });
      if (submit.status !== 303) {
        const html = await submit.text();
        return { error: 'login-submit', status: submit.status, html: html.slice(0, 300) };
      }
      lastUrl = new URL(submit.headers.get('location'), IDP).href;
    }
    // Follow IdP redirects (resume → /oidc/auth/:uid → client /callback).
    while (lastUrl.startsWith(IDP)) {
      res = await request(jar, 'GET', lastUrl);
      location = res.headers.get('location');
      if (res.status !== 303 || !location) break;
      lastUrl = new URL(location, IDP).href;
    }
  }

  if (!lastUrl.startsWith(CLIENT + '/callback')) {
    return { error: 'unexpected redirect', lastUrl, status: res.status };
  }
  const callbackUrl = lastUrl;
  const cb = await request(jar, 'GET', callbackUrl);
  if (cb.status !== 303) return { error: 'callback', status: cb.status, body: await cb.text() };
  return { callbackUrl, finalLocation: cb.headers.get('location'), status: cb.status };
}

function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function decodeJwt(token) {
  const [h, p] = token.split('.');
  return { header: JSON.parse(Buffer.from(h, 'base64url')), payload: JSON.parse(Buffer.from(p, 'base64url')) };
}

// ════════════════════════════════════════════════════════════════════════════
const stamp = Date.now().toString(36);
const username = 'e2e_' + stamp;
const password = 'E2e-Password-' + stamp;
let userId;
let roleId;
let originalClient; // for restore
let adminClientRow;
let createdRole = false;

try {
  // ── 0. IdP bootstrap ─────────────────────────────────────────────────────
  section('0. IdP availability & admin token');
  const health = await fetch(IDP + '/api/health');
  must(health.ok, 'IdP /api/health responds 200');
  const targetId = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(new URL(IDP).hostname) ? 'local' : 'deploy';
  const selectRes = await fetch(CLIENT + '/select', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/x-www-form-urlencoded' },
    body: 'target=' + targetId, redirect: 'manual',
  });
  must(selectRes.status === 303, 'client /select switches to ' + targetId + ' IdP', String(selectRes.status));
  const statusRes = await fetch(CLIENT + '/api/status');
  const status0 = await json(statusRes);
  must(statusRes.status === 200 && status0.idp.ok, 'client /api/status reports IdP connected');
  ok('status has required claim + resource', status0.required === REQUIRED_CLAIM && status0.resource === IDP + '/rs/' + NAMESPACE,
    `${status0.required} · ${status0.resource}`);
  ok('status starts signed out', status0.session === null);

  const tokenRes = await fetch(IDP + '/api/auth/admin-token', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
  });
  const tokenData = await json(tokenRes);
  adminToken = tokenData?.token;
  must(!!adminToken, 'IdP admin token acquired');

  adminClientRow = await getClientRow();
  must(!!adminClientRow, 'test-client registered at IdP');
  originalClient = {
    trusted: adminClientRow.trusted,
    backchannelLogoutUris: adminClientRow.backchannelLogoutUris,
  };
  ok('test-client is trusted (expected for service writes)', adminClientRow.trusted === true);
  ok('test-client namespace = testclient', adminClientRow.serviceNamespace === NAMESPACE);

  // ── 1. Dashboard assets & guards ─────────────────────────────────────────
  section('1. Dashboard assets, headers & guards');
  for (const [path, type] of [
    ['/', 'text/html'], ['/app.js', 'text/javascript'], ['/style.css', 'text/css'],
    ['/users', 'text/html'], ['/users.js', 'text/javascript'],
  ]) {
    const r = await fetch(CLIENT + path);
    ok(`GET ${path} 200 (${type})`, r.status === 200 && (r.headers.get('content-type') ?? '').includes(type));
    ok(`  ${path} security headers`, r.headers.get('x-content-type-options') === 'nosniff' &&
      (r.headers.get('content-security-policy') ?? '').includes("default-src 'self'"));
  }
  const html = await (await fetch(CLIENT + '/')).text();
  ok('dashboard markup has sign-in / protected / service / broker sections',
    html.includes('Sign in') && html.includes('Sign out') && html.includes('Test protected route') &&
    html.includes('Create user') && html.includes('Publish demo catalog'));
  const usersHtml = await (await fetch(CLIENT + '/users')).text();
  ok('users page has create form, user table, search, and pagination',
    usersHtml.includes('id="create-user"') && usersHtml.includes('id="users-body"') &&
    usersHtml.includes('id="user-search"') && usersHtml.includes('id="next-page"') &&
    usersHtml.includes('button type="submit" class="primary"'));
  ok('dashboard links to namespace user management', html.includes('href="/users"'));

  const badHost = await rawRequest('GET', CLIENT + '/api/status', { host: 'evil.example' });
  ok('wrong Host header → 400', badHost.status === 400, String(badHost.status));

  const crossOrigin = await fetch(CLIENT + '/api/refresh', { method: 'POST', headers: { origin: 'http://evil.example' } });
  ok('cross-origin POST /api/refresh → 403', crossOrigin.status === 403, String(crossOrigin.status));

  const unknown = await fetch(CLIENT + '/api/nope');
  ok('unknown API route → 404', unknown.status === 404, String(unknown.status));

  // ── 2. Signed-out endpoints ──────────────────────────────────────────────
  section('2. Signed-out behavior');
  let r = await fetch(CLIENT + '/api/protected');
  ok('signed-out /api/protected → 401', r.status === 401, String(r.status));
  r = await fetch(CLIENT + '/api/userinfo');
  ok('signed-out /api/userinfo → 401', r.status === 401, String(r.status));
  r = await fetch(CLIENT + '/api/refresh', { method: 'POST', headers: { origin: CLIENT } });
  ok('signed-out /api/refresh → 401', r.status === 401, String(r.status));

  const jwksRes = await fetch(CLIENT + '/api/jwks');
  const jwks = await json(jwksRes);
  ok('GET /api/jwks relays ES256 keys', jwksRes.status === 200 && Array.isArray(jwks?.keys) && jwks.keys.some((k) => k.kty === 'EC'));

  const badCallback = await fetch(CLIENT + '/callback?state=invalid&code=x');
  ok('GET /callback with unknown state → 400', badCallback.status === 400, String(badCallback.status));

  // ── 3. Service API (Basic auth, loopback) ────────────────────────────────
  section('3. Service API reads');
  const catalogPublish = await fetch(CLIENT + '/api/broker/publish', {
    method: 'POST', headers: { origin: CLIENT },
  });
  ok('publish demo catalog before role tests', catalogPublish.status === 200, String(catalogPublish.status));
  let catalog;
  const catalogReady = await waitFor(async () => {
    r = await fetch(CLIENT + '/api/service/catalog');
    catalog = await json(r);
    return r.status === 200 && catalog?.items?.some((e) => e.key === REQUIRED_CLAIM);
  });
  ok('GET /api/service/catalog 200 and contains demo.read',
    catalogReady, `count=${catalog?.totalCount}`);
  r = await fetch(CLIENT + '/api/service/roles');
  const rolesPage = await json(r);
  ok('GET /api/service/roles paginated', r.status === 200 && Array.isArray(rolesPage?.items) && typeof rolesPage.totalCount === 'number');
  r = await fetch(CLIENT + '/api/service/users?page=1&pageSize=5');
  const usersPage = await json(r);
  ok('GET /api/service/users paginated', r.status === 200 && Array.isArray(usersPage?.items) && typeof usersPage.totalCount === 'number');

  r = await fetch(CLIENT + '/api/service/users?page=0');
  ok('GET users page=0 → 400', r.status === 400, String(r.status));
  r = await fetch(CLIENT + '/api/service/users?pageSize=101');
  ok('GET users pageSize=101 → 400', r.status === 400, String(r.status));
  r = await fetch(CLIENT + '/api/service/nope');
  ok('unknown service route → 404', r.status === 404, String(r.status));

  // ── 4. Create user through the trusted client ────────────────────────────
  section('4. Create user (trusted service write)');
  const badUser = await fetch(CLIENT + '/api/service/users', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'short', password: 'short' }),
  });
  ok('create user with short password → 400', badUser.status === 400, String(badUser.status));

  const createUser = await fetch(CLIENT + '/api/service/users', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ username, password, email: username + '@example.test', displayName: 'E2E User' }),
  });
  const createdUser = await json(createUser);
  userId = createdUser?.id;
  must(createUser.status === 201 && !!userId, 'POST /api/service/users → 201', JSON.stringify(createdUser));
  ok('created user is local, active, member of testclient',
    createdUser.source === 'local' && createdUser.status === 'active' &&
    Array.isArray(createdUser.namespaces) && createdUser.namespaces.includes(NAMESPACE));

  r = await fetch(CLIENT + '/api/service/users?page=1&pageSize=5&search=' + encodeURIComponent(username));
  const searchedUsers = await json(r);
  ok('GET /api/service/users forwards search',
    r.status === 200 && searchedUsers?.items?.some((item) => item.id === userId));

  let enabledStatus;
  try {
    const disable = await fetch(CLIENT + '/api/service/users/' + userId + '/status', {
      method: 'PATCH', headers: { origin: CLIENT, 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'disabled' }),
    });
    const disabled = await json(disable);
    ok('disable user in this namespace', disable.status === 200 && disabled?.status === 'disabled', String(disable.status));

    r = await fetch(CLIENT + '/api/service/users?page=1&pageSize=5&search=' + encodeURIComponent(username));
    const disabledPage = await json(r);
    const disabledRow = disabledPage?.items?.find((item) => item.id === userId);
    ok('disabled user appears in search with disabled effective access',
      r.status === 200 && disabledRow?.namespaceStatus === 'disabled' && disabledRow?.effectiveStatus === 'disabled');
  } finally {
    const enable = await fetch(CLIENT + '/api/service/users/' + userId + '/status', {
      method: 'PATCH', headers: { origin: CLIENT, 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'active' }),
    });
    enabledStatus = await json(enable);
    ok('re-enable user in this namespace', enable.status === 200 && enabledStatus?.status === 'active', String(enable.status));
  }

  r = await fetch(CLIENT + '/api/service/users?page=1&pageSize=5&search=' + encodeURIComponent(username));
  const enabledPage = await json(r);
  const enabledRow = enabledPage?.items?.find((item) => item.id === userId);
  ok('enabled user appears in search with active effective access',
    r.status === 200 && enabledRow?.namespaceStatus === 'active' && enabledRow?.effectiveStatus === 'active');

  const dupUser = await fetch(CLIENT + '/api/service/users', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  ok('duplicate username → 409 relayed', dupUser.status === 409, String(dupUser.status));

  // user reads
  r = await fetch(CLIENT + '/api/service/users/' + userId + '/claims');
  const claimsView = await json(r);
  ok('GET user claims 200 (empty initially)', r.status === 200 && Array.isArray(claimsView?.claims) && claimsView.claims.length === 0);
  r = await fetch(CLIENT + '/api/service/users/' + userId + '/roles');
  const rolesView = await json(r);
  ok('GET user roles 200 (empty initially)', r.status === 200 && Array.isArray(rolesView) && rolesView.length === 0);
  r = await fetch(CLIENT + '/api/service/users/' + crypto.randomUUID() + '/claims');
  ok('GET claims for non-member user → 401', r.status === 401, String(r.status));

  // ── 5. Role lifecycle ────────────────────────────────────────────────────
  section('5. Role management lifecycle');
  const roleName = 'e2e-role-' + stamp;
  let cr = await fetch(CLIENT + '/api/service/roles', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ name: roleName, claimKeys: [REQUIRED_CLAIM], description: 'e2e role' }),
  });
  let role = await json(cr);
  roleId = role?.id;
  createdRole = cr.status === 201 && !!roleId;
  must(createdRole, 'POST role → 201', JSON.stringify(role));
  ok('role carries namespace + claim key', role.namespace === NAMESPACE && role.claims?.includes(REQUIRED_CLAIM));

  // duplicate role name
  cr = await fetch(CLIENT + '/api/service/roles', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ name: roleName, claimKeys: [REQUIRED_CLAIM] }),
  });
  ok('duplicate role name rejected (400/409)', [400, 409].includes(cr.status), String(cr.status));

  // foreign claim key
  cr = await fetch(CLIENT + '/api/service/roles', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'e2e-foreign-' + stamp, claimKeys: ['other.demo.read'] }),
  });
  ok('foreign-namespace claim key rejected → 400', cr.status === 400, String(cr.status));

  // patch role
  cr = await fetch(CLIENT + '/api/service/roles/' + roleId, {
    method: 'PATCH', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ name: roleName, description: 'updated', claimKeys: [REQUIRED_CLAIM] }),
  });
  ok('PATCH role 200', cr.status === 200, String(cr.status));

  // assign role
  cr = await fetch(CLIENT + '/api/service/roles/' + roleId + '/assign', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ userIds: [userId], reason: 'e2e assign' }),
  });
  const assign = await json(cr);
  ok('assign role → 200 with assigned=1', cr.status === 200 && assign?.assigned === 1, JSON.stringify(assign));

  r = await fetch(CLIENT + '/api/service/users/' + userId + '/roles');
  const ur = await json(r);
  ok('user roles now includes the role', r.status === 200 && ur?.some((x) => x.id === roleId || x.roleId === roleId), JSON.stringify(ur).slice(0, 200));

  r = await fetch(CLIENT + '/api/service/users/' + userId + '/claims');
  const uc = await json(r);
  ok('role-sourced claim visible on user claims (grantedBy role:...)',
    r.status === 200 && uc.claims?.some((c) => c.claimKey === REQUIRED_CLAIM && String(c.grantedBy).startsWith('role:')));

  // assign to a non-related user → skipped, not thrown
  cr = await fetch(CLIENT + '/api/service/roles/' + roleId + '/assign', {
    method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
    body: JSON.stringify({ userIds: ['00000000-0000-0000-0000-000000000000'] }),
  });
  const skip = await json(cr);
  ok('assign unknown user → skipped (not 500)', cr.status === 200 && Array.isArray(skip?.skipped) && skip.skipped.length === 1, JSON.stringify(skip));

  // unassign
  cr = await fetch(CLIENT + '/api/service/roles/' + roleId + '/assign/' + userId, {
    method: 'DELETE', headers: { origin: CLIENT },
  });
  ok('unassign role → 204', cr.status === 204, String(cr.status));
  r = await fetch(CLIENT + '/api/service/users/' + userId + '/roles');
  ok('user roles empty after unassign', r.status === 200 && (await json(r)).length === 0);

  // ── 6. SSO login through the client ──────────────────────────────────────
  section('6. OIDC SSO login through the client');
  const jar = newJar();
  const login = await ssoLogin(jar, createdUser.username, password);
  must(!login.error, 'client /login → IdP → interaction → /callback completes', JSON.stringify(login));
  ok('callback redirects back to dashboard', login.finalLocation === '/');

  r = await request(jar, 'GET', CLIENT + '/api/status');
  const loggedIn = await json(r);
  ok('status shows signed-in session', r.status === 200 && loggedIn?.session &&
    loggedIn.session.identity.preferred_username === createdUser.username, JSON.stringify(loggedIn?.session?.identity));
  ok('session has audience + expiry + refresh available',
    loggedIn.session.audience === IDP + '/rs/' + NAMESPACE && !!loggedIn.session.expiresAt && loggedIn.session.refreshAvailable === true);

  // token-level checks via JWKS are implicit (client validated id/access tokens to create the session)

  // ── 7. UserInfo & protected route (403, then grant → 200) ────────────────
  section('7. UserInfo, protected route, grants & refresh');
  r = await request(jar, 'GET', CLIENT + '/api/userinfo');
  const ui = await json(r);
  ok('GET /api/userinfo 200 with matching sub', r.status === 200 && ui?.sub === userId, `sub=${ui?.sub}`);
  ok('UserInfo returns profile claims (username/name/email)',
    ui?.preferred_username === createdUser.username && ui?.name === 'E2E User' && ui?.email === username + '@example.test');

  r = await request(jar, 'GET', CLIENT + '/api/protected');
  ok('protected with no grant → 403 insufficient_claims', r.status === 403 && (await json(r))?.error === 'insufficient_claims', String(r.status));

  // Grant the claim at the IdP (admin) → broker event → claimsUpdated flag
  const grantRes = await admin('POST', `/api/users/${userId}/claims`, { claimKey: REQUIRED_CLAIM, reason: 'e2e' });
  must(grantRes.status === 204, 'IdP admin grant → 204', String(grantRes.status));

  const flagged = await waitFor(async () => {
    const s = await json(await request(jar, 'GET', CLIENT + '/api/status'));
    return s?.session?.claimsUpdated === true;
  }, 5000);
  ok('broker iam.user.claims.updated flags session claimsUpdated', flagged);

  const beforeRefresh = await json(await request(jar, 'GET', CLIENT + '/api/status'));
  ok('old token still has no grant before refresh', beforeRefresh.session.claims.length === 0);

  r = await request(jar, 'POST', CLIENT + '/api/refresh', { headers: { origin: CLIENT } });
  const refreshed = await json(r);
  ok('POST /api/refresh 200 and token now carries the claim',
    r.status === 200 && refreshed?.claims?.includes(REQUIRED_CLAIM) && refreshed.claimsUpdated === false,
    JSON.stringify(refreshed?.claims));

  r = await request(jar, 'GET', CLIENT + '/api/protected');
  const prot = await json(r);
  ok('protected route → 200 allowed', r.status === 200 && prot?.allowed === true && prot?.subject === userId, JSON.stringify(prot));

  // rotate again to confirm repeated refresh works
  r = await request(jar, 'POST', CLIENT + '/api/refresh', { headers: { origin: CLIENT } });
  ok('second refresh still 200 with claim', r.status === 200 && (await json(r))?.claims?.includes(REQUIRED_CLAIM));

  // ── 8. RabbitMQ: publish catalog ─────────────────────────────────────────
  section('8. RabbitMQ publish & status');
  const pub = await request(jar, 'GET', CLIENT + '/api/status');
  const st = await json(pub);
  must(st?.broker?.connected === true, 'broker reports connected');
  r = await request(jar, 'POST', CLIENT + '/api/broker/publish', { headers: { origin: CLIENT } });
  const pubData = await json(r);
  ok('POST /api/broker/publish 200 with lastPublished set', r.status === 200 && !!pubData?.lastPublished, JSON.stringify(pubData?.lastPublished));
  r = await request(jar, 'GET', CLIENT + '/api/status');
  const afterPub = await json(r);
  ok('status still shows broker connected + catalog entry intact',
    afterPub.broker.connected && afterPub.catalog.some((c) => c.claim === 'demo/read'));
  r = await request(jar, 'GET', CLIENT + '/api/service/catalog');
  ok('read catalog after publish → demo.read approved', r.status === 200 && (await json(r)).items.some((e) => e.key === REQUIRED_CLAIM));

  // ── 9. Back-channel logout ───────────────────────────────────────────────
  section('9. Back-channel logout & broker session revoke');
  // client /backchannel-logout guards
  r = await fetch(CLIENT + '/backchannel-logout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  ok('backchannel with wrong content-type → 400', r.status === 400, String(r.status));
  r = await fetch(CLIENT + '/backchannel-logout', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'logout_token=not-a-jwt',
  });
  ok('backchannel with invalid token → 400', r.status === 400, String(r.status));
  r = await fetch(CLIENT + '/backchannel-logout', { method: 'POST' });
  ok('backchannel with no body → 400', r.status === 400, String(r.status));

  // register the backchannel URI on the client at the IdP
  const patch = await admin('PATCH', `/api/Clients/${adminClientRow.id}`, { backchannelLogoutUris: [BACKCHANNEL_URI] });
  must(patch.status === 200 || patch.status === 204, 'register backchannelLogoutUri on test-client', String(patch.status));

  // find this user's active session sid at the IdP
  const sessions = await admin('GET', '/api/sessions');
  const mine = (sessions.data ?? []).filter((s) => s.userId === userId && s.status === 'active');
  must(mine.length >= 1, 'IdP shows the user session active', `count=${mine.length}`);
  const sid = mine[0].id;

  const revoke = await admin('POST', `/api/sessions/${sid}/revoke`);
  must(revoke.status === 204, 'IdP admin revoke session → 204', String(revoke.status));

  // client receives backchannel POST → marks sid denied / drops session
  const denied = await waitFor(async () => {
    const resp = await request(jar, 'GET', CLIENT + '/api/protected');
    return resp.status === 401;
  }, 5000);
  ok('after revoke, client /api/protected → 401', denied);
  const afterRevokeStatus = await json(await request(jar, 'GET', CLIENT + '/api/status'));
  ok('client session cleared after revocation', afterRevokeStatus.session === null);

  // audit trail at IdP records the backchannel delivery + broker session.revoked
  const events = await admin('GET', '/api/security/events?type=backchannel_logout&limit=5');
  ok('IdP audit has backchannel_logout delivery', Array.isArray(events.data) && events.data.some((e) => {
    const d = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
    return d?.sid === sid && d?.delivered === true;
  }), JSON.stringify(events.data?.slice(0, 1)));

  // ── 10. Re-login after revocation: must require credentials again ────────
  section('10. Re-login after revocation & logout');
  const jar2 = newJar();
  const relogin = await ssoLogin(jar2, createdUser.username, password);
  must(!relogin.error, 're-login after revoke succeeds with credentials');
  const s2 = await json(await request(jar2, 'GET', CLIENT + '/api/status'));
  ok('re-logged-in session has claim immediately (role/direct grant)', s2.session?.claims?.includes(REQUIRED_CLAIM),
    JSON.stringify(s2.session?.claims));

  // Registration happened in §9: the URI is still registered, so the
  // end-session path exercises the IdP's session.destroyed hook + back-channel.
  const endSid = (await admin('GET', '/api/sessions')).data
    .find((s) => s.userId === userId && s.status === 'active')?.id;
  ok('IdP shows the re-logged-in session active', !!endSid, `sid=${endSid}`);

  // logout
  const logout = await request(jar2, 'POST', CLIENT + '/logout', { headers: { origin: CLIENT } });
  const endUrl = logout.headers.get('location');
  ok('POST /logout → 303 to IdP end_session_endpoint', logout.status === 303 && !!endUrl && endUrl.startsWith(IDP + '/oidc/session/end'),
    endUrl?.slice(0, 80));
  ok('end-session URL carries client_id', !!endUrl && new URL(endUrl).searchParams.get('client_id') === CLIENT_ID);
  ok('end-session URL carries id_token_hint', !!endUrl && (new URL(endUrl).searchParams.get('id_token_hint') ?? '').split('.').length === 3);
  ok('end-session URL carries post_logout_redirect_uri', !!endUrl && new URL(endUrl).searchParams.get('post_logout_redirect_uri') === CLIENT);
  const s3 = await json(await request(jar2, 'GET', CLIENT + '/api/status'));
  ok('client session cleared after logout', s3.session === null);

  // IdP end-session page (default logout mode: all-apps — one action, no
  // stay option; with id_token_hint the page auto-submits).
  const endPage = await request(jar2, 'GET', endUrl);
  const endHtml = await endPage.text();
  ok('IdP end-session page renders (all-apps default)', endPage.status === 200 && endHtml.includes('op.logoutForm'), String(endPage.status));
  ok('default all-apps page is single-action (no stay button)',
    !endHtml.includes('class="btn btn-no"') && endHtml.includes('name="logout" value="yes"'));
  ok('default all-apps page links the auto-submit script (id_token_hint present)',
    endHtml.includes('/branding/logout-page.js?v='));
  const xsrf = /name="xsrf" value="([^"]+)"/.exec(endHtml)?.[1];
  const confirmAction = /id="op\.logoutForm"[^>]*action="([^"]+)"/.exec(endHtml)?.[1];
  must(!!xsrf && !!confirmAction, 'end-session page exposes xsrf + confirm action');
  const confirm = await request(jar2, 'POST', new URL(confirmAction, IDP).href, {
    form: { xsrf, logout: 'yes' }, headers: { origin: IDP },
  });
  ok('POST logout=yes → 303 to end-session success', confirm.status === 303, String(confirm.status));
  ok('logout=yes redirects back to the registered post-logout URI',
    (confirm.headers.get('location') ?? '').startsWith(CLIENT + '/'),
    confirm.headers.get('location')?.slice(0, 80));

  // What end-session actually did at the IdP (the session.destroyed hook):
  // registry row flipped (it leaves the active listing), audit event written,
  // broker + back-channel fired.
  const ended = await waitFor(async () => {
    const rows = (await admin('GET', '/api/sessions')).data ?? [];
    return !rows.some((s) => s.id === endSid);
  }, 5000);
  ok('IdP active session listing no longer contains the ended session', ended);

  const endEvents = await admin('GET', '/api/security/events?limit=20');
  ok('IdP audit has session_revoked (end-session)', Array.isArray(endEvents.data) && endEvents.data.some((e) => {
    const d = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
    return e.type === 'session_revoked' && d?.sessionId === endSid && d?.revokedBy === 'end-session';
  }));
  ok('IdP audit has backchannel_logout delivery for end-session', Array.isArray(endEvents.data) && endEvents.data.some((e) => {
    const d = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
    return e.type === 'backchannel_logout' && d?.sid === endSid && d?.delivered === true;
  }));

  // The next authorization for a DIFFERENT client must ask for the password
  // (silent SSO is dead): drive /oidc/auth with the same jar (idp cookies).
  const otherAuth = new URL(IDP + '/oidc/auth');
  const verifier = Buffer.from(randomBytes(32)).toString('base64url');
  otherAuth.search = new URLSearchParams({
    response_type: 'code', client_id: CLIENT_ID, redirect_uri: CLIENT + '/callback',
    scope: 'openid profile email', state: 'e2e-state', nonce: 'e2e-nonce',
    resource: IDP + '/rs/' + NAMESPACE,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256', prompt: 'consent',
  }).toString();
  const authAfter = await request(jar2, 'GET', otherAuth.href);
  const interLoc = authAfter.headers.get('location');
  ok('authorization after end-session lands on the login interaction', authAfter.status === 303 && !!interLoc && interLoc.includes('/interaction/'));
  if (interLoc?.includes('/interaction/')) {
    const formPage = await request(jar2, 'GET', new URL(interLoc, IDP).href);
    const formHtml = await formPage.text();
    ok('next login shows the password form (silent SSO did not fire)', formPage.status === 200 && formHtml.includes('name="password"'));
  }

  // ── 10b. "No, stay signed in" leaves the IdP session alive (choice mode) ──
  section('10b. End-session cancel ("no") keeps the IdP session (choice mode)');
  // The stay branch only exists in the 'choice' logout mode (the default is
  // all-apps), so switch the admin setting for this section.
  const choiceModeSet = await admin('PUT', '/api/logout/settings', { mode: 'choice' });
  must(choiceModeSet.status === 200 && choiceModeSet.data?.mode === 'choice', 'admin can set logout mode to choice', String(choiceModeSet.status));
  try {
    const jar3 = newJar();
    const login3 = await ssoLogin(jar3, createdUser.username, password);
    must(!login3.error, 'login for cancel-path test succeeds');
    r = await request(jar3, 'POST', CLIENT + '/logout', { headers: { origin: CLIENT } });
    const cancelEndUrl = r.headers.get('location');
    const cancelPage = await request(jar3, 'GET', cancelEndUrl);
    const cancelHtml = await cancelPage.text();
    ok('choice mode page has the stay button', cancelHtml.includes('class="btn btn-no"'));
    const cancelXsrf = /name="xsrf" value="([^"]+)"/.exec(cancelHtml)?.[1];
    const cancelAction = /id="op\.logoutForm"[^>]*action="([^"]+)"/.exec(cancelHtml)?.[1];
    must(!!cancelXsrf && !!cancelAction, 'cancel page exposes xsrf + action');
    // Submit WITHOUT logout=yes → "stay signed in" (only this client's grant is
    // dropped; the IdP session survives). With a registered post-logout URI the
    // provider redirects there (no client_id forwarded, unlike the no-URI case).
    const cancelRes = await request(jar3, 'POST', new URL(cancelAction, IDP).href, {
      form: { xsrf: cancelXsrf }, headers: { origin: IDP },
    });
    ok('POST without logout=yes → 303 (stay branch)', cancelRes.status === 303, String(cancelRes.status));
    ok('stay branch redirects back to the post-logout URI',
      (cancelRes.headers.get('location') ?? '').startsWith(CLIENT + '/'),
      cancelRes.headers.get('location')?.slice(0, 80));
    // The IdP session survives: a fresh authorization silent-SSOs (303 through
    // the interaction) instead of showing the password form.
    const authCancel = await request(jar3, 'GET', otherAuth.href);
    const cancelInter = authCancel.headers.get('location');
    ok('authorization after cancel still hits the interaction', authCancel.status === 303 && !!cancelInter?.includes('/interaction/'));
    if (cancelInter?.includes('/interaction/')) {
      const silent = await request(jar3, 'GET', new URL(cancelInter, IDP).href);
      ok('interaction silent-SSOs (303, no password form) after cancel', silent.status === 303,
        `status=${silent.status} location=${silent.headers.get('location')?.slice(0, 60)}`);
    }
    // And the IdP session row is still active.
    const cancelActive = ((await admin('GET', '/api/sessions')).data ?? []).some((s) => s.userId === userId && s.status === 'active');
    ok('IdP session registry still has an active session after cancel', cancelActive);
  } finally {
    await admin('PUT', '/api/logout/settings', { mode: 'all-apps' });
  }

  // ── 10c. IdP logout mode 'all-apps' (default) removes the stay choice ────
  section('10c. IdP logout mode all-apps (unconditional sign-out, default)');
  const originalLogoutMode = (await admin('GET', '/api/logout/settings')).data?.mode ?? 'all-apps';
  must(originalLogoutMode === 'all-apps', 'IdP default logout mode is all-apps', originalLogoutMode);
  const logoutModeSet = await admin('PUT', '/api/logout/settings', { mode: 'all-apps' });
  must(logoutModeSet.status === 200 && logoutModeSet.data?.mode === 'all-apps', 'admin can set logout mode to all-apps', String(logoutModeSet.status));
  try {
    const jar4 = newJar();
    const login4 = await ssoLogin(jar4, createdUser.username, password);
    must(!login4.error, 'login for all-apps logout test succeeds');
    r = await request(jar4, 'POST', CLIENT + '/logout', { headers: { origin: CLIENT } });
    const allEndUrl = r.headers.get('location');
    const allHasHint = !!allEndUrl && (new URL(allEndUrl).searchParams.get('id_token_hint') ?? '').split('.').length === 3;
    ok('all-apps logout URL carries id_token_hint', allHasHint);
    const allPage = await request(jar4, 'GET', allEndUrl);
    const allHtml = await allPage.text();
    ok('all-apps logout page is single-action (no stay button)', allPage.status === 200 &&
      allHtml.includes('op.logoutForm') && !allHtml.includes('class="btn btn-no"') && allHtml.includes('name="logout" value="yes"'),
      String(allPage.status));
    ok('all-apps + valid id_token_hint links the auto-submit script', allHtml.includes('/branding/logout-page.js?v='));
    const allXsrf = /name="xsrf" value="([^"]+)"/.exec(allHtml)?.[1];
    const allAction = /id="op\.logoutForm"[^>]*action="([^"]+)"/.exec(allHtml)?.[1];
    must(!!allXsrf && !!allAction, 'all-apps page exposes xsrf + confirm action');
    // Auto-submit sends logout=yes; emulate the same POST to confirm it ends
    // the IdP session (the script adds the logout=yes field before submit()).
    const allConfirm = await request(jar4, 'POST', new URL(allAction, IDP).href, {
      form: { xsrf: allXsrf, logout: 'yes' }, headers: { origin: IDP },
    });
    ok('all-apps POST logout=yes → 303 back to post-logout URI',
      allConfirm.status === 303 && (allConfirm.headers.get('location') ?? '').startsWith(CLIENT + '/'),
      allConfirm.headers.get('location')?.slice(0, 80));
    // No silent SSO: the next authorization asks for the password again.
    const authAll = await request(jar4, 'GET', otherAuth.href);
    const allInter = authAll.headers.get('location');
    ok('authorization after all-apps logout lands on the login interaction',
      authAll.status === 303 && !!allInter?.includes('/interaction/'));
    if (allInter?.includes('/interaction/')) {
      const allForm = await request(jar4, 'GET', new URL(allInter, IDP).href);
      ok('next login after all-apps logout shows the password form',
        allForm.status === 200 && (await allForm.text()).includes('name="password"'));
    }
  } finally {
    await admin('PUT', '/api/logout/settings', { mode: originalLogoutMode });
  }
  ok('IdP logout mode restored to all-apps', (await admin('GET', '/api/logout/settings')).data?.mode === 'all-apps');

  // ── 11. Untrusted client cannot write ────────────────────────────────────
  section('11. Untrusted-write guard');
  const untrust = await admin('PATCH', `/api/Clients/${adminClientRow.id}`, { trusted: false });
  must(untrust.status === 200 || untrust.status === 204, 'temporarily mark client untrusted', String(untrust.status));
  try {
    r = await fetch(CLIENT + '/api/service/roles', {
      method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'e2e-untrusted-' + stamp, claimKeys: [REQUIRED_CLAIM] }),
    });
    ok('untrusted POST role → 403', r.status === 403, String(r.status));
    r = await fetch(CLIENT + '/api/service/users', {
      method: 'POST', headers: { origin: CLIENT, 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'e2e_x_' + stamp, password: 'Another-Pass-' + stamp }),
    });
    ok('untrusted POST user → 403', r.status === 403, String(r.status));
    r = await fetch(CLIENT + '/api/service/catalog');
    ok('reads still work for untrusted client', r.status === 200 && (await json(r)).totalCount >= 1);
  } finally {
    await admin('PATCH', `/api/Clients/${adminClientRow.id}`, { trusted: originalClient.trusted });
  }
  ok('client restored to trusted=true', (await getClientRow()).trusted === originalClient.trusted);
} catch (error) {
  ok('aborted: ' + error.message, false);
} finally {
  // cleanup: restore client config, delete test role, remove direct grant, disable test user
  try {
    if (adminToken && adminClientRow) {
      await admin('PATCH', `/api/Clients/${adminClientRow.id}`, {
        trusted: originalClient?.trusted ?? true,
        backchannelLogoutUris: originalClient?.backchannelLogoutUris ?? [],
      });
    }
    if (adminToken && createdRole && roleId) await admin('DELETE', `/api/service/roles/${roleId}`).catch(() => {});
    if (adminToken && userId) await admin('DELETE', `/api/users/${userId}/claims/${REQUIRED_CLAIM}`).catch(() => {});
    if (userId) await fetch(CLIENT + '/api/service/users/' + userId + '/status', {
      method: 'PATCH', headers: { origin: CLIENT, 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'disabled' }),
    }).catch(() => {});
  } catch {}
}

const passed = results.filter((r) => r.ok).length;
const failed = results.filter((r) => !r.ok);
console.log(`\n══════════════════════════════════════════`);
console.log(`RESULT: ${passed}/${results.length} passed, ${failed.length} failed`);
if (failed.length) {
  console.log('FAILURES:');
  for (const f of failed) console.log(`  ❌ [${f.section}] ${f.label}`);
  process.exitCode = 1;
}
