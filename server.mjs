import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { startBroker, catalog } from './broker.mjs';

const cookieName = 'idp_test_sid';
const sessions = new Map(), pending = new Map(), denied = new Map(), logoutIds = new Map();
const lifetime = 7 * 86400_000;
const random = () => randomBytes(32).toString('base64url');
const validString = value => typeof value === 'string' && value.length > 0;

// ── selectable IdP targets ──────────────────────────────────────────────────
// Each env file is standalone and describes ONE IdP target (ISSUER, client
// credentials, namespace, broker settings). The server loads both files and
// the browser picks a target before the dashboard is shown. `--target=local`
// or `--target=deploy` restricts the chooser to that one env file.
function parseEnv(text) {
  const data = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
      value = value.slice(1, -1);
    data[key] = value;
  }
  return data;
}
async function loadEnvFile(file) {
  try {
    return parseEnv(await readFile(new URL(file, import.meta.url), 'utf8'));
  } catch {
    return null;
  }
}
const onlyTarget = process.argv.find(arg => arg.startsWith('--target='))?.slice('--target='.length)
  ?? process.env.IDP_TARGETS?.split(',').map(value => value.trim()).find(Boolean);
const envFiles = [
  { id: 'local', label: 'Local IdP', file: '.env.local' },
  { id: 'deploy', label: 'Deployed IdP', file: '.env.prod' },
];
const loaded = [];
for (const spec of envFiles) {
  if (onlyTarget && spec.id !== onlyTarget) continue;
  const env = await loadEnvFile(spec.file);
  if (env) loaded.push({ spec, env });
}
const origin = new URL(
  process.env.CLIENT_ORIGIN ?? loaded[0]?.env.CLIENT_ORIGIN ?? 'http://localhost:3001',
).origin;
const host = new URL(origin).host;
const targets = new Map();
for (const { spec, env } of loaded) {
  const issuer = (env.ISSUER ?? '').trim();
  if (!issuer) continue;
  const clientId = env.CLIENT_ID || 'test-client';
  const namespace = env.SERVICE_NAMESPACE || 'testclient';
  targets.set(spec.id, {
    id: spec.id, label: spec.label, issuer, clientId, namespace,
    secret: env.CLIENT_SECRET || undefined,
    // Empty on purpose means "stay on the IdP's end-session page".
    postLogoutRedirect: env.POST_LOGOUT_REDIRECT_URI !== undefined ? env.POST_LOGOUT_REDIRECT_URI : origin,
    resource: issuer + '/rs/' + namespace,
    redirectUri: origin + '/callback',
    required: namespace + '.demo.read',
    broker: {
      url: env.AMQP_URL || undefined,
      outbound: env.BROKER_KEY || undefined,
      inbound: env.BROKER_IDP_KEY || undefined,
      automatic: env.AUTO_PUBLISH_CATALOG === 'true',
    },
  });
}
if (!targets.size) {
  // Fallback: allow configuration through the process environment (no env files).
  const issuer = (process.env.ISSUER ?? '').trim();
  if (issuer) {
    const clientId = process.env.CLIENT_ID || 'test-client';
    const namespace = process.env.SERVICE_NAMESPACE || 'testclient';
    targets.set('default', {
      id: 'default', label: 'IdP', issuer, clientId, namespace,
      secret: process.env.CLIENT_SECRET || undefined,
      postLogoutRedirect: process.env.POST_LOGOUT_REDIRECT_URI !== undefined
        ? process.env.POST_LOGOUT_REDIRECT_URI : origin,
      resource: issuer + '/rs/' + namespace,
      redirectUri: origin + '/callback',
      required: namespace + '.demo.read',
      broker: {
        url: process.env.AMQP_URL || undefined,
        outbound: process.env.BROKER_KEY || undefined,
        inbound: process.env.BROKER_IDP_KEY || undefined,
        automatic: process.env.AUTO_PUBLISH_CATALOG === 'true',
      },
    });
  }
}
const targetsByIssuer = new Map([...targets.values()].map(entry => [entry.issuer, entry]));
let active = null;
const brokers = new Map();
function brokerFor(target) {
  if (!brokers.has(target.id)) {
    brokers.set(target.id, startBroker({
      clientId: target.clientId, namespace: target.namespace, config: target.broker,
      revoke,
      claimsUpdated(sub) {
        for (const session of sessions.values()) if (session.access.sub === sub) session.claimsUpdated = true;
      },
    }));
  }
  return brokers.get(target.id);
}

function selectTarget(id) {
  const next = targets.get(id);
  if (!next) fail(400, 'Unknown IdP server');
  if (active?.id !== next.id) {
    active = next;
    sessions.clear(); pending.clear(); denied.clear(); logoutIds.clear();
  }
  brokerFor(next);
  return next;
}

function clearTarget() {
  active = null;
  sessions.clear(); pending.clear(); denied.clear(); logoutIds.clear();
}

function current() {
  if (!active) fail(409, 'Choose an IdP server first');
  return active;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]
  ));
}

const assets = new Map(await Promise.all([
  ['/app.js', 'app.js', 'text/javascript; charset=utf-8'],
  ['/users.js', 'users.js', 'text/javascript; charset=utf-8'],
  ['/style.css', 'style.css', 'text/css; charset=utf-8'],
].map(async ([route, file, type]) => [route, [await readFile(new URL(file, import.meta.url)), type]])));
const dashboardHtml = await readFile(new URL('index.html', import.meta.url));
const usersHtml = await readFile(new URL('users.html', import.meta.url));
const chooserTemplate = await readFile(new URL('chooser.html', import.meta.url), 'utf8');

function renderChooser() {
  const cards = targets.size
    ? [...targets.values()].map(entry => `<section class="target-card">
        <h2>${escapeHtml(entry.label)}</h2>
        <p class="target-url">${escapeHtml(entry.issuer)}</p>
        <form method="post" action="/select">
          <input type="hidden" name="target" value="${escapeHtml(entry.id)}">
          <button class="primary" type="submit">Use ${escapeHtml(entry.label)}</button>
        </form>
      </section>`).join('\n')
    : '<p>No IdP servers are configured. Create .env.local and/or .env.prod with ISSUER and CLIENT_SECRET.</p>';
  return chooserTemplate.replace('<!--TARGETS-->', cards);
}

function publicTarget(entry) {
  return { id: entry.id, label: entry.label, issuer: entry.issuer };
}

function fail(status, message) {
  throw Object.assign(new Error(message), { status });
}

function send(response, status, data, type = 'application/json; charset=utf-8') {
  response.writeHead(status, {
    'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    'Referrer-Policy': 'same-origin',
  });
  response.end(status === 204 ? undefined : Buffer.isBuffer(data) ? data : JSON.stringify(data));
}

function redirect(response, location) {
  response.writeHead(303, { Location: String(location), 'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin' });
  response.end();
}

function cookie(response, id = '', age = 0) {
  response.setHeader('Set-Cookie', cookieName + '=' + id + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + age +
    (origin.startsWith('https:') ? '; Secure' : ''));
}

function revoke(sid) {
  denied.set(sid, Date.now() + 15 * 60_000);
  for (const [key, session] of sessions) if (session.access.sid === sid) sessions.delete(key);
}

setInterval(() => {
  const now = Date.now();
  for (const [key, value] of sessions) if (value.until <= now) sessions.delete(key);
  for (const [key, value] of pending) if (value.until <= now) pending.delete(key);
  for (const [key, value] of denied) if (value <= now) denied.delete(key);
  for (const [key, value] of logoutIds) if (value <= now) logoutIds.delete(key);
}, 60_000).unref();

const discoveries = new Map();
function discover(target) {
  if (!discoveries.has(target.id)) {
    const promise = (async () => {
      const res = await fetch(target.issuer + '/.well-known/openid-configuration', { signal: AbortSignal.timeout(5000), redirect: 'error' });
      if (!res.ok) fail(502, 'Discovery returned HTTP ' + res.status);
      const doc = await res.json();
      if (doc.issuer !== target.issuer) fail(502, 'Discovery issuer does not match ISSUER');
      for (const name of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint', 'end_session_endpoint']) {
        if (!validString(doc[name]) || new URL(doc[name]).origin !== new URL(target.issuer).origin)
          fail(502, 'Unexpected discovery endpoint: ' + name);
      }
      return { doc, jwks: createRemoteJWKSet(new URL(doc.jwks_uri), { timeoutDuration: 5000, cooldownDuration: 5000 }) };
    })().catch(error => { discoveries.delete(target.id); throw error; });
    discoveries.set(target.id, promise);
  }
  return discoveries.get(target.id);
}

function basic(oidc = false, target = current()) {
  if (!target.secret) fail(503, 'Set CLIENT_SECRET in ' + (target.id === 'local' ? '.env.local' : '.env.prod'));
  const encode = value => new URLSearchParams({ value }).toString().slice(6);
  const pair = oidc ? [encode(target.clientId), encode(target.secret)] : [target.clientId, target.secret];
  return 'Basic ' + Buffer.from(pair.join(':')).toString('base64');
}

async function token(params, target) {
  const { doc } = await discover(target);
  const res = await fetch(doc.token_endpoint, {
    method: 'POST', headers: { Authorization: basic(true, target) },
    body: new URLSearchParams({ ...params, resource: target.resource }), signal: AbortSignal.timeout(7000), redirect: 'error',
  });
  const data = await res.json();
  if (!res.ok) fail(502, 'Token endpoint: HTTP ' + res.status + ' (' + (data.error ?? 'unknown error') + ')');
  return data;
}

async function verify(jwt, audience, target, extra = {}) {
  const { jwks } = await discover(target);
  try {
    return (await jwtVerify(jwt, jwks, { issuer: target.issuer, audience, algorithms: ['ES256'], clockTolerance: 5, ...extra })).payload;
  } catch {
    fail(401, 'JWT validation failed');
  }
}

async function verifyAccess(jwt, target) {
  const value = await verify(jwt, target.resource, target, { typ: 'at+jwt', requiredClaims: ['sub', 'sid', 'exp'] });
  if (value.claims === undefined) value.claims = [];
  if (!validString(value.sub) || !validString(value.sid) || !Array.isArray(value.claims) || !value.claims.every(validString))
    fail(401, 'Invalid access-token claims');
  if (denied.get(value.sid) > Date.now()) fail(401, 'IdP session was revoked');
  return value;
}

function hasClaim(claims, key) {
  const parts = key.split('.');
  for (let depth = parts.length; depth > 0; depth--) if (claims.includes(parts.slice(0, depth).join('.'))) return true;
  return false;
}

function sessionView(session) {
  if (!session) return null;
  const { access, identity } = session;
  return {
    identity: Object.fromEntries(['sub', 'name', 'preferred_username', 'email', 'auth_source'].filter(key => identity[key] !== undefined).map(key => [key, identity[key]])),
    claims: access.claims, audience: access.aud, expiresAt: new Date(access.exp * 1000).toISOString(),
    accessExpired: access.exp * 1000 <= Date.now(), refreshAvailable: !!session.refresh,
    claimsUpdated: session.claimsUpdated,
  };
}

async function refresh(session, key) {
  if (session.refreshing) return session.refreshing;
  if (!session.refresh) fail(400, 'No refresh token; sign in again');
  const target = targets.get(session.targetId);
  if (!target) fail(401, 'Refresh failed; sign in again');
  session.refreshing = (async () => {
    try {
      const data = await token({ grant_type: 'refresh_token', refresh_token: session.refresh }, target);
      const access = await verifyAccess(data.access_token, target);
      if (!validString(data.refresh_token) || access.sub !== session.access.sub || access.sid !== session.access.sid ||
          sessions.get(key) !== session) fail(401, 'Refresh did not preserve this session');
      Object.assign(session, { access, bearer: data.access_token, refresh: data.refresh_token, claimsUpdated: false });
    } catch (error) {
      sessions.delete(key);
      fail(401, 'Refresh failed; sign in again. ' + (error.status ? error.message : 'The IdP did not return a usable response.'));
    }
  })().finally(() => { session.refreshing = null; });
  return session.refreshing;
}

async function handle(request, response) {
  try {
    if (request.headers.host !== host) fail(400, 'Use ' + origin);
    const url = new URL(request.url, origin);
    const { pathname, searchParams } = url;
    const method = request.method;
    const key = /(?:^|;\s*)idp_test_sid=([\w-]{43})(?:;|$)/.exec(request.headers.cookie ?? '')?.[1];
    let session = sessions.get(key);
    if (session && session.until <= Date.now()) { sessions.delete(key); session = undefined; }
    if (['POST', 'PATCH', 'DELETE'].includes(method) && pathname !== '/backchannel-logout' && request.headers.origin !== origin)
      fail(403, 'Same-origin request required');
    if (pathname.startsWith('/api/') && request.headers['sec-fetch-site'] === 'cross-site')
      fail(403, 'Open the dashboard directly');

    if (method === 'GET' && pathname === '/') {
      if (!active && targets.size === 1) {
        const only = [...targets.values()][0];
        active = only;
        brokerFor(only);
      }
      if (active) return send(response, 200, dashboardHtml, 'text/html; charset=utf-8');
      return send(response, 200, Buffer.from(renderChooser()), 'text/html; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/users') {
      if (!active && targets.size === 1) {
        const only = [...targets.values()][0];
        active = only;
        brokerFor(only);
      }
      if (!active) return redirect(response, '/');
      return send(response, 200, usersHtml, 'text/html; charset=utf-8');
    }
    if (method === 'GET' && assets.has(pathname)) {
      const [data, type] = assets.get(pathname);
      return send(response, 200, data, type);
    }
    if (method === 'POST' && pathname === '/select') {
      let body = '';
      for await (const chunk of request) {
        body += chunk;
        if (body.length > 2048) fail(413, 'Request is too large');
      }
      selectTarget(new URLSearchParams(body).get('target'));
      cookie(response);
      return redirect(response, '/');
    }
    if (method === 'POST' && pathname === '/switch') {
      clearTarget();
      cookie(response);
      return redirect(response, '/');
    }
    if (method === 'POST' && pathname === '/login') {
      const target = current();
      basic(true, target);
      const { doc } = await discover(target);
      const state = random(), nonce = random(), verifier = random(), browser = key ?? random();
      pending.set(state, { nonce, verifier, browser, until: Date.now() + 300_000, target: target.id });
      cookie(response, browser, session ? Math.ceil((session.until - Date.now()) / 1000) : 300);
      const authorization = new URL(doc.authorization_endpoint);
      const params = {
        response_type: 'code', client_id: target.clientId, redirect_uri: target.redirectUri,
        scope: 'openid profile email offline_access', state, nonce, resource: target.resource,
        prompt: searchParams.get('reauth') === '1' ? 'login consent' : 'consent',
        code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url'),
      };
      for (const [name, value] of Object.entries(params)) authorization.searchParams.set(name, value);
      return redirect(response, authorization);
    }
    if (method === 'GET' && pathname === '/callback') {
      const state = searchParams.get('state');
      const flow = pending.get(state);
      if (!key || !flow || flow.browser !== key || flow.until <= Date.now()) fail(400, 'Missing or expired login state; start sign-in again');
      pending.delete(state);
      const target = targets.get(flow.target);
      if (!target) fail(400, 'Unknown IdP server for this sign-in; start sign-in again');
      if (!active || active.id !== target.id) fail(400, 'The selected IdP server changed during sign-in; start sign-in again');
      if (searchParams.has('error')) fail(400, 'Authorization declined: ' + searchParams.get('error'));
      if (searchParams.get('iss') !== target.issuer || !searchParams.get('code')) fail(400, 'Unexpected authorization response');
      const data = await token({ grant_type: 'authorization_code', code: searchParams.get('code'), redirect_uri: target.redirectUri, code_verifier: flow.verifier }, target);
      const identity = await verify(data.id_token, target.clientId, target, { maxTokenAge: '5 min', requiredClaims: ['exp', 'iat', 'sub', 'nonce'] });
      const access = await verifyAccess(data.access_token, target);
      if (identity.nonce !== flow.nonce || identity.sub !== access.sub ||
          ((Array.isArray(identity.aud) && identity.aud.length > 1 || identity.azp !== undefined) && identity.azp !== target.clientId))
        fail(401, 'ID token does not match this login');
      const refreshGranted = typeof data.scope === 'string' && data.scope.split(/\s+/).includes('offline_access');
      if (sessions.has(key) || !session) {
        const id = random();
        sessions.delete(key);
        sessions.set(id, { identity, access, bearer: data.access_token,
          refresh: refreshGranted && validString(data.refresh_token) ? data.refresh_token : undefined,
          idToken: data.id_token, until: Date.now() + lifetime, targetId: target.id });
        cookie(response, id, lifetime / 1000);
        return redirect(response, '/');
      }
      fail(401, 'The local session ended during sign-in');
    }
    if (method === 'POST' && pathname === '/logout') {
      const target = current();
      const { doc } = await discover(target);
      // The IdP may auto-confirm logout when id_token_hint is present (its
      // 'all-apps' mode), so read the session's id_token before clearing it.
      const idToken = session?.idToken;
      sessions.delete(key);
      for (const [state, flow] of pending) if (flow.browser === key) pending.delete(state);
      cookie(response);
      const end = new URL(doc.end_session_endpoint);
      end.searchParams.set('client_id', target.clientId);
      // Lets the IdP verify the requester and (in all-apps mode) skip the
      // confirmation page. An expired id_token is still accepted by the
      // provider for logout (it validates signature/audience, not exp).
      if (idToken) end.searchParams.set('id_token_hint', idToken);
      // Registered on the client in the IdP admin console; without it the IdP
      // falls back to its own end-session success page.
      if (target.postLogoutRedirect) end.searchParams.set('post_logout_redirect_uri', target.postLogoutRedirect);
      return redirect(response, end);
    }
    if (method === 'POST' && pathname === '/backchannel-logout') {
      let body = '';
      for await (const chunk of request) {
        body += chunk;
        if (body.length > 8192) fail(400, 'Logout request is too large');
      }
      if (!request.headers['content-type']?.toLowerCase().startsWith('application/x-www-form-urlencoded'))
        fail(400, 'Expected a form-encoded logout token');
      const logoutToken = new URLSearchParams(body).get('logout_token');
      let unverified;
      try {
        const parts = String(logoutToken).split('.');
        if (parts.length !== 3) throw new Error('malformed');
        unverified = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      } catch { fail(400, 'Invalid logout token'); }
      // Back-channel POSTs carry no browser session; the token's iss selects
      // the IdP that sent it, so either configured target can deliver.
      const target = targetsByIssuer.get(unverified?.iss) ?? (!unverified?.iss ? active : undefined);
      if (!target) fail(400, 'Invalid logout token');
      const logout = await verify(logoutToken, target.clientId, target, {
        maxTokenAge: '2 min', requiredClaims: ['iat', 'exp', 'jti', 'sid', 'events'],
      }).catch(() => fail(400, 'Invalid logout token'));
      const event = logout.events?.['http://schemas.openid.net/event/backchannel-logout'];
      if (!event || typeof event !== 'object' || Array.isArray(event) || Object.keys(event).length ||
          !validString(logout.sid) || !validString(logout.jti) || 'nonce' in logout)
        fail(400, 'Invalid logout event');
      if (logoutIds.has(logout.jti)) fail(400, 'Logout token already processed');
      logoutIds.set(logout.jti, Date.now() + 125_000);
      revoke(logout.sid);
      return send(response, 200, { ok: true });
    }

    if (method === 'GET' && pathname === '/api/status') {
      if (!active) return send(response, 200, {
        target: null, targets: [...targets.values()].map(publicTarget), session: null,
      });
      const target = active;
      let idp;
      try { idp = { ok: true, metadata: (await discover(target)).doc }; }
      catch (error) { idp = { ok: false, error: error.message }; }
      return send(response, 200, {
        target: publicTarget(target), targets: [...targets.values()].map(publicTarget),
        issuer: target.issuer, clientId: target.clientId, namespace: target.namespace,
        resource: target.resource, redirectUri: target.redirectUri, idp, required: target.required,
        session: sessionView(session), broker: brokerFor(target).status(), catalog,
      });
    }
    if (method === 'GET' && pathname === '/api/jwks') {
      const target = current();
      const { doc } = await discover(target);
      return await relay(response, doc.jwks_uri);
    }
    if (method === 'POST' && pathname === '/api/broker/publish') {
      const target = current();
      const broker = brokerFor(target);
      await broker.publish();
      return send(response, 200, broker.status());
    }
    if (pathname.startsWith('/api/service/')) {
      const target = current();
      const route = pathname.slice('/api/service/'.length);
      const role = /^roles\/[a-zA-Z0-9_-]{1,128}$/;
      const assign = /^roles\/[a-zA-Z0-9_-]{1,128}\/assign$/;
      const unassign = /^roles\/[a-zA-Z0-9_-]{1,128}\/assign\/[a-zA-Z0-9_-]{1,128}$/;
      const userClaims = /^users\/[a-zA-Z0-9_-]{1,128}\/claims$/;
      const userPassword = /^users\/[a-zA-Z0-9_-]{1,128}\/password$/;
      const userStatus = /^users\/[a-zA-Z0-9_-]{1,128}\/status$/;
      const allowed = method === 'GET' && (['users', 'roles', 'catalog'].includes(route) ||
          /^users\/[a-zA-Z0-9_-]{1,128}\/(claims|roles)$/.test(route)) ||
        method === 'POST' && (['users', 'roles'].includes(route) || assign.test(route) || userClaims.test(route)) ||
        method === 'PATCH' && (role.test(route) || userPassword.test(route) || userStatus.test(route)) ||
        method === 'DELETE' && (role.test(route) || unassign.test(route));
      if (!allowed) fail(404, 'Unknown service endpoint');
      const targetUrl = new URL(target.issuer + '/api/svc/me/' + route);
      if (method === 'GET' && route === 'users') {
        for (const [name, max] of [['page', 100000], ['pageSize', 100]]) {
          if (!searchParams.has(name)) continue;
          const number = Number(searchParams.get(name));
          if (!Number.isInteger(number) || number < 1 || number > max) fail(400, 'Invalid ' + name);
          targetUrl.searchParams.set(name, String(number));
        }
        if (searchParams.has('search')) targetUrl.searchParams.set('search', searchParams.get('search'));
      }
      const headers = { Authorization: basic(false, target) };
      const options = { method, headers };
      if (method === 'POST' || method === 'PATCH') {
        headers['Content-Type'] = 'application/json';
        const fields = route === 'users' ? ['username', 'password', 'email', 'displayName'] :
          assign.test(route) ? ['userIds', 'reason'] :
          userClaims.test(route) ? ['claims'] :
          userPassword.test(route) ? ['password'] :
          userStatus.test(route) ? ['status'] : ['name', 'claimKeys', 'description'];
        options.body = JSON.stringify(await readServiceBody(request, fields));
      }
      return await relay(response, targetUrl, options);
    }
    if ((method === 'POST' && pathname === '/api/refresh') ||
        (method === 'GET' && ['/api/access-token/payload', '/api/userinfo', '/api/protected'].includes(pathname))) {
      const target = current();
      if (!session) fail(401, 'Sign in first');
      if (pathname === '/api/refresh') {
        await refresh(session, key);
        return send(response, 200, sessionView(session));
      }
      const access = await verifyAccess(session.bearer, target);
      if (pathname === '/api/access-token/payload') return send(response, 200, access);
      if (pathname === '/api/userinfo') {
        const { doc } = await discover(target);
        return await relay(response, doc.userinfo_endpoint, { headers: { Authorization: 'Bearer ' + session.bearer } }, access.sub);
      }
      if (!hasClaim(access.claims, target.required)) return send(response, 403, { error: 'insufficient_claims', required: target.required });
      return send(response, 200, { allowed: true, required: target.required, subject: access.sub });
    }
    fail(404, 'Endpoint not found');
  } catch (error) {
    send(response, error.status ?? 502, { error: error.status ? error.message : 'Could not complete the request to the IdP or broker' });
  }
}

async function readServiceBody(request, fields) {
  if (request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json')
    fail(415, 'Expected application/json');
  let body = '';
  request.setEncoding('utf8');
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    body += chunk;
    if (body.length > 32768) { request.resume(); fail(413, 'Request is too large'); }
  }
  let data;
  try { data = JSON.parse(body); } catch { fail(400, 'Invalid JSON'); }
  if (!data || typeof data !== 'object' || Array.isArray(data) ||
      Object.keys(data).some(field => !fields.includes(field))) fail(400, 'Unexpected request fields');
  return data;
}

async function relay(response, url, options, expectedSub) {
  const upstream = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(7000), redirect: 'error',
  });
  if (upstream.status === 204) return send(response, 204, null);
  let data;
  try { data = await upstream.json(); } catch { fail(502, 'Upstream returned a non-JSON response'); }
  if (expectedSub && upstream.ok && data.sub !== expectedSub) fail(502, 'UserInfo subject does not match this session');
  const challenge = upstream.headers.get('www-authenticate');
  if (challenge) response.setHeader('WWW-Authenticate', challenge);
  send(response, upstream.status, data);
}

const port = Number(new URL(origin).port);
for (const address of ['127.0.0.1', '::1']) {
  const listener = createServer(handle);
  listener.on('error', error => {
    if (address === '::1' && error.code === 'EADDRNOTAVAIL') return;
    console.error('Could not listen on ' + address + ':' + port + ' (' + error.code + ')');
    process.exit(1);
  });
  listener.listen(port, address, () => console.log('IdP test client: ' + origin + ' (' + address + ')' +
    ' · IdP targets: ' + ([...targets.values()].map(entry => entry.id + '=' + entry.issuer).join(', ') || 'none')));
}
