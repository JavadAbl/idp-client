import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { startBroker, catalog } from './broker.mjs';

const issuer = process.env.ISSUER ?? 'http://localhost:3000';
const origin = new URL(process.env.CLIENT_ORIGIN ?? 'http://localhost:3001').origin;
const clientId = process.env.CLIENT_ID ?? 'test-client';
const namespace = process.env.SERVICE_NAMESPACE ?? 'testclient';
const secret = process.env.CLIENT_SECRET;
const resource = issuer + '/rs/' + namespace;
const redirectUri = origin + '/callback';
// Must match a post_logout_redirect_uris entry registered for this client at
// the IdP (an exact match — the registered value is the bare origin); override
// with POST_LOGOUT_REDIRECT_URI, or set to empty to land on the IdP's own
// end-session page.
const postLogoutRedirect = process.env.POST_LOGOUT_REDIRECT_URI ?? origin;
const required = namespace + '.demo.read';
const cookieName = 'idp_test_sid';
const sessions = new Map(), pending = new Map(), denied = new Map(), logoutIds = new Map();
const lifetime = 7 * 86400_000;
const random = () => randomBytes(32).toString('base64url');
const validString = value => typeof value === 'string' && value.length > 0;
const assets = new Map(await Promise.all([
  ['/', 'index.html', 'text/html; charset=utf-8'],
  ['/app.js', 'app.js', 'text/javascript; charset=utf-8'],
  ['/style.css', 'style.css', 'text/css; charset=utf-8'],
].map(async ([route, file, type]) => [route, [await readFile(new URL(file, import.meta.url)), type]])));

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

const broker = startBroker({
  clientId, namespace, revoke,
  claimsUpdated(sub) {
    for (const session of sessions.values()) if (session.access.sub === sub) session.claimsUpdated = true;
  },
});

setInterval(() => {
  const now = Date.now();
  for (const [key, value] of sessions) if (value.until <= now) sessions.delete(key);
  for (const [key, value] of pending) if (value.until <= now) pending.delete(key);
  for (const [key, value] of denied) if (value <= now) denied.delete(key);
  for (const [key, value] of logoutIds) if (value <= now) logoutIds.delete(key);
}, 60_000).unref();

let discovery;
async function discover() {
  if (!discovery) discovery = (async () => {
    const res = await fetch(issuer + '/.well-known/openid-configuration', { signal: AbortSignal.timeout(5000), redirect: 'error' });
    if (!res.ok) fail(502, 'Discovery returned HTTP ' + res.status);
    const doc = await res.json();
    if (doc.issuer !== issuer) fail(502, 'Discovery issuer does not match ISSUER');
    for (const name of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint', 'end_session_endpoint']) {
      if (!validString(doc[name]) || new URL(doc[name]).origin !== new URL(issuer).origin)
        fail(502, 'Unexpected discovery endpoint: ' + name);
    }
    return { doc, jwks: createRemoteJWKSet(new URL(doc.jwks_uri), { timeoutDuration: 5000, cooldownDuration: 5000 }) };
  })().catch(error => { discovery = undefined; throw error; });
  return discovery;
}

function basic(oidc = false) {
  if (!secret) fail(503, 'Set CLIENT_SECRET in .env');
  const encode = value => new URLSearchParams({ value }).toString().slice(6);
  const pair = oidc ? [encode(clientId), encode(secret)] : [clientId, secret];
  return 'Basic ' + Buffer.from(pair.join(':')).toString('base64');
}

async function token(params) {
  const { doc } = await discover();
  const res = await fetch(doc.token_endpoint, {
    method: 'POST', headers: { Authorization: basic(true) },
    body: new URLSearchParams({ ...params, resource }), signal: AbortSignal.timeout(7000), redirect: 'error',
  });
  const data = await res.json();
  if (!res.ok) fail(502, 'Token endpoint: HTTP ' + res.status + ' (' + (data.error ?? 'unknown error') + ')');
  return data;
}

async function verify(jwt, audience, extra = {}) {
  const { jwks } = await discover();
  try {
    return (await jwtVerify(jwt, jwks, { issuer, audience, algorithms: ['ES256'], clockTolerance: 5, ...extra })).payload;
  } catch {
    fail(401, 'JWT validation failed');
  }
}

async function verifyAccess(jwt) {
  const value = await verify(jwt, resource, { typ: 'at+jwt', requiredClaims: ['sub', 'sid', 'exp'] });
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
  session.refreshing = (async () => {
    try {
      const data = await token({ grant_type: 'refresh_token', refresh_token: session.refresh });
      const access = await verifyAccess(data.access_token);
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

const host = new URL(origin).host;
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

    if (method === 'GET' && assets.has(pathname)) {
      const [data, type] = assets.get(pathname);
      return send(response, 200, data, type);
    }
    if (method === 'POST' && pathname === '/login') {
      basic(true);
      const { doc } = await discover();
      const state = random(), nonce = random(), verifier = random(), browser = key ?? random();
      pending.set(state, { nonce, verifier, browser, until: Date.now() + 300_000 });
      cookie(response, browser, session ? Math.ceil((session.until - Date.now()) / 1000) : 300);
      const authorization = new URL(doc.authorization_endpoint);
      const params = {
        response_type: 'code', client_id: clientId, redirect_uri: redirectUri,
        scope: 'openid profile email offline_access', state, nonce, resource,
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
      if (searchParams.has('error')) fail(400, 'Authorization declined: ' + searchParams.get('error'));
      if (searchParams.get('iss') !== issuer || !searchParams.get('code')) fail(400, 'Unexpected authorization response');
      const data = await token({ grant_type: 'authorization_code', code: searchParams.get('code'), redirect_uri: redirectUri, code_verifier: flow.verifier });
      const identity = await verify(data.id_token, clientId, { maxTokenAge: '5 min', requiredClaims: ['exp', 'iat', 'sub', 'nonce'] });
      const access = await verifyAccess(data.access_token);
      if (identity.nonce !== flow.nonce || identity.sub !== access.sub ||
          ((Array.isArray(identity.aud) && identity.aud.length > 1 || identity.azp !== undefined) && identity.azp !== clientId))
        fail(401, 'ID token does not match this login');
      if (sessions.has(key) || !session) {
        const id = random();
        sessions.delete(key);
        sessions.set(id, { identity, access, bearer: data.access_token, refresh: data.refresh_token, idToken: data.id_token, until: Date.now() + lifetime });
        cookie(response, id, lifetime / 1000);
        return redirect(response, '/');
      }
      fail(401, 'The local session ended during sign-in');
    }
    if (method === 'POST' && pathname === '/logout') {
      const { doc } = await discover();
      // The IdP may auto-confirm logout when id_token_hint is present (its
      // 'all-apps' mode), so read the session's id_token before clearing it.
      const idToken = session?.idToken;
      sessions.delete(key);
      for (const [state, flow] of pending) if (flow.browser === key) pending.delete(state);
      cookie(response);
      const end = new URL(doc.end_session_endpoint);
      end.searchParams.set('client_id', clientId);
      // Lets the IdP verify the requester and (in all-apps mode) skip the
      // confirmation page. An expired id_token is still accepted by the
      // provider for logout (it validates signature/audience, not exp).
      if (idToken) end.searchParams.set('id_token_hint', idToken);
      // Registered on the client in the IdP admin console; without it the IdP
      // falls back to its own end-session success page.
      if (postLogoutRedirect) end.searchParams.set('post_logout_redirect_uri', postLogoutRedirect);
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
      const logout = await verify(new URLSearchParams(body).get('logout_token'), clientId, {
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
      let idp;
      try { idp = { ok: true, metadata: (await discover()).doc }; }
      catch (error) { idp = { ok: false, error: error.message }; }
      return send(response, 200, { issuer, clientId, namespace, resource, redirectUri, idp, required,
        session: sessionView(session), broker: broker.status(), catalog });
    }
    if (method === 'GET' && pathname === '/api/jwks') {
      const { doc } = await discover();
      return await relay(response, doc.jwks_uri);
    }
    if (method === 'POST' && pathname === '/api/broker/publish') {
      await broker.publish();
      return send(response, 200, broker.status());
    }
    if (pathname.startsWith('/api/service/')) {
      const route = pathname.slice('/api/service/'.length);
      const role = /^roles\/[a-zA-Z0-9_-]{1,128}$/;
      const assign = /^roles\/[a-zA-Z0-9_-]{1,128}\/assign$/;
      const unassign = /^roles\/[a-zA-Z0-9_-]{1,128}\/assign\/[a-zA-Z0-9_-]{1,128}$/;
      const allowed = method === 'GET' && (['users', 'roles', 'catalog'].includes(route) ||
          /^users\/[a-zA-Z0-9_-]{1,128}\/(claims|roles)$/.test(route)) ||
        method === 'POST' && (['users', 'roles'].includes(route) || assign.test(route)) ||
        method === 'PATCH' && role.test(route) ||
        method === 'DELETE' && (role.test(route) || unassign.test(route));
      if (!allowed) fail(404, 'Unknown service endpoint');
      const target = new URL(issuer + '/api/svc/me/' + route);
      if (method === 'GET' && route === 'users') {
        for (const [name, max] of [['page', 100000], ['pageSize', 100]]) {
          if (!searchParams.has(name)) continue;
          const number = Number(searchParams.get(name));
          if (!Number.isInteger(number) || number < 1 || number > max) fail(400, 'Invalid ' + name);
          target.searchParams.set(name, String(number));
        }
      }
      const headers = { Authorization: basic() };
      const options = { method, headers };
      if (method === 'POST' || method === 'PATCH') {
        headers['Content-Type'] = 'application/json';
        const fields = route === 'users' ? ['username', 'password', 'email', 'displayName'] :
          assign.test(route) ? ['userIds', 'reason'] : ['name', 'claimKeys', 'description'];
        options.body = JSON.stringify(await readServiceBody(request, fields));
      }
      return await relay(response, target, options);
    }
    if ((method === 'POST' && pathname === '/api/refresh') ||
        (method === 'GET' && ['/api/userinfo', '/api/protected'].includes(pathname))) {
      if (!session) fail(401, 'Sign in first');
      if (pathname === '/api/refresh') {
        await refresh(session, key);
        return send(response, 200, sessionView(session));
      }
      const access = await verifyAccess(session.bearer);
      if (pathname === '/api/userinfo') {
        const { doc } = await discover();
        return await relay(response, doc.userinfo_endpoint, { headers: { Authorization: 'Bearer ' + session.bearer } }, access.sub);
      }
      if (!hasClaim(access.claims, required)) return send(response, 403, { error: 'insufficient_claims', required });
      return send(response, 200, { allowed: true, required, subject: access.sub });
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
  listener.listen(port, address, () => console.log('IdP test client: ' + origin + ' (' + address + ')'));
}
