# Agent instructions

## Project

This repository is a loopback-only Node.js 24 IdP integration client with a
browser dashboard and a dedicated `/users` management page. `server.mjs`
implements the local backend and proxies IdP service requests; `app.js` and
`index.html` implement the dashboard; `users.js` and `users.html` implement the
user page; `broker.mjs` handles RabbitMQ; `e2e-test.mjs` exercises the full
integration.

## IdP contract

- For IdP integration work, read `skills/idp-client/SKILL.md` first, then load
  the relevant sub-skill: `idp-auth`, `idp-authorization`, `idp-broker`, or
  `idp-svc-api`.
- The files under `skills/` are snapshots downloaded from the local IdP's
  `/api/skills` endpoint. When asked for current behavior, refresh the relevant
  skill from the configured IdP and compare with its public Service API
  reference at `/docs`; the live API reference takes precedence if it conflicts
  with a skill.
- Resolve OIDC endpoints through discovery. Send
  `resource={issuer}/rs/{namespace}` on authorization, code exchange, and
  refresh requests; use PKCE S256 and `prompt=consent` with `offline_access`.
  Trust refresh-token availability only when the response scope grants it.
- Match claims on dot boundaries, as specified by `hasClaim` in
  `skills/idp-authorization/SKILL.md`. Keep the broker envelope, canonical JSON,
  queue name, and event routing aligned with `skills/idp-broker/SKILL.md`.
- Service API writes require an IdP-trusted client. Preserve namespace
  boundaries and each endpoint's body allowlist. Grant replacement is
  replace-exact within the client's namespace; namespace status does not
  change global user status or membership.

## Local development

- Install with `npm ci` and run both configured targets with `npm start`, or
  select one using `npm run start:local` / `npm run start:prod`.
- Node.js 24 or newer is required. The app normally listens at
  `http://localhost:3001`; the local IdP is `http://localhost:3000`.
- `.env.local` and `.env.prod` contain credentials and must stay private. Use
  `.env.example` for variable names; never copy secret values into source,
  docs, logs, or tool output.
- `npm run test:e2e` talks to a live IdP and performs user, role, grant, and
  client-configuration writes. Check its target and cleanup behavior before
  running it.

Keep the backend loopback-only and preserve its host, origin, and request-body
checks when changing routes.
