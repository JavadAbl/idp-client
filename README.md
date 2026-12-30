# IdP test client

A loopback-only Node.js 24 backend and browser dashboard for the IdP at
`http://localhost:3000` or a deployed IdP. Each environment has a standalone
env file: `.env.local` (local IdP) and `.env.prod` (deployed IdP). Run
`npm ci` and `npm start` (both targets, with a chooser) or pin one target with
`npm run start:local` / `npm run start:prod`, then open `http://localhost:3001`
(the registered hostname). If an env file is missing, copy `.env.example` and
supply the client secret and, optionally, the broker keys and RabbitMQ URL. Use
your IdP's exact issuer without a trailing slash. With both env files present
the page asks you to choose **Local IdP** or **Deployed IdP** before showing the
dashboard; use **Switch IdP server** to change later.

- **Sign in:** use an active account with `testclient` membership. The backend
  uses OIDC code + PKCE and keeps tokens in memory. In the dashboard, try
  UserInfo, inspect token claims, and manually rotate the refresh token.
  **Sign in as someone else** forces `prompt=login` to switch accounts.
- **Test protected route:** while signed out expect 401. With a valid login and
  no matching grant expect 403. To test 200, grant `testclient.demo.read` or an
  applicable parent in the IdP, then refresh. **Sign out** sends the browser to
  the IdP confirmation with `client_id`, `id_token_hint`, and (once
  `http://localhost:3001` is registered in the client's post-logout redirect
  URIs) `post_logout_redirect_uri` so the user returns to the dashboard; override
  the target with `POST_LOGOUT_REDIRECT_URI` (must be registered at the IdP) or
  set it empty to stay on the IdP's end-session page. The IdP admin console's
  **Logout** section selects the flow: `all-apps` (default — unconditional
  sign-out; with `id_token_hint` the IdP skips the dialog and briefly shows a
  "please wait" page) or `choice` (dialog with "stay signed in").
- **Service API:** list paginated users and namespace roles, read the catalog,
  and read one member's grants or roles. These actions exercise Basic auth
  independently of SSO via the loopback backend. **Create user** creates a local
  namespace member. Trusted-client actions can replace a user's direct grants
  within this namespace, change a local user's password, and enable or disable
  that namespace membership. Open `/users` for the dedicated user table, search,
  create-user form, and per-namespace enable/disable controls. **Role
  management** creates, edits, deletes, assigns, and unassigns roles. Writes
  return 403 until an IdP admin marks this
  registration trusted; reads remain available. Password changes for AD users
  are managed by AD.
- **IdP documentation:** the running local IdP serves its current integration
  skills at `http://localhost:3000/api/skills` and the public Service API
  reference at `http://localhost:3000/docs`.
- **RabbitMQ:** configure `AMQP_URL`, `BROKER_KEY`, and `BROKER_IDP_KEY`.
  Use **Publish demo catalog** to declare `demo/read`, `demo/create`,
  `demo/update`, `demo/delete`, `reports/list`, and `reports/export`, then read
  the catalog to confirm IdP acceptance. A broker confirmation only confirms
  delivery to RabbitMQ. Catalog declarations replace this client's broker-managed entries;
  turn on `AUTO_PUBLISH_CATALOG=true` only if the demo declares your full catalog.
  The client then publishes on connect and hourly. Use one consumer per
  namespace for this local demo. Revoke a signed-in user's session at the IdP
  to try the broker deny cache. Claim update events flag existing snapshots for
  refresh; service reads are uncached.
- **Back-channel logout:** implemented at `/backchannel-logout`, inactive at the
  IdP until that URL is registered as a callback. The broker is independent.

Keep the env files private. The session store and deny cache are in memory and
reset when the process restarts. This is a local test client, not a shared
deployment.
