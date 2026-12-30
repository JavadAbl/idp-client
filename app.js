const byId = id => document.getElementById(id);
let running = false;
let roles = [];
const rolesPath = '/api/service/roles';
const roleSelect = byId('role-select');
const roleForm = byId('save-role');

function status(data) {
  if (!data.target) {
    byId('connection').textContent = 'No IdP server selected. Reload the page to choose one.';
    byId('connection').dataset.ok = 'false';
    return;
  }
  const { idp, session, broker, clientId, namespace, required, target } = data;
  byId('skills-docs').href = target.issuer + '/api/skills';
  byId('service-docs').href = target.issuer + '/docs';
  byId('connection').textContent = (idp.ok ? 'IdP connected' : 'IdP unavailable') + ' · ' + target.label +
    ' (' + target.issuer + ') · ' + clientId + ' · ' + namespace;
  byId('connection').dataset.ok = idp.ok;
  byId('claim').textContent = required;
  byId('identity').textContent = session
    ? 'Signed in as ' + (session.identity.name || session.identity.preferred_username || session.identity.sub) +
      (session.accessExpired ? ' · Access token expired' : ' · Token expires at ' + new Date(session.expiresAt).toLocaleTimeString())
    : 'Signed out';
  byId('claims').textContent = session
    ? (session.claims.join(', ') || 'No grants on the current token') + (session.claimsUpdated ? ' · Grants changed; refresh your token.' : '')
    : 'Sign in to see your grants.';
  byId('refresh').disabled = !session?.refreshAvailable;
  byId('access-token-payload').disabled = !session;
  byId('logout').disabled = !session;
  byId('publish').disabled = !broker.connected;
  byId('broker').textContent = broker.connected
    ? 'Connected · ' + broker.queue + (broker.lastEvent ? ' · Last event: ' + broker.lastEvent.event : '')
    : broker.error ?? 'Broker disabled. Set AMQP_URL to enable it.';
}

async function updateStatus() {
  const response = await fetch('/api/status');
  if (!response.ok) throw new Error('Status returned HTTP ' + response.status);
  const data = await response.json();
  status(data);
  return data;
}

function display(label, data) {
  const dialog = byId('access-token-dialog');
  byId('access-token-dialog-title').textContent = label;
  byId('access-token-dialog-body').textContent = data === undefined ? '' : JSON.stringify(data, null, 2);
  if (!dialog.open) dialog.showModal();
}

async function request(path, method = 'GET', payload) {
  if (running) return;
  running = true;
  display(method + ' ' + path + ' …');
  try {
    const response = await fetch(path, {
      method,
      ...(payload === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }),
    });
    const data = response.status === 204 ? undefined : await response.json();
    if (path === '/api/access-token/payload') {
      display(
        response.ok
          ? 'Decoded access token payload · HTTP ' + response.status
          : 'Access token payload request failed · HTTP ' + response.status,
        data,
      );
      return { ok: response.ok, data };
    }
    display(method + ' ' + path + ' → HTTP ' + response.status, data);
    if (path.startsWith('/api/service/users?') && Array.isArray(data.items)) {
      byId('user-options').replaceChildren(...data.items.map(userOption));
      if (!byId('user-id').value && data.items.length) byId('user-id').value = data.items[0].id;
    }
    if (method === 'GET' && path === rolesPath && response.ok && Array.isArray(data)) setRoles(data);
    if (path === '/api/status' && response.ok) status(data);
    else if (path === '/api/refresh' || path === '/api/broker/publish') await updateStatus().catch(() => {});
    return { ok: response.ok, data };
  } catch {
    display('Could not complete the request. Check that the local client is running.');
  } finally {
    running = false;
  }
}

function userOption(user) {
  const option = document.createElement('option');
  option.value = user.id;
  const membership = user.namespaceStatus ? ' · namespace ' + user.namespaceStatus : '';
  option.label = (user.displayName || user.username) + membership;
  return option;
}

function selectedUserId() {
  const id = byId('user-id').value.trim();
  if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) {
    display('Enter a valid user ID or choose one from List users.');
    return null;
  }
  return id;
}

function setRoles(next, selected = roleSelect.value) {
  roles = next;
  roleSelect.replaceChildren(new Option('New role', ''),
    ...roles.map(role => new Option(role.name + ' (' + role.id + ')', role.id)));
  roleSelect.value = roles.some(role => role.id === selected) ? selected : '';
  showRole();
}

function showRole() {
  const role = roles.find(entry => entry.id === roleSelect.value);
  roleForm.elements.name.value = role?.name ?? '';
  roleForm.elements.description.value = role?.description ?? '';
  roleForm.elements.claimKeys.value = (role?.claims ?? []).join('\n');
  byId('save-role-button').textContent = role ? 'Save changes' : 'Create role';
  for (const id of ['delete-role', 'assign-user', 'unassign-user']) byId(id).disabled = !role;
}

roleSelect.addEventListener('change', showRole);

byId('create-user').addEventListener('submit', async event => {
  event.preventDefault();
  if (running) return;
  const form = event.currentTarget;
  const fields = new FormData(form);
  const payload = { username: fields.get('username').trim(), password: fields.get('password') };
  for (const key of ['displayName', 'email']) {
    const value = fields.get(key).trim();
    if (value) payload[key] = value;
  }
  form.elements.password.value = '';
  const result = await request('/api/service/users', 'POST', payload);
  if (result?.ok && result.data?.id) {
    form.reset();
    byId('user-options').append(userOption(result.data));
    byId('user-id').value = result.data.id;
    byId('assign-role').elements.userId.value = result.data.id;
  }
});

byId('replace-claims').addEventListener('submit', async event => {
  event.preventDefault();
  if (running) return;
  const id = selectedUserId();
  if (!id) return;
  const form = event.currentTarget;
  const fields = new FormData(form);
  const claims = [...new Set(fields.get('claims').split(/[,\n]+/).map(value => value.trim()).filter(Boolean))];
  const detail = claims.length ? `${claims.length} direct claim${claims.length === 1 ? '' : 's'}` : 'no direct claims';
  if (!window.confirm(`Replace this user’s direct grants in this namespace with ${detail}? Role grants are unchanged; an empty list clears all direct grants.`)) return;
  const result = await request('/api/service/users/' + encodeURIComponent(id) + '/claims', 'POST', { claims });
  if (result?.ok) form.reset();
});

byId('change-password').addEventListener('submit', async event => {
  event.preventDefault();
  if (running) return;
  const id = selectedUserId();
  if (!id) return;
  const form = event.currentTarget;
  const password = form.elements.password.value;
  form.elements.password.value = '';
  const result = await request('/api/service/users/' + encodeURIComponent(id) + '/password', 'PATCH', { password });
  if (result?.ok) form.reset();
});

byId('namespace-status').addEventListener('submit', async event => {
  event.preventDefault();
  if (running) return;
  const id = selectedUserId();
  if (!id) return;
  const status = event.currentTarget.elements.status.value;
  await request('/api/service/users/' + encodeURIComponent(id) + '/status', 'PATCH', { status });
});

roleForm.addEventListener('submit', async event => {
  event.preventDefault();
  const fields = new FormData(roleForm);
  const id = roleSelect.value;
  const claimKeys = [...new Set(fields.get('claimKeys').split(/[,\n]+/).map(value => value.trim()).filter(Boolean))];
  const name = fields.get('name').trim();
  if (!name || !claimKeys.length) return display('Enter a role name and at least one approved claim key.');
  const payload = { name, claimKeys };
  const description = fields.get('description').trim();
  if (description || id) payload.description = description;
  const result = await request(id ? rolesPath + '/' + encodeURIComponent(id) : rolesPath, id ? 'PATCH' : 'POST', payload);
  if (result?.ok && result.data?.id)
    setRoles([...roles.filter(role => role.id !== result.data.id), result.data], result.data.id);
});

byId('delete-role').addEventListener('click', async () => {
  const role = roles.find(entry => entry.id === roleSelect.value);
  if (running || !role || !window.confirm('Delete role "' + role.name + '" and remove its assignments?')) return;
  const result = await request(rolesPath + '/' + encodeURIComponent(role.id), 'DELETE');
  if (result?.ok) setRoles(roles.filter(entry => entry.id !== role.id), '');
});

byId('assign-role').addEventListener('submit', event => {
  event.preventDefault();
  const id = roleSelect.value;
  const fields = new FormData(event.currentTarget);
  const userId = fields.get('userId').trim();
  if (!id || !userId) return;
  const path = rolesPath + '/' + encodeURIComponent(id) + '/assign';
  if (event.submitter?.value === 'unassign') {
    request(path + '/' + encodeURIComponent(userId), 'DELETE');
  } else {
    const reason = fields.get('reason').trim();
    request(path, 'POST', { userIds: [userId], ...(reason ? { reason } : {}) });
  }
});

document.querySelectorAll('[data-route]').forEach(button => {
  button.addEventListener('click', () => request(button.dataset.route, button.dataset.method));
});
document.querySelectorAll('[data-user]').forEach(button => {
  button.addEventListener('click', () => {
    const id = selectedUserId();
    if (!id) return;
    request('/api/service/users/' + encodeURIComponent(id) + '/' + button.dataset.user);
  });
});
byId('users').addEventListener('click', () => {
  const page = byId('page'), size = byId('size');
  if (!page.value || !size.value || !page.reportValidity() || !size.reportValidity()) return;
  request('/api/service/users?' + new URLSearchParams({ page: page.value, pageSize: size.value }));
});
byId('reload').addEventListener('click', () => request('/api/status'));
updateStatus().catch(() => { byId('connection').textContent = 'Could not reach the local backend.'; });
