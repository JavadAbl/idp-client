const byId = id => document.getElementById(id);
let busy = false;
let page = 1;
let pageSize = Number(byId('page-size').value);
let totalCount = 0;
let namespace = '';

function message(text, error = false) {
  byId('users-message').textContent = text;
  byId('users-message').dataset.error = String(error);
}

function apiError(data, status) {
  const detail = Array.isArray(data?.message) ? data.message.join(', ') : data?.message || data?.error;
  return new Error(detail || 'IdP returned HTTP ' + status);
}

async function request(path, method = 'GET', payload) {
  const response = await fetch(path, {
    method,
    ...(payload === undefined ? {} : {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  });
  let data;
  try { data = response.status === 204 ? undefined : await response.json(); } catch { data = undefined; }
  if (!response.ok) throw apiError(data, response.status);
  return data;
}

function setBusy(value) {
  busy = value;
  for (const id of ['reload-users', 'previous-page', 'next-page', 'page-size'])
    byId(id).disabled = value;
  byId('user-search').querySelector('button').disabled = value;
  byId('search').disabled = value;
  byId('create-user').querySelector('button[type="submit"]').disabled = value;
  for (const input of byId('create-user').querySelectorAll('input')) input.disabled = value;
  for (const button of byId('users-body').querySelectorAll('button')) button.disabled = value;
  updatePager();
}

function updatePager() {
  const pages = Math.max(1, Math.ceil(totalCount / pageSize));
  byId('page-label').textContent = `Page ${page} of ${pages} · ${totalCount} users`;
  byId('previous-page').disabled = busy || page <= 1;
  byId('next-page').disabled = busy || page >= pages;
}

function statusPill(value) {
  const span = document.createElement('span');
  span.className = 'status-pill';
  span.dataset.status = String(value ?? 'unknown').toLowerCase();
  span.textContent = value ?? 'Unknown';
  return span;
}

function addCell(row, value, className) {
  const cell = document.createElement('td');
  if (className) cell.className = className;
  cell.textContent = value === null || value === undefined || value === '' ? '—' : value;
  row.append(cell);
  return cell;
}

function renderUsers(users) {
  const body = byId('users-body');
  if (!users.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 9;
    cell.textContent = 'No namespace users match this search.';
    row.append(cell);
    body.replaceChildren(row);
    return;
  }

  const rows = users.map(user => {
    const row = document.createElement('tr');
    addCell(row, user.username);
    addCell(row, user.displayName);
    addCell(row, user.email);
    addCell(row, user.source);
    const accountCell = document.createElement('td');
    accountCell.append(statusPill(user.status));
    row.append(accountCell);
    const directory = user.adEnabled === true ? 'Enabled' : user.adEnabled === false ? 'Disabled' : '—';
    const directoryCell = document.createElement('td');
    if (directory === '—') directoryCell.textContent = directory;
    else directoryCell.append(statusPill(directory));
    row.append(directoryCell);
    const membershipCell = document.createElement('td');
    membershipCell.append(statusPill(user.namespaceStatus));
    row.append(membershipCell);
    const effective = user.effectiveStatus ?? (
      user.status === 'active' && user.adEnabled !== false && user.namespaceStatus === 'active' ? 'active' : 'disabled'
    );
    const effectiveCell = document.createElement('td');
    effectiveCell.append(statusPill(effective));
    row.append(effectiveCell);

    const actionCell = document.createElement('td');
    const button = document.createElement('button');
    const nextStatus = user.namespaceStatus === 'active' ? 'disabled' : 'active';
    button.type = 'button';
    button.textContent = nextStatus === 'disabled' ? 'Disable' : 'Enable';
    button.addEventListener('click', () => changeStatus(user, nextStatus));
    actionCell.append(button);
    row.append(actionCell);
    return row;
  });
  body.replaceChildren(...rows);
}

async function fetchUsers() {
  message('Loading users…');
  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  const search = byId('search').value.trim();
  if (search) params.set('search', search);
  const result = await request('/api/service/users?' + params);
  if (!Array.isArray(result?.items) || typeof result.totalCount !== 'number')
    throw new Error('The IdP returned an unexpected user list.');
  totalCount = result.totalCount;
  renderUsers(result.items);
  message(result.items.length ? `Showing ${result.items.length} of ${totalCount} users in ${namespace}.` : `No users found in ${namespace}.`);
}

async function runListAction(action) {
  if (busy) return;
  setBusy(true);
  try {
    await action();
  } catch (error) {
    message(error.message, true);
  } finally {
    setBusy(false);
  }
}

async function loadTarget() {
  const data = await request('/api/status');
  if (!data?.target) throw new Error('Choose an IdP server from the dashboard first.');
  namespace = data.namespace;
  byId('connection').textContent = `${data.target.label} · ${data.target.issuer} · namespace ${namespace}`;
  byId('skills-docs').href = data.target.issuer + '/api/skills';
  byId('service-docs').href = data.target.issuer + '/docs';
}

async function changeStatus(user, status) {
  if (busy) return;
  if (status === 'disabled' && !window.confirm(`Disable ${user.username} in the ${namespace} namespace? This does not change other namespaces or the global account status.`)) return;
  setBusy(true);
  let changed = false;
  try {
    await request('/api/service/users/' + encodeURIComponent(user.id) + '/status', 'PATCH', { status });
    changed = true;
    await fetchUsers();
    message(`${user.username} is now ${status} in ${namespace}.`);
  } catch (error) {
    message(changed ? `Status saved, but the table could not refresh: ${error.message}` : `Could not update ${user.username}: ${error.message}`, true);
  } finally {
    setBusy(false);
  }
}

byId('user-search').addEventListener('submit', event => {
  event.preventDefault();
  page = 1;
  runListAction(fetchUsers);
});

byId('page-size').addEventListener('change', event => {
  pageSize = Number(event.currentTarget.value);
  page = 1;
  runListAction(fetchUsers);
});

byId('reload-users').addEventListener('click', () => runListAction(fetchUsers));
byId('previous-page').addEventListener('click', () => {
  if (page > 1) page--;
  runListAction(fetchUsers);
});
byId('next-page').addEventListener('click', () => {
  if (page * pageSize < totalCount) page++;
  runListAction(fetchUsers);
});

byId('create-user').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  const form = event.currentTarget;
  const fields = new FormData(form);
  const payload = { username: fields.get('username').trim(), password: fields.get('password') };
  for (const key of ['displayName', 'email']) {
    const value = fields.get(key).trim();
    if (value) payload[key] = value;
  }
  form.elements.password.value = '';
  setBusy(true);
  let created;
  try {
    created = await request('/api/service/users', 'POST', payload);
  } catch (error) {
    message(`Could not create user: ${error.message}`, true);
    setBusy(false);
    return;
  }
  form.reset();
  byId('search').value = created?.username || payload.username;
  page = 1;
  try {
    await fetchUsers();
    message(`Created ${created?.username || payload.username}.`);
  } catch (error) {
    message(`User was created, but the table could not refresh: ${error.message}`, true);
  } finally {
    setBusy(false);
  }
});

async function start() {
  try {
    await loadTarget();
    await runListAction(fetchUsers);
  } catch (error) {
    message(error.message, true);
  }
}

start();
