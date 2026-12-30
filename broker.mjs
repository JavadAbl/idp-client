import amqp from 'amqplib';
import { createHmac, timingSafeEqual } from 'node:crypto';

export const catalog = [
  { claim: 'demo/read', title: 'Read the IdP test client demo' },
  { claim: 'demo/create', title: 'Create demo records' },
  { claim: 'demo/update', title: 'Update demo records' },
  { claim: 'demo/delete', title: 'Delete demo records' },
  { claim: 'reports/list', title: 'List demo reports' },
  { claim: 'reports/export', title: 'Export demo reports' },
];
const routes = ['iam.session.revoked', 'iam.user.claims.updated'];
const sync = 'iam.claims.catalog.sync';
// IdP-owned topic exchange on the shared broker (idp-broker skill).
const exchange = 'idp';
const canonical = value => {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
};
export const sign = (key, data) => createHmac('sha256', key).update(canonical(data)).digest('hex');

function brokerError(status, message) {
  return Object.assign(new Error(message), { status });
}

export function startBroker({ clientId, namespace, revoke, claimsUpdated, config = {} }) {
  const url = config.url ?? process.env.AMQP_URL;
  const outbound = config.outbound ?? process.env.BROKER_KEY;
  const inbound = config.inbound ?? process.env.BROKER_IDP_KEY;
  const automatic = config.automatic ?? process.env.AUTO_PUBLISH_CATALOG === 'true';
  const state = { configured: !!(url && inbound && outbound), connected: false, automatic,
    exchange, queue: 'idp.' + namespace + '.iam', routes, lastPublished: null, lastEvent: null, dropped: 0 };
  let channel, publishing;

  function receive(active, message) {
    if (!message) { active.close().catch(() => {}); return; }
    try {
      const { event, client, emittedAt, payload, signature } = JSON.parse(message.content);
      // For these IdP-emitted events the envelope carries client: null;
      // both routes are IdP → services only (we never publish them).
      if (!routes.includes(event) || event !== message.fields.routingKey ||
          client !== null || typeof emittedAt !== 'string' ||
          !payload || typeof payload !== 'object' || typeof signature !== 'string' || !/^[a-f0-9]{64}$/.test(signature))
        throw new Error('Invalid envelope');
      const expected = sign(inbound, { event, client, emittedAt, payload });
      if (!timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(expected, 'hex')) ||
          !(Math.abs(Date.now() - Date.parse(emittedAt)) <= 300_000)) throw new Error('Invalid signature or timestamp');
      const identifier = event === routes[0] ? payload.sid : payload.sub;
      if (typeof identifier !== 'string' || !identifier) throw new Error('Missing identifier');
      if (event === routes[0]) revoke(identifier);
      else claimsUpdated(identifier);
      state.lastEvent = { event, emittedAt };
      active.ack(message);
    } catch {
      state.dropped++;
      active.nack(message, false, false);
    }
  }

  async function publish() {
    if (publishing) return publishing;
    if (!channel) throw brokerError(503, state.configured ? 'RabbitMQ is not connected' : 'Configure AMQP_URL and both broker keys');
    const active = channel;
    const event = { event: sync, client: clientId, emittedAt: new Date().toISOString(), payload: { claims: catalog } };
    publishing = new Promise((resolve, reject) => {
      active.publish(exchange, sync, Buffer.from(JSON.stringify({ ...event, signature: sign(outbound, event) })),
        { persistent: true, mandatory: true, contentType: 'application/json', messageId: event.emittedAt },
        error => error ? reject(error) : resolve());
    }).then(() => {
      if (state.unrouted === event.emittedAt) throw brokerError(502, 'RabbitMQ could not route the catalog event');
      state.lastPublished = new Date().toISOString();
    }).catch(error => { throw error.status ? error : brokerError(502, 'RabbitMQ did not confirm the catalog publish'); })
      .finally(() => { publishing = null; });
    return publishing;
  }

  function autoPublish() {
    if (automatic) publish().catch(error => console.error(error.message));
  }

  async function connect() {
    let connection;
    try {
      connection = await amqp.connect(url, { timeout: 5000 });
      connection.on('error', () => {});
      const active = await connection.createConfirmChannel();
      active.on('error', () => {});
      active.on('return', message => { state.unrouted = message.properties.messageId; });
      connection.once('close', () => {
        channel = null;
        state.connected = false;
        state.error = 'RabbitMQ connection closed; retrying';
        setTimeout(connect, 5000).unref();
      });
      active.once('close', () => connection.close().catch(() => {}));
      await active.assertExchange(exchange, 'topic', { durable: true });
      await active.assertQueue(state.queue, { durable: true });
      for (const route of routes) await active.bindQueue(state.queue, exchange, route);
      await active.prefetch(10);
      await active.consume(state.queue, message => receive(active, message), { exclusive: true });
      channel = active;
      state.connected = true;
      delete state.error;
      autoPublish();
    } catch (error) {
      state.error = 'RabbitMQ setup failed (' + (error.code ?? 'connection or login error') + '); retrying';
      if (connection?.listenerCount('close')) await connection.close().catch(() => {});
      else {
        await connection?.close().catch(() => {});
        setTimeout(connect, 5000).unref();
      }
    }
  }

  if (state.configured) {
    void connect();
    if (automatic) setInterval(() => { if (channel) autoPublish(); }, 3600_000).unref();
  }
  return { status: () => ({ ...state, unrouted: undefined }), publish };
}
