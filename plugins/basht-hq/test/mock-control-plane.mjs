// Mock control plane for basht-hq tests (loopback HTTP). Verifies every request's HMAC signature exactly as the future
// safwan-api module would (verifyControlPlaneRequest), and serves tasks, grants, budgets, controls and the audit sink.
import http from 'node:http';
import { verifyControlPlaneRequest } from '../lib/vendor/hq-cp-client.mjs';
import { signSnapshot } from '../lib/vendor/hq-controls.mjs';

export async function startMockControlPlane({ secrets, controlsSecret, tasks = {}, grants = [], budgets = {}, snapshot, delayMs = 0 }) {
  const state = { tasks, grants: new Set(grants), budgets, snapshot: snapshot ?? { version: 1, issued_at: new Date().toISOString(), kill: [], holds: [] }, audit: [], refused: [], requests: 0 };
  const seen = new Set();
  const server = http.createServer((req, res) => {
    const chunks = []; req.on('data', (d) => chunks.push(d));
    req.on('end', async () => {
      state.requests++;
      const body = Buffer.concat(chunks).toString('utf8');
      const reply = (status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
      const v = verifyControlPlaneRequest({ secrets, method: req.method, target: req.url, headers: req.headers, body, seen });
      if (!v.ok) { state.refused.push(v.reason); return reply(401, { error: 'unauthorized', code: 'CP_' + v.reason.toUpperCase() }); }
      if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
      const url = new URL(req.url, 'http://x'); let m;
      if (req.method === 'GET' && (m = /^\/v1\/hq\/tasks\/([^/]+)$/.exec(url.pathname))) { const t = state.tasks[decodeURIComponent(m[1])]; return t ? reply(200, t) : reply(404, { error: 'not found' }); }
      if (req.method === 'POST' && url.pathname === '/v1/hq/grants/check') { const q = JSON.parse(body); return reply(200, { active: state.grants.has(`${q.agent_id}|${q.task_id}|${q.tool}`) }); }
      if (req.method === 'GET' && (m = /^\/v1\/hq\/budgets\/([^/]+)$/.exec(url.pathname))) return reply(200, { exceeded: state.budgets[m[1]] === true });
      if (req.method === 'GET' && url.pathname === '/v1/hq/controls') return reply(200, { snapshot: state.snapshot, signature: signSnapshot(controlsSecret, state.snapshot) });
      if (req.method === 'POST' && url.pathname === '/v1/hq/audit') { state.audit.push(JSON.parse(body)); return reply(200, { seq: state.audit.length }); }
      return reply(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { state, url: 'http://127.0.0.1:' + server.address().port, close: () => new Promise((r) => { server.close(() => r()); server.closeAllConnections?.(); }) };
}
