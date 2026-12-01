// P4 V1 / V3 (plugin side): broker__visual_check / broker__attachment_stage read files ONLY inside the calling agent's own workspace,
// send the bytes inside the attested body, and are never offered to main.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BROKER_TOOLS, makeBrokerTool, readWorkspaceFile } from '../lib/broker-tools.mjs';
import { RISK_TABLE } from '../lib/risk.mjs';

const ws = mkdtempSync(join(tmpdir(), 'ws-ibdaa-')); const other = mkdtempSync(join(tmpdir(), 'ws-main-'));
writeFileSync(join(ws, 'poster.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47])); writeFileSync(join(other, 'MEMORY.md'), 'secret');
mkdirSync(join(ws, 'out')); symlinkSync(join(other, 'MEMORY.md'), join(ws, 'out', 'link.md'));

test('readWorkspaceFile: inside only; traversal, absolute escape and symlinks refused', async () => {
  assert.equal((await readWorkspaceFile(ws, 'poster.png')).length, 4);
  await assert.rejects(readWorkspaceFile(ws, '../' + other.split('/').pop() + '/MEMORY.md'), (e) => e.code === 'PATH_NOT_ALLOWED' || e.code === 'NOT_FOUND');
  await assert.rejects(readWorkspaceFile(ws, join(other, 'MEMORY.md')), (e) => e.code === 'PATH_NOT_ALLOWED');
  await assert.rejects(readWorkspaceFile(ws, 'out/link.md'), (e) => e.code === 'PATH_NOT_ALLOWED');
  await assert.rejects(readWorkspaceFile(undefined, 'poster.png'), (e) => e.code === 'NO_WORKSPACE');
});

test('the staging tool attests a body that carries the file bytes; the risk table never offers these tools to main', async () => {
  const sent = [];
  const cfg = { env: { S: 's'.repeat(40), T: 't'.repeat(40) }, secretEnv: 'S', brokerTokenEnv: 'T', brokerUrl: 'http://127.0.0.1:7777/', allowLoopback: true, gatewayId: 'TD-A',
    fetcher: async (url, init) => { sent.push({ url: String(url), body: JSON.parse(init.body), attest: Object.keys(init.headers).some((h) => /attest/i.test(h)) }); return new Response(JSON.stringify({ ok: true })); } };
  const def = BROKER_TOOLS.find((t) => t.name === 'broker__attachment_stage');
  const tool = makeBrokerTool(def, { agentId: 'ibdaa', runId: 'r1', sessionKey: 'agent:ibdaa:hook:hq:abc', workspaceDir: ws }, cfg);
  const r = await tool.execute('call-1', { path: 'poster.png' });
  assert.equal(r.details.ok, true);
  assert.equal(sent[0].url, 'http://127.0.0.1:7777/v1/hq/attachments/stage'); assert.equal(sent[0].attest, true);
  assert.equal(Buffer.from(sent[0].body.content_b64, 'base64').length, 4); assert.equal(sent[0].body.name, 'poster.png');
  const bad = await tool.execute('call-2', { path: '../x' });
  assert.equal(bad.details.ok, false); assert.equal(sent.length, 1);                  // nothing sent for a refused path
  for (const n of ['broker__visual_check', 'broker__attachment_stage']) assert.deepEqual(RISK_TABLE[n].deny, ['main']);
});

test('review M1: a FIFO in the workspace is refused at once (never opened, never blocks the gateway)', async () => {
  const { execFileSync } = await import('node:child_process');
  execFileSync('mkfifo', [join(ws, 'pipe.png')]);
  const t0 = Date.now();
  await assert.rejects(readWorkspaceFile(ws, 'pipe.png'), (e) => e.code === 'NOT_A_FILE');
  assert.ok(Date.now() - t0 < 1000);
});
