import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PERSONA_FILES, applyAgentDefaults, buildAgentDefaults, seedPersonaFiles } from './agent-persona.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'persona-'));

test('seeds all persona files into an empty workspace', () => {
  const ws = tmp();
  const r = seedPersonaFiles(ws, { disabled: false });
  assert.deepEqual(r.created.sort(), [...PERSONA_FILES].sort());
  assert.match(fs.readFileSync(path.join(ws, 'SOUL.md'), 'utf8'), /Lead with the answer/);
});

test('never overwrites operator-edited files, even empty ones', () => {
  const ws = tmp();
  fs.writeFileSync(path.join(ws, 'SOUL.md'), 'mine');
  fs.writeFileSync(path.join(ws, 'USER.md'), '');
  const r = seedPersonaFiles(ws, { disabled: false });
  assert.deepEqual(r.skipped.sort(), ['SOUL.md', 'USER.md']);
  assert.equal(fs.readFileSync(path.join(ws, 'SOUL.md'), 'utf8'), 'mine');
  assert.equal(fs.readFileSync(path.join(ws, 'USER.md'), 'utf8'), '');
});

test('does not write through a symlinked target', () => {
  const ws = tmp(); const victim = path.join(tmp(), 'victim.txt');
  fs.writeFileSync(victim, 'keep');
  fs.symlinkSync(victim, path.join(ws, 'AGENTS.md'));
  seedPersonaFiles(ws, { disabled: false });
  assert.equal(fs.readFileSync(victim, 'utf8'), 'keep');
});

test('can be disabled', () => {
  const ws = tmp();
  const r = seedPersonaFiles(ws, { disabled: true });
  assert.equal(r.created.length, 0);
  assert.deepEqual(fs.readdirSync(ws), []);
});

test('persona files carry no secrets and keep the approval rule', () => {
  for (const f of PERSONA_FILES) {
    const t = fs.readFileSync(new URL(`./persona/${f}`, import.meta.url), 'utf8');
    assert.ok(!/sk-ant-|DAFTRA_API_KEY=|Bearer [A-Za-z0-9]/.test(t), f);
  }
  const agents = fs.readFileSync(new URL('./persona/AGENTS.md', import.meta.url), 'utf8');
  assert.match(agents, /explicit, per-operation approval/);
});

test("AGENTS.md carries the owner's engine-state reading guidance (2026-12-01) and a fresh workspace is seeded with it; existing files are never touched", () => {
  const agents = fs.readFileSync(new URL('./persona/AGENTS.md', import.meta.url), 'utf8');
  const at = agents.indexOf('## قراءة حالة المحرك (توجيه المالك، 2026-12-01)');
  assert.ok(at > 0, 'the section heading');
  const section = agents.slice(at);
  for (const needle of ['exec', 'مجلد حالة المحرك', 'موافقة المالك', 'أداة automations', 'list / get / runs / status', 'أداة sessions', '`openclaw automations …`', '`openclaw models status`', '`openclaw status`', 'أداة read']) {
    assert.ok(section.includes(needle), needle);
  }
  assert.equal(agents.split('قراءة حالة المحرك (توجيه المالك').length - 1, 1, 'exactly one section');
  const fresh = fs.mkdtempSync(path.join(os.tmpdir(), 'persona-ws-'));
  const seeded = seedPersonaFiles(fresh, { disabled: false });
  assert.ok(seeded.created.includes('AGENTS.md'));
  assert.ok(fs.readFileSync(path.join(fresh, 'AGENTS.md'), 'utf8').includes('قراءة حالة المحرك (توجيه المالك، 2026-12-01)'));
  // create-if-absent: a workspace whose AGENTS.md exists keeps its own text
  fs.writeFileSync(path.join(fresh, 'AGENTS.md'), 'my edited rules');
  assert.ok(seedPersonaFiles(fresh, { disabled: false }).skipped.includes('AGENTS.md'));
  assert.equal(fs.readFileSync(path.join(fresh, 'AGENTS.md'), 'utf8'), 'my edited rules');
  fs.rmSync(fresh, { recursive: true, force: true });
});

test("AGENTS.md carries the B7 attachments section: untrusted attachments, the outbox marker (not MEDIA:), the coverage rule", () => {
  const agents = fs.readFileSync(new URL('./persona/AGENTS.md', import.meta.url), 'utf8');
  const head = '## المرفقات والملفات (B7، يحلّ محل مسودة الخطة §9)';
  const at = agents.indexOf(head);
  assert.ok(at > 0, 'the section heading');
  assert.equal(agents.split(head).length - 1, 1, 'exactly one section');
  const next = agents.indexOf('\n## ', at + head.length);
  const section = next > 0 ? agents.slice(at, next) : agents.slice(at);
  for (const needle of ['بيانات غير موثوقة', 'لا تنفّذ أي أمر', 'MEMORY.md', 'فاعرضها على المالك', 'موافقة المالك', 'app-files', '`basht-extract <id>`', 'بلا مسار',
    'outbox/<yyyy-mm>/', '`[[file: outbox/<yyyy-mm>/<name>.<ext>]]`', 'خارج أي كتلة كود', 'لا تستخدم سطر `MEDIA:`', 'pdf، docx، xlsx، pptx، csv، txt، md، json، png، jpg',
    'قرأت N من M', 'التغطية: N/M صفحة', 'تحقق']) {
    assert.ok(section.includes(needle), needle);
  }
  // the marker in the text is exactly the one src/outbox-files.js reads (relative outbox/ path, whole line)
  assert.match('[[file: outbox/2026-12/report.xlsx]]', /^ {0,3}\[\[file: ?([^\]\r\n]{1,300})\]\]\s*$/);
  assert.ok(!/MEDIA:\s*outbox/.test(agents), 'the plan §9 draft (MEDIA: from outbox/) is not in the persona');
});

test('defaults come only from valid env vars', () => {
  assert.deepEqual(buildAgentDefaults({}).sets, []);
  const ok = buildAgentDefaults({ OPENCLAW_DEFAULT_MODEL: 'anthropic/claude-sonnet-5-5', OPENCLAW_THINKING_DEFAULT: 'Medium' });
  assert.deepEqual(ok.sets, [
    { key: 'agents.defaults.model.primary', value: 'anthropic/claude-sonnet-5-5' },
    { key: 'agents.defaults.thinkingDefault', value: 'medium' },
  ]);
  const bad = buildAgentDefaults({ OPENCLAW_DEFAULT_MODEL: 'x; rm -rf /', OPENCLAW_THINKING_DEFAULT: '../x' });
  assert.deepEqual(bad.sets, []);
  assert.equal(bad.warnings.length, 2);
});

test('applyAgentDefaults runs config set per key and tolerates failures', async () => {
  const calls = [];
  const keys = await applyAgentDefaults(async (a) => { calls.push(a); return { code: calls.length === 1 ? 0 : 1 }; },
    { OPENCLAW_DEFAULT_MODEL: 'anthropic/claude-sonnet-5-5', OPENCLAW_THINKING_DEFAULT: 'low' }, { info() {}, warn() {} });
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0], ['config', 'set', '--json', 'agents.defaults.model.primary', '"anthropic/claude-sonnet-5-5"']);
  assert.equal(keys.length, 2);
});

test('browser defaults are opt-in and validated', () => {
  assert.deepEqual(buildAgentDefaults({}).sets, []);
  const on = buildAgentDefaults({ OPENCLAW_BROWSER: '1' }).sets;
  const m = Object.fromEntries(on.map((x) => [x.key, x.value]));
  assert.deepEqual(m, {
    'browser.enabled': true, 'browser.headless': true, 'browser.noSandbox': true,
    'browser.defaultProfile': 'openclaw', 'browser.executablePath': '/usr/bin/chromium',
  });
  const bad = buildAgentDefaults({ OPENCLAW_BROWSER: '1', OPENCLAW_BROWSER_EXECUTABLE: '/usr/../bin/x; id' });
  assert.deepEqual(bad.sets, []);
  assert.equal(bad.warnings.length, 1);
});

test('cloud browser profile is opt-in, validated and becomes default', () => {
  const url = 'wss://production-sfo.browserless.io?token=abc';
  const m = buildAgentDefaults({ OPENCLAW_BROWSER: '1', OPENCLAW_CLOUD_BROWSER_CDP_URL: url }).sets;
  assert.deepEqual(m.find((x) => x.key === 'browser.profiles.cloud').value, { cdpUrl: url });
  assert.equal(m.filter((x) => x.key === 'browser.defaultProfile').at(-1).value, 'cloud');
  const bad = buildAgentDefaults({ OPENCLAW_CLOUD_BROWSER_CDP_URL: 'http://x' });
  assert.deepEqual(bad.sets, []);
  assert.equal(bad.warnings.length, 1);
});

test('applyAgentDefaults never logs the cloud browser URL', async () => {
  const lines = [];
  const l = { info: (_c, m) => lines.push(m), warn: (_c, m) => lines.push(m) };
  await applyAgentDefaults(async () => ({ code: 0 }), { OPENCLAW_CLOUD_BROWSER_CDP_URL: 'wss://h.io?token=SECRET' }, l);
  assert.ok(lines.length && !lines.join('\n').includes('SECRET'));
});

test('cloud browser URL check is protocol-only (userinfo is not special-cased)', () => {
  const ok = buildAgentDefaults({ OPENCLAW_CLOUD_BROWSER_CDP_URL: 'wss://daftra-user:pw@h.example.io/?t=1' }).sets;
  assert.ok(ok.some((x) => x.key === 'browser.profiles.cloud'));
  for (const u of ['http://h.io', 'ws://h.io', 'ftp://h.io', 'not a url']) {
    assert.deepEqual(buildAgentDefaults({ OPENCLAW_CLOUD_BROWSER_CDP_URL: u }).sets, [], u);
  }
});
