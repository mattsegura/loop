import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createPublicCatalog, wayOf, profileBundle, scrubSkillText, publishDraft, handlePublicCatalog, handlePublicCatalogOwner,
} from '../lib/public-catalog.mjs';
import { parseBundle } from '../lib/profile-import.mjs';

const SNAPSHOT = JSON.parse(readFileSync(new URL('../lib/public-catalog-snapshot.json', import.meta.url), 'utf8'));
const SKILL = '---\nname: carousel-post\ndescription: Make a carousel.\n---\n\n# Carousel\nDo the thing.\n';

function fakeFetch({ down = false } = {}) {
  const calls = [];
  const fn = async (url) => {
    calls.push(String(url));
    if (down) throw new Error('offline');
    const body = String(url).endsWith('/catalog.json') ? JSON.stringify(SNAPSHOT) : SKILL;
    return new Response(body, { status: 200 });
  };
  fn.calls = calls;
  return fn;
}
function fakeRes() {
  const res = { status: 0, headers: {}, body: '' };
  res.writeHead = (s, h = {}) => { res.status = s; Object.assign(res.headers, h); return res; };
  res.setHeader = (k, v) => { res.headers[k] = v; };
  res.end = (b = '') => { res.body += b; };
  res.json = () => JSON.parse(res.body);
  return res;
}
const get = (path) => ({ req: { method: 'GET', headers: {} }, url: new URL(`http://x${path}`), pathname: new URL(`http://x${path}`).pathname });

test('the catalog comes from the network, and from the copy inside Loop when that is down', async () => {
  const live = createPublicCatalog({ base: 'https://cat.example', fetchImpl: fakeFetch() });
  assert.equal((await live.get()).source, 'live');
  const down = createPublicCatalog({ base: 'https://cat.example', fetchImpl: fakeFetch({ down: true }) });
  const got = await down.get();
  assert.equal(got.source, 'snapshot');
  assert.ok(got.data.apps.length > 0);
});

test('the catalog is read once, then kept', async () => {
  const fetchImpl = fakeFetch();
  const cat = createPublicCatalog({ base: 'https://cat.example', fetchImpl });
  await cat.get();
  await cat.get();
  assert.equal(fetchImpl.calls.filter((u) => u.endsWith('catalog.json')).length, 1);
});

test('an app uses its official server first', () => {
  const gmail = SNAPSHOT.apps.find((a) => a.id === 'gmail');
  assert.equal(wayOf(gmail).provider, gmail.ways[0].provider);
});

test('a profile becomes a bundle with its skills, and no keys', async () => {
  const p = SNAPSHOT.profiles[0];
  const bundle = await profileBundle(SNAPSHOT, p.id, async () => SKILL);
  assert.equal(bundle.skills.length, p.skills.length);
  assert.ok(!JSON.stringify(bundle).match(/api[_-]?key"\s*:\s*"[^"]/i));
  await assert.rejects(profileBundle(SNAPSHOT, 'nobody/nothing', async () => SKILL), /not in the catalog|no profile/i);
  await assert.rejects(profileBundle(SNAPSHOT, '../etc', async () => SKILL), (e) => e.status === 400);
});

test('a skill loses its secrets, Vault references, emails and folders before it goes public', () => {
  const out = scrubSkillText('Use sk-ant-abcdefghijklmnopqrstuvwx and {{vault:stripe}}.\nMail me at matt@example.com\nRun /Users/matt/secret/run.sh\nKeep this line.');
  assert.ok(!out.text.includes('sk-ant-abcdef'));
  assert.ok(!out.text.includes('vault:stripe'));
  assert.ok(!out.text.includes('matt@example.com'));
  assert.ok(!out.text.includes('/Users/matt'));
  assert.ok(out.text.includes('Keep this line.'));
  assert.ok(out.removed.emails >= 1 && out.removed.paths >= 1);
});

test('publishing opens a new file in the catalog repository, in the person\'s folder', () => {
  const draft = publishDraft({ skill: { name: 'Release notes', description: 'Write release notes.', content: '# Notes\nWrite them.' }, github: 'Octo-Cat', shelf: 'email-and-calendar', shelves: SNAPSHOT.shelves, requires: ['github'] });
  assert.equal(draft.filename, 'skills/octo-cat/release-notes/SKILL.md');
  assert.ok(draft.url.startsWith('https://github.com/mattsegura/loop-catalog/new/main?filename='));
  assert.match(draft.text, /^---\nname: release-notes\n/);
  assert.throws(() => publishDraft({ skill: { name: 'x', content: 'y' }, github: 'bad name!' }), (e) => e.status === 400);
});

test('the public routes answer, and only their own addresses', async () => {
  const catalog = createPublicCatalog({ base: 'https://cat.example', fetchImpl: fakeFetch() });
  let r = get('/api/public-catalog');
  let res = fakeRes();
  assert.equal(await handlePublicCatalog(r.req, res, { ...r, catalog }), true);
  assert.equal(res.status, 200);
  assert.equal(res.json().repo, 'https://github.com/mattsegura/loop-catalog');

  r = get(`/api/public-catalog/install-link?profile=${encodeURIComponent(SNAPSHOT.profiles[0].id)}`);
  res = fakeRes();
  await handlePublicCatalog(r.req, res, { ...r, catalog });
  assert.equal(res.status, 200);
  const decoded = parseBundle(`https://useloop.sh/#install=${res.json().link}`);
  assert.ok(decoded);

  r = get(`/api/public-catalog/skill?id=${encodeURIComponent(SNAPSHOT.skills[0].id)}`);
  res = fakeRes();
  await handlePublicCatalog(r.req, res, { ...r, catalog });
  assert.equal(res.status, 200);
  assert.equal(res.json().text, SKILL);

  r = get('/api/public-catalog/skill?id=nobody/nothing');
  res = fakeRes();
  await handlePublicCatalog(r.req, res, { ...r, catalog });
  assert.equal(res.status, 404);

  r = get('/api/public-catalog');
  res = fakeRes();
  await handlePublicCatalog({ method: 'POST', headers: {} }, res, { ...r, catalog });
  assert.equal(res.status, 405);

  r = get('/api/public-catalog');
  res = fakeRes();
  await handlePublicCatalog(r.req, res, { ...r, catalog, mayLook: async () => false });
  assert.equal(res.status, 429);

  r = get('/api/somewhere-else');
  assert.equal(await handlePublicCatalog(r.req, fakeRes(), { ...r, catalog }), false);
});

test('publishing needs one of the person\'s own skills', async () => {
  const catalog = createPublicCatalog({ base: 'https://cat.example', fetchImpl: fakeFetch() });
  const res = fakeRes();
  const skillStore = { get: async () => null };
  const req = Object.assign(new (await import('node:stream')).Readable({ read() {} }), { method: 'POST', headers: { 'content-type': 'application/json' } });
  req.push(JSON.stringify({ skillId: 'nope', github: 'octo' }));
  req.push(null);
  await handlePublicCatalogOwner(req, res, { pathname: '/api/public-catalog/publish-link', method: 'POST', catalog, skillStore });
  assert.equal(res.status, 404);
});
