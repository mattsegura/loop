// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Pictures of apps (lib/logos.mjs): the caller names an app, and Loop keeps only real pictures from the places it knows.

import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { VERIFIED_CATALOG, catalogApps, findCatalogApp } from '../lib/app-catalog.mjs';
import { AppPictures, LogoStore } from '../lib/logos.mjs';

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64)]);

// `answers`: address → Response. Each other address gets 404. `asked` is every address that Loop went to.
async function withStore(t, Store, answers, options) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-pictures-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const asked = [];
  const fetchImpl = async (url) => {
    asked.push(url);
    return answers[url]?.() || new Response('', { status: 404 });
  };
  return { asked, store: new Store(dir, { fetchImpl, allowLocalApps: false, ...options }) };
}

test('the picture of an app comes from its hub, one time, and only when it is a picture', async (t) => {
  const from = 'https://logos.composio.dev/api/';
  const { asked, store } = await withStore(t, AppPictures, {
    [`${from}calendly`]: () => new Response(PNG),
    [`${from}page`]: () => new Response('<!doctype html><script>alert(1)</script>'),
    [`${from}large`]: () => new Response(Buffer.concat([PNG, Buffer.alloc(200 * 1024)])),
    [`${from}inside`]: () => new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest' } }),
    [`${from}none`]: () => new Response('<svg><pattern id="composio-fallback-grid"/></svg>'),
  });
  const apps = catalogApps(VERIFIED_CATALOG);
  const look = (id) => store.ofApp(findCatalogApp(apps, id));

  assert.equal((await look('composio/calendly')).mime, 'image/png');
  assert.equal((await look('composio/calendly')).mime, 'image/png');
  for (const id of ['page', 'large', 'inside', 'none']) assert.equal(await look(`composio/${id}`), null, id);
  assert.deepEqual(asked, ['calendly', 'page', 'large', 'inside', 'none'].map((id) => from + id));
  for (const id of ['https://evil.example.com/a.png', '//evil.example.com', '']) assert.equal(findCatalogApp(apps, id), null);
});

test('on a server for many people Loop looks only at the site of the app', async (t) => {
  const { asked, store } = await withStore(t, LogoStore, {}, { hosted: true });
  await store.resolve({
    id: 'acme',
    name: 'Acme',
    transport: 'http',
    url: 'https://mcp.acme.com/mcp',
    websiteUrl: 'https://elsewhere.example.com/',
    serverIcons: [{ src: 'https://elsewhere.example.com/a.png' }, { src: 'https://cdn.acme.com/a.png' }],
  });
  assert.ok(asked.includes('https://cdn.acme.com/a.png'));
  assert.deepEqual([...new Set(asked.map((url) => new URL(url).hostname))].sort(), ['acme.com', 'cdn.acme.com']);
  await assert.rejects(store.setCustom('acme', { url: 'https://elsewhere.example.com/a.png' }), /Upload an image file/);
});
