// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Each link to the dashboard that Loop gives a person (lib/dashboard-urls.mjs) opens a page that is there now, and
// not an address of an earlier version. The router of public/app.js reads each one.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { DASHBOARD_PAGES, dashboardUrl, normalizeDashboardBase } from '../lib/dashboard-urls.mjs';

const read = (file) => readFile(new URL(`../${file}`, import.meta.url), 'utf8');
const APP = await read('public/app.js');

// Top-level functions and objects of app.js, by name (as in test/dashboard-nav-polish.test.mjs).
const NAMES = ['HOME', 'AGENTS', 'PAGES', 'MOVED', 'SETTING', 'safeDecode', 'readRoute', 'movedSetting', 'movedTo'];
const source = NAMES.map((name) => {
  const found = new RegExp(`^(?:function|const) ${name}\\b(?:.*;$|[^]*?^\\};?$)`, 'm').exec(APP);
  assert.ok(found, `public/app.js has a top-level ${name}`);
  return found[0];
});
const { PAGES, readRoute, movedTo } = vm.runInNewContext(`${source.join('\n')}\n({ ${NAMES.join(', ')} })`, { URLSearchParams });

test('each page is one that the dashboard has now', async () => {
  const settings = await read('public/ui/settings.js');
  for (const [name, hash] of Object.entries(DASHBOARD_PAGES)) {
    const link = typeof hash === 'function' ? hash(name === 'install' ? 'v1.abc' : 'x', 'y') : hash;
    const route = readRoute(link);
    if (name === 'signIn') {
      assert.equal(route.section, 'connections', 'the one address that starts a sign-in (public/app.js: connectionsReturn)');
      continue;
    }
    assert.ok(Object.hasOwn(PAGES, route.section), `${name}: ${link}`);
    assert.equal(movedTo(route), '', `${name}: ${link} is not an address of an earlier version`);
    if (route.section === 'settings') assert.ok(settings.includes(`'${route.sub}'`), `Settings has the row "${route.sub}"`);
  }
});

test('an id keeps its place in the address, and an unknown page is an error', () => {
  const base = 'https://loop.example';
  assert.equal(dashboardUrl(base, 'connection', 'gh work&x'), 'https://loop.example/#home?app=gh%20work%26x');
  assert.equal(dashboardUrl(base, 'connection', 'gh', { repair: true, forAgent: 'bot' }), 'https://loop.example/#home?app=gh&repair=1&forAgent=bot');
  assert.equal(dashboardUrl(base, 'agentAccess', 'a/b'), 'https://loop.example/#agents/a%2Fb/more');
  assert.equal(dashboardUrl(base, 'vaultForAgent', 'KEY', 'bot'), 'https://loop.example/#vault?key=KEY&agent=bot');
  assert.throws(() => dashboardUrl(base, 'nope'), /Unknown Loop page/);
  assert.throws(() => dashboardUrl(base, 'constructor'), /Unknown Loop page/);
  assert.equal(normalizeDashboardBase(''), 'http://127.0.0.1:8799/');
  assert.equal(normalizeDashboardBase(' https://loop.example '), 'https://loop.example/');
});
