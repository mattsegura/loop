// Tests for deployment/workspace capability policies (lib/app/capabilities.mjs)
// and lazy service role loading (lib/services/index.mjs).

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import {
  createDeploymentCapabilities,
  createWorkspaceCapabilities,
} from '../lib/app/capabilities.mjs';
import {
  ALL_SERVICES,
  CLOUD_GATEWAY_SERVICES,
  CLOUD_WORKER_SERVICES,
  DEFAULT_LOCAL_SERVICES,
  MINIMAL_LOCAL_SERVICES,
  loadEnabledServices,
  parseEnabledServices,
  serviceLoaders,
} from '../lib/services/index.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('createDeploymentCapabilities defaults to standalone local mode and returns frozen policy', () => {
  const prevServices = process.env.LOOP_SERVICES;
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.LOOP_SERVICES = 'worker';
  process.env.NODE_ENV = 'production';
  try {
    const caps = createDeploymentCapabilities();
    assert.strictEqual(caps.mode, 'local');
    assert.strictEqual(caps.hosted, false);
    assert.strictEqual(caps.clerkMode, false);
    assert.strictEqual(caps.isPublicDeployment, false);
    assert.strictEqual(caps.allowHostDiscovery, true);
    assert.strictEqual(caps.allowLocalDeviceWorkspace, true);
    assert.strictEqual(caps.allowUnauthenticatedLocalOnly, true);
    assert.strictEqual(caps.requireBillingForHostedWrites, false);
    assert.strictEqual(caps.disableActivityJsonlDoubleWrite, false);
    assert.strictEqual(caps.shrinkInspectorTraces, false);
    assert.ok(caps.services instanceof Set);
    assert.deepStrictEqual(caps.services, new Set(ALL_SERVICES));

    assert.strictEqual(Object.isFrozen(caps), true);
    assert.strictEqual(Object.isFrozen(caps.services), true);
    assert.throws(() => {
      caps.hosted = true;
    }, TypeError);
    assert.throws(() => caps.services.add('gateway'), TypeError);
    assert.throws(() => caps.services.delete('gateway'), TypeError);
    assert.throws(() => caps.services.clear(), TypeError);
  } finally {
    if (prevServices === undefined) delete process.env.LOOP_SERVICES;
    else process.env.LOOP_SERVICES = prevServices;
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }
});

test('createDeploymentCapabilities handles local Clerk mode without enabling hosted restrictions', () => {
  const caps = createDeploymentCapabilities({ hosted: false, clerkMode: true });
  assert.strictEqual(caps.mode, 'local');
  assert.strictEqual(caps.hosted, false);
  assert.strictEqual(caps.clerkMode, true);
  assert.strictEqual(caps.isPublicDeployment, false);
  assert.strictEqual(caps.allowHostDiscovery, true);
  assert.strictEqual(caps.allowLocalDeviceWorkspace, true);
  assert.strictEqual(caps.allowUnauthenticatedLocalOnly, false);
  assert.strictEqual(caps.requireBillingForHostedWrites, false);
  assert.strictEqual(caps.disableActivityJsonlDoubleWrite, false);
  assert.strictEqual(caps.shrinkInspectorTraces, false);
});

test('createDeploymentCapabilities enables all hosted policies and normalizes services', () => {
  const caps = createDeploymentCapabilities({
    hosted: true,
    clerkMode: true,
    publicOrigin: 'https://loop.example.com',
    allowedHosts: ['loop.example.com'],
    trustProxy: 'fly',
    nodeEnv: 'production',
    services: CLOUD_GATEWAY_SERVICES,
  });

  assert.strictEqual(caps.mode, 'hosted');
  assert.strictEqual(caps.hosted, true);
  assert.strictEqual(caps.clerkMode, true);
  assert.strictEqual(caps.isPublicDeployment, true);
  assert.strictEqual(caps.allowHostDiscovery, false);
  assert.strictEqual(caps.allowLocalDeviceWorkspace, false);
  assert.strictEqual(caps.allowUnauthenticatedLocalOnly, false);
  assert.strictEqual(caps.requireBillingForHostedWrites, true);
  assert.strictEqual(caps.disableActivityJsonlDoubleWrite, true);
  assert.strictEqual(caps.shrinkInspectorTraces, true);
  assert.deepStrictEqual(caps.services, new Set(['gateway', 'web']));
});

test('createDeploymentCapabilities detects isPublicDeployment across every signal', () => {
  // Hosted on owner computer: no public origin, hosts, proxy, non-loopback bind, or production NODE_ENV.
  assert.strictEqual(
    createDeploymentCapabilities({ hosted: true, clerkMode: true, nodeEnv: 'development' }).isPublicDeployment,
    false,
  );

  // publicOrigin
  assert.strictEqual(
    createDeploymentCapabilities({ publicOrigin: 'https://loop.example.com' }).isPublicDeployment,
    true,
  );
  assert.strictEqual(createDeploymentCapabilities({ publicOrigin: '   ' }).isPublicDeployment, false);

  // allowedHosts (array, Set, comma string)
  assert.strictEqual(
    createDeploymentCapabilities({ allowedHosts: ['app.loop.example'] }).isPublicDeployment,
    true,
  );
  assert.strictEqual(
    createDeploymentCapabilities({ allowedHosts: new Set(['app.loop.example']) }).isPublicDeployment,
    true,
  );
  assert.strictEqual(
    createDeploymentCapabilities({ allowedHosts: 'app.loop.example,api.loop.example' }).isPublicDeployment,
    true,
  );
  assert.strictEqual(createDeploymentCapabilities({ allowedHosts: ['', '  '] }).isPublicDeployment, false);
  assert.strictEqual(createDeploymentCapabilities({ allowedHosts: null }).isPublicDeployment, false);

  // trustProxy modes
  for (const enabledMode of ['1', 'loopback', 'private', 'fly', true]) {
    assert.strictEqual(
      createDeploymentCapabilities({ trustProxy: enabledMode }).isPublicDeployment,
      true,
      `expected trustProxy=${String(enabledMode)} to mark deployment public`,
    );
  }
  for (const disabledMode of ['', false, '0', 'unknown']) {
    assert.strictEqual(
      createDeploymentCapabilities({ trustProxy: disabledMode }).isPublicDeployment,
      false,
      `expected trustProxy=${String(disabledMode)} not to mark deployment public`,
    );
  }

  // nodeEnv
  assert.strictEqual(createDeploymentCapabilities({ nodeEnv: 'production' }).isPublicDeployment, true);
  assert.strictEqual(createDeploymentCapabilities({ nodeEnv: 'PRODUCTION' }).isPublicDeployment, true);
  assert.strictEqual(createDeploymentCapabilities({ nodeEnv: 'test' }).isPublicDeployment, false);

  // bindHost
  assert.strictEqual(createDeploymentCapabilities({ bindHost: '0.0.0.0' }).isPublicDeployment, true);
  assert.strictEqual(createDeploymentCapabilities({ bindHost: '::' }).isPublicDeployment, true);
  assert.strictEqual(createDeploymentCapabilities({ bindHost: '127.0.0.1' }).isPublicDeployment, false);
  assert.strictEqual(createDeploymentCapabilities({ bindHost: 'localhost' }).isPublicDeployment, false);
  assert.strictEqual(createDeploymentCapabilities({ bindHost: '::1' }).isPublicDeployment, false);
});

test('createDeploymentCapabilities rejects unknown services', () => {
  assert.throws(() => createDeploymentCapabilities({ services: 'gateway,invalid' }), /Unknown Loop service/);
});

test('createWorkspaceCapabilities enforces local vs personal vs hosted vs owner-computer invariants', () => {
  const localDeploy = createDeploymentCapabilities({ hosted: false, clerkMode: false });
  const hostedPublic = createDeploymentCapabilities({
    hosted: true,
    clerkMode: true,
    publicOrigin: 'https://loop.example.com',
  });
  const hostedOwnerComputer = createDeploymentCapabilities({
    hosted: true,
    clerkMode: true,
  });

  // 1. Local deployment, local workspace
  const localWs = createWorkspaceCapabilities(localDeploy, { personal: false });
  assert.strictEqual(Object.isFrozen(localWs), true);
  assert.deepStrictEqual(localWs, {
    personal: false,
    allowStdio: true,
    allowHostImport: true,
    allowArbitraryLocalExec: true,
    enforcePublicHttpsOnly: false,
    enforceHostedQuotas: false,
  });

  // 2. Local deployment, personal workspace (non-owner)
  const localPersonalWs = createWorkspaceCapabilities(localDeploy, { personal: true });
  assert.deepStrictEqual(localPersonalWs, {
    personal: true,
    allowStdio: false,
    allowHostImport: false,
    allowArbitraryLocalExec: false,
    enforcePublicHttpsOnly: true,
    enforceHostedQuotas: false,
  });

  // 3. Hosted public deployment, personal workspace (standard cloud user)
  const cloudPersonalWs = createWorkspaceCapabilities(hostedPublic, { personal: true });
  assert.deepStrictEqual(cloudPersonalWs, {
    personal: true,
    allowStdio: false,
    allowHostImport: false,
    allowArbitraryLocalExec: false,
    enforcePublicHttpsOnly: true,
    enforceHostedQuotas: true,
  });

  // 4. Hosted public deployment NEVER allows stdio even if owner computer + loopback flags are true
  const cloudPublicSpoof = createWorkspaceCapabilities(hostedPublic, {
    personal: true,
    isLocalOwnerComputer: true,
    directLoopbackRequest: true,
  });
  assert.strictEqual(cloudPublicSpoof.allowStdio, false);
  assert.strictEqual(cloudPublicSpoof.enforcePublicHttpsOnly, true);
  assert.strictEqual(cloudPublicSpoof.allowHostImport, false);
  assert.strictEqual(cloudPublicSpoof.allowArbitraryLocalExec, false);
  assert.strictEqual(cloudPublicSpoof.enforceHostedQuotas, true);

  // 5. Hosted non-public owner computer: all three checks agree -> stdio allowed, HTTPS-only relaxed
  const ownerDirectWs = createWorkspaceCapabilities(hostedOwnerComputer, {
    personal: true,
    isLocalOwnerComputer: true,
    directLoopbackRequest: true,
  });
  assert.deepStrictEqual(ownerDirectWs, {
    personal: true,
    allowStdio: true,
    allowHostImport: false,
    allowArbitraryLocalExec: false,
    enforcePublicHttpsOnly: false,
    enforceHostedQuotas: true,
  });

  // 6. Hosted non-public owner computer: missing direct loopback (e.g. proxied/scheduled) -> refused
  const ownerProxiedWs = createWorkspaceCapabilities(hostedOwnerComputer, {
    personal: true,
    isLocalOwnerComputer: true,
    directLoopbackRequest: false,
  });
  assert.strictEqual(ownerProxiedWs.allowStdio, false);
  assert.strictEqual(ownerProxiedWs.enforcePublicHttpsOnly, true);

  // 7. Hosted non-public owner computer: another user on same machine -> refused
  const otherUserWs = createWorkspaceCapabilities(hostedOwnerComputer, {
    personal: true,
    isLocalOwnerComputer: false,
    directLoopbackRequest: true,
  });
  assert.strictEqual(otherUserWs.allowStdio, false);
  assert.strictEqual(otherUserWs.enforcePublicHttpsOnly, true);

  // 8. Non-boolean truthy inputs cannot satisfy strict owner-computer checks
  const nonBooleanFlags = createWorkspaceCapabilities(hostedOwnerComputer, {
    personal: true,
    isLocalOwnerComputer: 'true',
    directLoopbackRequest: 1,
  });
  assert.strictEqual(nonBooleanFlags.allowStdio, false);
  assert.strictEqual(nonBooleanFlags.enforcePublicHttpsOnly, true);

  // 9. Hosted deployment, non-personal workspace still blocks host import and arbitrary local exec
  const hostedNonPersonal = createWorkspaceCapabilities(hostedPublic, { personal: false });
  assert.strictEqual(hostedNonPersonal.allowHostImport, false);
  assert.strictEqual(hostedNonPersonal.allowArbitraryLocalExec, false);
  assert.strictEqual(hostedNonPersonal.enforceHostedQuotas, false);
  assert.strictEqual(hostedNonPersonal.allowStdio, true);
  assert.strictEqual(hostedNonPersonal.enforcePublicHttpsOnly, false);

  // 10. Fail-closed on invalid or incomplete deploymentCaps
  assert.throws(() => createWorkspaceCapabilities(null), TypeError);
  assert.throws(() => createWorkspaceCapabilities(undefined), TypeError);
  const partialCaps = createWorkspaceCapabilities(
    { hosted: true },
    { personal: true, isLocalOwnerComputer: true, directLoopbackRequest: true },
  );
  assert.strictEqual(partialCaps.allowStdio, false);
  assert.strictEqual(partialCaps.enforcePublicHttpsOnly, true);
});

test('service role presets and serviceLoaders expose exact frozen roles', () => {
  assert.deepStrictEqual(ALL_SERVICES, ['gateway', 'web', 'worker', 'cron']);
  assert.deepStrictEqual(DEFAULT_LOCAL_SERVICES, ['gateway', 'web', 'worker', 'cron']);
  assert.deepStrictEqual(MINIMAL_LOCAL_SERVICES, ['gateway', 'web', 'cron']);
  assert.deepStrictEqual(CLOUD_GATEWAY_SERVICES, ['gateway', 'web']);
  assert.deepStrictEqual(CLOUD_WORKER_SERVICES, ['worker', 'cron']);

  for (const preset of [
    ALL_SERVICES,
    DEFAULT_LOCAL_SERVICES,
    MINIMAL_LOCAL_SERVICES,
    CLOUD_GATEWAY_SERVICES,
    CLOUD_WORKER_SERVICES,
  ]) {
    assert.strictEqual(Object.isFrozen(preset), true);
  }

  assert.strictEqual(Object.isFrozen(serviceLoaders), true);
  assert.deepStrictEqual(Object.keys(serviceLoaders), [...ALL_SERVICES]);
  for (const name of ALL_SERVICES) {
    assert.strictEqual(typeof serviceLoaders[name], 'function');
  }
});

test('parseEnabledServices handles empty, all, comma lists, env default, iterables, and invalid inputs', () => {
  const prevEnv = process.env.LOOP_SERVICES;
  try {
    delete process.env.LOOP_SERVICES;
    assert.deepStrictEqual(parseEnabledServices(), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices(undefined), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices(null), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices(''), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices('   '), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices('all'), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices(' ALL '), new Set(ALL_SERVICES));

    process.env.LOOP_SERVICES = 'worker,cron';
    assert.deepStrictEqual(parseEnabledServices(), new Set(['worker', 'cron']));
    // Explicit null ignores env and uses ALL_SERVICES
    assert.deepStrictEqual(parseEnabledServices(null), new Set(ALL_SERVICES));

    assert.deepStrictEqual(parseEnabledServices(' Web , gateway , web '), new Set(['gateway', 'web']));
    assert.deepStrictEqual(parseEnabledServices('gateway,web,'), new Set(['gateway', 'web']));
    assert.deepStrictEqual(parseEnabledServices('gateway,all'), new Set(ALL_SERVICES));
    assert.deepStrictEqual(parseEnabledServices(['cron', 'worker']), new Set(['worker', 'cron']));
    assert.deepStrictEqual(parseEnabledServices(new Set(['editorial'])), new Set());
    assert.deepStrictEqual(parseEnabledServices([]), new Set());
    assert.deepStrictEqual(parseEnabledServices(new Set()), new Set());

    assert.throws(() => parseEnabledServices('gateway,unknown'), /Unknown Loop service "unknown"/);
    assert.throws(() => parseEnabledServices('all,bogus'), /Unknown Loop service "bogus"/);
    assert.throws(() => parseEnabledServices(','), /at least one valid service role/);
    assert.throws(() => parseEnabledServices(' , , '), /at least one valid service role/);
    assert.throws(() => parseEnabledServices('__proto__'), /Unknown Loop service "__proto__"/);
    assert.throws(() => parseEnabledServices('constructor'), /Unknown Loop service "constructor"/);
    assert.throws(() => parseEnabledServices(['toString']), /Unknown Loop service "tostring"/);
    assert.throws(() => parseEnabledServices([42]), /Invalid Loop service name/);
    assert.throws(() => parseEnabledServices(['   ']), /Invalid empty Loop service name/);
    assert.throws(() => parseEnabledServices(123), /Invalid LOOP_SERVICES value/);
    assert.throws(() => parseEnabledServices({}), /Invalid LOOP_SERVICES value/);
  } finally {
    if (prevEnv === undefined) delete process.env.LOOP_SERVICES;
    else process.env.LOOP_SERVICES = prevEnv;
  }
});

test('loadEnabledServices dynamically loads only enabled services and invokes lifecycle hooks', async () => {
  const called = [];
  const spyLoaders = Object.fromEntries(
    ALL_SERVICES.map((role) => [
      role,
      async () => {
        called.push(role);
        return await serviceLoaders[role]();
      },
    ]),
  );

  const partial = await loadEnabledServices(new Set(['gateway', 'cron']), { loaders: spyLoaders });
  assert.deepStrictEqual(called, ['gateway', 'cron']);
  assert.ok(partial instanceof Map);
  assert.deepStrictEqual([...partial.keys()], ['gateway', 'cron']);
  assert.strictEqual(partial.has('web'), false);
  assert.strictEqual(partial.has('worker'), false);

  // Empty set loads zero modules
  called.length = 0;
  const empty = await loadEnabledServices(new Set(), { loaders: spyLoaders });
  assert.deepStrictEqual(called, []);
  assert.strictEqual(empty.size, 0);

  // Unknown service throws before invoking any loader
  await assert.rejects(
    () => loadEnabledServices(new Set(['gateway', 'nonexistent']), { loaders: spyLoaders }),
    /Unknown Loop service "nonexistent"/,
  );
  assert.deepStrictEqual(called, []);

  // Malformed loaders or module exports fail with clear errors
  await assert.rejects(
    () => loadEnabledServices(new Set(['gateway']), { loaders: {} }),
    /Missing service loader for "gateway"/,
  );
  await assert.rejects(
    () => loadEnabledServices(new Set(['gateway']), { loaders: { gateway: async () => null } }),
    /must export start\(ctx\) and stop\(ctx\) functions/,
  );
  await assert.rejects(
    () =>
      loadEnabledServices(new Set(['gateway']), {
        loaders: { gateway: async () => ({ name: 'web', start() {}, stop() {} }) },
      }),
    /exported mismatched name "web"/,
  );
  await assert.rejects(
    () =>
      loadEnabledServices(new Set(['gateway']), {
        loaders: { gateway: async () => ({ name: 'gateway' }) },
      }),
    /must export start\(ctx\) and stop\(ctx\) functions/,
  );

  // Load all real descriptors and verify frozen metadata and hooks
  const allLoaded = await loadEnabledServices(new Set(ALL_SERVICES));
  assert.deepStrictEqual([...allLoaded.keys()], [...ALL_SERVICES]);
  for (const role of ALL_SERVICES) {
    const svc = allLoaded.get(role);
    assert.strictEqual(Object.isFrozen(svc), true);
    assert.strictEqual(svc.name, role);
    assert.ok(typeof svc.description === 'string' && svc.description.length > 0);
    assert.strictEqual(typeof svc.start, 'function');
    assert.strictEqual(typeof svc.stop, 'function');
    await svc.start();
    await svc.stop();
  }
});

test('loadEnabledServices loads only requested service roles in a fresh Node process', async () => {
  const indexUrl = pathToFileURL(path.join(REPO_ROOT, 'lib/services/index.mjs')).href;
  const script = `
    const { loadEnabledServices } = await import(${JSON.stringify(indexUrl)});
    const loaded = await loadEnabledServices(new Set(['worker', 'cron']));
    console.log(JSON.stringify({ keys: [...loaded.keys()] }));
  `;

  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: REPO_ROOT,
  });
  const result = JSON.parse(stdout.trim());
  assert.deepStrictEqual(result.keys, ['worker', 'cron']);
});
