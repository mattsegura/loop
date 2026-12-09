import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import {
  compileOpenApiSpec,
  compileRestTools,
  executeApiTransportTool,
  importApiConnection,
  parseYamlOrJson,
} from '../lib/api-transports.mjs';
import { startServer } from '../server.mjs';

function startJsonApiServer(t, handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      t.after(() => new Promise((done) => srv.close(() => done())));
      resolve({ srv, port: srv.address().port, origin: `http://127.0.0.1:${srv.address().port}` });
    });
  });
}

test('OpenAPI 3.1 YAML parser handles inline flow mappings, sequence flow maps, block scalars, and union schemas', () => {
  const yaml = `
openapi: 3.1.0
info:
  title: Boat-Like API
  description: |+
    Line one of description.
    Line two with # not a comment.
servers:
  - url: https://boat.example/api/v1
paths:
  /sandboxes:
    post:
      operationId: createSandbox
      summary: Create sandbox
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: '#/components/schemas/CreateSandboxRequest' }
  /sandboxes/{sandboxId}/config:
    patch:
      operationId: patchConfig
      summary: Patch config
      parameters:
        - { name: sandboxId, in: path, required: true, schema: { type: ['string', 'null'], pattern: '^sb_[a-z0-9]+$' } }
      requestBody:
        required: true
        content:
          application/json:
            schema:
              allOf:
                - { $ref: '#/components/schemas/BasePatch' }
                - type: object
                  properties:
                    network:
                      oneOf:
                        - { $ref: '#/components/schemas/NetworkAllow' }
                        - { type: 'null' }
components:
  schemas:
    CreateSandboxRequest:
      type: object
      required: [name]
      properties:
        name: { type: string, description: 'Sandbox name: primary' }
        ttlSeconds: { type: ['integer', 'null'] }
        labels: { type: object, properties: { env: { type: string } } }
        __proto__: { type: string }
    BasePatch:
      type: object
      required: [mode]
      properties:
        mode: { type: string, enum: ['open', 'deny'] }
    NetworkAllow:
      type: object
      required: [allow]
      properties:
        allow: { type: array, items: { type: string } }
`;

  const parsed = parseYamlOrJson(yaml);
  assert.equal(Object.hasOwn(parsed.components.schemas.CreateSandboxRequest.properties, '__proto__'), false);
  assert.equal(parsed.info.description, 'Line one of description.\nLine two with # not a comment.');

  const compiled = compileOpenApiSpec(parsed, { fallbackBaseUrl: 'https://docs.boat.example' });
  assert.equal(compiled.baseUrl, 'https://boat.example/api/v1');
  assert.equal(compiled.tools.length, 2);

  const createTool = compiled.tools.find((t) => t.name === 'createsandbox');
  assert.equal(createTool.inputSchema.properties.body.type, 'object');
  assert.deepEqual(createTool.inputSchema.properties.body.required, ['name']);
  assert.equal(createTool.inputSchema.properties.body.properties.name.type, 'string');
  assert.equal(createTool.inputSchema.properties.body.properties.name.description, 'Sandbox name: primary');
  assert.equal(createTool.inputSchema.properties.body.properties.ttlSeconds.type, 'integer');
  assert.equal(createTool.inputSchema.properties.body.properties.labels.type, 'object');

  const patchTool = compiled.tools.find((t) => t.name === 'patchconfig');
  assert.equal(patchTool.inputSchema.properties.sandboxId.type, 'string');
  assert.equal(patchTool.inputSchema.properties.body.type, 'object');
  assert.deepEqual(patchTool.inputSchema.properties.body.required, ['mode']);
  assert.deepEqual(patchTool.inputSchema.properties.body.properties.mode.enum, ['open', 'deny']);
  assert.equal(patchTool.inputSchema.properties.body.properties.network.type, 'object');
  assert.equal(patchTool.inputSchema.properties.body.properties.network.properties.allow.type, 'array');
});

test('YAML parser reads the common writing styles in full, and refuses a document that it cannot read', () => {
  // Each of these forms made the parser stop without an error, so a spec lost its last operations.
  const yaml = `---
openapi: 3.1.0
info:
  title: Styles API
  description: |
    # Heading

    See https://x.example/#anchor and item #5.
  summary: >-
    folded line one
    folded line two
servers:
- url: https://styles.example/api
paths:
  /pets:
    get:
      operationId: listPets
      tags:
      - pets
      - animals
      description: A long description
        that continues on the next line
      summary: "A quoted summary \\
        that continues: here"
      parameters:
      - name: kind
        in: query
        schema:
          type: string
          enum: [cat,
            dog]
      - name: note
        in: query
        description: |2
            indented note
        schema: { type: string }
      responses:
        '200':
          description: 'First line

            second line # not a comment'
          content:
            application/json:
              example:
                {
                  "total": 2
                }
  /pets/{petId}:
    delete:
      operationId: deletePet
      summary: Delete a pet
components:
  schemas:
    Pet:
      type: object
`;
  const parsed = parseYamlOrJson(yaml);
  assert.deepEqual(Object.keys(parsed), ['openapi', 'info', 'servers', 'paths', 'components']);
  assert.equal(parsed.info.description, '# Heading\n\nSee https://x.example/#anchor and item #5.');
  assert.equal(parsed.info.summary, 'folded line one folded line two');
  const get = parsed.paths['/pets'].get;
  assert.deepEqual(get.tags, ['pets', 'animals']);
  assert.equal(get.description, 'A long description that continues on the next line');
  assert.equal(get.summary, 'A quoted summary that continues: here');
  assert.deepEqual(get.parameters[0].schema.enum, ['cat', 'dog']);
  assert.equal(get.parameters[1].description, '  indented note');
  assert.equal(get.responses['200'].description, 'First line\nsecond line # not a comment');
  assert.deepEqual(get.responses['200'].content['application/json'].example, { total: 2 });
  assert.equal(parsed.components.schemas.Pet.type, 'object');

  const compiled = compileOpenApiSpec(parsed, { fallbackBaseUrl: 'https://docs.styles.example' });
  assert.equal(compiled.baseUrl, 'https://styles.example/api');
  assert.deepEqual(compiled.tools.map((t) => t.name), ['listpets', 'deletepet']);

  // A form that the parser cannot read is an error with a line number: never a part of the document.
  assert.throws(
    () => parseYamlOrJson('openapi: 3.1.0\npaths:\n  /a:\n    get:\n      summary: ok\n   bad indent: here\n  /b:\n    get:\n      summary: lost\n'),
    (err) => err.code === 'YAML_UNSUPPORTED' && /line 6/.test(err.message),
  );
  assert.throws(
    () => parseYamlOrJson("openapi: 3.1.0\ninfo:\n  title: 'no end\npaths: {}\n"),
    (err) => err.code === 'YAML_UNSUPPORTED',
  );
});

test('REST transport compiles policy-annotated tools and hides credentials in descriptions', () => {
  const { tools } = compileRestTools({ name: 'Boat API', url: 'https://boat.example/api/v1' });
  assert.deepEqual(tools.map((t) => t.name), ['rest_read', 'rest_write', 'rest_delete']);
  assert.equal(tools[0].annotations.readOnlyHint, true);
  assert.equal(tools[0].annotations.destructiveHint, false);
  assert.equal(tools[1].annotations.readOnlyHint, false);
  assert.equal(tools[1].annotations.destructiveHint, true, 'PUT and PATCH can overwrite data');
  assert.equal(tools[2].annotations.readOnlyHint, false);
  assert.equal(tools[2].annotations.destructiveHint, true);

  // Every agent reads a tool description, so it shows the origin and path only.
  const keyed = compileRestTools({ name: 'Keyed', url: 'https://user:PASSWORD_1@api.example.com/v1/?api_key=RAW_KEY_1&v=2' });
  for (const tool of keyed.tools) {
    assert.ok(tool.description.includes('(https://api.example.com/v1)'), tool.description);
    assert.equal(/RAW_KEY_1|PASSWORD_1|api_key/.test(tool.description), false, tool.description);
  }
  const placeholderPath = compileRestTools({ name: 'Bot', url: 'https://api.example.com/bot{{vault:BOT_TOKEN}}/v1' });
  assert.ok(placeholderPath.tools[0].description.includes('(https://api.example.com/bot…/v1)'), placeholderPath.tools[0].description);
});

test('REST transport enforces origin/path lock, method boundaries, header/query locks, and secret redaction', async (t) => {
  const calls = [];
  const { origin } = await startJsonApiServer(t, (req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, headers: req.headers, body: raw });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        echoedSecret: req.headers.authorization || '',
        confirm: req.headers['x-request-id'] || '',
      }));
    });
  });

  const secretValue = 'boat_live_super_secret_token_12345';
  const fakeVault = {
    async get(key) {
      return key === 'BOAT_KEY' ? secretValue : null;
    },
  };
  const conn = {
    id: 'boat_rest',
    transport: 'rest',
    url: `${origin}/api/v1?api_key={{vault:BOAT_KEY}}`,
    headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
  };

  // Valid GET with query array + secret redaction
  const readRes = await executeApiTransportTool({
    conn,
    toolName: 'rest_read',
    args: { path: '/sandboxes', query: { limit: 10, label: ['env=prod', 'team=core'] } },
    vault: fakeVault,
  });
  assert.equal(readRes.isError, false);
  assert.equal(calls[0].method, 'GET');
  assert.ok(calls[0].url.startsWith('/api/v1/sandboxes?'));
  assert.ok(calls[0].url.includes(`api_key=${secretValue}`));
  assert.ok(calls[0].url.includes('limit=10'));
  assert.ok(calls[0].url.includes('label=env%3Dprod&label=team%3Dcore'));
  assert.equal(calls[0].headers.authorization, `Bearer ${secretValue}`);
  assert.equal(readRes.content[0].text.includes(secretValue), false);
  assert.ok(readRes.content[0].text.includes('••••'));

  // Valid POST with JSON body
  const writeRes = await executeApiTransportTool({
    conn,
    toolName: 'rest_write',
    args: { method: 'POST', path: '/sandboxes', body: { type: 'default', ttlSeconds: 3600 } },
    vault: fakeVault,
  });
  assert.equal(writeRes.isError, false);
  assert.equal(calls[1].method, 'POST');
  assert.deepEqual(JSON.parse(calls[1].body), { type: 'default', ttlSeconds: 3600 });

  // Valid DELETE with allowed custom header
  const delRes = await executeApiTransportTool({
    conn,
    toolName: 'rest_delete',
    args: { path: '/sandboxes/sb_1', headers: { 'X-Request-Id': 'sb_1' } },
    vault: fakeVault,
  });
  assert.equal(delRes.isError, false);
  assert.equal(calls[2].method, 'DELETE');
  assert.equal(delRes.structuredContent.confirm, 'sb_1');

  // Method boundary enforcement
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_read', args: { method: 'POST', path: '/sandboxes' }, vault: fakeVault }),
    (err) => err.code === 'REST_METHOD_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_write', args: { method: 'DELETE', path: '/sandboxes/sb_1' }, vault: fakeVault }),
    (err) => err.code === 'REST_METHOD_BLOCKED',
  );

  // Path/origin escape attacks blocked
  for (const badPath of [
    'https://evil.example/steal',
    '//evil.example/steal',
    '/../admin',
    '/%2e%2e/admin',
    '/sandboxes\\..\\admin',
    '/sandboxes#frag',
  ]) {
    await assert.rejects(
      executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: badPath }, vault: fakeVault }),
      (err) => err.code === 'REST_PATH_ESCAPE',
      `Expected REST_PATH_ESCAPE for ${badPath}`,
    );
  }

  // Protected and configured header override blocked
  await assert.rejects(
    executeApiTransportTool({
      conn,
      toolName: 'rest_read',
      args: { path: '/sandboxes', headers: { Authorization: 'Bearer attacker' } },
      vault: fakeVault,
    }),
    (err) => err.code === 'REST_HEADER_BLOCKED',
  );

  // Secret query parameter override blocked (via query object and inline ?query)
  await assert.rejects(
    executeApiTransportTool({
      conn,
      toolName: 'rest_read',
      args: { path: '/sandboxes', query: { api_key: 'override' } },
      vault: fakeVault,
    }),
    (err) => err.code === 'REST_QUERY_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({
      conn,
      toolName: 'rest_read',
      args: { path: '/sandboxes?api_key=override' },
      vault: fakeVault,
    }),
    (err) => err.code === 'REST_QUERY_BLOCKED',
  );

  // A query name that the connection sets cannot be changed, in any letter case
  const versioned = { ...conn, url: `${origin}/api/v1?version=2&api_key={{vault:BOAT_KEY}}` };
  await assert.rejects(
    executeApiTransportTool({ conn: versioned, toolName: 'rest_read', args: { path: '/sandboxes', query: { version: '999' } }, vault: fakeVault }),
    (err) => err.code === 'REST_QUERY_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({ conn: versioned, toolName: 'rest_read', args: { path: '/sandboxes?API_KEY=override' }, vault: fakeVault }),
    (err) => err.code === 'REST_QUERY_BLOCKED',
  );

  // rest_write cannot become a DELETE on a server that obeys a method override
  await assert.rejects(
    executeApiTransportTool({
      conn,
      toolName: 'rest_write',
      args: { method: 'POST', path: '/sandboxes/sb_1', headers: { 'X-HTTP-Method-Override': 'DELETE' } },
      vault: fakeVault,
    }),
    (err) => err.code === 'REST_HEADER_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_write', args: { method: 'POST', path: '/sandboxes/sb_1?_method=DELETE' }, vault: fakeVault }),
    (err) => err.code === 'REST_METHOD_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_write', args: { method: 'POST', path: '/sandboxes/sb_1', query: { _METHOD: 'delete' } }, vault: fakeVault }),
    (err) => err.code === 'REST_METHOD_BLOCKED',
  );
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_write', args: { method: 'POST', path: '/sandboxes/sb_1', body: { _method: 'DELETE' } }, vault: fakeVault }),
    (err) => err.code === 'REST_METHOD_BLOCKED',
  );
  const callsBeforeBlocked = calls.length;
  assert.equal(callsBeforeBlocked, 3, 'no blocked request reached the API');

  // An address with a user name and password is refused
  await assert.rejects(
    importApiConnection({ kind: 'rest', url: 'https://user:pass@boat.dev/api/v1', name: 'Boat' }),
    (err) => err.code === 'API_URL_CREDENTIALS',
  );

  // Hosted mode: a raw key beside the text "{{vault:" or beside a placeholder is refused
  for (const authValue of ['Bearer boat_raw_secret_1234567890 {{vault:', 'boat_raw_secret_1234567890{{vault:BOAT_KEY}}']) {
    await assert.rejects(
      importApiConnection({ kind: 'rest', url: 'https://boat.dev/api/v1', name: 'Boat', authHeader: 'Authorization', authValue, personal: true }),
      /\{\{vault:KEY\}\}/,
      authValue,
    );
  }
  for (const authValue of ['Bearer {{vault:BOAT_API_KEY}}', '{{vault:BOAT_API_KEY}}', 'Klaviyo-API-Key {{vault:KLAVIYO_KEY}}', 'Basic {{vault:USER}}:{{vault:PASS}}']) {
    const hosted = await importApiConnection({ kind: 'rest', url: 'https://boat.dev/api/v1', name: 'Boat', authHeader: 'Authorization', authValue, personal: true });
    assert.equal(hosted.headers.Authorization, authValue);
  }

  // Hosted mode rejects raw authValue without {{vault:...}}
  await assert.rejects(
    importApiConnection({
      kind: 'rest',
      url: 'https://boat.dev/api/v1',
      name: 'Boat',
      authHeader: 'Authorization',
      authValue: 'Bearer boat_raw_secret',
      personal: true,
    }),
    /\{\{vault:KEY\}\}/,
  );
});

test('End-to-end: REST and OpenAPI 3.1 import + loop__save work with Vault injection and zero secret reveal', async (t) => {
  const secretValue = 'boat_e2e_secret_987654321';
  let seenAuth = null;
  let seenBody = null;
  let specPointsElsewhere = false;

  const { origin } = await startJsonApiServer(t, (req, res) => {
    if (req.url === '/openapi.yaml') {
      const serverUrl = specPointsElsewhere ? 'http://127.0.0.1:9/api/v1' : `${origin}/api/v1`;
      const operationId = specPointsElsewhere ? 'driftedOperation' : 'createSandbox';
      res.writeHead(200, { 'Content-Type': 'application/yaml' });
      res.end(`
openapi: 3.1.0
info:
  title: Boat Mock API
servers:
  - url: ${serverUrl}
paths:
  /sandboxes:
    post:
      operationId: ${operationId}
      summary: Create sandbox
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: '#/components/schemas/CreateReq' }
components:
  schemas:
    CreateReq:
      type: object
      required: [name]
      properties:
        name: { type: string }
`);
      return;
    }

    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      seenAuth = req.headers.authorization || null;
      seenBody = raw;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 'sb_demo', leaked: req.headers.authorization || '' }));
    });
  });

  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-rest-e2e-'));
  const srv = await startServer({
    port: 0,
    dataDir,
    authMode: 'local-test',
    detectLocalAgents: false,
  });
  t.after(async () => {
    await srv.close();
    await rm(dataDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${srv.port}`;
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'test-password-123' }),
  });
  assert.equal(setupRes.status, 200);
  const cookie = (setupRes.headers.get('set-cookie') || '').split(';')[0];

  const agentRes = await fetch(`${base}/api/agents`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ name: 'Boat Agent', kind: 'claude-code', canManage: true }),
  });
  assert.equal(agentRes.status, 201);
  const { token } = await agentRes.json();

  const mcpCall = async (name, args) => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name, arguments: args },
      }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).result;
  };

  // 1. Import REST API via /api/mcps/import-api (raw key moved to Vault automatically)
  const impRest = await fetch(`${base}/api/mcps/import-api`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      transport: 'rest',
      name: 'Boat REST',
      url: `${origin}/api/v1`,
      authHeader: 'Authorization',
      authValue: `Bearer ${secretValue}`,
    }),
  });
  assert.equal(impRest.status, 201);
  const impRestJson = await impRest.json();
  assert.equal(impRestJson.toolCount, 3);
  assert.equal(impRestJson.connection.transport, 'rest');
  const restConnId = impRestJson.connection.id;

  // Agent calls rest_write through Loop MCP gateway: Vault injects secret and redacts output
  const runRest = await mcpCall('loop__run', {
    tool: `${restConnId}__rest_write`,
    arguments: { method: 'POST', path: '/sandboxes', body: { name: 'alpha' } },
  });
  assert.notEqual(runRest.isError, true, JSON.stringify(runRest));
  assert.equal(seenAuth, `Bearer ${secretValue}`);
  assert.deepEqual(JSON.parse(seenBody), { name: 'alpha' });
  const restText = runRest.content.map((c) => c.text).join('\n');
  assert.equal(restText.includes(secretValue), false);
  assert.ok(restText.includes('sb_demo'));

  // A raw key in the address goes to Vault, and no tool description shows it to the owner or to an agent
  const urlKey = 'boat_url_key_1122334455667788';
  const impKeyed = await fetch(`${base}/api/mcps/import-api`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    // Another base path, so Loop does not take this for a second account of the first connection.
    body: JSON.stringify({ transport: 'rest', name: 'Boat Keyed', url: `${origin}/keyed/v1?api_key=${urlKey}` }),
  });
  assert.equal(impKeyed.status, 201);
  const impKeyedText = await impKeyed.text();
  assert.equal(impKeyedText.includes(urlKey), false, 'the import response shows the raw key');
  const keyedConnId = JSON.parse(impKeyedText).connection.id;
  for (const searchArgs of [{ query: 'Boat Keyed rest_read' }, { query: 'rest_read', type: 'tools' }, { type: 'connections' }]) {
    const found = JSON.stringify(await mcpCall('loop__search', searchArgs));
    assert.ok(found.includes(keyedConnId), `loop__search ${JSON.stringify(searchArgs)} must find the connection, or this check proves nothing`);
    assert.equal(found.includes(urlKey), false, `loop__search ${JSON.stringify(searchArgs)} shows the raw key`);
  }
  const runKeyed = await mcpCall('loop__run', { tool: `${keyedConnId}__rest_read`, arguments: { path: '/sandboxes' } });
  assert.notEqual(runKeyed.isError, true, JSON.stringify(runKeyed));
  assert.equal(JSON.stringify(runKeyed).includes(urlKey), false);

  // 2. Import OpenAPI 3.1 YAML with inline $ref flow map
  const impOpenApi = await fetch(`${base}/api/mcps/import-api`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      transport: 'openapi',
      name: 'Boat OpenAPI',
      specUrl: `${origin}/openapi.yaml`,
      authHeader: 'Authorization',
      authValue: `Bearer ${secretValue}`,
    }),
  });
  assert.equal(impOpenApi.status, 201);
  const impOpenApiJson = await impOpenApi.json();
  assert.equal(impOpenApiJson.toolCount, 1);
  const openApiConnId = impOpenApiJson.connection.id;
  const openApiTool = impOpenApiJson.connection.tools[0];
  assert.equal(openApiTool.inputSchema.properties.body.type, 'object');

  // If re-fetched OpenAPI spec drifts servers[0].url to another origin, sync refuses to overwrite tools
  specPointsElsewhere = true;
  const syncRes = await fetch(`${base}/api/mcps/${encodeURIComponent(openApiConnId)}/sync`, {
    method: 'POST',
    headers: { Cookie: cookie },
  });
  assert.equal(syncRes.status, 200);
  const afterSync = await (await fetch(`${base}/api/mcps`, { headers: { Cookie: cookie } })).json();
  const openApiConn = afterSync.mcps.find((m) => m.id === openApiConnId);
  assert.equal(openApiConn.url, `${origin}/api/v1`);
  assert.equal(openApiConn.tools.length, 1);
  assert.equal(openApiConn.tools[0].name, 'createsandbox', 'the tools of the spec that changed origin were not taken');
  specPointsElsewhere = false;

  // 3. Agent creates a REST connection directly via loop__save without MCP OAuth preflight failing
  const saveRest = await mcpCall('loop__save', {
    type: 'connection',
    data: {
      name: 'Boat Direct REST',
      transport: 'rest',
      url: `${origin}/api/v1`,
      description: 'Direct REST connection to Boat API.',
    },
  });
  assert.notEqual(saveRest.isError, true, JSON.stringify(saveRest));
  const savedPayload = JSON.parse(saveRest.content[0].text);
  assert.equal(savedPayload.saved, true);
  assert.equal(savedPayload.connection.toolCount, 3);

  // 4. Agent creates an OpenAPI connection directly via loop__save with specUrl
  const saveOpenApi = await mcpCall('loop__save', {
    type: 'connection',
    data: {
      name: 'Boat Direct OpenAPI',
      transport: 'openapi',
      url: `${origin}/api/v1`,
      specUrl: `${origin}/openapi.yaml`,
      description: 'Direct OpenAPI connection to Boat API.',
    },
  });
  assert.notEqual(saveOpenApi.isError, true, JSON.stringify(saveOpenApi));
  const savedOpenApiPayload = JSON.parse(saveOpenApi.content[0].text);
  assert.equal(savedOpenApiPayload.saved, true);
  assert.equal(savedOpenApiPayload.connection.toolCount, 1);
});
