import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  access,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  HOST_ONLY_BUNDLED_SKILLS,
  SkillStore,
  buildSkillsBeforeAfterVisual,
  discoverSkillSources,
  hashSkillTree,
  importSkillsFromAgents,
  isLoopSelfSkill,
  isNativeOrSystemSkill,
  parseFrontmatter,
  publicSkillMeta,
  skillSourceDefinitions,
} from '../lib/skills.mjs';
import { getGlobalSkillDirs } from '../lib/agents/manifest.mjs';
import { MemoryStore } from '../lib/memory.mjs';
import { listOnThisMac } from '../lib/on-this-mac.mjs';
import { secretsToVault } from '../lib/skill-secrets.mjs';

async function exists(p) {
  try {
    await lstat(p);
    return true;
  } catch {
    return false;
  }
}

async function createSkill(dir, { name, description, body = '# Instructions\nDo the thing.\n', extraFiles = {} }) {
  await mkdir(dir, { recursive: true });
  const frontmatter = [
    '---',
    `name: ${name}`,
    `description: ${description}`,
    '---',
    '',
    body,
  ].join('\n');
  await writeFile(path.join(dir, 'SKILL.md'), frontmatter, 'utf8');
  for (const [rel, content] of Object.entries(extraFiles)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
}

describe('Frontmatter & classification helpers', () => {
  it('parses single-line, quoted, folded (>-), and literal (|) YAML frontmatter', () => {
    const simple = parseFrontmatter(`---\nname: pdf-reader\ndescription: Extract text from PDFs\n---\n# Body`);
    assert.deepEqual(simple, { name: 'pdf-reader', description: 'Extract text from PDFs' });

    const quoted = parseFrontmatter(
      `---\r\nname: "quote-skill"\r\ndescription: "Use when: user needs \\"quoted\\" text"\r\n---\r\n`,
    );
    assert.deepEqual(quoted, { name: 'quote-skill', description: 'Use when: user needs "quoted" text' });

    const singleQuoted = parseFrontmatter(
      `---\nname: 'single-skill'\ndescription: 'It''s a single-quoted value'\n---\n`,
    );
    assert.deepEqual(singleQuoted, { name: 'single-skill', description: "It's a single-quoted value" });

    const folded = parseFrontmatter(
      `---\nname: deploy-app\ndescription: >-\n  Deploy web services safely.\n  Handles rollbacks automatically.\n---\n# Deploy`,
    );
    assert.deepEqual(folded, {
      name: 'deploy-app',
      description: 'Deploy web services safely. Handles rollbacks automatically.',
    });

    const literal = parseFrontmatter(
      `---\nname: runbook\ndescription: |\n  Step one.\n  Step two.\n---\n`,
    );
    assert.deepEqual(literal, {
      name: 'runbook',
      description: 'Step one.\nStep two.',
    });

    assert.deepEqual(parseFrontmatter('# No frontmatter here'), { name: '', description: '' });
  });

  it('classifies native/system skills and Loop self skill accurately', () => {
    assert.ok(isNativeOrSystemSkill('.system', '/home/user/.codex/skills/.system'));
    assert.ok(isNativeOrSystemSkill('.DS_Store', '/home/user/.claude/skills/.DS_Store'));
    assert.ok(isNativeOrSystemSkill('guide', '/Users/me/.gemini/antigravity/builtin/skills/guide'));
    assert.ok(isNativeOrSystemSkill('helper', '/Applications/SomeApp.app/Contents/skills/helper'));
    assert.ok(isNativeOrSystemSkill('bundled', '/opt/openai-bundled/skills/bundled'));
    assert.ok(isNativeOrSystemSkill('sys-tool', '/Users/me/.codex/skills/.system/sys-tool'));
    assert.equal(isNativeOrSystemSkill('my-custom-skill', '/Users/me/.claude/skills/my-custom-skill'), null);

    assert.equal(isLoopSelfSkill('loop', '/Users/me/.claude/skills/loop'), true);
    assert.equal(isLoopSelfSkill('Loop', '/Users/me/.claude/skills/Loop'), true);
    assert.equal(isLoopSelfSkill('loop-hub', '/Users/me/Dev/loop/skills/loop'), true);
    assert.equal(isLoopSelfSkill('other-skill', '/Users/me/.claude/skills/other-skill'), false);
  });

  it('defines the core user skill source directories under the given home', () => {
    const defs = skillSourceDefinitions({ home: '/fake/home', env: {} });
    const byId = new Map(defs.map((d) => [d.id, d.dir]));
    assert.equal(byId.get('claude-code'), path.join('/fake/home', '.claude', 'skills'));
    assert.equal(byId.get('codex'), path.join('/fake/home', '.codex', 'skills'));
    assert.equal(byId.get('antigravity'), path.join('/fake/home', '.gemini', 'config', 'skills'));
    assert.equal(byId.get('cursor'), path.join('/fake/home', '.cursor', 'skills'));
    assert.equal(byId.get('shared-agents'), path.join('/fake/home', '.agents', 'skills'));
  });

  it('delegates skillSourceDefinitions directly to manifest.getGlobalSkillDirs including env overrides and deduplication', () => {
    const home = '/fake/home';
    assert.deepEqual(
      skillSourceDefinitions({ home, env: {} }),
      getGlobalSkillDirs({ home, env: {} }).map(({ id, label, dir }) => ({ id, label, dir })),
    );
    const customEnv = {
      CLAUDE_CONFIG_DIR: '/custom/claude',
      HERMES_HOME: '/custom/hermes',
      XDG_CONFIG_HOME: '/custom/xdg',
      CODEX_HOME: path.join(home, '.agents'),
    };
    const fromSkills = skillSourceDefinitions({ home, env: customEnv });
    const fromManifest = getGlobalSkillDirs({ home, env: customEnv }).map(({ id, label, dir }) => ({ id, label, dir }));
    assert.deepEqual(fromSkills, fromManifest);
    assert.equal(fromSkills.find((d) => d.id === 'hermes')?.dir, path.join('/custom/hermes', 'skills'));
    assert.equal(fromSkills.find((d) => d.id === 'opencode')?.dir, path.join('/custom/xdg', 'opencode', 'skills'));
    assert.equal(fromSkills.some((d) => d.id === 'codex'), false, 'deduplicated against ~/.agents/skills');
  });
});

describe('SkillStore', () => {
  let tmp;
  let store;

  before(async () => {
    tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skills-store-'));
    store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
  });

  after(async () => {
    await rm(tmp, { recursive: true, force: true });
  });

  it('starts empty, saves from directory (skipping .git & node_modules), lists, gets, searches, and removes', async () => {
    assert.deepEqual(await store.list(), []);
    assert.equal(await store.get('missing'), null);
    assert.equal(await store.get('../escape'), null);

    const srcSkill = path.join(tmp, 'src', 'design-review');
    await createSkill(srcSkill, {
      name: 'design-review',
      description: 'Audit UI layout, spacing, and accessibility in web apps.',
      body: '# Design Review\nCheck contrast and grid rhythm.\n',
      extraFiles: {
        'scripts/check.sh': '#!/bin/sh\necho ok\n',
        'references/checklist.md': '- Contrast >= 4.5:1\n',
        '.git/HEAD': 'ref: refs/heads/main\n',
        'node_modules/pkg/index.js': 'export default 1;\n',
      },
    });

    const saved = await store.saveFromDir('design-review', srcSkill, { source: 'Claude Code' });
    assert.equal(saved.id, 'design-review');
    assert.equal(saved.name, 'design-review');
    assert.equal(saved.source, 'Claude Code');
    assert.ok(saved.importedAt);
    assert.deepEqual(saved.files, ['references/checklist.md', 'scripts/check.sh']);

    // Verify .git and node_modules were excluded from the copied skill directory.
    assert.equal(await exists(path.join(saved.path, '.git')), false);
    assert.equal(await exists(path.join(saved.path, 'node_modules')), false);

    // Add a second skill for search and sorting checks.
    const srcSecond = path.join(tmp, 'src', 'api-tester');
    await createSkill(srcSecond, {
      name: 'api-tester',
      description: 'Run contract tests against REST and GraphQL endpoints.',
    });
    await store.saveFromDir('api-tester', srcSecond, { source: 'Codex' });

    const listed = await store.list();
    assert.deepEqual(listed.map((s) => s.id), ['api-tester', 'design-review']);

    // get() returns full SKILL.md content + auxiliary files.
    const full = await store.get('design-review');
    assert.ok(full);
    assert.equal(full.id, 'design-review');
    assert.deepEqual(full.files, ['references/checklist.md', 'scripts/check.sh']);
    assert.match(full.content, /# Design Review/);
    assert.match(full.content, /Check contrast and grid rhythm/);

    // search() matches across id, name, description, and source (tokens & substrings).
    assert.deepEqual(
      (await store.search('accessibility layout')).map((s) => s.id),
      ['design-review'],
    );
    assert.deepEqual(
      (await store.search('codex')).map((s) => s.id),
      ['api-tester'],
    );
    assert.equal((await store.search('')).length, 2);

    // Rejects invalid slugs or dirs without SKILL.md.
    await assert.rejects(() => store.saveFromDir('../bad', srcSkill), /Invalid skill slug/);
    const noMdDir = path.join(tmp, 'src', 'not-a-skill');
    await mkdir(noMdDir, { recursive: true });
    await assert.rejects(() => store.saveFromDir('not-a-skill', noMdDir), /missing a readable SKILL\.md/i);

    // remove() deletes skill directory and metadata.
    assert.equal(await store.remove('api-tester'), true);
    assert.equal(await store.remove('api-tester'), false);
    assert.equal(await store.remove('../bad'), false);
    assert.deepEqual((await store.list()).map((s) => s.id), ['design-review']);
  });

  it('includes bundled Loop workflow skills and core guide, supports user overrides, and refuses bundled deletion', async () => {
    const bundledStore = new SkillStore(path.join(tmp, 'bundled-data'));

    // Default bundledDir loads the 5 bundled Loop workflow skills.
    const listed = await bundledStore.list();
    assert.deepEqual(listed.map((s) => s.id), ['connect-computer', 'connect-tool', 'loop', 'profiles-and-skills', 'vault-and-approvals']);
    for (const item of listed) {
      assert.equal(item.source, 'Loop built-in');
      assert.equal(item.bundled, true);
    }

    // get() returns full content for bundled workflow skills including the core guide.
    assert.equal((await bundledStore.get('loop')).systemId, 'system:loop');
    const connSkill = await bundledStore.get('connect-tool');
    assert.ok(connSkill);
    assert.equal(connSkill.source, 'Loop built-in');
    assert.equal(connSkill.bundled, true);
    assert.match(connSkill.content, /loop__write/);

    const vaultSkill = await bundledStore.get('vault-and-approvals');
    assert.ok(vaultSkill);
    assert.equal(vaultSkill.source, 'Loop built-in');
    assert.equal(vaultSkill.bundled, true);
    assert.match(vaultSkill.content, /loop__search/);

    // search() includes bundled skills with source and bundled flag.
    const allSearch = await bundledStore.search('');
    assert.deepEqual(allSearch.map((s) => s.id), ['connect-computer', 'connect-tool', 'loop', 'profiles-and-skills', 'vault-and-approvals']);
    assert.equal(allSearch[0].bundled, true);
    assert.equal(allSearch[0].source, 'Loop built-in');

    // remove() refuses to delete read-only bundled skills and returns false.
    assert.equal(await bundledStore.remove('connect-tool'), false);
    assert.equal(await bundledStore.remove('vault-and-approvals'), false);
    assert.equal(await bundledStore.remove('loop'), false);
    assert.ok(await bundledStore.get('connect-tool'));
    assert.ok(await bundledStore.get('vault-and-approvals'));
    assert.ok(await bundledStore.get('loop'));

    // User copy in skillsDir overrides bundled skill until removed.
    const overrideSrc = path.join(tmp, 'src', 'custom-connect-tool');
    await createSkill(overrideSrc, {
      name: 'connect-tool',
      description: 'My custom connect-tool override.',
      body: '# Custom Connect Tool\nUse my custom buckets.\n',
    });
    await bundledStore.saveFromDir('connect-tool', overrideSrc, { source: 'Manual' });

    const overriddenList = await bundledStore.list();
    assert.deepEqual(overriddenList.map((s) => s.id), ['connect-computer', 'connect-tool', 'loop', 'profiles-and-skills', 'system:connect-tool', 'vault-and-approvals']);
    const overriddenItem = overriddenList.find((s) => s.id === 'connect-tool');
    assert.equal(overriddenItem.source, 'Manual');
    assert.equal(overriddenItem.bundled, undefined);

    const overriddenFull = await bundledStore.get('connect-tool');
    assert.equal(overriddenFull.source, 'Manual');
    assert.equal(overriddenFull.bundled, undefined);
    assert.match(overriddenFull.content, /Use my custom buckets/);

    // Removing the user override succeeds and falls back to the intact bundled copy.
    assert.equal(await bundledStore.remove('connect-tool'), true);
    assert.equal(await bundledStore.remove('connect-tool'), false);
    const restored = await bundledStore.get('connect-tool');
    assert.ok(restored);
    assert.equal(restored.source, 'Loop built-in');
    assert.equal(restored.bundled, true);

    // Missing custom bundledDir degrades cleanly to empty.
    const missingBundled = new SkillStore(path.join(tmp, 'missing-bundled-data'), {
      bundledDir: path.join(tmp, 'does-not-exist'),
    });
    assert.deepEqual(await missingBundled.list(), []);
    assert.equal(await missingBundled.get('connect-tool'), null);
  });
});

describe('Discovery, Import, Cleanup, and Visual Diagram', () => {
  let tmp;
  let home;
  let store;
  let sharedTarget;
  let loopRepoSkill;
  let builtinTarget;

  before(async () => {
    tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skills-hub-'));
    home = path.join(tmp, 'home');
    store = new SkillStore(path.join(tmp, 'loop-data'), { bundledDir: null });

    // Pre-populate one skill already in Loop.
    const preDir = path.join(tmp, 'pre', 'already-there');
    await createSkill(preDir, {
      name: 'already-there',
      description: 'Skill that already lives in Loop.',
    });
    await store.saveFromDir('already-there', preDir, { source: 'Manual' });

    // Create external targets for symlinks.
    loopRepoSkill = path.join(tmp, 'dev', 'loop', 'skills', 'loop');
    await createSkill(loopRepoSkill, {
      name: 'loop',
      description: 'Loop MCP gateway skill.',
    });

    builtinTarget = path.join(tmp, 'app', 'builtin', 'skills', 'harness-guide');
    await createSkill(builtinTarget, {
      name: 'harness-guide',
      description: 'Built-in harness guide.',
    });

    // Shared ~/.agents/skills directory containing a real skill symlinked by Claude & Codex.
    const sharedDir = path.join(home, '.agents', 'skills');
    sharedTarget = path.join(sharedDir, 'shared-helper');
    await createSkill(sharedTarget, {
      name: 'shared-helper',
      description: 'Shared across multiple agents via symlink.',
      extraFiles: { 'scripts/run.mjs': 'console.log("hi");\n' },
    });

    // Claude Code skills directory
    const claudeDir = path.join(home, '.claude', 'skills');
    await mkdir(claudeDir, { recursive: true });
    await writeFile(path.join(claudeDir, '.DS_Store'), 'junk', 'utf8');
    await writeFile(path.join(claudeDir, 'notes.txt'), 'not a skill', 'utf8');
    await mkdir(path.join(claudeDir, 'empty-folder'), { recursive: true });
    await createSkill(path.join(claudeDir, 'frontend-design'), {
      name: 'frontend-design',
      description: 'Craft distinctive frontend interfaces.',
      extraFiles: { 'references/tokens.md': '# Tokens\n' },
    });
    await createSkill(path.join(claudeDir, 'already-there'), {
      name: 'already-there',
      description: 'Skill that already lives in Loop.',
    });
    await createSkill(path.join(claudeDir, 'unimported-wip'), {
      name: 'unimported-wip',
      description: 'Work-in-progress skill we will intentionally skip during partial import.',
    });
    await symlink(sharedTarget, path.join(claudeDir, 'shared-helper'));
    await symlink(loopRepoSkill, path.join(claudeDir, 'loop'));
    await symlink(path.join(tmp, 'does-not-exist'), path.join(claudeDir, 'broken-link'));

    // Codex skills directory (has .system native folder, duplicate frontend-design, unique sql-audit, loop)
    const codexDir = path.join(home, '.codex', 'skills');
    await mkdir(path.join(codexDir, '.system', 'skill-installer'), { recursive: true });
    await writeFile(path.join(codexDir, '.system', 'skill-installer', 'SKILL.md'), '---\nname: skill-installer\n---\n', 'utf8');
    await createSkill(path.join(codexDir, 'frontend-design'), {
      name: 'frontend-design',
      description: 'Craft distinctive frontend interfaces.',
      extraFiles: { 'references/tokens.md': '# Tokens\n' },
    });
    await createSkill(path.join(codexDir, 'sql-audit'), {
      name: 'sql-audit',
      description: 'Review SQL migrations for lock safety.',
    });
    await symlink(sharedTarget, path.join(codexDir, 'shared-helper'));
    await createSkill(path.join(codexDir, 'loop'), {
      name: 'loop',
      description: 'Loop skill copy.',
    });

    // Cursor skills directory (has duplicate frontend-design, native builtin symlink, unique cursor-refactor)
    const cursorDir = path.join(home, '.cursor', 'skills');
    await mkdir(cursorDir, { recursive: true });
    await createSkill(path.join(cursorDir, 'frontend-design'), {
      name: 'frontend-design',
      description: 'Craft distinctive frontend interfaces.',
      extraFiles: { 'references/tokens.md': '# Tokens\n' },
    });
    await createSkill(path.join(cursorDir, 'cursor-refactor'), {
      name: 'cursor-refactor',
      description: 'Safe multi-file refactoring checklist.',
    });
    await symlink(builtinTarget, path.join(cursorDir, 'harness-guide'));
  });

  after(async () => {
    await rm(tmp, { recursive: true, force: true });
  });

  it('discoverSkillSources skips .system (native), keeps loop (self), deduplicates, and resolves symlinks cleanly', async () => {
    const res = await discoverSkillSources(store, { home });
    const bySource = Object.fromEntries(res.sources.map((s) => [s.id, s]));

    // Claude Code checks
    const claudeSkills = Object.fromEntries(bySource['claude-code'].skills.map((s) => [s.id, s]));
    assert.equal(claudeSkills['frontend-design'].status, 'new');
    assert.equal(claudeSkills['shared-helper'].status, 'new');
    assert.equal(claudeSkills['shared-helper'].isSymlink, true);
    assert.equal(claudeSkills['already-there'].status, 'exists');
    assert.equal(claudeSkills['already-there'].reason, 'Already in Loop');
    assert.equal(claudeSkills['unimported-wip'].status, 'new');
    assert.equal(claudeSkills['loop'].status, 'self');
    assert.equal(claudeSkills['loop'].reason, 'Loop skill (always kept)');
    // .DS_Store, notes.txt, empty-folder, and broken-link are skipped cleanly
    assert.equal(claudeSkills['.DS_Store'], undefined);
    assert.equal(claudeSkills['notes.txt'], undefined);
    assert.equal(claudeSkills['empty-folder'], undefined);
    assert.equal(claudeSkills['broken-link'], undefined);

    // Codex checks
    const codexSkills = Object.fromEntries(bySource['codex'].skills.map((s) => [s.id, s]));
    assert.equal(codexSkills['.system'].status, 'native');
    assert.equal(codexSkills['.system'].reason, 'Native built-in to this harness (never imported)');
    assert.equal(codexSkills['frontend-design'].status, 'duplicate');
    assert.equal(codexSkills['frontend-design'].reason, 'Same skill as Claude Code');
    assert.equal(codexSkills['shared-helper'].status, 'duplicate');
    assert.equal(codexSkills['sql-audit'].status, 'new');
    assert.equal(codexSkills['loop'].status, 'self');

    // Cursor checks
    const cursorSkills = Object.fromEntries(bySource['cursor'].skills.map((s) => [s.id, s]));
    assert.equal(cursorSkills['frontend-design'].status, 'duplicate');
    assert.equal(cursorSkills['frontend-design'].reason, 'Same skill as Claude Code');
    assert.equal(cursorSkills['cursor-refactor'].status, 'new');
    assert.equal(cursorSkills['harness-guide'].status, 'native');

    // Shared Agents checks (shared-helper already seen via Claude Code)
    const sharedSkills = Object.fromEntries(bySource['shared-agents'].skills.map((s) => [s.id, s]));
    assert.equal(sharedSkills['shared-helper'].status, 'duplicate');
    assert.equal(sharedSkills['shared-helper'].reason, 'Same skill as Claude Code');

    // Summary counts:
    // new: frontend-design, shared-helper, unimported-wip, sql-audit, cursor-refactor = 5
    // exists: already-there = 1
    // duplicate: codex/frontend-design, codex/shared-helper, cursor/frontend-design, shared-agents/shared-helper = 4
    // native: codex/.system, cursor/harness-guide = 2
    // self: claude/loop, codex/loop = 2
    // totalFound = 14
    assert.deepEqual(res.summary, {
      totalFound: 14,
      newCount: 5,
      existsCount: 1,
      duplicateCount: 4,
      nativeCount: 2,
    });
  });

  it('importSkillsFromAgents supports source filter, dryRun preview, and selective real import', async () => {
    const codexOnly = await importSkillsFromAgents(store, { source: 'codex', dryRun: true, ctx: { home } });
    assert.deepEqual(codexOnly.sources.map((s) => s.id), ['codex']);
    // When scoped only to codex, frontend-design, shared-helper, and sql-audit are all 'new'.
    assert.equal(codexOnly.summary.newCount, 3);
    assert.equal(codexOnly.summary.nativeCount, 1);

    const preview = await importSkillsFromAgents(store, { dryRun: true, ctx: { home } });
    assert.equal(preview.before.skills, 1);
    assert.equal(preview.summary.newCount, 5);
    assert.match(preview.visual, /^### Before — /m);
    assert.match(preview.visual, /^### After Loop \(preview\)$/m);
    assert.match(preview.visual, /_Each agent keeps only native built-ins \+ `loop`\._/);
    assert.match(preview.visual, /\*\*6 shared skills ready\*\*/);
    assert.doesNotMatch(preview.visual, /[┌┐└┘│├┤─▼►]/);
    // Dry run must not write anything to store.
    assert.equal((await store.list()).length, 1);

    // Import everything EXCEPT unimported-wip using keys subset so we can test cleanup preserves unimported skills!
    const importedRes = await importSkillsFromAgents(store, {
      dryRun: false,
      keys: [
        'claude-code::frontend-design',
        'claude-code::shared-helper',
        'codex::sql-audit',
        'cursor::cursor-refactor',
      ],
      ctx: { home },
    });

    assert.equal(importedRes.before.skills, 1);
    assert.equal(importedRes.after.skills, 5);
    assert.equal(importedRes.summary.imported, 4);
    assert.ok(importedRes.summary.skipped >= 1);
    assert.deepEqual(
      importedRes.imported.map((s) => s.id).sort(),
      ['cursor-refactor', 'frontend-design', 'shared-helper', 'sql-audit'],
    );
    assert.match(importedRes.visual, /\*\*5 shared skills ready\*\*/);
    assert.doesNotMatch(importedRes.visual, /\(preview\)/);

    // Verify SkillStore.search and SkillStore.get on imported skills (including dereferenced symlink files).
    const found = await store.search('migrations lock');
    assert.deepEqual(found.map((s) => s.id), ['sql-audit']);

    const sharedRec = await store.get('shared-helper');
    assert.ok(sharedRec);
    assert.deepEqual(sharedRec.files, ['scripts/run.mjs']);
    assert.match(sharedRec.content, /Shared across multiple agents via symlink/);

    // unimported-wip was NOT imported.
    assert.equal(await store.get('unimported-wip'), null);
  });

  it('buildSkillsBeforeAfterVisual renders clean Markdown, truncates >4 skills, and handles empty state', () => {
    const diagram = buildSkillsBeforeAfterVisual(
      [
        {
          label: 'Claude Code',
          beforeNames: ['a', 'b', 'c', 'd', 'e', 'f'],
          afterNames: [],
          hasLoop: true,
          nativeNames: [],
        },
        {
          label: 'Codex',
          beforeNames: ['a'],
          afterNames: ['local-only'],
          hasLoop: true,
          nativeNames: ['.system'],
        },
      ],
      12,
      { dryRun: true },
    );

    assert.match(diagram, /^### Before — 7 scattered user skills across 2 apps$/m);
    assert.match(diagram, /- \*\*Claude Code\*\* \(6\): `a`, `b`, `c`, `d`, \+2 more/);
    assert.match(diagram, /^### After Loop \(preview\)$/m);
    assert.match(diagram, /_Each agent keeps only native built-ins \+ `loop`\._/);
    assert.match(diagram, /- \*\*Claude Code\*\*: `loop` — clean/);
    assert.match(diagram, /- \*\*Codex\*\*: `native \+ loop` — still kept: `local-only`/);
    assert.match(
      diagram,
      /\*\*12 shared skills ready\*\* — available to every agent via `loop__search\(\{ type: "skills" \}\)`\./,
    );
    assert.doesNotMatch(diagram, /[┌┐└┘│├┤─▼►]/);

    const empty = buildSkillsBeforeAfterVisual([], 0, { dryRun: false });
    assert.match(empty, /^### Before — 0 scattered user skills across 0 apps$/m);
    assert.match(empty, /- No scattered user skills found\./);
    assert.match(empty, /- All agents are clean\./);
    assert.match(empty, /\*\*0 shared skills ready\*\*/);
    assert.doesNotMatch(empty, /[┌┐└┘│├┤─▼►]/);
  });
});

describe('Wave 1 Skills Hardening (G6-09, G6-10, G6-14, G6-15, G6-18, G6-22, G6-25, G5-18, G3a-17, G6-26)', () => {
  it('G6-22: single-pass YAML escape decoding, trailing # comments, empty frontmatter, and save round-trip', async () => {
    // Backslash escape round-trip: \\n must become literal \n, NOT a newline!
    const escaped = parseFrontmatter(
      '---\nname: "win-path"\ndescription: "Path C:\\\\new\\\\tab \\"quoted\\" \\u0041 line1\\nline2"\n---\n# Body\n',
    );
    assert.deepEqual(escaped, {
      name: 'win-path',
      description: 'Path C:\\new\\tab "quoted" A line1\nline2',
    });

    // Unquoted trailing # comments are stripped while non-whitespace # (e.g. C#, F#) is preserved.
    const commented = parseFrontmatter(
      [
        '---',
        '# leading comment',
        'name: csharp-helper # trailing comment on name',
        'description: Build C# and F# APIs # trailing comment on desc',
        '---',
        '# Body',
      ].join('\n'),
    );
    assert.deepEqual(commented, {
      name: 'csharp-helper',
      description: 'Build C# and F# APIs',
    });

    // Quoted scalars with # inside quotes and trailing # comments outside quotes.
    const quotedComment = parseFrontmatter(
      [
        '---',
        'name: "quoted # kept" # ignored trailing comment',
        "description: 'single # kept' # ignored trailing comment",
        '---',
      ].join('\n'),
    );
    assert.deepEqual(quotedComment, {
      name: 'quoted # kept',
      description: 'single # kept',
    });

    // Empty frontmatter must NOT swallow the body up to a later horizontal rule `---`.
    const emptyLf = parseFrontmatter('---\n---\n# Real Body\nname: body-trap\ndescription: swallowed\n---\n');
    assert.deepEqual(emptyLf, { name: '', description: '' });
    const emptyCrlf = parseFrontmatter('---\r\n---\r\n# Real Body\r\nname: body-trap\r\n---\r\n');
    assert.deepEqual(emptyCrlf, { name: '', description: '' });

    // Save round-trip preserves literal backslashes and quotes.
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-g6-22-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
      const rawDesc = 'Inspect C:\\new\\test\\path and "quoted" strings';
      await store.saveSkillMarkdown('win-helper', {
        name: 'win-helper',
        description: rawDesc,
        content: '# Body\nSteps.\n',
      });
      const rec = await store.get('win-helper');
      assert.equal(rec.description, rawDesc);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('G6-25: saveFromDir confines symlinks within srcDir and enforces file/byte caps', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-g6-25-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
      const secretOutside = path.join(tmp, 'secret_id_rsa');
      await writeFile(secretOutside, 'PRIVATE-KEY-DO-NOT-COPY', 'utf8');
      const outsideDir = path.join(tmp, 'outside-dir');
      await mkdir(outsideDir, { recursive: true });
      await writeFile(path.join(outsideDir, 'passwd.txt'), 'root:x:0:0', 'utf8');

      // 1. Escaping file symlink and escaping dir symlink are NEVER copied; internal symlink IS copied.
      const srcDir = path.join(tmp, 'src-skill');
      await createSkill(srcDir, {
        name: 'confined-skill',
        description: 'Tests symlink confinement.',
        extraFiles: { 'references/real.md': '# Safe ref\n' },
      });
      await symlink(secretOutside, path.join(srcDir, 'stolen-key.txt'));
      await symlink(outsideDir, path.join(srcDir, 'escaped-dir'));
      await symlink(path.join(srcDir, 'references', 'real.md'), path.join(srcDir, 'internal-alias.md'));

      const saved = await store.saveFromDir('confined-skill', srcDir);
      assert.equal(await exists(path.join(saved.path, 'stolen-key.txt')), false);
      assert.equal(await exists(path.join(saved.path, 'escaped-dir')), false);
      assert.equal(await exists(path.join(saved.path, 'internal-alias.md')), true);
      assert.equal(await readFile(path.join(saved.path, 'internal-alias.md'), 'utf8'), '# Safe ref\n');

      // 2. SKILL.md itself being a symlink outside srcDir is refused!
      const badSkillMdDir = path.join(tmp, 'bad-skill-md');
      await mkdir(badSkillMdDir, { recursive: true });
      await symlink(secretOutside, path.join(badSkillMdDir, 'SKILL.md'));
      await assert.rejects(
        () => store.saveFromDir('bad-md', badSkillMdDir),
        /escapes skill directory/i,
      );

      // 3. Enforce maxFiles cap cleanly.
      const manyFilesDir = path.join(tmp, 'many-files');
      await createSkill(manyFilesDir, {
        name: 'many-files',
        description: 'Too many files.',
        extraFiles: { 'a.txt': '1', 'b.txt': '2', 'c.txt': '3' },
      });
      await assert.rejects(
        () => store.saveFromDir('many-files', manyFilesDir, { maxFiles: 2 }),
        /maximum file limit/i,
      );
      assert.equal(await store.get('many-files'), null);

      // 4. Enforce maxBytes cap cleanly.
      const bigFileDir = path.join(tmp, 'big-file');
      await createSkill(bigFileDir, {
        name: 'big-file',
        description: 'Too big.',
        extraFiles: { 'blob.bin': 'x'.repeat(2048) },
      });
      await assert.rejects(
        () => store.saveFromDir('big-file', bigFileDir, { maxBytes: 1024 }),
        /maximum size limit/i,
      );
      assert.equal(await store.get('big-file'), null);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('G6-15: rejects case-insensitive skill ID collisions without overwriting existing skills', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-g6-15-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
      await store.saveSkillMarkdown('report', {
        name: 'report',
        description: 'Original lowercase report.',
        content: '# Original\n',
      });

      // Saving "Report" via saveSkillMarkdown must throw 409 and NOT overwrite "report".
      await assert.rejects(
        () =>
          store.saveSkillMarkdown('Report', {
            name: 'Report',
            description: 'Conflicting mixed-case report.',
            content: '# Overwritten\n',
          }),
        (err) => err.status === 409 && /conflicts with existing skill "report"/i.test(err.message),
      );

      // Saving "Report" via saveFromDir must also throw 409.
      const srcUpper = path.join(tmp, 'src-upper');
      await createSkill(srcUpper, {
        name: 'Report',
        description: 'From dir conflict.',
      });
      await assert.rejects(
        () => store.saveFromDir('Report', srcUpper),
        (err) => err.status === 409 && /conflicts with existing skill "report"/i.test(err.message),
      );

      // Exact-case update succeeds; wrong-case get/remove do NOT touch "report".
      assert.equal(await store.get('Report'), null);
      assert.equal(await store.remove('Report'), false);
      const original = await store.get('report');
      assert.ok(original);
      assert.equal(original.description, 'Original lowercase report.');

      const updated = await store.saveSkillMarkdown('report', {
        name: 'report',
        description: 'Updated lowercase report.',
        content: '# Updated\n',
      });
      assert.equal(updated.description, 'Updated lowercase report.');

      // Metadata file must never contain both "report" and "Report".
      const rawMeta = JSON.parse(await readFile(path.join(tmp, 'data', 'skills-meta.json'), 'utf8'));
      assert.deepEqual(Object.keys(rawMeta.skills), ['report']);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('G6-10 & G6-18: saveFromDir stores contentHash and empty source array imports zero agents', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skills-hardening-'));
    try {
      const home = path.join(tmp, 'home');
      const dataDir = path.join(tmp, 'loop-data');
      const store = new SkillStore(dataDir);
      const claudeDir = path.join(home, '.claude', 'skills');
      await mkdir(claudeDir, { recursive: true });
      const editedDir = path.join(claudeDir, 'edited-skill');
      await createSkill(editedDir, { name: 'edited-skill', description: 'Version 1.' });
      const savedEdited = await store.saveFromDir('edited-skill', editedDir, { source: 'Claude Code' });
      assert.ok(savedEdited.contentHash, 'saved skill stores contentHash');
      assert.equal(savedEdited.contentHash, await hashSkillTree(editedDir));

      const emptyImport = await importSkillsFromAgents(store, { source: [], dryRun: true, ctx: { home } });
      assert.equal(emptyImport.sources.length, 0);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('G5-18, G3a-17 & G6-26: personal SkillStore strips filesystem paths, excludes host-only bundled skills, and bundled skills avoid hardcoded URLs', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skills-personal-'));
    try {
      assert.deepEqual([...HOST_ONLY_BUNDLED_SKILLS], ['sync-agents']);

      const personalStore = new SkillStore(path.join(tmp, 'data'), { personal: true });
      const saved = await personalStore.saveSkillMarkdown('my-note', {
        name: 'my-note',
        description: 'Personal skill.',
        content: '# Note\n',
      });
      assert.equal(saved.path, undefined, 'saveSkillMarkdown omits filesystem path in personal mode');

      const listed = await personalStore.list();
      assert.deepEqual(listed.map((s) => s.id), ['connect-computer', 'connect-tool', 'loop', 'my-note', 'profiles-and-skills', 'vault-and-approvals']);
      for (const item of listed) {
        assert.equal(item.path, undefined);
        assert.equal(item.dir, undefined);
        assert.equal(item.filePath, undefined);
      }

      // Host-only bundled skills are excluded in personal workspaces.
      assert.equal(await personalStore.get('sync-agents'), null);
      const ct = await personalStore.get('connect-tool');
      assert.ok(ct);
      assert.equal(ct.path, undefined);

      // publicSkillMeta helper strips path fields cleanly.
      const stripped = publicSkillMeta(
        { id: 'x', name: 'x', path: '/secret/path', dir: '/secret', filePath: '/secret/SKILL.md' },
        { stripPaths: true },
      );
      assert.deepEqual(stripped, { id: 'x', name: 'x' });

      // G6-26: Bundled skills contain no hardcoded http://127.0.0.1:8799 URLs.
      const localStore = new SkillStore(path.join(tmp, 'local-data'));
      for (const id of ['connect-computer', 'connect-tool', 'loop', 'profiles-and-skills', 'vault-and-approvals']) {
        const sk = await localStore.get(id);
        assert.ok(sk, `bundled skill ${id} should exist`);
        assert.doesNotMatch(sk.content, /127\.0\.0\.1:8799/, `${id} must not hardcode 127.0.0.1:8799`);
      }
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});

describe('A skill that the person writes', () => {
  it('its files stay in its folder, and nothing is written when one of them does not fit', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skill-files-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
      const save = (files) => store.saveSkillMarkdown('call', { name: 'call', content: '# Call', files });
      const { path: dir } = await save([{ path: 'a/how.md', text: 'one' }, { path: 'b.md', text: 'two' }]);
      await symlink(tmp, path.join(dir, 'out'));
      for (const bad of ['../x.md', '/tmp/x.md', 'a/../../x.md', 'a\\..\\x.md', 'out/x.md', 'out', 'skill.md', 'SKILL.md/x.md', 'a', 'b.md/x.md', '.git/config', 'x\n.md', '']) {
        await assert.rejects(save([{ path: 'new.md', text: 'x' }, { path: bad, text: 'x' }]), (err) => [400, 409].includes(err.status), bad);
      }
      assert.deepEqual([await exists(path.join(dir, 'new.md')), await exists(path.join(tmp, 'x.md'))], [false, false]);
      await save([{ path: 'a/how.md', text: null }]);
      assert.deepEqual([await exists(path.join(dir, 'a')), await readFile(path.join(dir, 'b.md'), 'utf8')], [false, 'two']);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('a key in it goes to the Vault one time, and nothing goes there when a secret would stay', async () => {
    const [stripe, other] = ['51Habcdefghijklmnopqrstuv', '51Hzyxwvutsrqponmlkjihg'].map((end) => `sk_live_${end}`);
    const kept = new Map([['MINE', stripe]]);
    const vault = { list: async () => [...kept.keys()].map((key) => ({ key })), known: async (key) => kept.get(key), set: async (key, value) => kept.set(key, value) };
    const { texts, keys } = await secretsToVault([`Use ${stripe}`, `Use ${other} or ${stripe}`], { vault });
    assert.deepEqual(texts, ['Use {{vault:MINE}}', 'Use {{vault:STRIPE_KEY}} or {{vault:MINE}}']);
    assert.deepEqual([keys, kept.get('STRIPE_KEY'), kept.size], [['MINE', 'STRIPE_KEY'], other, 2]);

    await assert.rejects(secretsToVault([`Use sk_live_${'51Hqqqqqqqqqqqqqqqqqqqqqq'} and the card 4242 4242 4242 4242`], { vault }), { status: 422 });
    assert.equal(kept.size, 2);
  });

  it('saveFromDir refuses secrets in SKILL.md or auxiliary files before touching the live skill directory', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skill-secret-dir-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
      const stripe = `sk_live_${'51Habcdefghijklmnopqrstuv'}`;

      const cleanSrc = path.join(tmp, 'clean-src');
      await createSkill(cleanSrc, {
        name: 'safe-skill',
        description: 'Clean skill',
        body: '# Safe\nOriginal clean body.\n',
      });
      await store.saveFromDir('safe-skill', cleanSrc);

      const badMdSrc = path.join(tmp, 'bad-md-src');
      await createSkill(badMdSrc, {
        name: 'safe-skill',
        description: 'Bad skill',
        body: `# Bad\nUse ${stripe}\n`,
      });
      await assert.rejects(
        () => store.saveFromDir('safe-skill', badMdSrc),
        (err) => err.status === 422 && err.code === 'SECRET_IN_SKILL',
      );

      const badAuxSrc = path.join(tmp, 'bad-aux-src');
      await createSkill(badAuxSrc, {
        name: 'bad-aux',
        description: 'Aux secret',
        body: '# Clean markdown\n',
        extraFiles: { 'scripts/run.sh': `#!/bin/sh\necho ${stripe}\n` },
      });
      await assert.rejects(
        () => store.saveFromDir('bad-aux', badAuxSrc),
        (err) => err.status === 422 && err.code === 'SECRET_IN_SKILL',
      );
      assert.equal(await store.get('bad-aux'), null);

      const nulAuxSrc = path.join(tmp, 'nul-aux-src');
      await createSkill(nulAuxSrc, { name: 'nul-aux', description: 'Nul aux secret', body: '# Clean\n' });
      await writeFile(path.join(nulAuxSrc, 'blob.dat'), Buffer.concat([Buffer.from([0]), Buffer.from(stripe)]));
      await assert.rejects(
        () => store.saveFromDir('nul-aux', nulAuxSrc),
        (err) => err.status === 422 && err.code === 'SECRET_IN_SKILL',
      );
      assert.equal(await store.get('nul-aux'), null);

      assert.match((await store.get('safe-skill')).content, /Original clean body/);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('listOnThisMac blocks symlinked memories directories that escape agent config roots', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-on-this-mac-symlink-'));
    try {
      const home = path.join(tmp, 'home');
      const outside = path.join(tmp, 'outside');
      const dataDir = path.join(tmp, 'data');
      await mkdir(path.join(home, '.codex'), { recursive: true });
      await mkdir(path.join(home, '.hermes'), { recursive: true });
      await mkdir(path.join(home, '.gemini'), { recursive: true });
      await mkdir(outside, { recursive: true });

      await writeFile(path.join(outside, 'memory_summary.md'), '## User Profile\nEscaped codex note.\n', 'utf8');
      await writeFile(path.join(outside, 'USER.md'), 'Escaped hermes note.\n', 'utf8');
      await symlink(outside, path.join(home, '.codex', 'memories'));
      await symlink(outside, path.join(home, '.hermes', 'memories'));
      await writeFile(path.join(home, '.gemini', 'GEMINI.md'), '# Notes\n## Gemini Added Memories\n- Legitimate confined gemini note\n', 'utf8');

      const listed = await listOnThisMac({
        dir: dataDir,
        skillStore: new SkillStore(dataDir, { bundledDir: null }),
        memoryStore: new MemoryStore(dataDir),
        home,
        env: {},
      });
      assert.deepEqual(listed.notes.map((g) => g.id), ['gemini']);
      assert.equal(listed.notes[0].count, 1);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
