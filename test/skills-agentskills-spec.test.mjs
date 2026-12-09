import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  MAX_SKILL_SLUG_LENGTH,
  SLUG_PATTERN,
  SkillStore,
  alignSkillFrontmatterName,
  hashSkillFiles,
  hashSkillTree,
  isReadableSlug,
  isValidSlug,
  parseAllowedTools,
  parseFrontmatter,
  sanitizeSlug,
  skillSourceDefinitions,
  validateSkillFrontmatter,
} from '../lib/skills.mjs';

describe('AgentSkills frontmatter specification parsing (Item 29)', () => {
  it('parses full AgentSkills YAML frontmatter fields: name, description, license, compatibility, metadata, allowed-tools, and custom keys', () => {
    const md = [
      '---',
      'name: pdf-processing',
      'description: Extract text and tables from PDF files and merge documents.',
      'license: Apache-2.0',
      'compatibility: Requires git, docker, jq, and internet access',
      'metadata:',
      '  author: example-org',
      '  version: "1.2"',
      '  revision: 4',
      'allowed-tools: Bash(git:*) Bash(jq:*) Read',
      'argument-hint: "[input.pdf]"',
      '---',
      '',
      '# PDF Processing',
      'Steps here.',
    ].join('\n');

    const fm = parseFrontmatter(md);
    assert.equal(fm.name, 'pdf-processing');
    assert.equal(fm.description, 'Extract text and tables from PDF files and merge documents.');
    assert.equal(fm.license, 'Apache-2.0');
    assert.equal(fm.compatibility, 'Requires git, docker, jq, and internet access');
    assert.deepEqual(fm.metadata, { author: 'example-org', version: '1.2', revision: '4' });
    assert.equal(fm['allowed-tools'], 'Bash(git:*) Bash(jq:*) Read');
    assert.deepEqual(fm.allowedTools, ['Bash(git:*)', 'Bash(jq:*)', 'Read']);
    assert.equal(fm['argument-hint'], '[input.pdf]');
  });

  it('supports allowed-tools as YAML sequence, preserves parenthesized args, drops prototype pollution keys, and falls back on unquoted colons', () => {
    const seqMd = [
      '---',
      'name: repo-audit',
      'description: Audit repository health.',
      'allowed-tools:',
      '  - Bash(git status)',
      '  - Read',
      '__proto__:',
      '  polluted: true',
      '---',
      'Body.',
    ].join('\n');
    const fm = parseFrontmatter(seqMd);
    assert.deepEqual(fm.allowedTools, ['Bash(git status)', 'Read']);
    assert.equal(fm['allowed-tools'], 'Bash(git status) Read');
    assert.equal(({}).polluted, undefined);
    assert.equal(Object.hasOwn(fm, '__proto__'), false);

    assert.deepEqual(parseAllowedTools('Bash(git commit) Read Grep'), ['Bash(git commit)', 'Read', 'Grep']);

    // Unquoted colon in description falls back gracefully to legacy line parser without crashing.
    const legacyColon = '---\nname: legacy-colon\ndescription: Use when: user needs help\nlicense: MIT\n---\nBody\n';
    const parsedLegacy = parseFrontmatter(legacyColon);
    assert.equal(parsedLegacy.name, 'legacy-colon');
    assert.equal(parsedLegacy.description, 'Use when: user needs help');
    assert.equal(parsedLegacy.license, 'MIT');
  });

  it('validates frontmatter against AgentSkills specification rules and aligns name cleanly', () => {
    const ok = validateSkillFrontmatter(
      {
        name: 'data-analysis',
        description: 'Analyze CSV datasets.',
        compatibility: 'Node 22+',
        license: 'MIT',
        metadata: { author: 'team' },
      },
      { dirName: 'data-analysis' },
    );
    assert.equal(ok.valid, true);
    assert.deepEqual(ok.errors, []);

    const mismatch = validateSkillFrontmatter(
      { name: 'wrong-name', description: 'Desc' },
      { dirName: 'folder-name' },
    );
    assert.equal(mismatch.valid, false);
    assert.ok(mismatch.errors.some((e) => /must match directory name/i.test(e)));

    const badName = validateSkillFrontmatter({ name: 'Bad--Name', description: '' });
    assert.equal(badName.valid, false);
    assert.ok(badName.errors.some((e) => /lowercase letters/i.test(e)));
    assert.ok(badName.errors.some((e) => /description.*required/i.test(e)));

    const tooLongCompat = validateSkillFrontmatter({
      name: 'ok-name',
      description: 'Valid description.',
      compatibility: 'x'.repeat(501),
    });
    assert.equal(tooLongCompat.valid, false);

    // alignSkillFrontmatterName updates name without losing other frontmatter fields or body.
    const orig = '---\nname: old-name\ndescription: Keep me.\nlicense: MIT\nallowed-tools: Read\n---\n\n# Body\n';
    const aligned = alignSkillFrontmatterName(orig, 'new-name');
    const alignedFm = parseFrontmatter(aligned);
    assert.equal(alignedFm.name, 'new-name');
    assert.equal(alignedFm.description, 'Keep me.');
    assert.equal(alignedFm.license, 'MIT');
    assert.deepEqual(alignedFm.allowedTools, ['Read']);
    assert.match(aligned, /# Body/);

    // Already matching -> exact byte preservation.
    assert.equal(alignSkillFrontmatterName(aligned, 'new-name'), aligned);
  });
});

describe('AgentSkills SLUG_PATTERN enforcement & legacy slug read safety (Item 29)', () => {
  it('enforces AgentSkills naming rules on SLUG_PATTERN, isValidSlug, and sanitizeSlug', () => {
    assert.equal(MAX_SKILL_SLUG_LENGTH, 64);

    // Valid AgentSkills slugs.
    for (const valid of ['a', 'pdf-reader', 'v2-api-1', 'a'.repeat(64)]) {
      assert.equal(SLUG_PATTERN.test(valid), true, `Expected valid: ${valid}`);
      assert.equal(isValidSlug(valid), true, `Expected isValidSlug true: ${valid}`);
    }

    // Invalid AgentSkills slugs.
    const invalid = [
      '',
      '-leading',
      'trailing-',
      'double--hyphen',
      'UpperCase',
      'under_score',
      'dot.name',
      'a'.repeat(65),
      '../escape',
      'has space',
    ];
    for (const bad of invalid) {
      assert.equal(isValidSlug(bad), false, `Expected isValidSlug false: ${bad}`);
    }

    // sanitizeSlug always yields a strict AgentSkills slug (or null).
    assert.equal(sanitizeSlug('My_Legacy.Skill--v2!'), 'my-legacy-skill-v2');
    assert.equal(sanitizeSlug('--Leading & Trailing--'), 'leading-trailing');
    assert.equal(sanitizeSlug('a'.repeat(80)).length, 64);
    assert.equal(sanitizeSlug('---'), null);

    // Legacy readable pattern permits pre-existing uppercase/dot/underscore slugs on read only.
    assert.equal(isReadableSlug('My_Legacy.Skill'), true);
    assert.equal(isReadableSlug('../escape'), false);
  });

  it('rejects new non-spec slugs on saveFromDir/saveSkillFiles while reading, updating metadata, and removing legacy slugs safely', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-spec-slug-'));
    try {
      const store = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });

      // Prepare a valid source directory.
      const srcDir = path.join(tmp, 'src-skill');
      await mkdir(srcDir, { recursive: true });
      await writeFile(
        path.join(srcDir, 'SKILL.md'),
        '---\nname: valid-skill\ndescription: Valid.\nlicense: MIT\nmetadata:\n  team: core\nallowed-tools: Read\n---\n# Hi\n',
        'utf8',
      );

      // New writes with non-spec slugs fail cleanly.
      for (const bad of ['UpperCase', 'bad_underscore', 'bad.dot', 'bad--hyphen', '-lead', 'trail-', 'a'.repeat(65)]) {
        await assert.rejects(() => store.saveFromDir(bad, srcDir), /Invalid skill slug/i);
        await assert.rejects(
          () => store.saveSkillFiles(bad, [{ path: 'SKILL.md', content: '---\nname: x\n---\n' }]),
          /Invalid skill slug/i,
        );
      }

      // Valid spec slug succeeds and surfaces full AgentSkills frontmatter fields.
      const saved = await store.saveFromDir('valid-skill', srcDir);
      assert.equal(saved.id, 'valid-skill');
      assert.equal(saved.license, 'MIT');
      assert.deepEqual(saved.metadata, { team: 'core' });
      assert.deepEqual(saved.allowedTools, ['Read']);

      // Simulate a pre-existing legacy skill folder on disk (e.g. `Legacy_Tool.v1`).
      const legacyDir = path.join(store.skillsDir, 'Legacy_Tool.v1');
      await mkdir(legacyDir, { recursive: true });
      await writeFile(
        path.join(legacyDir, 'SKILL.md'),
        '---\nname: Legacy_Tool.v1\ndescription: Pre-existing legacy skill.\n---\nLegacy body.\n',
        'utf8',
      );

      // Legacy skill reads, lists, updates profiles, verifies integrity, and removes cleanly!
      const listed = await store.list();
      assert.ok(listed.some((s) => s.id === 'Legacy_Tool.v1'));
      const got = await store.get('Legacy_Tool.v1');
      assert.equal(got?.description, 'Pre-existing legacy skill.');
      const updatedMeta = await store.updateMeta('Legacy_Tool.v1', { profiles: ['work'] });
      assert.deepEqual(updatedMeta?.profiles, ['work']);
      assert.equal((await store.verifyIntegrity('Legacy_Tool.v1')).ok, true);
      assert.equal(await store.remove('Legacy_Tool.v1'), true);
      assert.equal(await store.get('Legacy_Tool.v1'), null);

      // saveSkillFiles enforces expectedHash integrity and stores provenance cleanly.
      const multiFiles = [
        { path: 'SKILL.md', content: '---\nname: multi-file\ndescription: Multi-file skill.\n---\nSteps.\n' },
        { path: 'scripts/run.sh', content: '#!/bin/sh\necho hi\n' },
      ];
      const expected = hashSkillFiles(multiFiles);
      await assert.rejects(
        () => store.saveSkillFiles('multi-file', multiFiles, { expectedHash: 'f'.repeat(64) }),
        (err) => err.status === 422 && err.code === 'SKILL_INTEGRITY_MISMATCH',
      );
      assert.equal(await store.get('multi-file'), null);

      const savedMulti = await store.saveSkillFiles('multi-file', multiFiles, {
        source: 'Loop Templates: /templates/multi-file',
        expectedHash: expected,
        provenance: { kind: 'template', templateSlug: 'multi-file', release: 1, releaseId: 'multi-file@1', releaseHash: expected },
      });
      assert.equal(savedMulti.contentHash, expected);
      assert.equal(savedMulti.contentHash, await hashSkillTree(path.join(store.skillsDir, 'multi-file')));
      assert.equal(savedMulti.provenance.releaseId, 'multi-file@1');
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});

describe('Unified agent skill path adapter (Item 13 wiring in lib/skills.mjs)', () => {
  it('delegates skillSourceDefinitions to manifest.getGlobalSkillDirs when exported by lib/agents/manifest.mjs', () => {
    let seenArgs = null;
    const mockManifest = {
      getGlobalSkillDirs(args) {
        seenArgs = args;
        return [
          { id: 'claude-code', label: 'Claude Code', dir: '/h/.claude/skills', agents: ['claude-code'], legacy: false },
          { id: 'hermes', label: 'Hermes', dir: '/custom/hermes/skills', agents: ['hermes'], legacy: false },
          { id: 'shared-agents', label: 'Shared Agents (~/.agents)', dir: '/h/.agents/skills', agents: ['codex', 'pi'], legacy: false },
        ];
      },
    };

    const env = { HERMES_HOME: '/custom/hermes' };
    const defs = skillSourceDefinitions({ home: '/h', env, manifest: mockManifest });
    assert.deepEqual(seenArgs, { home: '/h', env });
    assert.deepEqual(defs, [
      { id: 'claude-code', label: 'Claude Code', dir: '/h/.claude/skills' },
      { id: 'hermes', label: 'Hermes', dir: '/custom/hermes/skills' },
      { id: 'shared-agents', label: 'Shared Agents (~/.agents)', dir: '/h/.agents/skills' },
    ]);
  });

  it('respects CLAUDE_CONFIG_DIR and CODEX_HOME in fallback when manifest.getGlobalSkillDirs is not yet present', () => {
    const defs = skillSourceDefinitions({
      home: '/h',
      env: { CLAUDE_CONFIG_DIR: '/alt/claude', CODEX_HOME: '/alt/codex' },
      manifest: {},
    });
    const byId = new Map(defs.map((d) => [d.id, d.dir]));
    assert.equal(byId.get('claude-code'), path.join('/alt/claude', 'skills'));
    assert.equal(byId.get('codex'), path.join('/alt/codex', 'skills'));
    assert.equal(byId.get('shared-agents'), path.join('/h', '.agents', 'skills'));
  });
});
