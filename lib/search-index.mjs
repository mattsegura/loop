// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Unified lexical Search Index for Loop Tools, Skills, Connections, and Memory.
//
// Design invariants:
// 1. Works out-of-the-box with ZERO ML dependencies (structured lexical BM25F + tiered exact match + RRF).
// 2. Vault secrets are NEVER indexed here.
// 3. Private tools learn bounded, secret-filtered local examples from confirmed (search -> successful run) pairs.

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile, createWriteQueue } from './json-file-store.mjs';
import { looksLikeSecret } from './memory.mjs';
import { aliasesOf, isSignificantStem, stemToken, withoutPossessives } from './search-terms.mjs';

export function createNullEmbedder({ reason = 'not_configured' } = {}) {
  return {
    provider: 'none',
    modelId: null,
    dimensions: 0,
    isAvailable() {
      return false;
    },
    async embed() {
      return null;
    },
    getInfo() {
      return { provider: 'none', modelId: null, dimensions: 0, available: false, loaded: false, reason, estimatedRamMb: 0, estimatedDiskMb: 0 };
    },
  };
}

export const DEFAULT_MAX_PER_CONNECTION = 4;
export const DEFAULT_TOOL_SEARCH_LIMIT = 12;
// In the real-query set the right Skill is in the first 8 whenever it is in the first 12.
export const DEFAULT_SKILL_SEARCH_LIMIT = 8;
// How close to the best Skill's evidence another Skill's has to be. In the same set, listing the
// close ones first puts the right Skill in the first 8 for 70 of 75 searches (66 without), and where
// only one or two are close they are right for 13 of 14.
const SKILL_FOCUS_SEMANTIC_BAND = 0.05;
const SKILL_FOCUS_LEXICAL_RATIO = 0.7;
export const CLEAR_SKILL_MATCHES = 2;
export const DEFAULT_MAX_LEARNED_PER_TOOL = 5;
export const DEFAULT_MIN_SEMANTIC_SCORE = 0.34;
export const DEFAULT_AUTO_SEMANTIC_MIN_TOOLS = 50;
export const DEFAULT_AUTO_SEMANTIC_MIN_CONNECTIONS = 6;
// In the real-query set keyword search lists the right Skill in the first 8 for 76% of searches at
// 50 Skills and 63% at 100 (vectors: 86% and 82%). Memories use the same limit.
export const AUTO_SEMANTIC_MIN_SKILLS = 50;
export const AUTO_SEMANTIC_MIN_MEMORIES = 50;
export const MAX_INLINE_SCHEMA_BYTES = 24 * 1024;
export const MAX_SINGLE_INLINE_SCHEMA_BYTES = 12 * 1024;
export const LEARN_WINDOW_MS = 2 * 60 * 1000;

const BIN_MAGIC = Buffer.from('LPVC', 'ascii');
const BIN_VERSION = 1;
const BIN_HEADER_BYTES = 16; // 4 magic + 4 version + 4 dim + 4 count
const MAX_BIN_DIM = 4096;
const MAX_BIN_COUNT = 250_000;
const MAX_SEARCH_QUERY_CHARS = 512;
const MAX_LEARNED_QUERY_CHARS = 180;
const LEARNED_DEDUPE_COSINE = 0.90;
const MAX_SESSION_SEARCH_HISTORY = 16;
const MAX_TRACKED_SESSIONS = 200;
const COMPOUND_PARAM_KEY_RE = /(?:[_-]|[a-z][A-Z])/;

const SCHEMA_META_CACHE = new WeakMap();

const STOPWORDS = new Set([
  'a', 'an', 'the', 'to', 'of', 'in', 'on', 'for', 'with', 'from', 'by', 'at', 'as',
  'into', 'out', 'over', 'under', 'then', 'than', 'off', 'down',
  'is', 'are', 'was', 'were', 'be', 'my', 'me', 'i', 'we', 'our', 'you', 'your', 'their',
  'and', 'or', 'do', 'does', 'did', 'can', 'could', 'would', 'should', 'please',
  'find', 'get', 'show', 'list', 'check', 'run', 'use', 'using', 'via', 'about',
  'all', 'any', 'some', 'this', 'that', 'these', 'those', 'it', 'its',
  'what', 'how', 'why', 'who', 'where', 'when', 'many', 'much',
  'give', 'let', 'know', 'want', 'need', 'tell', 'just', 'help', 'make', 'take',
]);

/* ---------------- Tokenization & Fingerprinting ---------------- */

export function splitIdentifiers(raw) {
  return String(raw || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
}

// One stemmer and one alias table for every ranker (lib/search-terms.mjs).
export { stemToken };

const ARITH_EXPR_RE = /(?<![A-Za-z/])\d+(?:\.\d+)?\s*(?:[+*×÷^%]|\s-\s|\s*\/\s*(?!\/))\s*\d+(?:\.\d+)?(?![A-Za-z/])/;

function jobDefaultTargetBoostSet(jobDefaults, cleanQuery, queryTokens) {
  const boostedIds = new Set();
  const boostedNames = new Set();
  if (!Array.isArray(jobDefaults) || jobDefaults.length === 0 || !cleanQuery) {
    return { boostedIds, boostedNames };
  }
  const qLower = cleanQuery.toLowerCase();
  const qStemSet = new Set(queryTokens.map((t) => stemToken(t)).filter((t) => t.length >= 2));
  const qAliasSet = new Set([...qStemSet].flatMap((qt) => aliasesOf(qt)));
  for (const def of jobDefaults) {
    if (!def || typeof def.job !== 'string' || typeof def.target !== 'string') continue;
    const jobLower = def.job.trim().toLowerCase();
    if (!jobLower) continue;
    const jobTokens = tokenizeQuery(def.job);
    const jobStems = [...new Set(jobTokens.map((t) => stemToken(t)).filter((t) => t.length >= 2))];
    let matches = qLower.includes(jobLower) || (jobLower.length >= 4 && jobLower.includes(qLower));
    if (!matches && jobStems.length > 0 && qStemSet.size > 0) {
      // Most words of the job must be in the request ("file bug" is not "upload a file"). A word counts 1, an
      // alias of one 0.5 ("email the client" is "send email"); an alias alone never picks a default.
      const direct = jobStems.filter((s) => qStemSet.has(s)).length;
      const viaAlias = jobStems.filter((s) => !qStemSet.has(s) && qAliasSet.has(s)).length;
      matches = direct >= 1 && direct + 0.5 * viaAlias >= Math.max(1, 0.75 * jobStems.length);
    }
    if (matches) {
      if (typeof def.targetId === 'string' && def.targetId.trim()) boostedIds.add(def.targetId.trim().toLowerCase());
      boostedNames.add(def.target.trim().toLowerCase());
    }
  }
  return { boostedIds, boostedNames };
}

function matchesJobDefaultBoost(item, boost) {
  if (!item || (boost.boostedIds.size === 0 && boost.boostedNames.size === 0)) return false;
  const id = String(item.connId || '').trim().toLowerCase();
  const name = String(item.connName || '').trim().toLowerCase();
  return (id && (boost.boostedIds.has(id) || boost.boostedNames.has(id))) || (name && boost.boostedNames.has(name));
}

function expandQuerySymbols(raw) {
  const s = String(raw || '');
  if (!ARITH_EXPR_RE.test(s)) return [];
  const extra = ['calculate', 'calculator', 'math', 'arithmetic'];
  if (/[*×]/.test(s)) extra.push('multiply');
  if (/\+/.test(s)) extra.push('add');
  if (/\d\s+-\s+\d/.test(s)) extra.push('subtract');
  if (/[÷]|(?<![:/])\/(?![/])/.test(s)) extra.push('divide');
  if (/%/.test(s)) extra.push('percent');
  return extra;
}

export function tokenizeQuery(raw, { keepStop = false } = {}) {
  const all = splitIdentifiers(withoutPossessives(raw));
  const symbolHints = expandQuerySymbols(raw);
  const base = keepStop ? all : all.filter((t) => !STOPWORDS.has(t));
  const combined = [...(base.length > 0 ? base : all), ...symbolHints];
  if (!symbolHints.length) return combined;
  return [...new Set(combined)];
}

function tokenizeStemmed(raw) {
  const toks = splitIdentifiers(raw);
  const out = new Array(toks.length);
  for (let i = 0; i < toks.length; i += 1) out[i] = stemToken(toks[i]);
  return out;
}

// Reusable scratch rows for boundedEditDistance (zero heap allocations for tokens < 64 chars).
const EDIT_SCRATCH_CAP = 64;
const EDIT_ROW_A = new Int16Array(EDIT_SCRATCH_CAP);
const EDIT_ROW_B = new Int16Array(EDIT_SCRATCH_CAP);
const EDIT_ROW_C = new Int16Array(EDIT_SCRATCH_CAP);

// Fast bounded Optimal String Alignment (Damerau-Levenshtein) distance for typo tolerance.
// Returns maxDist + 1 early whenever edit distance exceeds maxDist.
export function boundedEditDistance(a, b, maxDist = 1) {
  if (a === b) return 0;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > maxDist) return maxDist + 1;
  if (la === 0) return lb;
  if (lb === 0) return la;

  const useScratch = lb < EDIT_SCRATCH_CAP;
  let prev2 = useScratch ? EDIT_ROW_A : new Int16Array(lb + 1);
  let prev1 = useScratch ? EDIT_ROW_B : new Int16Array(lb + 1);
  let curr = useScratch ? EDIT_ROW_C : new Int16Array(lb + 1);
  for (let j = 0; j <= lb; j += 1) prev1[j] = j;

  for (let i = 1; i <= la; i += 1) {
    curr[0] = i;
    let rowMin = i;
    const ca = a.charCodeAt(i - 1);
    for (let j = 1; j <= lb; j += 1) {
      const cb = b.charCodeAt(j - 1);
      const cost = ca === cb ? 0 : 1;
      let val = prev1[j] + 1;
      const ins = curr[j - 1] + 1;
      if (ins < val) val = ins;
      const sub = prev1[j - 1] + cost;
      if (sub < val) val = sub;
      if (i > 1 && j > 1 && ca === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === cb) {
        const trans = prev2[j - 2] + 1;
        if (trans < val) val = trans;
      }
      curr[j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
    const tmp = prev2;
    prev2 = prev1;
    prev1 = curr;
    curr = tmp;
  }
  return prev1[lb];
}

function extractQueryClauses(cleanQuery) {
  const parts = String(cleanQuery || '')
    .split(/\s+(?:and then|then|and)\s+|;\s+/iu)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < 2 || parts.length > 3) return [];
  // Only treat as a multi-action compound query when every clause has >= 3 substantive tokens
  // (avoids splitting short phrases like "profit and loss" or "read and write").
  for (const part of parts) {
    if (tokenizeQuery(part).length < 3) return [];
  }
  return parts;
}

export function fingerprintText(modelId, kind, key, text) {
  return createHash('sha256')
    .update(`${modelId || 'none'}\0${kind}\0${key}\0${String(text || '').trim()}`, 'utf8')
    .digest('hex')
    .slice(0, 24);
}

const SCHEMA_TYPE_NOISE_RE = /\b(?:string|number|integer|boolean|object|array|null|undefined|enum)\b/gi;

function getCachedSchemaMeta(inputSchema) {
  if (!inputSchema || typeof inputSchema !== 'object') {
    return { keys: [], text: '' };
  }
  const hit = SCHEMA_META_CACHE.get(inputSchema);
  if (hit) return hit;
  const props = inputSchema.properties;
  if (!props || typeof props !== 'object') {
    const empty = { keys: [], text: '' };
    SCHEMA_META_CACHE.set(inputSchema, empty);
    return empty;
  }
  const keys = Object.keys(props).slice(0, 64);
  const parts = [];
  let len = 0;
  for (const [key, spec] of Object.entries(props)) {
    const rawDesc = typeof spec?.description === 'string' ? spec.description.trim().slice(0, 80) : '';
    const desc = rawDesc ? rawDesc.replace(SCHEMA_TYPE_NOISE_RE, ' ').replace(/\s+/g, ' ').trim() : '';
    const piece = desc ? `${key} ${desc}` : key;
    if (len + piece.length + 1 > 480) break;
    parts.push(piece);
    len += piece.length + 1;
  }
  const computed = { keys, text: parts.join(' ') };
  SCHEMA_META_CACHE.set(inputSchema, computed);
  return computed;
}

export function extractSchemaParamKeys(inputSchema) {
  return getCachedSchemaMeta(inputSchema).keys;
}

export function extractSchemaParamText(inputSchema, maxChars = 480) {
  const txt = getCachedSchemaMeta(inputSchema).text;
  return txt.length > maxChars ? txt.slice(0, maxChars) : txt;
}

function cleanToolSemanticText(conn, tool) {
  const nameWords = splitIdentifiers(tool.name).join(' ');
  const desc = String(tool.description || '').replace(/\s+/g, ' ').trim().slice(0, 420);
  const connLabel = String(conn?.name || conn?.id || '').trim().slice(0, 64);
  // Embed strictly THIS tool's own name, Connection label, and description — never conn.description,
  // which summarizes sibling tools and causes cross-contamination inside multi-tool Connections.
  // Optional (LOOP_EMBED_TOOL_PARAMS=1): append input names, which often carry the real noun.
  const params = process.env.LOOP_EMBED_TOOL_PARAMS === '1' ? extractSchemaParamText(tool.inputSchema, 200) : '';
  return `${connLabel}: ${nameWords}${desc ? ` — ${desc}` : ''}${params ? ` Inputs: ${params}` : ''}`.trim();
}

function cleanConnectionSemanticText(conn) {
  const name = String(conn?.name || conn?.id || '').trim();
  const desc = String(conn?.description || '').replace(/\s+/g, ' ').trim().slice(0, 320);
  return [name, desc].filter(Boolean).join(' ').trim();
}

function cleanSkillSemanticText(skill) {
  const name = String(skill?.name || skill?.id || '').trim();
  const desc = String(skill?.description || '').replace(/\s+/g, ' ').trim().slice(0, 420);
  return desc ? `${name} — ${desc}` : name;
}

function cleanMemorySemanticText(mem) {
  const tags = Array.isArray(mem?.tags) && mem.tags.length > 0 ? ` [${mem.tags.join(', ')}]` : '';
  const project = mem?.project ? ` (${mem.project})` : '';
  return `${String(mem?.content || '').trim()}${project}${tags}`.trim();
}

/* ---------------- Scoring Helpers ---------------- */

function combineDescAndExampleDetail(rec) {
  if (!rec) return { score: -1, organic: -1 };
  const desc = rec.hasDesc ? rec.desc : -1;
  const catEx = rec.hasCatEx ? rec.bestCatEx : -1;
  const learnEx = rec.hasLearnEx ? rec.bestLearnEx : -1;

  // Curated catalog examples receive full multi-view MaxSim weight with light description corroboration.
  let organic;
  if (rec.hasDesc && rec.hasCatEx) {
    organic = 0.1 * desc + 0.9 * Math.max(desc, catEx);
  } else if (rec.hasDesc) {
    organic = desc;
  } else if (rec.hasCatEx) {
    organic = catEx;
  } else {
    organic = -1;
  }

  // Behavioral learned examples (user history) act as a bounded lift so private tools improve
  // without ever locking out a genuinely better newly installed tool (never scores > 0.70 or > desc + 0.18).
  let score = organic;
  if (rec.hasLearnEx) {
    const learnLift = rec.hasDesc
      ? Math.min(0.45 * desc + 0.55 * learnEx, desc + 0.18, 0.70)
      : Math.min(learnEx, 0.70);
    if (learnLift > score) score = learnLift;
  }
  return { score, organic: organic >= 0 ? organic : score };
}

function combineDescAndExampleSim(rec) {
  return combineDescAndExampleDetail(rec).score;
}

// Spam-proof structured-identifier corroboration for Tier 2 semantic ranking:
// inspects ONLY the concise tool name (first 6 tokens) and Connection name/id (first 4 tokens),
// NEVER prose descriptions — so keyword-stuffed descriptions receive strictly 0 boost.
function computeStructuredIdCorroboration(candidate, queryStems) {
  if (!queryStems || queryStems.length === 0) return { bonus: 0, toolHits: 0, connHits: 0 };
  const bag = getTier1ToolBag(candidate);
  let toolHits = 0;
  let connHits = 0;
  for (let i = 0; i < queryStems.length; i += 1) {
    const qt = queryStems[i];
    if (qt.length < 3) continue;
    let hitT = bag.toolStemSet.has(qt);
    if (!hitT && qt.length >= 5) {
      const maxD = qt.length >= 9 ? 2 : 1;
      for (const tok of bag.toolStemCap) {
        if (tok.length >= 4 && boundedEditDistance(qt, tok, maxD) <= maxD) {
          hitT = true;
          break;
        }
      }
    }
    if (hitT) toolHits += 1;

    let hitC = bag.connStemSet.has(qt);
    if (!hitC && qt.length >= 5) {
      const maxD = qt.length >= 9 ? 2 : 1;
      for (const tok of bag.connStemCap) {
        if (tok.length >= 4 && boundedEditDistance(qt, tok, maxD) <= maxD) {
          hitC = true;
          break;
        }
      }
    }
    if (hitC) connHits += 1;
  }
  const dualField = connHits > 0 && toolHits > 0;
  const toolBonus = Math.min(dualField ? 0.06 : 0.055, toolHits * 0.032);
  const connBonus = connHits > 0 ? (dualField ? 0.04 : 0.025) : 0;
  return { bonus: toolBonus + connBonus, toolHits, connHits };
}

function gatedStructuredIdBonus(candidate, queryStems, baseScore, softMinScore) {
  if (baseScore < softMinScore - 0.12) return 0;
  const corr = computeStructuredIdCorroboration(candidate, queryStems);
  if (corr.bonus <= 0) return 0;
  // Dual-field corroboration (query named BOTH the Connection AND the tool action, even with a typo)
  // is structurally specific and safe down to softMinScore - 0.12; single-field requires >= softMinScore - 0.05.
  if (corr.connHits > 0 && corr.toolHits > 0) return corr.bonus;
  return baseScore >= softMinScore - 0.05 ? corr.bonus : 0;
}

// Detect genuine cross-Connection ambiguity (e.g., create_issue across GitHub, Linear, Jira,
// or execute_sql across two Supabase accounts) when the user's query did not name a specific Connection.
function detectCrossConnectionAmbiguity(rankedEntries, queryTokens, { isSemantic = true, connFilter = '' } = {}) {
  if (connFilter || !Array.isArray(rankedEntries) || rankedEntries.length < 2) {
    return { ambiguous: false, ambiguousConnections: [] };
  }
  const lead = rankedEntries[0];
  const leadScore = typeof lead.score === 'number' ? lead.score : 0;
  const leadItem = lead.item;
  if (!leadItem || leadScore <= 0) return { ambiguous: false, ambiguousConnections: [] };

  const qStems = [...new Set(queryTokens.map((t) => stemToken(t)).filter((t) => t.length >= 3))];
  const mentionsConn = (item) => {
    const bag = getTier1ToolBag(item);
    for (const qt of qStems) {
      if (bag.connStemSet.has(qt)) return true;
      if (qt.length >= 5) {
        for (const ct of bag.connStemCap) {
          if (ct.length >= 4 && boundedEditDistance(qt, ct, 1) <= 1) return true;
        }
      }
    }
    return false;
  };

  // If the query explicitly names the top Connection, it is contextual — not ambiguous.
  if (mentionsConn(leadItem)) {
    return { ambiguous: false, ambiguousConnections: [] };
  }

  const sameNameDelta = isSemantic ? 0.06 : leadScore * 0.15;
  // Two accounts of one service have the same name: the label of the account tells them apart.
  const connLabel = (item) => {
    const name = item.connName || item.connId;
    const account = typeof item.connMeta?.accountLabel === 'string' ? item.connMeta.accountLabel.trim() : '';
    return account ? `${name} (${account})` : name;
  };
  const sameNameConns = new Map();
  sameNameConns.set(leadItem.connId, connLabel(leadItem));

  const leadBare = String(leadItem.toolName || '').toLowerCase();
  for (let i = 1; i < Math.min(rankedEntries.length, 8); i += 1) {
    const cand = rankedEntries[i];
    if (!cand?.item) continue;
    if (leadScore - cand.score > sameNameDelta) break;
    if (cand.item.connId === leadItem.connId) continue;
    if (String(cand.item.toolName || '').toLowerCase() === leadBare) {
      if (mentionsConn(cand.item)) return { ambiguous: false, ambiguousConnections: [] };
      sameNameConns.set(cand.item.connId, connLabel(cand.item));
    }
  }

  if (sameNameConns.size >= 2) {
    // "Acme, Acme" tells the agent and the user nothing: when two labels are the same, each gets its id.
    const rows = [...sameNameConns.entries()];
    const repeats = new Set(rows.map(([, label]) => label)).size < rows.length;
    return { ambiguous: true, ambiguousConnections: rows.map(([id, label]) => (repeats ? `${label} [${id}]` : label)) };
  }
  return { ambiguous: false, ambiguousConnections: [] };
}

const TIER1_BAG_CACHE = new WeakMap();

function getTier1ToolBag(candidate) {
  const cacheTarget =
    candidate && typeof candidate === 'object'
      ? candidate.toolRef && typeof candidate.toolRef === 'object'
        ? candidate.toolRef
        : candidate
      : null;
  if (cacheTarget) {
    const cached = TIER1_BAG_CACHE.get(cacheTarget);
    if (
      cached &&
      cached.fullToolName === candidate.fullToolName &&
      cached.connName === candidate.connName
    ) {
      return cached;
    }
  }
  const fullLower = String(candidate.fullToolName || '').toLowerCase();
  const toolLower = String(candidate.toolName || '').toLowerCase();
  const connIdLower = String(candidate.connId || '').toLowerCase();
  const connNameLower = String(candidate.connName || '').toLowerCase();
  const compoundParams = new Set();
  const paramKeys = Array.isArray(candidate.paramKeys) ? candidate.paramKeys : [];
  for (let i = 0; i < paramKeys.length; i += 1) {
    const rawKey = String(paramKeys[i] || '');
    if (COMPOUND_PARAM_KEY_RE.test(rawKey)) compoundParams.add(rawKey.toLowerCase());
  }
  const toolRawToks = splitIdentifiers(candidate.toolName);
  const connRawToks = [...splitIdentifiers(candidate.connId), ...splitIdentifiers(candidate.connName)];
  const toolIdTokens = new Set(toolRawToks);
  const combinedIdTokens = new Set([...toolIdTokens, ...connRawToks]);
  const toolStemCap = [...new Set(toolRawToks.slice(0, 6).map((t) => stemToken(t)).filter(Boolean))];
  const connStemCap = [...new Set(connRawToks.slice(0, 4).map((t) => stemToken(t)).filter(Boolean))];
  const bag = {
    fullToolName: candidate.fullToolName,
    connName: candidate.connName,
    fullLower,
    toolLower,
    connIdLower,
    connNameLower,
    compoundParams,
    toolIdTokens,
    combinedIdTokens,
    toolStemCap,
    connStemCap,
    toolStemSet: new Set(toolStemCap),
    connStemSet: new Set(connStemCap),
  };
  if (cacheTarget) TIER1_BAG_CACHE.set(cacheTarget, bag);
  return bag;
}

// A literal lookup is not a relevance prediction. Keep the relative order of other hits,
// including model-ranked ties between multiple tools from the same named connection.
function pinExactNames(result, priorities) {
  if (!priorities.size) return result.ranked;
  const priority = priorities instanceof Map ? id => priorities.get(id) || 0 : id => Number(priorities.has(id));
  const ranked = result.ranked.sort((a, b) => priority(b.id) - priority(a.id));
  if (result.reranked) result.topRr = ranked[0]?.rr ?? null;
  return ranked;
}

function scoreTier1ExactTool(candidate, queryLower, queryTokens) {
  const bag = getTier1ToolBag(candidate);

  if (bag.fullLower === queryLower) return { score: 1000, exactStructural: true, namePriority: 3 };
  if (bag.toolLower === queryLower) return { score: 920, exactStructural: true, namePriority: 2 };
  if (bag.connIdLower === queryLower || bag.connNameLower === queryLower) return { score: 910, exactStructural: true, namePriority: 1 };

  // Exact compound technical parameter key match (e.g. "deployment_id", "org_slug", "invoiceId") —
  // requires snake_case / kebab-case / camelCase boundary so generic words like "email" or "query" never hijack Tier 1.
  if (bag.compoundParams.size > 0 && bag.compoundParams.has(queryLower)) {
    return { score: 840, exactStructural: true };
  }

  if (queryTokens.length === 0) return { score: 0, exactStructural: false };

  let inTool = 0;
  let inCombined = 0;
  for (let i = 0; i < queryTokens.length; i += 1) {
    const t = queryTokens[i];
    if (bag.toolIdTokens.has(t)) inTool += 1;
    if (bag.combinedIdTokens.has(t)) inCombined += 1;
  }

  // Only qualify as Tier 1 exact identifier match if ALL query tokens match structured names
  // (never description prose — blocks keyword-stuffed tool descriptions from hijacking Tier 1!).
  if (inTool === queryTokens.length) {
    return { score: 860 + Math.min(40, queryTokens.length * 10), exactStructural: false };
  }
  if (inCombined === queryTokens.length && (inTool > 0 || queryTokens.length >= 1)) {
    return { score: 760 + inTool * 20, exactStructural: false };
  }
  return { score: 0, exactStructural: false };
}

const LEXICAL_BAG_CACHE = new WeakMap();

function countStemFreqs(tokens) {
  const map = new Map();
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    map.set(t, (map.get(t) || 0) + 1);
  }
  return map;
}

function getLexicalToolBag(candidate) {
  const cacheTarget =
    candidate && typeof candidate === 'object'
      ? candidate.toolRef && typeof candidate.toolRef === 'object'
        ? candidate.toolRef
        : candidate
      : null;
  const descRaw = String(candidate.description || '');
  const connDescRaw = String(candidate.connDescription || '');
  const secRaw = `${candidate.serverInstructions || ''} ${candidate.brief || ''} ${candidate.matchedSkillDescription || ''}`;
  const fullLower = String(candidate.fullToolName || '').toLowerCase();
  const nameLower = String(candidate.toolName || '').toLowerCase();
  const descLower = descRaw.toLowerCase();
  const paramLower = String(candidate.paramText || '').toLowerCase();
  const connLower = `${candidate.connId || ''} ${candidate.connName || ''} ${connDescRaw}`.toLowerCase();
  const secondaryLower = secRaw.toLowerCase();

  const cached = cacheTarget && LEXICAL_BAG_CACHE.get(cacheTarget);
  if (cached && cached.fullLower === fullLower && cached.nameLower === nameLower && cached.descLower === descLower &&
      cached.paramLower === paramLower && cached.connLower === connLower && cached.secondaryLower === secondaryLower) {
    return cached;
  }

  const nameToks = tokenizeStemmed(`${fullLower} ${nameLower}`);
  const descToks = tokenizeStemmed(descLower);
  const paramToks = tokenizeStemmed(paramLower);
  const connToks = tokenizeStemmed(connLower);
  const secToks = secondaryLower.trim() ? tokenizeStemmed(secondaryLower) : [];

  const bag = {
    fullLower,
    nameLower,
    descLower,
    paramLower,
    connLower,
    secondaryLower,
    nameFreq: countStemFreqs(nameToks),
    descFreq: countStemFreqs(descToks),
    paramFreq: countStemFreqs(paramToks),
    connFreq: countStemFreqs(connToks),
    secFreq: countStemFreqs(secToks),
    descLen: Math.max(1, descToks.length),
    secLen: Math.max(1, secToks.length),
    coreSet: new Set([...nameToks, ...descToks, ...connToks]),
    primarySet: new Set([...nameToks, ...descToks, ...paramToks, ...connToks]),
    secSet: new Set(secToks),
  };
  if (cacheTarget) {
    LEXICAL_BAG_CACHE.set(cacheTarget, bag);
  }
  return bag;
}

function hasPrefixInSet(tokenSet, prefix, { minPrefixLen = 5 } = {}) {
  if (prefix.length < minPrefixLen) return false;
  for (const tok of tokenSet) {
    if (tok.length > prefix.length && tok.startsWith(prefix)) return true;
  }
  return false;
}

function hasFuzzyInSet(tokenSet, queryStem, memo = null) {
  if (queryStem.length < 5) return false;
  const maxD = queryStem.length >= 9 ? 2 : 1;
  for (const tok of tokenSet) {
    if (tok.length < 4) continue;
    if (Math.abs(tok.length - queryStem.length) > maxD) continue;
    if (memo) {
      let hit = memo.get(tok);
      if (hit === undefined) {
        hit = boundedEditDistance(queryStem, tok, maxD) <= maxD;
        memo.set(tok, hit);
      }
      if (hit) return true;
    } else if (boundedEditDistance(queryStem, tok, maxD) <= maxD) {
      return true;
    }
  }
  return false;
}

function scoreLexicalFallbackTool(candidate, queryLower, queryTokens, learnedExamples = []) {
  const bag = getLexicalToolBag(candidate);
  const exLower = learnedExamples.length > 0 ? learnedExamples.join(' \n ').toLowerCase() : '';
  const exSet = exLower ? new Set(tokenizeStemmed(exLower)) : null;

  if (exLower && exLower.includes(queryLower)) return { score: 260, mode: 'strict' };
  if (bag.fullLower.includes(queryLower) || bag.nameLower.includes(queryLower)) return { score: 240, mode: 'strict' };
  if (bag.descLower.includes(queryLower)) return { score: 200, mode: 'strict' };
  if (bag.paramLower.includes(queryLower)) return { score: 175, mode: 'strict' };
  if (bag.connLower.includes(queryLower)) return { score: 145, mode: 'strict' };

  const qStems = [...new Set(queryTokens.map((t) => stemToken(t)).filter(Boolean))];
  if (qStems.length > 0) {
    let primaryMatched = 0;
    let weighted = 110;
    for (const qt of qStems) {
      if (bag.nameFreq.has(qt)) {
        primaryMatched += 1;
        weighted += 26;
      } else if (exSet?.has(qt)) {
        primaryMatched += 1;
        weighted += 24;
      } else if (bag.descFreq.has(qt)) {
        primaryMatched += 1;
        weighted += 16;
      } else if (bag.paramFreq.has(qt)) {
        primaryMatched += 1;
        weighted += 14;
      } else if (bag.connFreq.has(qt)) {
        primaryMatched += 1;
        weighted += 10;
      } else if (hasPrefixInSet(bag.primarySet, qt) || (exSet && hasPrefixInSet(exSet, qt))) {
        primaryMatched += 1;
        weighted += 9;
      }
    }
    if (primaryMatched === qStems.length) {
      return { score: weighted, mode: 'strict' };
    }
  }

  if (bag.secondaryLower) {
    if (bag.secondaryLower.includes(queryLower)) return { score: 95, mode: 'strict' };
    if (
      qStems.length > 0 &&
      qStems.every((qt) => bag.primarySet.has(qt) || exSet?.has(qt) || bag.secSet.has(qt))
    ) {
      return { score: 75 + qStems.length * 6, mode: 'strict' };
    }
  }
  return { score: 0, mode: 'none' };
}

// The weight of a match through an alias (lib/search-terms.mjs) against the word itself.
const ALIAS_TF = 0.55;

function scoreLexicalToolsBM25F(list, tier1Ids, queryLower, queryTokens, getExamplesForCandidate, { semanticRescue = false } = {}) {
  const N = list.length;
  if (N === 0) return { strict: [], partial: [] };

  const qStems = [...new Set(queryTokens.map((t) => stemToken(t)).filter(Boolean))];
  const qLen = qStems.length;
  const synStems = qStems.map((qt) => aliasesOf(qt));
  const qStemSet = new Set(qStems);
  const sigStems = qStems.filter(isSignificantStem);
  const allowShortPrefix = qLen === 1;
  const minPrefixLen = allowShortPrefix ? 3 : 4;
  const phraseRe =
    queryLower.length >= 3
      ? new RegExp(`(?:^|[^\\p{L}\\p{N}])${queryLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[^\\p{L}\\p{N}])`, 'u')
      : null;

  const matchedSet = new Set();
  const matchedDocs = [];
  const allBags = new Array(N);
  let docCount = 0;
  let sumDescLen = 0;
  let sumSecLen = 0;
  const df = new Int32Array(qLen);

  // Pass 1: O(N * |query|) fast Set.has() DF count & candidate filter.
  for (let i = 0; i < N; i += 1) {
    const c = list[i];
    if (tier1Ids.has(c.fullToolName)) continue;
    docCount += 1;
    const bag = getLexicalToolBag(c);
    sumDescLen += bag.descLen;
    sumSecLen += bag.secLen;

    const examples = getExamplesForCandidate(c);
    let exLower = '';
    let exFreq = null;
    let exSet = null;
    if (examples.length > 0) {
      exLower = examples.join(' \n ').toLowerCase();
      const exToks = tokenizeStemmed(exLower);
      if (exToks.length > 0) {
        exFreq = countStemFreqs(exToks);
        exSet = new Set(exToks);
      }
    }
    const entry = { item: c, idx: i, bag, exLower, exFreq, exSet };
    allBags[i] = entry;

    let anyOverlap = qLen === 0;
    for (let j = 0; j < qLen; j += 1) {
      const qt = qStems[j];
      const syns = synStems[j];
      if (bag.primarySet.has(qt) || exSet?.has(qt) || bag.secSet.has(qt)) {
        df[j] += 1;
        anyOverlap = true;
      } else if (syns.some((s) => bag.primarySet.has(s) || exSet?.has(s))) {
        df[j] += 1;
        anyOverlap = true;
      } else if (
        !anyOverlap &&
        qt.length >= minPrefixLen &&
        (hasPrefixInSet(bag.primarySet, qt, { minPrefixLen }) ||
          (exSet ? hasPrefixInSet(exSet, qt, { minPrefixLen }) : false) ||
          hasPrefixInSet(bag.secSet, qt, { minPrefixLen }))
      ) {
        anyOverlap = true;
      }
    }
    if (anyOverlap) {
      matchedDocs.push(entry);
      matchedSet.add(i);
    }
  }

  // Zero-overhead typo recovery: ONLY query stems with df === 0 (misspelled / OOV words, len >= 5)
  // trigger bounded Damerau-Levenshtein matching, memoized per unique corpus token so 5,000 tools stay <2 ms.
  const fuzzyStemIndices = [];
  const fuzzyMemoByStem = new Map();
  for (let j = 0; j < qLen; j += 1) {
    if (df[j] === 0 && qStems[j].length >= 5) {
      fuzzyStemIndices.push(j);
      fuzzyMemoByStem.set(j, new Map());
    }
  }
  if (fuzzyStemIndices.length > 0) {
    for (let i = 0; i < N; i += 1) {
      const entry = allBags[i];
      if (!entry) continue;
      let hitFuzzy = false;
      for (let f = 0; f < fuzzyStemIndices.length; f += 1) {
        const j = fuzzyStemIndices[f];
        const qt = qStems[j];
        const memo = fuzzyMemoByStem.get(j);
        if (hasFuzzyInSet(entry.bag.coreSet, qt, memo) || (entry.exSet && hasFuzzyInSet(entry.exSet, qt, memo))) {
          df[j] += 1;
          hitFuzzy = true;
        }
      }
      if (hitFuzzy && !matchedSet.has(i)) {
        matchedDocs.push(entry);
        matchedSet.add(i);
      }
    }
  }

  if (matchedDocs.length === 0) return { strict: [], partial: [] };

  const denomDocs = Math.max(1, docCount);
  const avgDescLen = Math.max(6, sumDescLen / denomDocs);
  const avgSecLen = Math.max(10, sumSecLen / denomDocs);
  const bloatDescLen = Math.max(26, avgDescLen * 2.2);
  const idfArr = new Float64Array(qLen);
  const isFuzzyStem = new Uint8Array(qLen);
  for (const j of fuzzyStemIndices) isFuzzyStem[j] = 1;
  let totalQueryIdf = 0;
  for (let j = 0; j < qLen; j += 1) {
    const freq = df[j];
    const idf = Math.log(1 + (denomDocs - freq + 0.5) / (freq + 0.5));
    idfArr[j] = idf;
    totalQueryIdf += idf;
  }

  const K1 = 1.2;
  const B_DESC = 0.75;
  const B_SEC = 0.6;
  const strict = [];
  const partial = [];

  // Pass 2: Score ONLY the matched candidates (typically <5% of a 5,000-tool workspace!).
  for (let d = 0; d < matchedDocs.length; d += 1) {
    const { item, idx, bag, exLower, exFreq, exSet } = matchedDocs[d];
    const isBloatedDesc = bag.descLen > bloatDescLen;
    let descNorm = 1 - B_DESC + B_DESC * (bag.descLen / avgDescLen);
    if (isBloatedDesc) {
      // Super-linear length normalization penalizes bloated keyword-stuffed laundry lists
      // without touching concise real MCP tool descriptions (<= ~26 words).
      descNorm *= Math.pow(bag.descLen / bloatDescLen, 1.65);
    }
    const secNorm = 1 - B_SEC + B_SEC * (bag.secLen / avgSecLen);

    let bm25 = 0;
    let matchedIdf = 0;
    let primaryExactHits = 0;
    let coreExactHits = 0;
    let structHits = 0;
    let nameConnExHits = 0;
    let toolOwnHits = 0;
    let significantOwnExactHits = 0;
    let anyPrimaryHits = 0;
    let anyFieldHits = 0;
    let sigExactHits = 0;
    let prefixOnlyHits = 0;
    const usedAliases = new Set();

    for (let j = 0; j < qLen; j += 1) {
      const qt = qStems[j];
      const idf = idfArr[j];
      const tfName = bag.nameFreq.get(qt) || 0;
      const tfEx = exFreq ? exFreq.get(qt) || 0 : 0;
      const tfDesc = bag.descFreq.get(qt) || 0;
      const tfParam = bag.paramFreq.get(qt) || 0;
      const tfConn = bag.connFreq.get(qt) || 0;
      const tfSec = bag.secFreq.get(qt) || 0;

      let weightedTf =
        tfName * 3.2 +
        tfEx * 2.8 +
        (tfDesc * 1.8) / descNorm +
        tfParam * 1.6 +
        tfConn * 1.2 +
        (tfSec * 0.65) / secNorm;

      // nameFreq includes the qualified name; a connection prefix alone isn't tool evidence.
      if (isSignificantStem(qt) && (tfDesc || tfEx || tfParam || (tfName && !tfConn))) significantOwnExactHits += 1;
      let hitToolOwn = tfName > 0 || tfEx > 0 || tfDesc > 0 || tfParam > 0;
      let hitStruct = tfName > 0 || tfEx > 0 || tfParam > 0 || tfConn > 0;
      let hitNameConnEx = tfName > 0 || tfConn > 0 || tfEx > 0;
      let hitCoreExact = tfName > 0 || tfEx > 0 || tfDesc > 0 || tfConn > 0;
      let hitPrimaryExact = hitCoreExact || tfParam > 0;
      let hitPrimary = hitPrimaryExact;
      let hitAny = hitPrimaryExact || tfSec > 0;

      // An alias counts in full for a word that is not there itself ("file a bug" -> create_issue), and at half
      // weight next to the word itself, so that a literal match never loses to a tool that only has the alias.
      const directHit = hitAny;
      if (synStems[j].length > 0) {
        let bestSynTf = 0;
        let secondSynTf = 0;
        let synName = false;
        let synDesc = false;
        let synParam = false;
        let synConn = false;
        let synEx = false;
        let bestSyn = '';
        for (const s of synStems[j]) {
          // One word of a tool answers one word of the query: "book a meeting" does not count "event" twice.
          if (usedAliases.has(s) || qStemSet.has(s)) continue;
          const sName = bag.nameFreq.get(s) || 0;
          const sEx = exFreq ? exFreq.get(s) || 0 : 0;
          const sDesc = bag.descFreq.get(s) || 0;
          const sParam = bag.paramFreq.get(s) || 0;
          const sConn = bag.connFreq.get(s) || 0;
          // ALIAS_TF: an alias in the name stays below the word itself in the description.
          const stf = (sName * 3.2 + sEx * 2.8 + (sDesc * 1.8) / descNorm + sParam * 1.6 + sConn * 1.2) * ALIAS_TF;
          if (stf > 0) {
            // A tool with two aliases of the word ("book" -> create + event) fits it better than one with one.
            secondSynTf = Math.max(secondSynTf, Math.min(stf, bestSynTf));
          }
          if (stf > bestSynTf) {
            bestSynTf = stf;
            bestSyn = s;
            synName = sName > 0;
            synEx = sEx > 0;
            synDesc = sDesc > 0;
            synParam = sParam > 0;
            synConn = sConn > 0;
          }
        }
        if (bestSynTf > 0) {
          usedAliases.add(bestSyn);
          const synTf = bestSynTf + 0.5 * secondSynTf;
          weightedTf += directHit ? synTf * 0.5 : synTf;
          if (!directHit && isSignificantStem(qt) && (synDesc || synEx || synParam || (synName && !synConn))) significantOwnExactHits += 1;
          if (synName || synEx || synDesc || synParam) hitToolOwn = true;
          if (synName || synEx || synParam || synConn) hitStruct = true;
          if (synName || synConn || synEx) hitNameConnEx = true;
          if (synName || synEx || synDesc || synConn) hitCoreExact = true;
          hitPrimaryExact = true;
          hitPrimary = true;
          hitAny = true;
        }
      }

      if (!hitAny && isFuzzyStem[j]) {
        const memo = fuzzyMemoByStem.get(j);
        const fName = hasFuzzyInSet(bag.nameFreq.keys(), qt, memo);
        const fDesc = !fName && hasFuzzyInSet(bag.descFreq.keys(), qt, memo);
        const fConn = !fName && !fDesc && hasFuzzyInSet(bag.connFreq.keys(), qt, memo);
        const fEx = !fName && !fDesc && !fConn && exSet && hasFuzzyInSet(exSet, qt, memo);
        if (fName || fDesc || fConn || fEx) {
          weightedTf += fName ? 2.2 : fEx ? 2.0 : fDesc ? 1.3 / descNorm : 0.85;
          if (fName || fDesc || fEx) hitToolOwn = true;
          if (fName || fConn || fEx) {
            hitStruct = true;
            hitNameConnEx = true;
          }
          hitCoreExact = true;
          hitPrimaryExact = true;
          hitPrimary = true;
          hitAny = true;
        }
      }

      if (!hitAny && qt.length >= minPrefixLen) {
        const pPrimary =
          hasPrefixInSet(bag.primarySet, qt, { minPrefixLen }) ||
          (exSet ? hasPrefixInSet(exSet, qt, { minPrefixLen }) : false);
        const pSec = !pPrimary && hasPrefixInSet(bag.secSet, qt, { minPrefixLen });
        if (pPrimary) {
          weightedTf += 0.9 / descNorm;
          hitPrimary = true;
          hitAny = true;
          prefixOnlyHits += 1;
        } else if (pSec) {
          weightedTf += 0.35 / secNorm;
          hitAny = true;
          prefixOnlyHits += 1;
        }
      }

      if (hitAny && weightedTf > 0) {
        const sat = (weightedTf * (K1 + 1)) / (weightedTf + K1);
        bm25 += idf * sat;
        matchedIdf += idf;
        anyFieldHits += 1;
        if (hitToolOwn) toolOwnHits += 1;
        if (hitStruct) structHits += 1;
        if (hitNameConnEx) nameConnExHits += 1;
        if (hitCoreExact) coreExactHits += 1;
        if (hitPrimaryExact) primaryExactHits += 1;
        if (hitPrimary) anyPrimaryHits += 1;
        if (isSignificantStem(qt) && (hitPrimaryExact || tfSec > 0)) sigExactHits += 1;
      }
    }

    const allInPrimary = qLen > 0 && anyPrimaryHits === qLen;
    const allInAny = qLen > 0 && anyFieldHits === qLen;

    // Only run whole-word exact phrase regex when every query stem already matched (skips >99% of regex work at 5,000 tools!)
    let phraseBonus = 0;
    let phraseHitPrimary = false;
    let phraseHitSecondary = false;
    if (allInAny || qLen === 0) {
      const matchPhrase = (hay) => (phraseRe ? phraseRe.test(hay) : hay.includes(queryLower));
      if (exLower && matchPhrase(exLower)) {
        phraseBonus = 120;
        phraseHitPrimary = true;
      } else if (matchPhrase(bag.fullLower) || matchPhrase(bag.nameLower)) {
        phraseBonus = 110;
        phraseHitPrimary = true;
      } else if (matchPhrase(bag.descLower)) {
        phraseBonus = 85 / descNorm;
        phraseHitPrimary = true;
      } else if (matchPhrase(bag.paramLower)) {
        phraseBonus = 75;
        phraseHitPrimary = true;
      } else if (matchPhrase(bag.connLower)) {
        phraseBonus = 55;
        phraseHitPrimary = true;
      } else if (bag.secondaryLower && matchPhrase(bag.secondaryLower)) {
        phraseBonus = 40 / secNorm;
        phraseHitSecondary = true;
      }
    }

    if (phraseBonus === 0 && bm25 === 0) continue;
    const idfCoverage = totalQueryIdf > 0 ? matchedIdf / totalQueryIdf : 1;
    const isBloatedDescOnly = isBloatedDesc && structHits === 0;
    // In semantic Tier 3 rescue, a bloated (>26-word) prose-only match with zero identifier/param overlap
    // and sub-floor semantic similarity is classic keyword-stuffing — never let it hijack rescue results.
    if (semanticRescue && isBloatedDescOnly && !phraseHitPrimary) continue;

    // On multi-word queries, a tool whose own name/description/params have zero overlap and only matched
    // via inherited connection metadata should never outrank tools that matched directly.
    const isConnOnlyPartial = qLen >= 2 && toolOwnHits === 0 && !phraseHitPrimary;
    const rawScore = bm25 * (0.45 + 0.55 * idfCoverage) + phraseBonus;
    const score = isBloatedDescOnly ? rawScore * 0.25 : isConnOnlyPartial ? rawScore * 0.45 : rawScore;

    if (!isBloatedDescOnly && (phraseHitPrimary || phraseHitSecondary || allInPrimary || allInAny)) {
      const strictBonus = primaryExactHits === qLen ? 30 : allInPrimary ? 15 : 0;
      const strongStrict =
        qLen > 0 &&
        allInPrimary &&
        primaryExactHits === qLen &&
        (qLen >= 2 ? (structHits >= 1 || significantOwnExactHits >= 2) : nameConnExHits >= 1);
      strict.push({ item, score: score + strictBonus, idx, strongStrict });
    } else if (
      isBloatedDescOnly
        ? phraseHitPrimary || (allInPrimary && idfCoverage >= 0.75)
        : (sigStems.length >= 5 && (sigExactHits >= 2 || (coreExactHits > 0 && idfCoverage >= 0.24))) ||
          (sigStems.length >= 2 && sigStems.length < 5 && (coreExactHits > 0 || sigExactHits >= 2)) ||
          (qLen === 1 && prefixOnlyHits > 0)
    ) {
      const strongPartial = !isBloatedDescOnly && significantOwnExactHits >= 2 && significantOwnExactHits * 2 >= sigStems.length;
      partial.push({ item, score, idx, strongPartial });
    }
  }

  strict.sort((a, b) => b.score - a.score || a.idx - b.idx);
  partial.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return { strict, partial };
}

function applyPerConnectionCap(rankedEntries, { maxPerConnection = DEFAULT_MAX_PER_CONNECTION, diversityBand = 0 } = {}) {
  if (!Array.isArray(rankedEntries) || rankedEntries.length === 0) return [];
  const wrapped = rankedEntries[0]?.item && typeof rankedEntries[0]?.score === 'number';
  const getItem = (e) => (wrapped ? e.item : e);
  const getScore = (e) => (wrapped ? e.score : 0);

  if (!maxPerConnection || maxPerConnection <= 0 || rankedEntries.length <= maxPerConnection) {
    return rankedEntries.map(getItem);
  }
  const distinctConns = new Set();
  for (const e of rankedEntries) {
    distinctConns.add(getItem(e).connId);
    if (distinctConns.size > 1) break;
  }
  if (distinctConns.size <= 1) return rankedEntries.map(getItem);

  // First enforce the strict per-connection cap (max 4 per app).
  const byConn = new Map();
  const capped = [];
  for (const e of rankedEntries) {
    const connId = getItem(e).connId;
    const bucket = byConn.get(connId);
    if (bucket) {
      if (bucket.length >= maxPerConnection) continue;
      bucket.push(e);
    } else {
      byConn.set(connId, [e]);
    }
    capped.push(e);
  }

  // Score-aware diversity: when multiple Connections score closely (within `diversityBand`),
  // surface the #1 tool from each distinct Connection before repeating 2nd/3rd tools from the same app.
  // If one Connection leads decisively (beyond `diversityBand`), it keeps consecutive top slots naturally.
  if (!wrapped || diversityBand <= 0) {
    return capped.map(getItem);
  }
  const remaining = [...capped];
  const ordered = [];
  const seenCount = new Map();
  while (remaining.length > 0) {
    const leadScore = getScore(remaining[0]);
    const leadConn = getItem(remaining[0]).connId;
    const leadTier = remaining[0].tier || 2;
    let pickIdx = 0;
    if ((seenCount.get(leadConn) || 0) > 0) {
      const leadUsed = seenCount.get(leadConn);
      for (let i = 1; i < remaining.length; i += 1) {
        const cand = remaining[i];
        if ((cand.tier || 2) !== leadTier) break;
        if (leadScore - getScore(cand) > diversityBand) break;
        const candUsed = seenCount.get(getItem(cand).connId) || 0;
        if (candUsed < leadUsed) {
          pickIdx = i;
          break;
        }
      }
    }
    const [picked] = remaining.splice(pickIdx, 1);
    const pid = getItem(picked).connId;
    seenCount.set(pid, (seenCount.get(pid) || 0) + 1);
    ordered.push(getItem(picked));
  }
  return ordered;
}

/* ---------------- Hybrid Retrieval Helpers (v3) ---------------- */

export const SEARCH_STRATEGIES = ['cascade', 'hybrid'];
export const DEFAULT_SEARCH_STRATEGY = 'hybrid';
const RRF_K = 60;
const SKILL_BODY_CHUNK_CHARS = 900;
const SKILL_BODY_MAX_CHUNKS = 4;

function stripMarkdownNoise(text) {
  return String(text || '')
    .replace(/^---\n[\s\S]*?\n---\n?/, '')
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[#>*_|]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function skillBodyChunks(skill) {
  const raw = String(skill?.body || skill?.content || '');
  if (!raw.trim()) return [];
  const clean = stripMarkdownNoise(raw);
  if (!clean) return [];
  const name = String(skill?.name || skill?.id || '').trim();
  const chunks = [];
  for (let i = 0; i < clean.length && chunks.length < SKILL_BODY_MAX_CHUNKS; i += SKILL_BODY_CHUNK_CHARS) {
    const piece = clean.slice(i, i + SKILL_BODY_CHUNK_CHARS).trim();
    if (piece.length >= 40) chunks.push(`${name}: ${piece}`);
  }
  return chunks;
}

// Reciprocal-rank fusion over several ranked id lists. Each list is [{ id, score }] sorted desc.
function rrfFuse(lists, weights) {
  const fused = new Map();
  for (let li = 0; li < lists.length; li += 1) {
    const list = lists[li] || [];
    const w = weights[li] ?? 1;
    for (let r = 0; r < list.length; r += 1) {
      const id = list[r].id;
      fused.set(id, (fused.get(id) || 0) + w / (RRF_K + r + 1));
    }
  }
  return fused;
}

const SKILL_BAG_CACHE = new Map();

// Small field-weighted BM25 for skills (name x3, description x2, body x1).
function scoreSkillsBM25(list, queryTokens, examplesFor = () => []) {
  const qStems = [...new Set(queryTokens.map((t) => stemToken(t)).filter((t) => t && t.length >= 2))];
  if (qStems.length === 0 || list.length === 0) return [];
  const docs = list.map((s) => {
    const ex = (examplesFor(s.id) || []).join(' ');
    const descRaw = String(s.description || '');
    const bodyRaw = String(s.body || s.content || '');
    const cacheKey = createHash('sha256')
      .update(`v2\0${s.id || ''}\0${s.name || ''}\0${descRaw}\0${bodyRaw}\0${ex}`)
      .digest('base64');
    const cached = SKILL_BAG_CACHE.get(cacheKey);
    if (cached) return { ...cached, s };
    const idParts = splitIdentifiers(s.id || '');
    const nameParts = splitIdentifiers(s.name || '');
    const nameToks = tokenizeStemmed(`${s.id || ''} ${s.name || ''}`);
    // Join adjacent identifier tokens (e.g. "crypto-desk" -> "cryptodesk") so compound queries match cleanly.
    for (const parts of [idParts, nameParts]) {
      for (let k = 0; k + 1 < parts.length; k += 1) {
        const joined = `${parts[k]}${parts[k + 1]}`;
        if (joined.length >= 4) nameToks.push(stemToken(joined));
      }
    }
    const name = countStemFreqs(nameToks);
    const descToks = tokenizeStemmed(`${descRaw} ${ex}`);
    const bodyToks = tokenizeStemmed(stripMarkdownNoise(bodyRaw).slice(0, 6000));
    const bag = { name, desc: countStemFreqs(descToks), body: countStemFreqs(bodyToks), dl: descToks.length + bodyToks.length * 0.3 + 1 };
    if (SKILL_BAG_CACHE.size > 5000) SKILL_BAG_CACHE.clear();
    SKILL_BAG_CACHE.set(cacheKey, bag);
    return { ...bag, s };
  });
  const N = docs.length;
  const avgdl = docs.reduce((a, d) => a + d.dl, 0) / N;
  const out = [];
  // A word that is not in a Skill can match through one of its aliases (lib/search-terms.mjs), at a lower weight.
  const ALIAS_WEIGHT = 0.6;
  const termTf = (d, t) => 3 * (d.name.get(t) || 0) + 2 * (d.desc.get(t) || 0) + Math.min(6, d.body.get(t) || 0);
  const aliasTf = (d, t) => {
    let best = null;
    for (const a of aliasesOf(t)) {
      const tf = termTf(d, a);
      if (tf > 0 && (!best || tf > best.tf)) best = { tf, name: d.name.has(a), header: d.name.has(a) || d.desc.has(a) };
    }
    return best;
  };
  const has = (d, t) => d.name.has(t) || d.desc.has(t) || d.body.has(t);
  const df = qStems.map((t) => docs.filter((d) => has(d, t) || aliasesOf(t).some((a) => has(d, a))).length);
  for (const d of docs) {
    let score = 0;
    let hits = 0;
    let nameHits = 0;
    let headerHits = 0;
    for (let i = 0; i < qStems.length; i += 1) {
      const t = qStems[i];
      let tfName = d.name.get(t) || 0;
      let tfDesc = d.desc.get(t) || 0;
      let tf = termTf(d, t);
      if (tf <= 0) {
        const viaAlias = aliasTf(d, t);
        if (!viaAlias) continue;
        tf = viaAlias.tf * ALIAS_WEIGHT;
        tfName = viaAlias.name ? 1 : 0;
        tfDesc = viaAlias.header ? 1 : 0;
      }
      hits += 1;
      if (tfName > 0) nameHits += 1;
      if (tfName > 0 || tfDesc > 0) headerHits += 1;
      const idf = Math.log(1 + (N - df[i] + 0.5) / (df[i] + 0.5));
      score += idf * ((tf * 2.2) / (tf + 1.2 * (0.25 + 0.75 * (d.dl / avgdl))));
    }
    if (hits > 0) {
      const bodyOnly = headerHits === 0;
      const bodyPenalty = bodyOnly && hits < qStems.length ? 0.5 : 1;
      out.push({
        id: d.s.id,
        score: score * (0.5 + 0.5 * (hits / qStems.length)) * bodyPenalty,
        item: d.s,
        hits,
        nameHits,
        headerHits,
        bodyOnly,
        totalStems: qStems.length,
      });
    }
  }
  out.sort((a, b) => b.score - a.score);
  return out;
}

/* ---------------- Main SearchIndex Class ---------------- */

export class SearchIndex {
  constructor(dir = null, {
    embedder = null,
    hosted = false,
    autoSemanticThreshold = false,
    semanticMinTools = DEFAULT_AUTO_SEMANTIC_MIN_TOOLS,
    semanticMinConnections = DEFAULT_AUTO_SEMANTIC_MIN_CONNECTIONS,
    minSemanticScore = DEFAULT_MIN_SEMANTIC_SCORE,
    maxLearnedPerTool = DEFAULT_MAX_LEARNED_PER_TOOL,
    storeLearnedText = true,
    strategy = process.env.LOOP_SEARCH_STRATEGY || DEFAULT_SEARCH_STRATEGY,
    reranker = null,
    indexSkillBodies = process.env.LOOP_SEARCH_SKILL_BODIES !== '0',
    onTelemetry = null,
  } = {}) {
    this.dir = dir;
    this.strategy = SEARCH_STRATEGIES.includes(strategy) ? strategy : DEFAULT_SEARCH_STRATEGY;
    this.indexSkillBodies = Boolean(indexSkillBodies);
    this.onTelemetry = typeof onTelemetry === 'function' ? onTelemetry : null;
    this.embedder = createNullEmbedder();
    this.hosted = Boolean(hosted);
    this.autoSemanticThreshold = Boolean(autoSemanticThreshold);
    this.semanticMinTools = Number.isFinite(Number(semanticMinTools)) ? Number(semanticMinTools) : DEFAULT_AUTO_SEMANTIC_MIN_TOOLS;
    this.semanticMinConnections = Number.isFinite(Number(semanticMinConnections))
      ? Number(semanticMinConnections)
      : DEFAULT_AUTO_SEMANTIC_MIN_CONNECTIONS;
    this.explicitMinSemanticScore = minSemanticScore !== DEFAULT_MIN_SEMANTIC_SCORE ? minSemanticScore : null;
    this.minSemanticScore = minSemanticScore;
    this.maxLearnedPerTool = maxLearnedPerTool;
    this.storeLearnedText = Boolean(storeLearnedText);

    this.learnedPath = dir ? path.join(dir, 'search-learned.json') : null;
    this.learned = new Map(); // toolId -> [{ text, at }]
    this.learnedLoaded = false;
    this._learnedLoadPromise = null;
    this._learnedQueue = createWriteQueue();

    // Session-scoped recent search memory for (search -> successful run) learning
    this.recentSearches = new Map(); // sessionKey -> [{ query, at, toolIds: Set }]

    // Lightweight in-memory catalog metadata & single-flight sync coalescing
    this._lastToolCount = 0;
    this._lastConnCount = 0;
    this._lastSkillCount = 0;
    this._lastMemoryCount = 0;
    this._syncInFlight = null;
    this._queuedSync = null;
    this._lastSyncStats = { embedded: 0, reused: 0, pruned: 0, at: null };
  }

  shouldUseSemantic() {
    return false;
  }

  resolveGear() {
    return 'lexical';
  }

  async upsertSkillImmediate() {
    return { updated: false, gear: 'lexical' };
  }

  async upsertMemoryImmediate() {
    return { updated: false, gear: 'lexical' };
  }

  async removeItemImmediate() {
    return { removed: 0 };
  }

  async removeConnectionImmediate(connId) {
    if (!connId) return { removed: 0, learnedPruned: 0 };
    await this._ensureLearnedLoaded();
    const prefix = `${connId}__`;
    let learnedPruned = 0;
    for (const toolId of [...this.learned.keys()]) {
      if (toolId.startsWith(prefix)) {
        this.learned.delete(toolId);
        learnedPruned += 1;
      }
    }
    if (learnedPruned > 0) {
      await this._saveLearned();
    }
    return { removed: 0, learnedPruned };
  }

  /* ---- Bounded, Secret-Safe Learned Examples ---- */

  _learnedExampleId(text) {
    return createHash('sha256').update(String(text || '').toLowerCase(), 'utf8').digest('hex').slice(0, 12);
  }

  async _ensureLearnedLoaded() {
    if (this.learnedLoaded) return;
    if (!this._learnedLoadPromise) {
      this._learnedLoadPromise = (async () => {
        try {
          if (!this.learnedPath) return;
          const raw = JSON.parse(await readFile(this.learnedPath, 'utf8'));
          if (raw && typeof raw === 'object' && raw.tools && typeof raw.tools === 'object') {
            for (const [toolId, list] of Object.entries(raw.tools)) {
              if (!Array.isArray(list)) continue;
              const clean = list
                .filter((item) => item && typeof item.text === 'string' && item.text.trim() && !looksLikeSecret(item.text))
                .map((item) => ({
                  id: typeof item.id === 'string' && item.id ? item.id : this._learnedExampleId(item.text),
                  text: item.text,
                  at: item.at || new Date().toISOString(),
                }))
                .slice(-this.maxLearnedPerTool);
              if (clean.length > 0 && !this.learned.has(toolId)) this.learned.set(toolId, clean);
            }
          }
        } catch (err) {
          if (err?.code !== 'ENOENT') {
            // Ignore corrupt learned cache; starts clean.
          }
        } finally {
          this.learnedLoaded = true;
          this._learnedLoadPromise = null;
        }
      })();
    }
    await this._learnedLoadPromise;
  }

  async _saveLearned() {
    if (!this.learnedPath) return;
    return this._learnedQueue(async () => {
      const tools = {};
      for (const [toolId, list] of this.learned.entries()) {
        if (list.length > 0) tools[toolId] = list;
      }
      await atomicWriteFile(
        this.learnedPath,
        JSON.stringify({ version: 1, tools }, null, 2) + '\n',
        { mode: 0o600, fsync: false },
      );
    });
  }

  getLearnedExamples(toolId) {
    const list = this.learned.get(toolId);
    return Array.isArray(list) ? list.map((x) => x.text) : [];
  }

  recordSearchEvent(sessionKey, query, returnedToolIds = []) {
    const clean = String(query || '').replace(/\s+/g, ' ').trim();
    if (!clean || clean.length < 4 || clean.length > MAX_LEARNED_QUERY_CHARS) return;
    if (looksLikeSecret(clean)) return;
    const key = String(sessionKey || 'default');
    const now = Date.now();
    // Sweep expired sessions and bound map size to prevent unbounded memory growth.
    if (this.recentSearches.size >= MAX_TRACKED_SESSIONS) {
      for (const [sess, entries] of this.recentSearches.entries()) {
        const latest = entries[entries.length - 1];
        if (!latest || now - latest.at > LEARN_WINDOW_MS) {
          this.recentSearches.delete(sess);
        }
      }
      while (this.recentSearches.size >= MAX_TRACKED_SESSIONS) {
        const oldestKey = this.recentSearches.keys().next().value;
        this.recentSearches.delete(oldestKey);
      }
    }
    const history = this.recentSearches.get(key) || [];
    const fresh = history.filter((h) => now - h.at <= LEARN_WINDOW_MS).slice(-(MAX_SESSION_SEARCH_HISTORY - 1));
    fresh.push({ query: clean, at: now, toolIds: new Set(returnedToolIds) });
    this.recentSearches.delete(key);
    this.recentSearches.set(key, fresh);
  }

  async recordSuccessfulToolRun(sessionKey, toolId) {
    if (!toolId || typeof toolId !== 'string') return { learned: false, reason: 'missing_tool' };
    await this._ensureLearnedLoaded();
    const key = String(sessionKey || 'default');
    const history = this.recentSearches.get(key);
    if (!history || history.length === 0) return { learned: false, reason: 'no_recent_search' };

    const now = Date.now();
    // Pick the most recent unexpired search in this session that either surfaced this tool
    // or returned 0 hits (genuine vocabulary gap). Never attribute an unrelated search that
    // returned completely different tools to avoid cross-task contamination.
    let matched = null;
    for (let i = history.length - 1; i >= 0; i -= 1) {
      const h = history[i];
      if (now - h.at > LEARN_WINDOW_MS) continue;
      if (h.toolIds.size === 0 || h.toolIds.has(toolId)) {
        matched = h;
        break;
      }
    }
    if (!matched) return { learned: false, reason: 'no_matching_search' };

    const queryText = matched.query;
    if (looksLikeSecret(queryText)) return { learned: false, reason: 'secret_blocked' };

    // Skip trivial exact-name queries (no value learning "supabase__execute_sql" for itself)
    const parts = toolId.split('__');
    const bareToolName = parts.length > 1 ? parts.slice(1).join('__') : toolId;
    const qLower = queryText.toLowerCase();
    if (qLower === toolId.toLowerCase() || qLower === bareToolName.toLowerCase()) {
      return { learned: false, reason: 'trivial_exact_name' };
    }

    const existing = this.learned.get(toolId) || [];
    const normNew = qLower;
    const dupIdx = existing.findIndex((item) => item.text.toLowerCase() === normNew);
    if (dupIdx !== -1) {
      // Refresh LRU position without consuming a new slot
      const [item] = existing.splice(dupIdx, 1);
      item.at = new Date(now).toISOString();
      existing.push(item);
      this.learned.set(toolId, existing);
      await this._saveLearned();
      return { learned: false, reason: 'duplicate_refreshed' };
    }

    const next = [...existing];
    while (next.length >= this.maxLearnedPerTool) next.shift(); // LRU eviction
    const exId = this._learnedExampleId(queryText);
    const storedText = this.storeLearnedText ? queryText : `[vec:${exId}]`;
    next.push({ id: exId, text: storedText, at: new Date(now).toISOString() });
    this.learned.set(toolId, next);
    await this._saveLearned();

    return { learned: true, toolId, count: next.length };
  }

  /* ---- Fingerprint-Diffed Incremental Indexing (Single-Flight Coalesced) ---- */

  async syncIndex(args = {}) {
    if (this._syncInFlight) {
      // Coalesce concurrent sync calls into at most one follow-up pass using the latest snapshot.
      if (!this._queuedSync) {
        let resolveFollowup;
        let rejectFollowup;
        const promise = new Promise((resolve, reject) => {
          resolveFollowup = resolve;
          rejectFollowup = reject;
        });
        this._queuedSync = { args, promise, resolve: resolveFollowup, reject: rejectFollowup };
      } else {
        this._queuedSync.args = args;
      }
      return this._queuedSync.promise;
    }

    const run = this._runSyncIndex(args);
    this._syncInFlight = run;
    try {
      return await run;
    } finally {
      this._syncInFlight = null;
      if (this._queuedSync) {
        const next = this._queuedSync;
        this._queuedSync = null;
        this.syncIndex(next.args).then(next.resolve, next.reject);
      }
    }
  }

  async _runSyncIndex({ connections = [], skills = [], memories = [], signal = null } = {}) {
    await this._ensureLearnedLoaded();
    const conns = Array.isArray(connections) ? connections : [];
    const skillList = Array.isArray(skills) ? skills : [];
    const memList = Array.isArray(memories) ? memories : [];

    const activeToolIds = new Set();
    let toolCount = 0;
    for (const c of conns) {
      if (c && c.enabled !== false && Array.isArray(c.tools)) {
        toolCount += c.tools.length;
        for (const t of c.tools) {
          if (t?.name) activeToolIds.add(`${c.id}__${t.name}`);
        }
      }
    }
    this._lastToolCount = toolCount;
    this._lastConnCount = conns.length;
    this._lastSkillCount = skillList.length;
    this._lastMemoryCount = memList.length;

    // Prune orphaned learned examples when Connections/tools are deleted (only when connections list was provided).
    if (conns.length > 0 && this.learned.size > 0) {
      let prunedLearned = false;
      for (const toolId of this.learned.keys()) {
        if (!activeToolIds.has(toolId)) {
          this.learned.delete(toolId);
          prunedLearned = true;
        }
      }
      if (prunedLearned) await this._saveLearned();
    }

    return { gear: 'lexical', embedded: 0, reused: 0, pruned: 0 };
  }

  /* ---- Tool Search (Tier 1 Exact -> Lexical BM25F) ---- */

  async searchTools(candidates, query, {
    connFilter = '',
    maxPerConnection = DEFAULT_MAX_PER_CONNECTION,
    pageSize = DEFAULT_TOOL_SEARCH_LIMIT,
    strategy = null,
    jobDefaults = [],
  } = {}) {
    await this._ensureLearnedLoaded();
    if ((strategy || this.strategy) === 'hybrid' && String(query || '').trim()) {
      return this._searchToolsHybrid(candidates, query, { connFilter, maxPerConnection, pageSize, jobDefaults });
    }
    const list = Array.isArray(candidates) ? candidates : [];
    const cleanQuery = String(query || '').trim().slice(0, MAX_SEARCH_QUERY_CHARS);
    if (!cleanQuery) {
      return {
        items: list,
        matchMode: 'all',
        gear: 'lexical',
        topScore: 1,
        lowConfidence: false,
        needsWarmup: false,
      };
    }

    const queryLower = cleanQuery.toLowerCase();
    const queryTokens = tokenizeQuery(cleanQuery);
    const defaultBoost = connFilter ? { boostedIds: new Set(), boostedNames: new Set() } : jobDefaultTargetBoostSet(jobDefaults, cleanQuery, queryTokens);
    const applyCascadeDefaultBoost = (arr) => {
      if (defaultBoost.boostedIds.size === 0 && defaultBoost.boostedNames.size === 0) return arr;
      return arr
        .map((e) => (matchesJobDefaultBoost(e.item, defaultBoost) ? { ...e, score: e.score * 1.25 } : e))
        .sort((a, b) => b.score - a.score || (a.idx ?? 0) - (b.idx ?? 0));
    };

    // Tier 1: Exact tool name / full ID / connection ID / compound param key (never prose description!)
    const tier1 = [];
    const tier1Ids = new Set();
    let hasExactStructural = false;
    for (let i = 0; i < list.length; i += 1) {
      const c = list[i];
      const { score: exactScore, exactStructural } = scoreTier1ExactTool(c, queryLower, queryTokens);
      if (exactScore > 0) {
        tier1.push({ item: c, score: exactScore, idx: i, tier: 1 });
        tier1Ids.add(c.fullToolName);
        if (exactStructural) hasExactStructural = true;
      }
    }
    tier1.sort((a, b) => b.score - a.score || a.idx - b.idx);

    if (hasExactStructural) {
      const ambigT1 = detectCrossConnectionAmbiguity(tier1, queryTokens, { isSemantic: false, connFilter });
      const diverseTier1 = connFilter
        ? tier1.map((e) => e.item)
        : applyPerConnectionCap(tier1, { maxPerConnection, pageSize });
      return {
        items: diverseTier1,
        matchMode: 'strict',
        gear: 'lexical',
        topScore: tier1[0].score,
        lowConfidence: false,
        needsWarmup: false,
        ambiguous: ambigT1.ambiguous,
        ...(ambigT1.ambiguous ? { ambiguousConnections: ambigT1.ambiguousConnections } : {}),
      };
    }

    const getLexExamples = (c) => this.getLearnedExamples(c.fullToolName);
    const { strict: strictLex, partial: partialLex } = scoreLexicalToolsBM25F(
      list,
      tier1Ids,
      queryLower,
      queryTokens,
      getLexExamples,
      { semanticRescue: false },
    );

    const strictAll = applyCascadeDefaultBoost([...tier1, ...strictLex]);
    if (strictAll.length > 0) {
      const ambig = detectCrossConnectionAmbiguity(strictAll, queryTokens, { isSemantic: false, connFilter });
      const diverse = connFilter
        ? strictAll.map((e) => e.item)
        : applyPerConnectionCap(strictAll, { maxPerConnection, pageSize, diversityBand: 1.5 });
      return {
        items: diverse,
        matchMode: ambig.ambiguous ? 'partial' : 'strict',
        gear: 'lexical',
        topScore: strictAll[0].score,
        lowConfidence: ambig.ambiguous,
        needsWarmup: false,
        ambiguous: ambig.ambiguous,
        ...(ambig.ambiguous ? { ambiguousConnections: ambig.ambiguousConnections } : {}),
      };
    }

    if (partialLex.length > 0) {
      const boostedPartial = applyCascadeDefaultBoost(partialLex);
      const ambig = detectCrossConnectionAmbiguity(boostedPartial, queryTokens, { isSemantic: false, connFilter });
      const diverse = connFilter
        ? boostedPartial.map((e) => e.item)
        : applyPerConnectionCap(boostedPartial, { maxPerConnection, pageSize, diversityBand: 1.0 });
      return {
        items: diverse,
        matchMode: 'partial',
        gear: 'lexical',
        topScore: boostedPartial[0].score,
        lowConfidence: true,
        needsWarmup: false,
        ambiguous: ambig.ambiguous,
        ...(ambig.ambiguous ? { ambiguousConnections: ambig.ambiguousConnections } : {}),
      };
    }

    return {
      items: [],
      matchMode: 'none',
      gear: 'lexical',
      topScore: 0,
      lowConfidence: true,
      needsWarmup: false,
      ambiguous: false,
    };
  }

  /* ---- Lexical Hybrid Search: exact + BM25F fused by RRF ---- */

  async _searchToolsHybrid(candidates, query, { connFilter = '', maxPerConnection = DEFAULT_MAX_PER_CONNECTION, pageSize = DEFAULT_TOOL_SEARCH_LIMIT, jobDefaults = [] } = {}) {
    const list = Array.isArray(candidates) ? candidates : [];
    const cleanQuery = String(query || '').trim().slice(0, MAX_SEARCH_QUERY_CHARS);
    const queryLower = cleanQuery.toLowerCase();
    const queryTokens = tokenizeQuery(cleanQuery);
    const defaultBoost = connFilter ? { boostedIds: new Set(), boostedNames: new Set() } : jobDefaultTargetBoostSet(jobDefaults, cleanQuery, queryTokens);
    const byId = new Map();
    for (let i = 0; i < list.length; i += 1) byId.set(list[i].fullToolName, list[i]);

    // 1. Exact identifiers (never prose).
    const exact = [];
    const exactStructuralIds = new Set();
    const namePriority = new Map();
    for (const c of list) {
      const r = scoreTier1ExactTool(c, queryLower, queryTokens);
      if (r.score > 0) {
        exact.push({ id: c.fullToolName, score: r.score });
        if (r.exactStructural) exactStructuralIds.add(c.fullToolName);
        if (r.namePriority) namePriority.set(c.fullToolName, r.namePriority);
      }
    }
    exact.sort((a, b) => b.score - a.score);

    // 2. Lexical BM25F over name, description, params, connection, learned examples.
    const getLexExamples = (c) => this.getLearnedExamples(c.fullToolName);
    const { strict, partial } = scoreLexicalToolsBM25F(list, new Set(), queryLower, queryTokens, getLexExamples, { semanticRescue: false });
    const lexList = [...strict, ...partial].slice(0, 100).map((e) => ({ id: e.item.fullToolName, score: e.score }));

    // 3. Fuse.
    const fused = rrfFuse([lexList, exact], [1, 2]);
    const lexIds = new Set(lexList.map((e) => e.id));
    const exactIds = new Set(exact.map((e) => e.id));
    let ranked = [...fused.entries()]
      .map(([id, score]) => {
        const item = byId.get(id);
        const boostedScore = item && matchesJobDefaultBoost(item, defaultBoost) ? score + 0.025 : score;
        return { id, score: boostedScore, item };
      })
      .filter((e) => e.item && (exactIds.has(e.id) || lexIds.has(e.id)))
      .sort((a, b) => b.score - a.score);

    const ambigBase = [...strict, ...partial].slice(0, 8).map((e) => ({ item: e.item, score: e.score }));
    const ambig = detectCrossConnectionAmbiguity(ambigBase, queryTokens, { isSemantic: false, connFilter });
    ranked = pinExactNames({ ranked, reranked: false, topRr: null }, namePriority);

    // 4. Confidence.
    const noGoodMatch = exactStructuralIds.size > 0
      ? false
      : strict.length === 0 && exact.length === 0 && !partial[0]?.strongPartial;
    const strictTopMatch = strict.find((e) => e.strongStrict && ranked[0]?.id === e.item.fullToolName);
    const strongLexicalLead = Boolean(strictTopMatch);
    const confident = exactStructuralIds.size > 0 || (!noGoodMatch && !ambig.ambiguous && strongLexicalLead);

    const wrapped = ranked.map((e) => ({ item: e.item, score: e.score, tier: 2 }));
    const items = connFilter ? wrapped.map((e) => e.item) : applyPerConnectionCap(wrapped, { maxPerConnection, pageSize });
    const topScore = ranked[0]?.score || 0;
    return {
      items,
      matchMode: items.length === 0 ? 'none' : confident ? 'strict' : 'partial',
      gear: 'lexical',
      topScore: Math.round((topScore || 0) * 1000) / 1000,
      lowConfidence: !confident,
      noGoodMatch: items.length === 0 || noGoodMatch,
      reranked: false,
      needsWarmup: false,
      ambiguous: ambig.ambiguous,
      ...(ambig.ambiguous ? { ambiguousConnections: ambig.ambiguousConnections } : {}),
      strategy: 'hybrid',
      signals: { topSem: -1, strictLex: strict.length, exact: exact.length, topRr: null },
    };
  }

  async _searchSkillsHybrid(skills, query) {
    const list = Array.isArray(skills) ? skills : [];
    const cleanQuery = String(query || '').trim().slice(0, MAX_SEARCH_QUERY_CHARS);
    const qLower = cleanQuery.toLowerCase();
    const qTokens = tokenizeQuery(cleanQuery);
    const byId = new Map(list.map((s) => [s.id, s]));

    const qCompact = qLower.replace(/[^a-z0-9]+/g, '');
    const exact = [];
    for (const s of list) {
      const idLow = String(s.id || '').toLowerCase();
      const nameLow = String(s.name || '').toLowerCase();
      const idCompact = idLow.replace(/[^a-z0-9]+/g, '');
      const nameCompact = nameLow.replace(/[^a-z0-9]+/g, '');
      if (idLow === qLower || nameLow === qLower) exact.push({ id: s.id, score: 1000 });
      else if (qCompact.length >= 3 && (idCompact === qCompact || nameCompact === qCompact)) exact.push({ id: s.id, score: 950 });
    }
    const exactIds = new Set(exact.map((e) => e.id));

    const lexList = scoreSkillsBM25(list, qTokens).slice(0, 100);
    const fused = rrfFuse([lexList, exact], [1, 2]);
    const skillLexIds = new Set(lexList.map((e) => e.id));
    let ranked = [...fused.entries()]
      .map(([id, score]) => ({ id, score, item: byId.get(id) }))
      .filter((e) => e.item && (exactIds.has(e.id) || skillLexIds.has(e.id)))
      .sort((a, b) => b.score - a.score);
    ranked = pinExactNames({ ranked, reranked: false, topRr: null }, exactIds);

    const topLexEntry = lexList[0] || null;
    const topLexIncidentalBodyOnly = Boolean(
      topLexEntry && topLexEntry.bodyOnly && (topLexEntry.hits < topLexEntry.totalStems || topLexEntry.totalStems <= 1),
    );
    const strongLexSkillLead = Boolean(
      topLexEntry &&
      !topLexEntry.bodyOnly &&
      (
        (topLexEntry.nameHits >= 1 && (topLexEntry.hits === topLexEntry.totalStems || topLexEntry.nameHits >= 2)) ||
        (topLexEntry.headerHits === topLexEntry.totalStems && topLexEntry.totalStems >= 1) ||
        (topLexEntry.totalStems >= 2 && topLexEntry.headerHits >= 2)
      ),
    );
    const noGoodMatch = exactIds.size > 0 ? false : (lexList.length === 0 || topLexIncidentalBodyOnly);
    const confident = exactIds.size > 0 || (!noGoodMatch && strongLexSkillLead);
    const topScore = exactIds.size > 0
      ? 1
      : topLexEntry && !topLexIncidentalBodyOnly
        ? Math.min(0.99, topLexEntry.score / (topLexEntry.score + 4))
        : 0;
    const skillNearTie = ranked.length > 1 && lexList.length > 1 && lexList[1].score >= 0.8 * lexList[0].score;
    let focused = 0;
    if (ranked.length > 0 && confident) {
      const lexScores = new Map(lexList.map((e) => [e.id, e.score]));
      const topLexScore = topLexEntry?.score ?? 0;
      const minLex = SKILL_FOCUS_LEXICAL_RATIO * (topLexScore > 0 ? topLexScore : Infinity);
      const close = new Set(ranked.filter((e, i) =>
        exactIds.has(e.id) || (exactIds.size === 0 && (i === 0 || (lexScores.get(e.id) ?? -1) >= minLex))));
      ranked = [...close, ...ranked.filter((e) => !close.has(e))];
      focused = close.size;
    }
    return {
      items: ranked.map((e) => e.item),
      matchMode: ranked.length === 0 ? 'none' : confident ? 'strict' : 'partial',
      gear: 'lexical',
      topScore: Math.round(Math.max(0, topScore || 0) * 1000) / 1000,
      lowConfidence: !confident,
      noGoodMatch: ranked.length === 0 || noGoodMatch,
      reranked: false,
      ...(focused > 0 ? { focused } : {}),
      strategy: 'hybrid',
      signals: { topSem: -1, lex: lexList.length, topLex: lexList[0]?.score ?? 0, exact: exact.length, skillNearTie, topRr: null },
    };
  }

  /* ---- Skill Search (Tier 1 Exact -> Lexical) ---- */

  async searchSkills(skills, query, { strategy = null } = {}) {
    if ((strategy || this.strategy) === 'hybrid' && String(query || '').trim()) {
      return this._searchSkillsHybrid(skills, query);
    }
    const list = Array.isArray(skills) ? skills : [];
    const cleanQuery = String(query || '').trim().slice(0, MAX_SEARCH_QUERY_CHARS);
    if (!cleanQuery) return { items: list, matchMode: 'all', gear: 'lexical' };

    const qLower = cleanQuery.toLowerCase();
    const qTokens = tokenizeQuery(cleanQuery);

    const tier1 = [];
    const tier1Ids = new Set();
    for (let i = 0; i < list.length; i += 1) {
      const s = list[i];
      const idLow = String(s.id || '').toLowerCase();
      const nameLow = String(s.name || '').toLowerCase();
      let exact = 0;
      if (idLow === qLower || nameLow === qLower) exact = 1000;
      else if (qTokens.length > 0) {
        const toks = new Set([...splitIdentifiers(s.id), ...splitIdentifiers(s.name)]);
        if (qTokens.every((t) => toks.has(t))) exact = 850;
      }
      if (exact > 0) {
        tier1.push({ item: s, score: exact, idx: i });
        tier1Ids.add(s.id);
      }
    }
    tier1.sort((a, b) => b.score - a.score || a.idx - b.idx);

    const strict = [...tier1];
    const partial = [];
    const qStems = [...new Set(qTokens.map((t) => stemToken(t)).filter(Boolean))];
    const sigStems = qStems.filter(isSignificantStem);
    for (let i = 0; i < list.length; i += 1) {
      const s = list[i];
      if (tier1Ids.has(s.id)) continue;
      const hay = `${s.id} ${s.name} ${s.description || ''} ${s.source || ''}`.toLowerCase();
      const stemSet = new Set(tokenizeStemmed(hay));
      if (hay.includes(qLower)) {
        strict.push({ item: s, score: 200, idx: i });
      } else if (qStems.length > 0 && qStems.every((t) => stemSet.has(t) || hasPrefixInSet(stemSet, t) || hasFuzzyInSet(stemSet, t))) {
        strict.push({ item: s, score: 120 + qStems.length * 10, idx: i });
      } else if (sigStems.length >= 1) {
        // Partial: the words themselves count 20, a word found only through an alias counts 12.
        let hits = 0;
        let score = 0;
        for (const t of sigStems) {
          if (stemSet.has(t) || hasFuzzyInSet(stemSet, t)) { hits += 1; score += 20; }
          else if (aliasesOf(t).some((a) => stemSet.has(a))) { hits += 1; score += 12; }
        }
        if (hits >= (sigStems.length >= 5 ? 2 : 1)) partial.push({ item: s, score, idx: i });
      }
    }
    strict.sort((a, b) => b.score - a.score || a.idx - b.idx);
    if (strict.length > 0) {
      return {
        items: strict.map((e) => e.item),
        matchMode: 'strict',
        gear: 'lexical',
        topScore: strict[0].score,
        lowConfidence: false,
      };
    }
    partial.sort((a, b) => b.score - a.score || a.idx - b.idx);
    return {
      items: partial.map((e) => e.item),
      matchMode: partial.length > 0 ? 'partial' : 'none',
      gear: 'lexical',
      topScore: partial.length > 0 ? partial[0].score : 0,
      lowConfidence: true,
    };
  }

  /* ---- Connection Search (Used for type: "connections" and Zoom-Out Map) ---- */

  async searchConnections(conns, query, getHaystack) {
    const list = Array.isArray(conns) ? conns : [];
    const cleanQuery = String(query || '').trim().slice(0, MAX_SEARCH_QUERY_CHARS);
    if (!cleanQuery) return { items: list, matchMode: 'all', gear: 'lexical', topScore: 1, lowConfidence: false, named: list.length };

    const qLower = cleanQuery.toLowerCase();
    const qTokens = tokenizeQuery(cleanQuery);

    const tier1 = [];
    const tier1Ids = new Set();
    const GENERIC_CONN_WORDS = new Set(['cloud', 'data', 'mail', 'email', 'app', 'apps', 'api', 'apis', 'mcp', 'web', 'dev', 'ops', 'ai', 'bot', 'hub', 'tool', 'tools', 'server', 'service', 'client', 'search', 'chat', 'code', 'file', 'files', 'sync', 'test']);
    let named = 0;
    const flat = (text) => String(text || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
    const qFlat = flat(cleanQuery);
    const namesFlat = (name) => {
      if (name.length < 3 || qFlat.length < 3) return false;
      if (name.includes(qFlat)) return qFlat.length >= 4 || name === qFlat;
      if (qFlat.includes(name)) return name.length >= 4 && !GENERIC_CONN_WORDS.has(name);
      return false;
    };
    const namedTokenMatches = (toks) => qTokens.some((t) => t.length >= 3 && !GENERIC_CONN_WORDS.has(t) && toks.has(t));
    for (let i = 0; i < list.length; i += 1) {
      const c = list[i];
      const idLow = String(c.id || '').toLowerCase();
      const nameLow = String(c.name || '').toLowerCase();
      const toks = new Set([...splitIdentifiers(c.id), ...splitIdentifiers(c.name)]);
      let exact = 0;
      if (idLow === qLower || nameLow === qLower) exact = 1000;
      else if (qTokens.length > 0 && qTokens.every((t) => toks.has(t))) exact = 850;
      if (exact > 0 || namedTokenMatches(toks) || namesFlat(flat(c.id)) || namesFlat(flat(c.name))) named += 1;
      if (exact > 0) {
        tier1.push({ item: c, score: exact, idx: i });
        tier1Ids.add(c.id);
      }
    }
    tier1.sort((a, b) => b.score - a.score || a.idx - b.idx);

    const strict = [...tier1];
    const partial = [];
    const qStems = [...new Set(qTokens.map((t) => stemToken(t)).filter(Boolean))];
    const sigStems = qStems.filter(isSignificantStem);
    for (let i = 0; i < list.length; i += 1) {
      const c = list[i];
      if (tier1Ids.has(c.id)) continue;
      const hay = String(getHaystack ? getHaystack(c) : `${c.id} ${c.name} ${c.description || ''}`).toLowerCase();
      const stemSet = new Set(tokenizeStemmed(hay));
      if (hay.includes(qLower)) {
        strict.push({ item: c, score: 200, idx: i });
      } else if (qStems.length > 0 && qStems.every((t) => stemSet.has(t) || hasPrefixInSet(stemSet, t) || hasFuzzyInSet(stemSet, t))) {
        strict.push({ item: c, score: 120 + qStems.length * 10, idx: i });
      } else if (sigStems.length >= 1) {
        // Partial: the words themselves count 20, a word found only through an alias counts 12.
        let hits = 0;
        let score = 0;
        for (const t of sigStems) {
          if (stemSet.has(t) || hasFuzzyInSet(stemSet, t)) { hits += 1; score += 20; }
          else if (aliasesOf(t).some((a) => stemSet.has(a))) { hits += 1; score += 12; }
        }
        if (hits >= (sigStems.length >= 5 ? 2 : 1)) partial.push({ item: c, score, idx: i });
      }
    }
    strict.sort((a, b) => b.score - a.score || a.idx - b.idx);
    if (strict.length > 0) {
      return { items: strict.map((e) => e.item), matchMode: 'strict', gear: 'lexical', topScore: strict[0].score, lowConfidence: false, named };
    }
    partial.sort((a, b) => b.score - a.score || a.idx - b.idx);
    return {
      items: partial.map((e) => e.item),
      matchMode: partial.length > 0 ? 'partial' : 'none',
      gear: 'lexical',
      topScore: partial.length > 0 ? partial[0].score : 0,
      lowConfidence: true,
      named,
    };
  }

  async scoreMemoriesSemantic() {
    return null;
  }

  /* ---- Diagnostics & Lifecycle ---- */

  async getStatus() {
    await this._ensureLearnedLoaded();
    let learnedExampleCount = 0;
    for (const list of this.learned.values()) learnedExampleCount += list.length;

    return {
      strategy: this.strategy,
      indexSkillBodies: this.indexSkillBodies,
      gear: 'lexical',
      hosted: this.hosted,
      toolCount: this._lastToolCount,
      connectionCount: this._lastConnCount,
      skillCount: this._lastSkillCount,
      memoryCount: this._lastMemoryCount,
      embedder: this.embedder.getInfo(),
      learnedTools: this.learned.size,
      learnedExamples: learnedExampleCount,
      lastSync: this._lastSyncStats,
    };
  }

  async flush() {
    await this._saveLearned().catch(() => {});
  }

  async close() {
    await this.flush();
    this.recentSearches.clear();
  }
}
