// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { stripVTControlCharacters } from 'node:util';

const clean = (text) => stripVTControlCharacters(text).replace(/\s+/gu, ' ').trim();

// Short display defaults for common public hubs and services before descriptions are saved.
const purposes = new Map(Object.entries({
  composio: 'A multi-app SaaS hub connecting Gmail, Calendar, Slack, GitHub, Linear, Notion, and more.',
  treg: 'A catalog for finding and calling live web, social, SEO, enrichment, and media APIs by task.',
  cloudflare: 'Tools for managing Cloudflare services.',
  supabase: 'Tools for working with Supabase projects and databases.',
  github: 'Tools for repositories, issues, and pull requests on GitHub.',
  linear: 'Tools for issues, projects, and cycles in Linear.',
  notion: 'Tools for pages and databases in Notion.',
  stripe: 'Tools for payments, customers, and invoices in Stripe.',
  sentry: 'Tools for inspecting errors and releases in Sentry.',
  shopify: 'A store connection for looking up products and orders.',
}));

// Where the last whole sentence in the first `max` characters ends. The period of "e.g." ends none, and
// neither does the number of a step ("1. Sign in 2. Search").
function lastSentenceEnd(text, max) {
  let end = 0;
  for (const { index } of text.slice(0, max + 1).matchAll(/[.!?](?= )/g)) {
    const before = text.slice(0, index + 1);
    const step = /(?:^|\s)(\d{1,2})\.$/.exec(before);
    const isStep = step && (step[1] === '1' || before.includes(`${step[1] - 1}. `));
    if (!isStep && !/(?:^|[^\p{L}])(?:\p{L}\.){2,}$/u.test(before)) end = index + 1;
  }
  return end;
}

export function summarizeInstructions(raw, maxLen = 160) {
  if (typeof raw !== 'string' || !raw.trim()) return '';
  const cleaned = stripVTControlCharacters(raw)
    .replace(/^\s{0,3}#{1,6}\s+/gm, '')
    .replace(/\*\*(.*?)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\s+/gu, ' ')
    .trim();
  if (!cleaned) return '';
  if (cleaned.length <= maxLen) return cleaned;
  const slice = cleaned.slice(0, maxLen);
  const minSentence = Math.floor(maxLen * 0.4);
  const end = lastSentenceEnd(cleaned, maxLen);
  if (end >= minSentence) return cleaned.slice(0, end);
  const wordBreak = slice.lastIndexOf(' ');
  const cut = wordBreak >= minSentence ? slice.slice(0, wordBreak) : slice;
  return `${cut.replace(/[,;:\-–—\s]+$/, '')}…`;
}

// `toolNames: false` gives '' rather than a list of the tool names: a ranker that scores each tool already has
// them, and the names of the other tools of a Connection are not evidence for one tool (lib/mcp/handlers/search.mjs).
export function connectionPurpose(c, tools, { toolNames = true } = {}) {
  const saved = clean(c.description || '');
  if (saved) return saved;
  const fromInstructions = summarizeInstructions(c.serverInstructions || '', 160);
  if (fromInstructions) return fromInstructions;
  const name = clean(c.name).toLowerCase().replaceAll('_', '-');
  const known = purposes.get(name);
  if (known) return known;
  // No text of its own: what it can do, from the names of its tools.
  if (!toolNames) return '';
  const actions = tools.filter((t) => t.name).map((t) => clean(t.name).replace(/[_-]+/g, ' '));
  if (!actions.length) return '';
  const more = actions.length > 3 ? ` and ${actions.length - 3} more` : '';
  return `Available ${actions.length === 1 ? 'action' : 'actions'} — ${actions.slice(0, 3).join(', ')}${more}.`;
}
