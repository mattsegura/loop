// Shared connection helpers: transport detection, logos, logo upload dialog,
// category grouping, tool counts, and CLI/header/env/JSON parsing utilities.

import { esc } from '../core/utils.js';

export function getTransport(mcp) {
  const raw = String(mcp?.transport || '').toLowerCase();
  if (raw === 'stdio' || raw === 'sse' || raw === 'http') return raw;
  return mcp?.command && !mcp?.url ? 'stdio' : 'http';
}

export const LOCAL_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="4.5" width="13" height="9" rx="1.6"/><path d="M2 15.5h16"/></svg>';
export const CLOUD_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.2 15.5h8.1a3.2 3.2 0 0 0 .5-6.36A4.7 4.7 0 0 0 5.6 7.5a3.5 3.5 0 0 0 .6 8Z"/></svg>';

// Letter tiles: a calm colour picked from the name, so the same connection always looks the same.
export const TILE_TONE_COUNT = 8;

export function tileToneIndex(name) {
  let h = 0;
  for (const ch of String(name || '')) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  return h % TILE_TONE_COUNT;
}

export function connInitial(name) {
  const word = String(name || '?').replace(/^[^a-z0-9]+/i, '');
  return (word[0] || '?').toUpperCase();
}

// A connection's mark: its logo (or a letter tile when none was found), with a small badge
// saying where it runs: a laptop for this Mac, a cloud for a remote server.
export function renderConnLogo(mcp, { badge = true } = {}) {
  // A relay link (relay.useloop.sh) reaches a program on a paired computer, so it is local too.
  // A server at a local address (localhost, 127.0.0.1) runs on this computer too.
  const url = typeof mcp?.url === 'string' ? mcp.url : '';
  const localHost = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]|[^/]+\.localhost)(:\d+)?(\/|$)/i.test(url);
  const local = getTransport(mcp) === 'stdio' || localHost || url.startsWith('https://relay.useloop.sh/d/');
  const where = local ? 'Local, runs on this Mac' : 'Cloud, remote server';
  const mark = mcp.logo
    ? `<img src="${esc(mcp.logo)}" alt="" width="24" height="24" loading="lazy" decoding="async">`
    : `<span class="conn-logo-letter conn-tile-${tileToneIndex(mcp.name)}">${esc(connInitial(mcp.name))}</span>`;
  return `<span class="conn-logo ${mcp.logo ? 'has-img' : ''}" title="${esc(where)}">${mark}${badge ? `<span class="conn-logo-badge" aria-label="${local ? 'Local' : 'Cloud'}">${local ? LOCAL_ICON : CLOUD_ICON}</span>` : ''}</span>`;
}

// Change logo: upload an image, paste an image address, or go back to the one Loop found.
export function openLogoDialog(mcp, onDone, { api, toast }) {
  const dlg = document.createElement('dialog');
  dlg.className = 'loop-dialog logo-dialog';
  dlg.setAttribute('aria-labelledby', 'logo-dialog-title');
  dlg.innerHTML = `
    <div class="cat-add-head">
      <h3 id="logo-dialog-title">Logo for ${esc(mcp.name)}</h3>
      <button type="button" class="btn sm ghost" data-logo-cancel>Cancel</button>
    </div>
    <div class="logo-dialog-now">${renderConnLogo(mcp, { badge: false })}<span>${mcp.logo ? 'Loop found this logo. Replace it with your own:' : 'Loop could not find a logo. Add one:'}</span></div>
    <form class="form-grid" data-logo-form>
      <label class="field">
        <span class="lbl">Image file</span>
        <input type="file" name="file" accept="image/png,image/jpeg,image/gif,image/webp,image/svg+xml,image/x-icon">
      </label>
      <label class="field">
        <span class="lbl">Or an image address</span>
        <input type="url" name="url" placeholder="https://example.com/logo.png" autocomplete="off">
      </label>
      <p class="hint">PNG, JPEG, GIF, WebP, SVG or ICO, up to 256 KB.</p>
      <div class="acts">
        <button type="submit" class="btn fill">Save logo</button>
        <button type="button" class="btn ghost" data-logo-reset>Use the logo Loop finds</button>
      </div>
    </form>`;
  document.body.appendChild(dlg);
  const close = () => dlg.close();
  dlg.addEventListener('close', () => dlg.remove());
  dlg.querySelector('[data-logo-cancel]').onclick = close;
  const finish = async (request, btn, busyLabel) => {
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = busyLabel;
    try {
      await request();
      close();
      onDone?.();
    } catch (err) {
      toast(err.message, 'err');
      btn.disabled = false;
      btn.textContent = label;
    }
  };
  dlg.querySelector('[data-logo-reset]').onclick = (e) => finish(
    () => api(`/api/mcps/${encodeURIComponent(mcp.id)}/logo`, { method: 'DELETE' }),
    e.currentTarget,
    'Looking…',
  );
  dlg.querySelector('[data-logo-form]').addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const file = form.file.files?.[0] || null;
    const url = form.url.value.trim();
    if (!file && !url) {
      toast('Choose an image file or paste an image address.', 'err');
      return;
    }
    if (file && file.size > 256 * 1024) {
      toast('That image is over 256 KB.', 'err');
      return;
    }
    finish(async () => {
      const image = file ? await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(new Error('Could not read that file.'));
        reader.readAsDataURL(file);
      }) : null;
      await api(`/api/mcps/${encodeURIComponent(mcp.id)}/logo`, {
        method: 'POST',
        body: JSON.stringify(image ? { image } : { url }),
      });
    }, form.querySelector('button[type="submit"]'), 'Saving…');
  });
  dlg.showModal();
}

export function groupConnectionsByCategory(mcps = [], categories = []) {
  const byId = new Map(mcps.map((m) => [m.id, m]));
  const used = new Set();
  const groups = [];

  for (const cat of Array.isArray(categories) ? categories : []) {
    const items = [];
    for (const ref of Array.isArray(cat.connections) ? cat.connections : []) {
      const m = byId.get(ref.id);
      if (m && !used.has(m.id)) {
        used.add(m.id);
        items.push(m);
      }
    }
    if (items.length > 0 || cat.custom) {
      groups.push({
        id: cat.id,
        label: cat.label || cat.id,
        description: cat.description || '',
        custom: Boolean(cat.custom),
        mcps: items,
      });
    }
  }

  // Fallback for any connection not present in data.categories
  const extraByCat = new Map();
  for (const m of mcps) {
    if (used.has(m.id)) continue;
    const id = m.category || 'general';
    const label = m.categoryLabel || 'General';
    if (!extraByCat.has(id)) extraByCat.set(id, { id, label, description: '', mcps: [] });
    extraByCat.get(id).mcps.push(m);
  }
  for (const g of extraByCat.values()) groups.push(g);

  return groups.map((g) => ({
    ...g,
    mcps: [...g.mcps].sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''))),
    needsSignIn: g.mcps.filter((m) => m.authRequired && !m.tokenRejected).length,
  }));
}

export function getToolCounts(mcp) {
  const tools = Array.isArray(mcp?.tools) ? mcp.tools : [];
  const disabledSet = new Set(Array.isArray(mcp?.disabledTools) ? mcp.disabledTools : []);
  let enabled = 0;
  for (const t of tools) {
    const isOff = disabledSet.has(t.name) || t.enabled === false;
    if (!isOff) enabled += 1;
  }
  return { total: tools.length, enabled, disabledSet };
}

export function customProfilesOf(mcp) {
  return (Array.isArray(mcp?.profiles) ? mcp.profiles : []).filter((p) => p && p !== 'all');
}

export function formatUpdatedAt(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function parseArgsInput(str) {
  const raw = String(str ?? '').trim();
  if (!raw) return [];
  const args = [];
  let current = '';
  let hasToken = false;
  let quote = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
    } else if (quote === '"') {
      if (ch === '\\' && i + 1 < raw.length) {
        const next = raw[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`') {
          current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else if (ch === '"') {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '\\') {
      if (i + 1 < raw.length) {
        current += raw[i + 1];
        hasToken = true;
        i += 1;
      } else {
        throw new Error('Invalid trailing backslash in arguments.');
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        args.push(current);
        current = '';
        hasToken = false;
      }
    } else {
      current += ch;
      hasToken = true;
    }
  }
  if (quote) {
    throw new Error(`Unclosed ${quote === '"' ? 'double' : 'single'} quote in arguments.`);
  }
  if (hasToken) args.push(current);
  return args;
}

export function parseHeaderLines(str) {
  const headers = {};
  const seen = new Map();
  for (const line of String(str || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) {
      throw new Error(`Invalid header line: "${trimmed}" (use Key: Value).`);
    }
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    if (!key || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(key)) {
      throw new Error(`Invalid header name: "${key}" (use a valid HTTP header name).`);
    }
    if (!val) {
      throw new Error(`Header "${key}" cannot have an empty value.`);
    }
    if (/[\r\n\0]/.test(val)) {
      throw new Error(`Header "${key}" contains invalid control characters.`);
    }
    const lower = key.toLowerCase();
    if (seen.has(lower)) {
      throw new Error(`Duplicate header "${key}" (already defined as "${seen.get(lower)}").`);
    }
    seen.set(lower, key);
    headers[key] = val;
  }
  return headers;
}

export function parseEnvLines(str) {
  const env = {};
  for (const line of String(str || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const body = trimmed.replace(/^export[ \t]+/, '');
    const idx = body.indexOf('=');
    if (idx <= 0) {
      throw new Error(`Invalid env line: "${trimmed}" (use KEY=VALUE).`);
    }
    const key = body.slice(0, idx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      throw new Error(`Invalid env variable name: "${key}" (use letters, numbers, and underscores).`);
    }
    const rawVal = body.slice(idx + 1).trim();
    let val = rawVal;
    if (rawVal.startsWith('"')) {
      let parsed = '';
      let closed = false;
      let endIdx = -1;
      for (let i = 1; i < rawVal.length; i += 1) {
        const ch = rawVal[i];
        if (ch === '\\' && i + 1 < rawVal.length) {
          const next = rawVal[i + 1];
          if (next === 'n') parsed += '\n';
          else if (next === 'r') parsed += '\r';
          else if (next === 't') parsed += '\t';
          else if (next === '"' || next === '\\' || next === '$') parsed += next;
          else parsed += `\\${next}`;
          i += 1;
        } else if (ch === '"') {
          closed = true;
          endIdx = i;
          break;
        } else {
          parsed += ch;
        }
      }
      if (!closed) {
        throw new Error(`Unclosed double quote in env value for "${key}".`);
      }
      const trailing = rawVal.slice(endIdx + 1).trim();
      if (trailing && !trailing.startsWith('#')) {
        throw new Error(`Invalid quoted env value for "${key}".`);
      }
      val = parsed;
    } else if (rawVal.startsWith("'")) {
      const endIdx = rawVal.indexOf("'", 1);
      if (endIdx < 0) {
        throw new Error(`Unclosed single quote in env value for "${key}".`);
      }
      const trailing = rawVal.slice(endIdx + 1).trim();
      if (trailing && !trailing.startsWith('#')) {
        throw new Error(`Invalid quoted env value for "${key}".`);
      }
      val = rawVal.slice(1, endIdx);
    }
    env[key] = val;
  }
  return env;
}

export function extractJsonNumberTokens(raw) {
  const tokens = [];
  const len = raw.length;
  for (let i = 0; i < len; i += 1) {
    const ch = raw[i];
    if (ch === '"') {
      i += 1;
      while (i < len) {
        if (raw[i] === '\\') {
          i += 2;
          continue;
        }
        if (raw[i] === '"') break;
        i += 1;
      }
      continue;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i;
      i += 1;
      while (i < len && /[0-9.eE+-]/.test(raw[i])) i += 1;
      tokens.push(raw.slice(start, i));
      i -= 1;
    }
  }
  return tokens;
}

export function prettyPrintJsonLossless(raw) {
  const out = [];
  const len = raw.length;
  let depth = 0;
  for (let i = 0; i < len; i += 1) {
    const ch = raw[i];
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < len) {
        if (raw[i] === '\\') {
          i += 2;
          continue;
        }
        if (raw[i] === '"') break;
        i += 1;
      }
      out.push(raw.slice(start, Math.min(i + 1, len)));
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') continue;
    if (ch === '{' || ch === '[') {
      const closer = ch === '{' ? '}' : ']';
      let look = i + 1;
      while (look < len && (raw[look] === ' ' || raw[look] === '\t' || raw[look] === '\n' || raw[look] === '\r')) {
        look += 1;
      }
      if (look < len && raw[look] === closer) {
        out.push(ch, closer);
        i = look;
      } else {
        depth += 1;
        out.push(ch, '\n', '  '.repeat(depth));
      }
      continue;
    }
    if (ch === '}' || ch === ']') {
      depth = Math.max(0, depth - 1);
      out.push('\n', '  '.repeat(depth), ch);
      continue;
    }
    if (ch === ',') {
      out.push(',\n', '  '.repeat(depth));
      continue;
    }
    if (ch === ':') {
      out.push(': ');
      continue;
    }
    out.push(ch);
  }
  return out.join('');
}

export function safePrettyJson(raw) {
  if (typeof raw !== 'string') return String(raw ?? '');
  const trimmed = raw.trim();
  if (!trimmed) return raw;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return raw;
  }
  const stringified = JSON.stringify(parsed, null, 2);
  const origNums = extractJsonNumberTokens(trimmed);
  const newNums = extractJsonNumberTokens(stringified);
  if (origNums.length === newNums.length && origNums.every((tok, idx) => tok === newNums[idx])) {
    return stringified;
  }
  return prettyPrintJsonLossless(trimmed);
}

export function formatToolResult(payload) {
  const data = payload?.result !== undefined ? payload.result : payload;
  if (data && typeof data === 'object' && Array.isArray(data.content)) {
    const allText = data.content.length > 0 && data.content.every((c) => c && c.type === 'text' && typeof c.text === 'string');
    if (allText) {
      const joined = data.content.map((c) => c.text).join('\n');
      return { text: safePrettyJson(joined), isError: Boolean(data.isError) };
    }
  }
  if (typeof data === 'string') return { text: data, isError: false };
  return {
    text: JSON.stringify(data ?? {}, null, 2),
    isError: Boolean(data && typeof data === 'object' && data.isError),
  };
}
