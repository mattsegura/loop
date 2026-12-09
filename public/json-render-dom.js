// Zero-build vanilla DOM renderer for the @json-render/core Specs ({ root, elements, state }) of approval
// requests (views/approval-dialog.js). It is the only user of this file.
// Strictly uses DOM node creation + textContent (never raw HTML injection).

function getStatePath(state, path) {
  if (!state || typeof state !== 'object' || typeof path !== 'string') return undefined;
  const parts = path.replace(/^\/+/, '').split('/').filter(Boolean);
  let cur = state;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

function resolveProp(val, state) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return val;
  if (typeof val.$state === 'string') return getStatePath(state, val.$state);
  if (typeof val.$bindState === 'string') return getStatePath(state, val.$bindState);
  return val;
}

function resolveProps(rawProps, state) {
  const out = {};
  for (const [k, v] of Object.entries(rawProps || {})) out[k] = resolveProp(v, state);
  return out;
}

function isVisible(cond, state) {
  if (cond === undefined || cond === null || cond === true) return true;
  if (cond === false) return false;
  if (Array.isArray(cond)) return cond.every((c) => isVisible(c, state));
  if (typeof cond !== 'object') return Boolean(cond);
  if (Array.isArray(cond.$and)) return cond.$and.every((c) => isVisible(c, state));
  if (Array.isArray(cond.$or)) return cond.$or.some((c) => isVisible(c, state));
  if (typeof cond.$state === 'string') {
    const val = getStatePath(state, cond.$state);
    if (Object.hasOwn(cond, 'eq')) return val === cond.eq;
    if (Object.hasOwn(cond, 'neq')) return val !== cond.neq;
    if (cond.not) return !val;
    return Boolean(val);
  }
  return true;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/**
 * Renders a validated @json-render/core Spec into a DOM element tree.
 * Returns { element, getValues(), setBusy(bool), showError(msg) }.
 */
export function renderJsonRenderDom(spec, { onAction, titleId = 'approval-focus-title' } = {}) {
  const state = structuredClone(spec?.state && typeof spec.state === 'object' ? spec.state : {});
  if (!state.values || typeof state.values !== 'object') state.values = {};
  const values = state.values;
  const formControls = new Map();
  let errorEl = null;
  let rootEl = null;

  const readValues = () => {
    const out = { ...values };
    for (const [name, getter] of formControls.entries()) {
      out[name] = getter();
    }
    return out;
  };

  const renderNode = (key, depth = 0, seen = new Set()) => {
    if (!key || seen.has(key) || depth > 24) return null;
    const def = spec?.elements?.[key];
    if (!def || typeof def !== 'object') return null;
    if (!isVisible(def.visible, state)) return null;
    seen.add(key);
    const props = resolveProps(def.props, state);
    const renderChildren = (container) => {
      for (const childKey of Array.isArray(def.children) ? def.children : []) {
        const child = renderNode(childKey, depth + 1, seen);
        if (child) container.appendChild(child);
      }
    };

    if (def.type === 'Card') {
      const card = el('div', `jr-card apf-card${props.tone ? ` is-${props.tone}` : ''}`);
      if (props.kicker) card.appendChild(el('div', 'apf-kicker', props.kicker));
      if (props.title) {
        const h2 = el('h2', '', props.title);
        if (titleId) h2.id = titleId;
        card.appendChild(h2);
      }
      if (props.subtitle) card.appendChild(el('p', 'apf-sub', props.subtitle));
      renderChildren(card);
      errorEl = el('p', 'field-err');
      errorEl.hidden = true;
      card.appendChild(errorEl);
      return card;
    }

    if (def.type === 'Stack') {
      const box = el('div', `jr-stack is-${props.direction || 'column'} gap-${props.gap || 'md'}`);
      renderChildren(box);
      return box;
    }

    if (def.type === 'Alert') {
      const box = el('div', `jr-alert is-${props.tone || 'info'}`);
      if (props.title) box.appendChild(el('strong', 'jr-alert-title', props.title));
      box.appendChild(el('span', 'jr-alert-text', props.text || ''));
      return box;
    }

    if (def.type === 'FactList') {
      const wrap = el('div', 'jr-facts');
      for (const item of Array.isArray(props.items) ? props.items : []) {
        const row = el('div', 'apf-row');
        row.appendChild(el('span', 'apf-lbl', item.label));
        row.appendChild(item.code ? el('code', 'inline-code', item.value) : el('span', 'jr-fact-val', item.value));
        wrap.appendChild(row);
      }
      return wrap;
    }

    if (def.type === 'CodeBlock') {
      if (props.collapsible) {
        const det = el('details', 'jr-details');
        det.appendChild(el('summary', '', props.label || 'Details'));
        det.appendChild(el('pre', 'jr-code', props.code || ''));
        return det;
      }
      const box = el('div', 'jr-code-wrap');
      if (props.label) box.appendChild(el('div', 'apf-lbl', props.label));
      box.appendChild(el('pre', 'jr-code', props.code || ''));
      return box;
    }

    if (def.type === 'Select') {
      const field = el('label', 'jr-field');
      field.appendChild(el('span', 'jr-field-lbl', props.label || props.name));
      const sel = document.createElement('select');
      sel.className = 'jr-select';
      sel.name = props.name;
      const curVal = values[props.name] ?? props.defaultValue ?? '';
      for (const opt of Array.isArray(props.options) ? props.options : []) {
        const o = document.createElement('option');
        o.value = opt.value;
        o.textContent = opt.label;
        if (opt.value === curVal) o.selected = true;
        sel.appendChild(o);
      }
      values[props.name] = sel.value;
      sel.addEventListener('change', () => { values[props.name] = sel.value; });
      formControls.set(props.name, () => sel.value);
      field.appendChild(sel);
      if (props.hint) field.appendChild(el('span', 'jr-hint', props.hint));
      return field;
    }

    if (def.type === 'Toggle') {
      const wrap = el('label', 'jr-toggle');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.name = props.name;
      cb.checked = Boolean(values[props.name] ?? props.defaultValue ?? false);
      values[props.name] = cb.checked;
      cb.addEventListener('change', () => { values[props.name] = cb.checked; });
      formControls.set(props.name, () => cb.checked);
      wrap.appendChild(cb);
      const copy = el('span', 'jr-toggle-copy');
      copy.appendChild(el('span', 'jr-toggle-lbl', props.label || props.name));
      if (props.hint) copy.appendChild(el('span', 'jr-hint', props.hint));
      wrap.appendChild(copy);
      return wrap;
    }

    if (def.type === 'ActionGroup') {
      const wrap = el('div', `jr-actions ${props.layout === 'grid' ? 'apf-choices' : 'jr-actions-stack'}`);
      renderChildren(wrap);
      return wrap;
    }

    if (def.type === 'Button') {
      const toneClass = props.tone === 'primary'
        ? 'btn fill'
        : props.tone === 'danger'
          ? 'btn danger-outline'
          : 'btn';
      const btn = el('button', `${toneClass} jr-btn`, props.label || 'Continue');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        onAction?.({
          action: props.action || (props.decision ? 'decide' : 'submit'),
          optionId: props.optionId || props.decision || key,
          decision: props.decision || null,
          alwaysAllow: props.alwaysAllow || null,
          values: readValues(),
        });
      });
      return btn;
    }

    return null;
  };

  rootEl = renderNode(spec?.root) || el('div', 'apf-card', 'Nothing to show.');

  return {
    element: rootEl,
    getValues: readValues,
    setBusy: (busy) => {
      rootEl.querySelectorAll('button, input, select, textarea').forEach((n) => { n.disabled = Boolean(busy); });
    },
    showError: (msg) => {
      if (!errorEl) return;
      errorEl.textContent = msg || '';
      errorEl.hidden = !msg;
    },
  };
}
