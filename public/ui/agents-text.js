// Text your agents (#agents/text): the number, the code and what Loop Text does. The three steps are side by side;
// the ones that are not now are dim.
import { PRIVATE, acts, attrs, btn, busy, choices, confirmIn, empty, face, field, h, icon, kv, lk, need, paint, sheet, toggle } from './kit.js';
import { memoryOn } from './facts.js';
import { memoryPatch } from './agents-one.js';
import { withPin } from './pin.js';
import { safeSignInUrl } from './signin.js';

const TEXT = '/api/sms-agent';
const OVERVIEW = '/api/overview';
const HALF_HOUR = 30 * 60000;

/** "+15550109000" → "+1 (555) 010-9000" */
const niceNumber = (raw) => String(raw || '').replace(/^\+1(\d{3})(\d{3})(\d{4})$/, '+1 ($1) $2-$3');
/** The company that a key of the Vault is of, from its name. */
const companyOf = (key) => ['openrouter', 'openai'].find((name) => `${key?.key} ${key?.description}`.toLowerCase().includes(name)) || 'anthropic';
const isSmsLink = (url) => /^(sms|imessage):/i.test(String(url || ''));

export default async function text(root, ui) {
  ui.back('Agents', '#agents');
  ui.title('Text your agents');
  let sms = null; // the answer of Loop
  let overview = ui.peek(OVERVIEW) || null;
  let code = null; // { text, to, link } to send from the person's phone
  let codeAt = 0;
  let think = ''; // what is open: 'choose', 'key', or the sign-in to a plan: 'claude', 'codex'
  let sign = null; // the sign-in that waits: { provider, url, code, say }
  let calm = false; // the person read "You sent 40 texts today"
  let timer = 0;
  const fail = (err) => ui.toast(err.message, { kind: 'err' });
  const agent = () => overview?.agentKeys?.find((a) => a.kind === 'imessage') || null;

  /* ---------- drawing ---------- */

  const brainOf = () => sms.status?.brain || { mode: 'default', authState: 'ok' };
  const planOf = (b) => (b.mode === 'claude_oauth' || b.provider === 'claude' ? 'claude' : b.mode === 'codex_oauth' || b.provider === 'codex' ? 'codex' : '');
  const brainName = (b) => (b.mode === 'byo_key' ? 'A key' : { claude: 'Claude', codex: 'Codex' }[planOf(b)] || 'Loop');
  const brainValue = (b) => (b.mode === 'byo_key' ? 'key' : planOf(b) || 'loop');

  function thinks(b) {
    if (sign) {
      const name = sign.provider === 'codex' ? 'Codex' : 'Claude';
      return h`<div class="ag-think ${PRIVATE}"><b>Sign in to ${name}</b><p>${sign.say || 'Say yes there. This page goes on by itself.'}</p>${sign.code ? h`<button type="button" class="ag-digits sm" data-act="copy" data-text="${sign.code}" title="Copy">${sign.code}</button>` : ''}<span class="BS">${sign.url ? btn('Open the page', { href: sign.url, size: 'sm' }) : ''}${btn('Cancel', { act: 'think', kind: 'g', size: 'sm' })}</span></div>`;
    }
    if (think === 'key') {
      const keys = sms.vaultKeys || [];
      return h`<form class="ag-think"><b>Which key?</b>${keys.length ? h`${field({ label: 'Key', name: 'vaultKey', value: b.vaultKey || '', options: keys.map((k) => [k.key, k.description || k.key]) })}${field({ label: 'It is from', name: 'provider', value: b.mode === 'byo_key' ? b.provider : companyOf(keys[0]), options: [['anthropic', 'Anthropic'], ['openai', 'OpenAI'], ['openrouter', 'OpenRouter']] })}${field({ label: 'Model', name: 'model', value: b.model || '', placeholder: 'The usual one', max: 80 })}<span class="BS">${btn('Use it', { type: 'submit', kind: 'o', size: 'sm' })}${btn('Cancel', { act: 'think', kind: 'g', size: 'sm' })}</span>` : h`<p>You have no keys in your Vault yet.</p><span class="BS">${btn('Add one', { href: '#vault/add', size: 'sm' })}${btn('Cancel', { act: 'think', kind: 'g', size: 'sm' })}</span>`}</form>`;
    }
    return h`<div class="ag-think"><b>What should Loop Text think with?</b><p>Loop comes with your plan. Or use a plan that you have.</p>${choices([['loop', 'Loop'], ['claude', 'Claude'], ['codex', 'Codex'], ['key', 'A key']], brainValue(b), 'brain')}</div>`;
  }

  // What you can text to it, for as long as it does not need the person.
  const example = h`<div class="MS me">What did MausBot do today?</div><div class="MS">It texted 3 new leads. One wants a demo at 3 PM. Put it on your calendar?</div><div class="MS me">Yes</div>`;

  function works(linked) {
    const s = sms.status || {};
    const b = brainOf();
    const cap = Number(s.dailyCap) || 40;
    const today = Number(s.usageToday) || 0;
    const plan = planOf(b);
    const middle = think || sign ? thinks(b)
      : linked && plan && b.authState && b.authState !== 'ok' ? need({ title: `Loop Text is signed out of ${brainName(b)}`, sub: 'It cannot answer your texts now.', end: btn('Sign in', { act: 'brain', size: 'sm', data: { value: plan } }) })
        : linked && today >= cap && !calm ? need({ title: `You sent ${today} texts today`, sub: 'Loop Text answers again tomorrow.', end: btn('Good', { act: 'calm', size: 'sm' }) }) : example;
    const a = agent();
    return h`${middle}<div class="ag-low">${kv('Today', h`<b>${today} of ${cap} texts</b>`, { first: true })}<div class="KV ag-kv"><button type="button" class="hit" data-act="think" aria-expanded="${String(Boolean(think || sign))}" aria-label="It thinks with ${brainName(b)}"></button><s>It thinks with</s><b>${brainName(b)}</b>${icon('down')}</div>${a || !linked ? kv('Memory', toggle(!a || memoryOn(a), 'memory', { label: 'Memory' })) : ''}${kv(lk('Stop it', 'stop', { kind: 'rd' }), '')}</div>`;
  }

  function draw() {
    if (!sms.enabled) {
      paint(root, sheet({ size: 'card', title: 'Text your agents', body: empty({ icon: 'phone', title: 'Texts are not on', text: 'This Loop has no phone number.', action: btn('Go to your agents', { href: '#agents' }) }) }));
      return;
    }
    const linked = Boolean(sms.status?.linked);
    const now = linked ? 3 : code ? 2 : 1;
    const column = (n, title, body) => h`<section class="ag-col" data-key="col-${n}" data-now="${String(n === now)}"${attrs({ inert: n > now || (linked && n < 3) })}><h2 class="fx">${n === 3 ? face({ name: 'Loop Text' }) : ''}${n}. ${title}</h2>${body}</section>`;
    const asksPhone = !linked && (sms.needsUserPhone || sms.status?.needsUserPhone);
    paint(root, sheet({
      size: 'wide',
      title: 'Text your agents',
      body: h`<div class="GR c3 m1 ag-text">${column(1, 'Your number', h`<p>Loop Text answers only you.</p>${linked ? h`<div class="FD ${PRIVATE}"><s>Phone</s><div class="IN">${sms.status.phoneMasked || 'Your phone'}</div></div>`
        : sms.planActive ? h`<form data-number>${asksPhone ? h`<div class="${PRIVATE}">${field({ label: 'Phone', name: 'phone', type: 'tel', placeholder: '+1 (555) 010-4477', auto: 'tel', mode: 'tel', required: true, max: 32, data: { focus: '' } })}</div>` : ''}${btn('Make a code', { type: 'submit', kind: code ? 'o' : '', size: 'fw' })}</form>`
          : h`<div class="mt">${btn('See the plans', { href: '#settings/plan', size: 'fw' })}</div>`}<p class="Q ag-low">${Number(sms.status?.dailyCap) || 40} texts each day come with ${sms.planActive ? 'your' : 'a'} plan.</p>`)}${column(2, 'Send the code', h`<p>Open Messages and press Send.</p><div class="${PRIVATE}"><button type="button" class="ag-digits ${(code?.text || '').length > 8 ? 'sm' : ''}" data-act="copy" data-text="${code?.text || ''}" title="Copy">${code?.text || '••• •••'}</button></div><p class="Q c">to ${niceNumber(code?.to || sms.phone) || 'Loop Text'}</p><div class="ag-mid">${code?.link || linked ? btn('Open Messages', { href: code?.link || '#agents/text', size: 'fw' }) : btn('Open Messages', { size: 'fw', disabled: true })}${btn('Make a new code', { act: 'code', kind: 'g', size: 'fw' })}</div><p class="Q ag-low">This page goes on when your text comes in.</p>`)}${column(3, 'It works', works(linked))}</div>`,
    }));
  }

  /* ---------- loading ---------- */

  async function load() {
    sms = await ui.fresh(TEXT);
    if (!ui.isCurrent()) return;
    if (sms.status?.linked) code = null;
    draw();
  }
  function wait() {
    clearTimeout(timer);
    if (!ui.isCurrent() || (!code && !sign)) return;
    timer = setTimeout(async () => {
      if (!document.hidden && code && Date.now() - codeAt < HALF_HOUR) await load().catch(() => {});
      if (!document.hidden && sign) await lookAtSign().catch(() => {});
      wait();
    }, 3500);
  }
  async function lookAtSign() {
    const got = await ui.fresh(`${TEXT}/cli-auth/status`);
    if (!sign || !ui.isCurrent()) return;
    if (got.status === 'pending') { takeSign(got); return; }
    sign = null;
    think = '';
    if (got.status === 'failed') ui.toast(got.error || 'The sign-in was not complete. Try again.', { kind: 'err' });
    else if (got.status === 'authenticated') ui.toast('Loop Text is signed in');
    await load();
  }
  function takeSign(got) {
    let url = '';
    try { url = safeSignInUrl(got.authUrl || sign?.url); } catch { /* it has only a code */ }
    sign = { provider: got.provider || sign?.provider || 'claude', url, code: got.deviceCode || sign?.code || '', say: got.instructions || sign?.say || '' };
    draw();
  }

  async function makeCode(phone) {
    try {
      const got = await ui.send('POST', `${TEXT}/link-code`, phone ? { phone } : {});
      const text = String(got.smsBody || (got.code ? `CONNECT-${got.code}` : '')).trim();
      const to = String(got.phone || sms.phone || '').trim();
      code = { text, to, link: isSmsLink(got.smsUri) ? got.smsUri : to ? `sms:${to}&body=${encodeURIComponent(text)}` : '' };
      codeAt = Date.now();
      draw();
      wait();
      root.querySelector('[data-key=col-2] .B')?.focus({ preventScroll: true });
      root.querySelector('[data-key=col-2]').scrollIntoView({ block: 'nearest' });
    } catch (err) {
      if (err.status === 402) { sms.planActive = false; draw(); } else throw err;
    }
  }

  /* ---------- clicks ---------- */

  const column3 = () => root.querySelector('[data-key=col-3]');
  async function setBrain(body) {
    const done = await withPin(column3(), ui, (pin) => ui.send('POST', `${TEXT}/brain`, pin ? { ...body, password: pin } : body));
    if (!done) return;
    think = '';
    await load();
  }
  acts(root, {
    copy: (hit) => ui.copy(hit.dataset.text),
    code: (hit) => busy(hit, () => makeCode(root.querySelector('[name=phone]')?.value.trim())).catch(fail),
    calm: () => { calm = true; draw(); },
    think: () => { think = think || sign ? '' : 'choose'; sign = null; draw(); },
    brain: (hit) => {
      const to = hit.dataset.value;
      if (to === 'key') { think = 'key'; draw(); return; }
      if (to === 'loop') { busy(hit, () => setBrain({ mode: 'default' })).catch(fail); return; }
      busy(hit, async () => {
        const got = await ui.send('POST', `${TEXT}/cli-auth/start`, { provider: to });
        sign = { provider: to };
        takeSign(got);
        wait();
      }).catch(fail);
    },
    memory: async () => {
      const a = agent();
      const patch = memoryPatch(a, !memoryOn(a));
      Object.assign(a, patch);
      draw();
      await ui.send('PATCH', `/api/agents/${encodeURIComponent(a.id)}`, patch).catch(fail);
      overview = await ui.fresh(OVERVIEW).catch(() => overview);
      if (ui.isCurrent()) draw();
    },
    stop: async () => {
      if (!await confirmIn(column3(), { text: 'Stop Loop Text? It answers no more texts. You can start it again.', yes: 'Stop it', no: 'Cancel' })) return;
      ui.send('POST', `${TEXT}/disconnect`).then((got) => {
        ui.toast(got.warning ? 'Loop Text is stopped. Its phone service did not answer.' : 'Loop Text is stopped');
        return load();
      }).catch(fail);
    },
  });
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.target;
    const button = form.querySelector('[type=submit]');
    if (form.matches('[data-number]')) busy(button, () => makeCode(form.elements.phone?.value.trim())).then(draw, fail);
    else {
      const { vaultKey, provider, model } = form.elements;
      busy(button, () => setBrain({ mode: 'byo_key', vaultKey: vaultKey.value, provider: provider.value, ...(model.value.trim() ? { model: model.value.trim() } : {}) })).catch(fail);
    }
  });

  root.addEventListener('change', ({ target }) => {
    if (target.matches('[name=vaultKey]')) target.form.elements.provider.value = companyOf(sms.vaultKeys.find((k) => k.key === target.value));
  });

  await Promise.all([
    ui.load(TEXT, (got) => { sms = got; draw(); }).catch((err) => { if (err.status !== 404) throw err; sms = { enabled: false }; draw(); }),
    ui.load(OVERVIEW, (got) => { overview = got; if (sms) draw(); }).catch(() => {}),
  ]);
  return {
    refresh(kinds) { if (kinds.has('all') || kinds.has('agents')) load().catch(() => {}); },
    destroy() { clearTimeout(timer); },
  };
}
