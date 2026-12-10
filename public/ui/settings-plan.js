// Settings, Plan: hosted Loop is free (2026-12-10). Loop Cloud, a computer that Loop runs for you, is the one paid
// plan and is a waitlist until it exists. People who paid for Loop Connect before keep it, and can manage or stop it.
// Money pages are Stripe's own: Loop opens them and never asks for a card.
import { attrs, btn, confirmIn, day, field, h, kv, lk, need, plural, PRIVATE, tile } from './kit.js';
import { safeSignInUrl } from './signin.js';
import { editLine, foot, opened, plainUrl, say, short, thisPlace } from './settings-parts.js';

const LOOKS_FOR_PAYMENT = 3; // how often Loop asks for a payment that Stripe did not confirm yet
const LOOK_EVERY_MS = 2500;
const RESUME_KEY = 'loop.resumeInstall'; // the computer that waits for room in the plan
const TRIAL_KEY = 'loop.trialKept'; // the end of the free time that the person said "Keep it" to
const CLOUD = 'https://useloop.sh';
const LOCAL = 'https://github.com/mattsegura/loop#readme'; // how to run Loop on one computer
const MAX_PEOPLE = 100;

const price = (billing, id, other) => billing.plans?.find((p) => p.id === id)?.priceMonthly ?? other;

/** Which of the plans this Loop has: local, pro, team, enterprise. */
function planNow(billing) {
  if (billing.plan === 'team' || billing.plan === 'enterprise') return billing.plan;
  return billing.plan === 'pro' || billing.pastDue ? 'pro' : 'local';
}
/** What the plan costs each month. */
function costNow(billing) {
  if (billing.plan === 'team') return price(billing, 'team', 24) * (billing.seats || 1);
  return price(billing, 'pro', 12) + (billing.extraDevices || 0) * (billing.extraDevicePriceMonthly || 5);
}
const pays = (billing) => billing.plan === 'pro' || billing.plan === 'team';
const hasBill = (billing) => pays(billing) || billing.pastDue; // a second payment page would be a second bill
const ended = (billing) => ['canceled', 'unpaid', 'incomplete_expired'].includes(billing.status) && planNow(billing) === 'local';
const daysLeft = (billing) => Math.max(0, Math.ceil((Date.parse(billing.trialEndsAt) - Date.now()) / 86400000));
const trialKept = (billing) => { try { return localStorage.getItem(TRIAL_KEY) === billing.trialEndsAt; } catch { return false; } };

/** The page of Stripe. Loop opens only a safe address. */
function moneyPage(url) {
  try { return safeSignInUrl(url); } catch { throw new Error('The payment page did not open. Try again.'); }
}

export function planRow(app) {
  const { ui } = app;
  let checkout = ''; // the way back from the payment page: looking, done, closed, late
  let sessionId = '';
  let team = null; // what "Choose" of Team opened: { people } or { waitlist, bad, joined }
  let cloud = null; // the Loop Cloud waitlist: { bad, joined }
  const billing = () => app.get('billing');
  const draw = () => app.draw();
  const there = () => { const b = billing(); return Boolean(b && (b.billingEnabled || b.selfHosted || pays(b))); };

  async function openMoneyPage(hit, method, body) {
    await app.busy(hit, async () => {
      try {
        const { url } = await ui.send('POST', `/api/billing/${method}`, body);
        location.assign(moneyPage(url));
        await new Promise((resolve) => { setTimeout(resolve, 8000); }); // the button waits while the page leaves
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    });
  }
  const portal = (hit) => openMoneyPage(hit, 'portal', {});
  const buy = (hit, plan, more = {}) => openMoneyPage(hit, 'checkout', { plan, returnTo: 'settings', ...more });

  async function stop(hit) {
    const b = billing();
    const until = b.currentPeriodEnd ? `Loop works until ${day(b.currentPeriodEnd)}, and nothing is lost.` : 'Nothing is lost.';
    if (await confirmIn(app.panel(), { text: `Stop ${b.planName}? ${until} Stripe asks you one more time.`, yes: 'Stop the plan', no: 'Keep it' })) await portal(hit);
  }

  async function room(hit, delta) {
    const b = billing();
    const cost = b.extraDevicePriceMonthly || 5;
    const text = delta > 0 ? `Room for one more computer? You pay $${cost} more each month.` : `Room for one computer less? You pay $${cost} less each month.`;
    if (!await confirmIn(app.panel(), { text, yes: 'Yes', no: 'Cancel', red: false })) return;
    await app.busy(hit, async () => {
      try {
        app.set('billing', await ui.send('POST', '/api/billing/devices', { delta }));
        app.read('devices');
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    });
    draw();
  }

  // Hosted Loop is free, so loopConnectActive is true without a payment: a payment shows as a plan that is not free.
  const paid = () => Boolean(billing()?.plan && billing().plan !== 'free');
  /** The person comes back from the payment page: is the payment there? */
  async function look() {
    checkout = 'looking';
    draw();
    for (let i = 0; i < LOOKS_FOR_PAYMENT && ui.isCurrent(); i += 1) {
      if (i) await new Promise((resolve) => { setTimeout(resolve, LOOK_EVERY_MS); });
      try {
        const got = sessionId ? await ui.send('POST', '/api/billing/checkout/sync', { sessionId }) : await ui.fresh('/api/billing');
        if (!got.pending) { const { synced, pending, ...status } = got; app.set('billing', status); }
      } catch (err) {
        if (i === LOOKS_FOR_PAYMENT - 1) console.warn('[Loop] payment', err);
      }
      if (paid()) break;
      await app.read('billing');
      if (paid()) break;
    }
    if (!ui.isCurrent()) return;
    checkout = paid() ? 'done' : 'late';
    app.read('invites', 'devices', 'people');
    draw();
  }

  const resume = () => { try { return sessionStorage.getItem(RESUME_KEY) || ''; } catch { return ''; } };

  /** What happened with the plan, and what the person can do about it. */
  const state = () => {
    const b = billing();
    if (checkout === 'looking') return say({ icon: 'zap', title: 'Loop looks for your payment', text: 'This takes a few seconds.' });
    if (checkout === 'late') return say({ icon: 'zap', tone: 'wb', title: 'Your payment is not here yet', text: 'It can take a minute. You do not pay two times.', end: btn('Look again', { act: 'plan-look', size: 'sm' }) });
    if (checkout === 'done') {
      return planNow(b) === 'team'
        ? say({ icon: 'check', tone: 'kb', title: 'You have Team', text: 'Now invite the people who share your apps.', end: btn('Invite a person', { href: '#settings/people/invite', size: 'sm' }) })
        : say({ icon: 'check', tone: 'kb', title: 'You have Loop Connect', text: 'Your Loop is on all the time now.', end: btn('Add a computer', { href: `#agents/add-computer${resume() ? `?resume_install=${encodeURIComponent(resume())}` : ''}`, size: 'sm' }) });
    }
    if (checkout === 'closed') return say({ icon: 'zap', title: 'You did not pay', text: 'You closed the payment page. Nothing changed.', end: btn('Choose a plan', { act: 'plan-again', size: 'sm' }) });
    if (b.pastDue) return need({ bad: true, lead: tile('card', 'nb'), title: 'Your payment did not work', sub: 'Change the card, and Loop goes on.', end: btn('Change the card', { act: 'plan-portal', size: 'sm' }) });
    if (b.trialing && !b.cancelAtPeriodEnd && !trialKept(b)) {
      const left = daysLeft(b);
      return say({ icon: 'zap', title: left > 0 ? `Your free time ends in ${plural(left, 'day')}` : 'Your free time ends today', text: `Then ${b.planName} is $${costNow(b)} a month.`, end: h`${btn('Keep it', { act: 'plan-keep', size: 'sm' })}${btn('Stop it', { act: 'plan-stop', kind: 'g', size: 'sm' })}` });
    }
    if (pays(b) && b.cancelAtPeriodEnd) return need({ lead: tile('zap', 'wb'), title: b.currentPeriodEnd ? `Your plan ends on ${day(b.currentPeriodEnd)}` : 'Your plan ends soon', sub: 'Loop works until then.', end: btn('Keep the plan', { act: 'plan-portal', size: 'sm' }) });
    if (ended(b) && b.selfHosted) return need({ bad: true, lead: tile('ban', 'nb'), title: 'Your plan ended', sub: `Loop works on ${thisPlace() === 'This phone' ? 'one computer' : thisPlace()} only. Nothing is lost.` });
    if (resume() && b.loopConnectActive) return say({ icon: 'mac', title: 'A computer waits for you', text: 'You can go on now.', end: btn('Add a computer', { href: `#agents/add-computer?resume_install=${encodeURIComponent(resume())}`, size: 'sm' }) });
    return '';
  };

  const card = (id, now, { name, cost, per = '', text, button }) => h`<div class="set-plan ${id === now ? 'is-now' : ''}"><b>${name}</b><div class="set-cost"><em>${cost}</em>${per ? h`<s>${per}</s>` : ''}</div><p>${text}</p>${id === now ? btn('You have this', { size: 'sm fw', disabled: true }) : button}</div>`;

  const teamLine = () => {
    const b = billing();
    if (!team) return '';
    if (team.waitlist) {
      if (team.joined || b.waitlistPlans?.includes('team')) return say({ icon: 'users', title: 'You are on the Team list', text: 'Loop writes to you when you can buy it.' });
      return waitForm('team-list', { email: ui.auth.email, bad: team.bad, text: 'You cannot buy Team yet. Leave your email, and Loop writes to you.' });
    }
    const cost = price(b, 'team', 24) * team.people;
    return h`<div class="KV nb set-seats" data-key="team"><s>How many people are you?</s><span class="set-step"><button type="button" class="J minus" data-act="plan-people" data-add="-1" aria-label="One person less"${attrs({ disabled: team.people <= 1 })}></button><b aria-live="polite">${team.people}</b><button type="button" class="J plus" data-act="plan-people" data-add="1" aria-label="One person more"${attrs({ disabled: team.people >= MAX_PEOPLE })}></button></span>${btn(`Go on, $${cost} a month`, { act: 'plan-team-go', size: 'sm' })}</div>`;
  };

  const cloudLine = () => {
    const b = billing();
    if (!cloud) return '';
    if (cloud.joined || b.waitlistPlans?.includes('cloud')) return say({ icon: 'zap', title: 'You are on the Loop Cloud list', text: 'Loop writes to you when it is ready.' });
    return waitForm('cloud-list', { email: ui.auth.email, bad: cloud.bad, text: 'Loop Cloud is not ready yet. Leave your email, and Loop writes to you.' });
  };

  const cards = () => {
    const b = billing();
    const now = planNow(b);
    if (now === 'enterprise') return ''; // nothing to choose
    const onList = b.waitlistPlans?.includes('cloud') || cloud?.joined;
    const free = b.selfHosted
      ? h`<div class="set-plan is-now"><b>Local</b><div class="set-cost"><em>$0</em></div><p>Free and open source. It works on ${thisPlace() === 'This phone' ? 'one computer' : thisPlace()}, while it is on. Hosted Loop at useloop.sh is free too.</p>${btn('You have this', { size: 'sm fw', disabled: true })}</div>`
      : h`<div class="set-plan ${now === 'local' ? 'is-now' : ''}"><b>Loop</b><div class="set-cost"><em>$0</em></div><p>Hosted and always on. All your agents, apps, keys, skills and memory, and every computer you pair.</p>${now === 'local' ? btn('You have this', { size: 'sm fw', disabled: true }) : ''}</div>`;
    const cloudCard = h`<div class="set-plan"><b>Loop Cloud</b><div class="set-cost"><em>Soon</em></div><p>A computer in the cloud that Loop runs for you. Your agents, CLIs and local MCP servers live there and stay on.</p>${btn(onList ? 'You are on the list' : 'Join the waitlist', { act: 'plan-cloud', kind: 'o', size: 'sm fw', disabled: Boolean(onList) })}</div>`;
    const paid = now === 'pro' && !b.selfHosted
      ? h`<div class="set-plan is-now"><b>Loop Connect</b><div class="set-cost"><em>$${costNow(b)}</em><s>a month</s></div><p>From before hosted Loop was free. It keeps working until you stop it, and you can text your agents.</p>${b.canManageBilling ? btn('Manage or stop', { act: 'plan-portal', kind: 'o', size: 'sm fw' }) : btn('You have this', { size: 'sm fw', disabled: true })}</div>`
      : '';
    return h`<div class="GR ${paid ? 'c3' : 'c2'} m1 set-plans">${free}${paid}${cloudCard}</div>`;
  };

  const lines = () => {
    const b = billing();
    const devices = app.get('devices')?.devices;
    const max = b.entitlements?.limits?.maxDevices ?? null;
    const out = [];
    if (devices && b.loopConnectActive && !b.selfHosted) {
      const used = devices.length;
      out.push(['Computers', h`<b>${max === null ? used : `${used} of ${max}`}</b>${b.canManageExtraDevices && b.extraDevices > 0 ? lk(`Stop paying for ${plural(b.extraDevices, 'extra computer')}`, 'plan-less') : ''}`]);
    }
    if (b.plan === 'team' && b.seats) out.push(['People', h`<b>${b.seats}</b>${b.canManageBilling ? lk('Change it', 'plan-portal') : ''}`]);
    if (pays(b) && b.currentPeriodEnd && !b.cancelAtPeriodEnd && b.canManageBilling) out.push(['The next payment', h`<b>$${costNow(b)}, on ${day(b.currentPeriodEnd)}</b>`]);
    if (pays(b) && b.canManageBilling) out.push(['You pay with a card', lk('Change it', 'plan-portal')]);
    return h`${out.length ? h`<div class="mt">${out.map(([label, value], i) => kv(label, value, { first: !i }))}${b.canManageBilling ? foot(lk('Receipts', 'plan-portal', { kind: 'm' }), pays(b) && !b.cancelAtPeriodEnd ? lk('Stop the plan', 'plan-stop', { kind: 'rd z' }) : '') : ''}</div>`
      : b.canManageBilling ? h`<div class="mt">${foot(lk('Receipts', 'plan-portal', { kind: 'm' }), '', { first: true })}</div>` : ''}`;
  };

  return {
    name: 'plan',
    row: () => {
      if (!there()) return null;
      const b = billing();
      const now = planNow(b);
      const title = now === 'local' && !b.selfHosted ? 'Loop' : now === 'local' ? 'Local' : now === 'pro' ? 'Loop Connect' : b.planName;
      const value = b.pastDue ? h`<span class="n">${short('Your payment did not work', 'Not paid')}</span>`
        : ended(b) ? h`<span class="n">It ended</span>`
          : b.trialing ? `Free for ${plural(daysLeft(b), 'more day')}`
            : pays(b) ? (b.cancelAtPeriodEnd && b.currentPeriodEnd ? `Ends on ${day(b.currentPeriodEnd)}` : `$${costNow(b)} a month`)
              : now === 'pro' ? 'Free for you' : now === 'enterprise' ? '' : b.selfHosted ? '$0' : 'Free';
      return { lead: tile('zap'), title, value };
    },
    panel: () => opened(h`<div class="${PRIVATE}">${state()}${cards()}${cloudLine()}${teamLine()}${lines()}</div>`, 'set-wide'),
    closed: () => { team = null; cloud = null; if (checkout !== 'looking') checkout = ''; },
    /** #settings/plan?checkout=success&session_id=…: the way back from the payment page. */
    arrive: (params) => {
      const wait = params.get('resume_install');
      if (wait) { try { sessionStorage.setItem(RESUME_KEY, wait); } catch { /* the person starts again at Agents */ } }
      const how = params.get('checkout');
      if (how === 'success') { sessionId = params.get('session_id') || ''; look(); } else if (how) { checkout = 'closed'; draw(); }
    },
    acts: {
      'plan-portal': portal,
      'plan-stop': stop,
      'plan-keep': () => {
        try { localStorage.setItem(TRIAL_KEY, billing().trialEndsAt); } catch { /* Loop says it again next time */ }
        ui.toast(`${billing().planName} goes on after ${day(billing().trialEndsAt)}`);
        draw();
      },
      'plan-look': look,
      'plan-again': () => { checkout = ''; draw(); app.panel()?.querySelector('.set-plan + .set-plan .B:not([disabled])')?.focus(); },
      'plan-local': (hit) => {
        if (billing().canManageBilling) stop(hit);
        else window.open(LOCAL, '_blank', 'noopener');
      },
      'plan-pro': (hit) => {
        const b = billing();
        if (b.selfHosted) window.open(CLOUD, '_blank', 'noopener');
        else if (hasBill(b)) portal(hit);
        else buy(hit, 'pro');
      },
      'plan-team': (hit) => {
        const b = billing();
        if (b.teamCheckoutEnabled && hasBill(b)) { portal(hit); return; }
        team = team ? null : b.teamCheckoutEnabled ? { people: 2 } : { waitlist: true };
        draw();
      },
      'plan-cloud': () => { cloud = cloud ? null : {}; draw(); },
      'plan-people': (hit) => { team = { people: Math.min(MAX_PEOPLE, Math.max(1, team.people + Number(hit.dataset.add))) }; draw(); },
      'plan-team-go': (hit) => buy(hit, 'team', { seats: team.people }),
      'plan-more': (hit) => room(hit, 1),
      'plan-less': (hit) => room(hit, -1),
    },
    forms: {
      'cloud-list': async (form) => {
        try {
          await joinList(app, form, 'cloud');
          cloud = { joined: true };
        } catch (err) { cloud = { bad: err.message }; }
        draw();
      },
      'team-list': async (form) => {
        try {
          await joinList(app, form, 'team');
          team = { waitlist: true, joined: true };
        } catch (err) { team = { waitlist: true, bad: err.message }; }
        draw();
      },
    },
  };
}

/* ---------- a waitlist: Loop Cloud and Team while nobody can buy them, and Enterprise ---------- */

const waitForm = (name, { email = '', text, bad = '', company = false }) => h`<form class="set-fm set-wait ${PRIVATE}" data-form="${name}" data-key="${name}" novalidate>
  <p class="set-p">${text}</p>
  <div class="set-two">${field({ label: 'Your email', name: 'email', type: 'email', value: email, auto: 'email', error: bad, data: { focus: true } })}${company ? field({ label: 'Your company', name: 'company', max: 120, auto: 'organization' }) : field({ label: 'How many people', name: 'size', max: 40, mode: 'numeric' })}</div>
  <div class="BS">${btn('Join the waitlist', { type: 'submit', size: 'sm' })}</div></form>`;

async function joinList(app, form, plan) {
  const email = form.elements.email.value.trim();
  if (!/^\S+@\S+\.\S+$/.test(email)) throw new Error('Type your email.');
  await app.busy(form.querySelector('[type=submit]'), () => app.ui.send('POST', '/api/billing/waitlist', {
    plan, email, company: form.elements.company?.value.trim() || '', teamSize: form.elements.size?.value.trim() || '',
  }));
  const billing = app.get('billing');
  app.set('billing', { ...billing, waitlistPlans: [...new Set([...(billing.waitlistPlans || []), plan])] });
  return email;
}

export function enterpriseRow(app) {
  let wrote = '';
  let bad = '';
  const joined = () => Boolean(wrote || app.get('billing')?.waitlistPlans?.includes('enterprise'));
  return {
    name: 'enterprise',
    row: () => (app.get('billing') ? { lead: tile('bldg'), title: 'Enterprise', value: joined() ? 'You are on the list' : 'Join the waitlist' } : null),
    panel: () => opened(joined()
      ? say({ icon: 'bldg', title: 'You are on the Enterprise list', text: wrote ? `Loop writes to ${wrote}.` : 'Loop writes to you.' })
      : waitForm('enterprise', { email: app.ui.auth.email, bad, company: true, text: 'Loop for a whole company. Leave your email, and Loop writes to you.' })),
    closed: () => { bad = ''; },
    acts: {},
    forms: {
      enterprise: async (form) => {
        try { wrote = await joinList(app, form, 'enterprise'); bad = ''; } catch (err) { bad = err.message; }
        app.draw();
      },
    },
  };
}

/* ---------- invite friends ---------- */

export function friendsRow(app) {
  const { ui } = app;
  let edit = false;
  let bad = '';
  const mine = () => app.get('invites');
  const locked = () => !mine() && app.problem('invites')?.status === 402;
  const show = (what, problem = '') => { edit = what; bad = problem; app.draw(); };
  return {
    name: 'invite',
    row: () => (mine() || locked() ? { lead: tile('gift'), title: 'Invite friends', value: locked() ? 'With Loop Connect' : mine().remaining > 0 ? `${plural(mine().remaining, 'invite')} left` : 'All are used', says: true } : null),
    panel: () => {
      if (locked()) return opened(say({ icon: 'gift', title: 'Invites come with Loop Connect', text: 'Each friend gets their own Loop.', end: btn('See the plans', { act: 'go-row', size: 'sm', data: { row: 'plan' } }) }));
      const { inviteUrl, inviterName, remaining, quota } = mine();
      return opened(h`
        <p class="set-p">Each friend gets their own Loop. They cannot see anything in yours.</p>
        ${remaining > 0
          ? h`<div class="CM mt ${PRIVATE}"><span class="set-url">${plainUrl(inviteUrl)}</span>${btn('Copy', { act: 'copy', size: 'sm', data: { text: inviteUrl } })}</div>`
          : say({ icon: 'gift', title: quota === 1 ? 'Your invite is used' : `All ${quota} invites are used`, text: 'Your friends use Loop now.' })}
        <div class="set-gap">${editLine({ name: 'inviter', label: 'Your name on the page', value: inviterName || 'A friend', start: inviterName || '', first: true, auto: 'name', open: edit, bad, pencil: 'Change your name on the page' })}</div>`);
    },
    closed: () => { edit = false; bad = ''; },
    edit: show,
    acts: {},
    forms: {
      inviter: async (form) => {
        const value = form.elements.value.value.trim();
        if (!value) { show('inviter', 'Type your name.'); return; }
        try {
          app.set('invites', await app.busy(form.querySelector('[type=submit]'), () => ui.send('PATCH', '/api/invites/mine', { inviterName: value })));
          show('');
          app.read('settings'); // the name of the person is the same one
        } catch (err) { show('inviter', err.message); }
      },
    },
  };
}
