// The panel of an app: the lines under its name. What needs the person, why it does not work, and what just happened
// (drawings D5 and D9). app-panel.js has the clicks.
import { ago, placeIcon } from './app-main.js';
import { linkOf, openLinks, outside, reaches, rivalsOf, toolsOf } from './app-rules.js';
import { accountName, accountState, lastUseOf, ownerOf, profileName } from './facts.js';
import { btn, face, h, plural, tile } from './kit.js';

const minutesTo = (at) => Math.max(1, Math.ceil((Date.parse(at) - Date.now()) / 60000));

export function linesView(s) {
  const list = [...asked(s), ...power(s), ...s.app.accounts.flatMap((a) => account(s, a)), ...asleep(s), ...lent(s), ...news(s)];
  return list.length ? h`<div class="apn-n" data-key="lines">${list}</div>` : '';
}

const line = (key, { tone = 'apn-calm', lead, title, sub = '', end = [] }) => h`<div class="N ${tone}" data-key="${key}">${lead}<div class="T wr"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</div>${end.length ? h`<span class="BS">${end}</span>` : ''}</div>`;
const AMBER = '';
const RED = 'n';

const agentNamed = (s, name) => (s.ov.agentKeys || []).find((a) => a.id === name || a.name === name);

/** An agent asks for this app, or an agent added it. */
function asked(s) {
  const { app, ov } = s;
  const out = [];
  const agent = s.opts.forAgent ? agentNamed(s, s.opts.forAgent) : null;
  const a = s.wanted;
  if (agent && !reaches(agent, a, s.sets)) {
    const why = [a.enabled === false ? 'It is off now.' : '', outside(agent, a) ? `Its profile, ${profileName(agent.profile, ov)}, does not have it. Allow puts it there, for all its agents.` : ''].filter(Boolean).join(' ');
    out.push(line('for', {
      tone: AMBER, lead: face(agent, 'mb'), title: `${agent.name} wants to use ${app.name}${app.accounts.length > 1 ? ` (${accountName(a)})` : ''}`,
      sub: why || 'Its own list of apps does not have it.',
      end: [btn('Allow', { act: 'allow', size: 'sm' }), btn('No', { act: 'refuse', kind: 'g', size: 'sm' })],
    }));
  }
  const ask = (s.ui.peek('/api/approvals')?.pending || []).find((q) => app.accounts.some((a) => a.id === q.detail?.connectionId));
  if (ask) {
    const name = ask.agentName || 'An agent';
    out.push(line('ask', { tone: AMBER, lead: face(agentNamed(s, ask.agentId) || { name }, 'mb'), title: `${name} waits for you`, sub: `It wants to use ${app.name}.`, end: [btn('Look', { href: `#approvals?id=${encodeURIComponent(ask.id)}`, size: 'sm' })] }));
  }
  // An agent added it without a sign-in or a yes: no agent sees its name at startup until the person approves it (G3b-08).
  const added = app.accounts.find((one) => one.namePending);
  if (added) {
    const name = added.addedBy?.name || 'An agent';
    out.push(line('added', {
      tone: AMBER, lead: face(agentNamed(s, name) || { name }, 'mb'), title: `${name} added ${app.name}`,
      sub: app.on ? 'Hidden from agents at startup until you approve its name.' : 'It is off, and hidden from agents, until you approve it.',
      end: [btn(app.on ? 'Approve' : 'Approve and turn on', { act: 'added-good', size: 'sm' }), btn('Remove', { act: 'remove', kind: 'g', size: 'sm' })],
    }));
  }
  return out;
}

function power(s) {
  return s.want('on', s.app.on) || s.app.accounts.some((a) => a.namePending) ? [] : [line('off', { lead: tile('power'), title: `${s.app.name} is off`, sub: 'Your agents cannot see it.', end: [btn('Turn it on', { act: 'power', size: 'sm' })] })];
}

/** Why it does not answer, from what Loop heard last. */
function whyOf(a, program) {
  const said = a.lastError || '';
  const hub = /^Parent hub "(.+)" (is turned off|was removed)/.exec(said);
  if (hub) return `${hub[1]} is ${hub[2] === 'was removed' ? 'gone' : 'off'}.`;
  if (a.readiness?.label === 'Program not found') return 'Its program is not there any more.';
  if (program) return '';
  if (/timed? ?out/i.test(said)) return 'It took too long to answer.';
  if (/\b429\b|too many requests|rate limit/i.test(said)) return 'It had too many requests.';
  if (/\b403\b|forbidden/i.test(said)) return 'It does not let Loop in.';
  if (/\b5\d\d\b/.test(said)) return 'It has an error of its own.';
  return 'Loop could not reach it.';
}

/** What one account needs. An account that nobody uses says it only in its row. */
function account(s, a) {
  const { app, ov } = s;
  const one = app.accounts.length === 1;
  const { state } = accountState(a, { waits: openLinks(s) });
  const name = accountName(a);
  const what = one ? app.name : name;
  const use = lastUseOf(a.id, ov);
  const link = linkOf(s, a.id);
  const data = { id: a.id };
  const stopped = a.stoppedAt ? `Stopped ${ago(a.stoppedAt)}.` : '';
  const say = (key, parts) => [line(`${key}:${a.id}`, parts)];
  if (state === 'waits') {
    return say('waits', { lead: tile('link'), title: `Loop waits for ${name}`, sub: `The link ends in ${plural(minutesTo(link.expiresAt), 'minute')}.`, end: [btn('Copy the link', { act: 'link-copy', size: 'sm', data }), btn('Cancel', { act: 'link-cancel', kind: 'g', size: 'sm', data })] });
  }
  if (state === 'signin' && link) {
    return say('ended', { tone: AMBER, lead: tile('link', 'wb'), title: `The link for ${name} ended`, sub: `${name} did not sign in.`, end: [btn('Send a new one', { act: 'link-new', size: 'sm', data }), btn('Remove', { act: one ? 'remove' : 'remove-account', kind: 'g', size: 'sm', data })] });
  }
  if (state === 'signin' && (one || use || s.account === a.id)) {
    const never = !a.lastSyncAt && !use;
    // Another account of the app works, and no agent must use this one.
    const other = (ov.agentKeys || []).some((agent) => agent.accountChoice?.[a.serviceKey] === a.id) ? null : rivalsOf(a, app).find((x) => accountState(x).state === 'works');
    const sub = other ? `Your agents use ${accountName(other)} for now.` : stopped ? `${use?.agentName || 'Your agents'} cannot use it now.` : use ? `${use.agentName} used it ${ago(use.at)} and cannot use it now.` : 'Your agents cannot use it now.';
    return say('signin', { tone: AMBER, lead: tile(placeIcon(a), 'wb'), title: never ? `${what} waits for your sign-in` : `${what} is signed out`, sub: `${stopped} ${sub}`, end: [s.way ? btn(`Through ${s.way.hubName}`, { act: 'through-hub', kind: 'g', size: 'sm' }) : '', btn('Sign in', { act: 'signin', size: 'sm', data })] });
  }
  if (state === 'key') {
    const none = a.signInBroken && !a.hasAuth; // its own sign-in cannot start, and it has no key
    return say('key', { tone: AMBER, lead: tile('key', 'wb'), title: none ? `Loop cannot sign in to ${what}` : `The key of ${what} does not work`, sub: none ? 'Give Loop a key for it.' : `${stopped} ${app.name} said no to it.`, end: [btn(none ? 'Use a key' : 'Change the key', { act: 'signin', size: 'sm', data })] });
  }
  if (state === 'broken' && s.news?.kind !== 'reading') {
    const none = a.readiness?.state === 'no_tools'; // it answers, and gives no tools
    const program = a.place === 'computer' || a.transport === 'stdio';
    const sub = none ? 'Your agents can do nothing with it.' : [program ? `It runs on ${a.placeName}.` : '', stopped || (a.lastSyncAt ? `It worked ${ago(a.lastSyncAt)}.` : ''), whyOf(a, program)].join(' ');
    return say('broken', { tone: RED, lead: tile(placeIcon(a), 'nb'), title: none ? `${what} has no tools yet` : `${what} does not answer`, sub, end: [btn('Copy for an agent', { act: 'report', kind: 'o', size: 'sm', data }), btn(program ? 'Start it again' : 'Try again', { act: 'again', size: 'sm', data })] });
  }
  if (state === 'tools' && one) {
    return say('tools', { lead: tile('wrench'), title: `All tools of ${app.name} are off`, sub: 'Your agents can do nothing with it.', end: [btn('Turn them on', { act: 'all-tools', size: 'sm', data: { on: 'yes' } })] });
  }
  if (state === 'works' && a.connectLinkNotice) {
    return say('signed', { lead: tile('check', 'kb'), title: `${name} signed in`, sub: 'Choose the agents that can use this account.', end: [btn('Choose', { act: 'link-choose', size: 'sm', data }), btn('Good', { act: 'link-seen', kind: 'g', size: 'sm', data })] });
  }
  return [];
}

/** No account works, because the computer is off (or there is no computer for it). */
function asleep(s) {
  const { app } = s;
  const on = app.accounts.filter((a) => a.enabled !== false);
  if (!on.length || !on.every((a) => accountState(a).state === 'asleep') || on[0].lent) return [];
  const a = on.find((x) => x.place === 'computer');
  if (!a) return [line('asleep', { lead: tile('mac'), title: `${app.name} needs a computer`, sub: 'It is a program. Add a computer, and it runs there.', end: [btn('Add a computer', { href: '#agents/add-computer', size: 'sm' })] })];
  return [line('asleep', { lead: tile('mac'), title: `${a.placeName} is off`, sub: `${app.name} comes back when you turn it on.`, end: a.computerAccount?.canCopy || a.canCopyToLoop ? [btn('Copy it to Loop', { act: 'copy-account', size: 'sm', data: { id: a.id } })] : [] })];
}

function lent(s) {
  if (!s.lent) return [];
  const giver = ownerOf(s.app.main, s.ov) || 'Another person';
  const now = accountState(s.app.main).state !== 'asleep';
  const reads = toolsOf(s.app).every((t) => t.group === 'look');
  return [line('lent', { lead: tile('user'), title: now ? `${giver} lends you this account` : `${giver} does not lend you this now`, sub: now ? `${giver} can stop it. Your agents can ${reads ? 'only read' : 'read and write'}.` : 'Your agents cannot use it.', end: [btn('Stop using it', { act: 'stop-lent', kind: 'o', size: 'sm' })] })];
}

/** What just happened here (s.news). */
function news(s) {
  const { app } = s;
  const n = s.news;
  if (n?.kind === 'reading') return [line('news', { lead: tile('sync'), title: `Loop reads the tools of ${app.name}`, sub: 'This takes a few seconds.', end: [h`<span class="BAR apn-bar"><i></i></span>`] })];
  if (n?.kind === 'tools') return [line('news', { lead: tile('spark'), title: `${app.name} has ${plural(n.count, 'new tool')}`, sub: `Your agents can use ${n.count === 1 ? 'it' : 'them'} now.`, end: [btn(n.count === 1 ? 'Look at it' : 'Look at them', { act: 'news-look', size: 'sm' })] })];
  if (n?.kind === 'copied') return [line('news', { lead: tile('cloud'), title: `${app.accounts.length > 1 ? accountName(n.account) : app.name} is on Loop now, too`, sub: `Your agents can use it when ${n.account.placeName} is off.`, end: [btn('Good', { act: 'news-good', size: 'sm' }), n.copy ? btn('Undo', { act: 'copy-undo', kind: 'g', size: 'sm' }) : ''] })];
  return [];
}
