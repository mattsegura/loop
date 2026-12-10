// The page of one app on its way into Loop (#add/<account id>): it waits for the sign-in (C3), it works (C4), it has
// a problem (C5), it wants a key (C7), or another person signs in (C11). add-works.js does the work; this draws it.
import { firstOf, rivalsOf } from './app-rules.js';
import { accountName, accountState, agentsOf, appName, appsOf, canUse, isGeneral, profilesOf } from './facts.js';
import { PRIVATE, acts, btn, busy, checks, command, field, h, icon, lk, names, openIn, openRow, paint, plural, segment, sheet, tile } from './kit.js';
import { infinity, setInfinity, startInfinity } from './loader.js';
import { OVERVIEW, accountOf, addComposio, addressOf, again, anotherAccount, addApp, arrive, canHaveMore, cancel, change, dropLink, findLink, inWords, lookAgain, onWork, pathOf, removeIt, saveClient, saveKey, sendLink, settle, whoCan, windowOf, workOf } from './add-works.js';

/** What a person can say to an agent to see that the app works. */
const TRY = {
  gmail: 'What are my newest emails?', outlook: 'What are my newest emails?', agentmail: 'What are my newest emails?', googlecalendar: 'What is on my calendar today?', googledrive: 'What are my newest files in Drive?',
  googlesheets: 'What are my newest sheets?', slack: 'What is new in Slack?', discord: 'What is new in Discord?', notion: 'What did I write in Notion last?', github: 'Which pull requests wait for me?', linear: 'Which issues are mine?',
  jira: 'Which tickets are mine?', asana: 'Which tasks are mine?', hubspot: 'Who are my newest contacts?', salesforce: 'Which deals are open?', stripe: 'What did I sell this week?', shopify: 'What are my newest orders?',
  airtable: 'Which bases do I have?', figma: 'What is in my newest Figma file?', calendly: 'Who booked time with me this week?', zoom: 'Which meetings do I have this week?', supabase: 'Which tables do I have?',
  vercel: 'Did my last deployment work?', sentry: 'What are the newest errors?', cloudflare: 'Which websites do I have in Cloudflare?', playwright: 'Open example.com and tell me what you see.',
};
/** Where a person finds the key of an app. */
const KEY_PAGE = {
  stripe: 'https://dashboard.stripe.com/apikeys', github: 'https://github.com/settings/tokens', linear: 'https://linear.app/settings/account/security', notion: 'https://www.notion.so/my-integrations', supabase: 'https://supabase.com/dashboard/account/tokens',
  vercel: 'https://vercel.com/account/settings/tokens', sentry: 'https://sentry.io/settings/account/api/auth-tokens/', cloudflare: 'https://dash.cloudflare.com/profile/api-tokens', airtable: 'https://airtable.com/create/tokens', figma: 'https://www.figma.com/settings',
  composio: 'https://platform.composio.dev', treg: 'https://treg.to',
};
const SAID_NO = new Set(['denied', 'access_denied', 'unauthorized', 'unauthorized_client', 'invalid_scope']);
const AT_WORK = new Set(['opening', 'waiting', 'adding', 'checking', 'key', 'client']);
const LOCAL = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/;

/** The agents that can use this account, and the ones that stay with another account of its app: a new one never reaches an agent by itself. */
const takers = (account, overview) => agentsOf(overview).filter((a) => a.accountChoice?.[account.serviceKey] !== '!none' && canUse({ ...a, accountChoice: null }, { ...account, explicitAgentsOnly: false }));
const keptFrom = (account, overview) => takers(account, overview).filter((a) => !canUse(a, account));
/** The app of an account. */
const appOf = (account, overview) => appsOf(overview).find((app) => app.accounts.some((a) => a.id === account.id));

export default async function account(root, ui, route, tools) {
  const id = route.sub;
  const offer = route.params.get('signin') === '1';
  if (id !== 'new') await ui.load(OVERVIEW);
  let work = id === 'new' ? workOf('new') : arrive(ui, id, { offer });
  if (!work && id !== 'new') { await ui.fresh(OVERVIEW); work = arrive(ui, id, { offer }); }
  if (!work) return null;
  if (id === 'new' && work.id) history.replaceState(null, '', addressOf(work)); // its account is made now
  const s = { asking: false, ways: false, way: 'key', error: '', naming: false, gone: false, send: false, use: '', chose: false };
  let shown = '';

  /* ---------- the parts ---------- */

  const name = () => work.app.name;
  /** Loop and the app. paint() leaves it alone: draw() gives it its state. */
  const loop = (state, size = '') => h`<div class="ad-loop" data-keep data-key="loop:${size}:${name()}:${work.app.logo}" data-state="${state}">${infinity({ state, size, logo: work.app.logo, name: name() })}</div>`;
  const box = ({ state, size = '', text = '', buttons = [], more = '', foot = '', cls = '' }) => h`<div class="ad-box ${cls}"><div class="ad-mid ${size}">${loop(state, size)}${text ? h`<p role="status">${text}</p>` : ''}${buttons.length ? h`<div class="ad-bt">${buttons}</div>` : ''}${more}</div>${foot}</div>`;
  /** A small box under the buttons: more about it, and a text to copy. */
  const tip = (title, text, label, copy) => h`<div class="ad-co ${PRIVATE}"><div class="T wr"><b>${title}</b><s>${text}</s></div>${btn(label, { act: 'copy', kind: 'o', size: 'sm', data: { text: copy } })}</div>`;
  const main = (label, act, more = {}) => btn(label, { act, data: { focus: '' }, ...more });

  const canSend = () => s.send && Boolean(work.id) && !['stdio'].includes(accountOf(ui, work.id)?.transport) && accountOf(ui, work.id)?.place !== 'computer' && !accountOf(ui, work.id)?.isHubParent && !accountOf(ui, work.id)?.lent;
  const askName = () => h`<form class="ad-ft ad-who" data-form="send"><label class="IN"><input name="who" placeholder="Their name" aria-label="The name of the person" autocomplete="off" maxlength="60" data-focus></label>${btn('Make the link', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'send-no', kind: 'g', size: 'sm' })}</form>`;
  const sendFoot = (what = 'account') => (!canSend() ? '' : s.asking ? askName() : h`<div class="ad-ft">Is it the ${what} of another person?${lk('Send them a link', 'send')}</div>`);

  /* ---------- the pages ---------- */

  /** The name of an account that is one of several of its app, or ''. */
  const oneOf = (account, overview) => (account?.accountLabel && appOf(account, overview)?.count > 1 ? account.accountLabel : '');
  /** The box of the page of an app that works: a first thing to say to an agent, or what an agent needs to use it. */
  function tryIt(account, overview) {
    const which = account && whichOne(account, overview);
    if (which) return which;
    const tell = (small, big, button) => h`<div class="ad-try"><div><span>${small}</span><b>${big}</b></div>${button}</div>`;
    const agent = agentsOf(overview).find((a) => canUse(a, account));
    const mine = oneOf(account, overview);
    const say = `${TRY[work.app.id] || `What can you do with ${name()}?`}${mine ? ` Use ${mine}.` : ''}`;
    if (agent) return tell(`Try it. Say this to ${agent.name}:`, say, btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { text: say } }));
    if (account?.explicitAgentsOnly) return tell('No agent can use it yet.', 'Choose the agents that can', btn('Choose', { act: 'open', kind: 'o', size: 'sm' }));
    return tell('No agent can use it yet.', 'Add an agent', btn('Add', { href: '#agents/add', kind: 'o', size: 'sm' }));
  }
  /** The account that an agent uses: its id, or '*' = each one of the app. */
  const useOf = (agent, account) => agent.accountChoice?.[account.serviceKey] || '*';
  /** Another account of an app came: which one do the agents use? One click settles it. */
  function whichOne(account, overview) {
    const others = rivalsOf(account, appOf(account, overview)).filter((a) => a.id !== account.id);
    const agents = takers(account, overview);
    if (!others.length || !agents.length || account.explicitAgentsOnly || !(work.made || s.chose || keptFrom(account, overview).length)) return '';
    const first = firstOf(account, appOf(account, overview), overview);
    const other = others.includes(first) ? first : others[0];
    const alike = others.every((a) => appName(a) === appName(account));
    const label = (a) => a.accountLabel || (alike ? accountName(a) : appName(a));
    const uses = [...new Set(agents.map((agent) => useOf(agent, account)))];
    const ask = `Which account ${agents.length > 1 ? 'do your agents' : `does ${agents[0].name}`} use?`;
    return h`<div class="ad-try which"><b>${ask}</b>${segment([[other.id, label(other)], [account.id, label(account)], ['*', others.length > 1 ? 'All' : 'Both']], s.use || (uses.length === 1 ? uses[0] : ''), 'use', { label: ask })}</div>`;
  }
  /** With each account of the app and none named, an agent uses the one from before. */
  async function use(value) {
    const overview = ui.peek(OVERVIEW);
    const account = accountOf(ui, work.id);
    const key = account.serviceKey;
    const first = value === '*' ? firstOf(account, appOf(account, overview), overview)?.id : value;
    if (first && !accountOf(ui, first)?.defaultAccount) await ui.send('POST', pathOf(first, '/default-account'), {});
    for (const agent of takers(account, overview)) if (useOf(agent, account) !== value) await ui.send('PATCH', `/api/agents/${encodeURIComponent(agent.id)}`, { accountChoice: { ...agent.accountChoice, [key]: value } });
  }

  const doneRows = (account) => {
    if (!account) return '';
    const overview = ui.peek(OVERVIEW);
    const runsThere = account.place === 'computer' || account.transport === 'stdio';
    const who = whoCan(account, overview, 'No agents yet');
    const canTag = profilesOf(overview).length > 0 && !account.lent;
    return h`<div class="ad-set">
      ${runsThere ? h`<div class="ad-kv"><span>Runs on</span><b>${account.placeName || 'This computer'}</b></div>`
    : s.naming ? h`<form class="ad-kv" data-form="name"><span>Account</span><input class="inl" name="label" value="${account.accountLabel || ''}" placeholder="Main" aria-label="The name of this account" maxlength="60" autocomplete="off"></form>`
      : h`<div class="ad-kv"><span>Account</span><b>${accountName(account)}</b>${account.lent ? '' : h`<button type="button" class="J edit" data-act="rename" aria-label="Rename this account"></button>`}</div>`}
      ${canTag ? h`<button type="button" class="ad-kv" data-act="who" aria-expanded="false"><span>Who can use it</span><b>${who}</b>${icon('down')}</button>` : h`<div class="ad-kv"><span>Who can use it</span><b>${who}</b></div>`}
    </div>`;
  };
  const whoRows = () => {
    const account = accountOf(ui, work.id);
    const overview = ui.peek(OVERVIEW);
    const inIt = (p) => names(agentsOf(overview).filter((a) => a.enabled !== false && (isGeneral(p) ? isGeneral(a.profile) : a.profile === p)).map((a) => a.name)) || 'No agents yet';
    return h`<div class="ad-pf"><div class="R sm st"><i class="CK on" aria-hidden="true"></i><span class="T li"><b>General</b><s>${inIt('all')}. Always on</s></span></div>${checks(profilesOf(overview).map((p) => [p.id, p.name, inIt(p.id)]), new Set(account?.profiles || []), 'tag')}</div>`;
  };

  /** The title says that it does not answer: the line says what comes now. */
  const plain = (text) => (!text || /^It does not answer/.test(text) ? 'Loop asks it again by itself.' : text);

  const whose = () => { const which = oneOf(accountOf(ui, work.id), ui.peek(OVERVIEW)); return which ? `This is the account ${which}. ` : ''; };

  const VIEW = {
    opening: () => ({ title: `Sign in to ${name()}`, body: box({ state: 'loading', text: `Loop opens ${name()}.`, buttons: [btn('Cancel', { act: 'cancel', kind: 'g' })], foot: sendFoot() }) }),
    waiting: () => ({ title: `Sign in to ${name()}`, body: box({ state: 'loading', text: `The ${windowOf(work)} window is open. Loop waits here.`, buttons: [btn('Open it again', { act: 'again', kind: 'o' }), btn('Cancel', { act: 'cancel', kind: 'g' })], foot: sendFoot() }) }),
    adding: () => ({ title: `Loop adds ${name()}`, body: box({ state: 'loading', text: 'This can take a minute.', buttons: [btn('Cancel', { act: 'cancel', kind: 'g' })] }) }),
    checking: () => ({ title: `Sign in to ${name()}`, body: box({ state: 'loading', text: 'Loop looks if you are signed in.', buttons: [btn('Cancel', { act: 'cancel', kind: 'g' })] }) }),
    idle: () => ({ title: `Sign in to ${name()}`, body: box({ state: 'idle', text: h`${whose()}Your agents can use ${whose() ? 'it' : name()} when you are signed in.`, buttons: [main('Sign in', 'again'), btn('Not now', { act: work.made ? 'cancel' : 'leave', kind: 'g' })], foot: sendFoot() }) }),

    done() {
      const account = accountOf(ui, work.id);
      const overview = ui.peek(OVERVIEW);
      const next = work.next;
      return {
        title: `${name()} is ready`,
        body: h`<div class="ad-box"><div class="ad-mid done">${loop('done', 'md')}
          <div class="ad-w">
            ${next ? '' : h`${tryIt(account, overview)}${doneRows(account)}`}
          </div>
          ${next ? h`<p>Now sign in to ${next.name}.</p>` : ''}
          <div class="ad-bt">${next ? main(`Sign in to ${next.name}`, 'next') : main('Done', 'leave')}${next ? btn('Not now', { act: 'leave', kind: 'g' }) : h`${canHaveMore(account) ? btn('Add another account', { act: 'another', kind: 'g', size: 'ad-wide' }) : ''}${btn('Add another app', { href: '#add', kind: 'g', size: canHaveMore(account) ? 'ad-narrow' : '' })}`}</div>
        </div></div>`,
      };
    },

    problem: () => ({
      title: `${name()} is not connected`,
      body: box({
        state: 'error', size: 'md', cls: 'is-bad', text: work.problem || 'The sign-in was not complete. Try again.', buttons: [main('Try again', 'again'), btn('Use a different app', { act: 'different', kind: 'o' })],
        more: SAID_NO.has(work.code) ? tip('Must your company allow Loop?', `Send this to the person who runs ${windowOf(work)} at work.`, 'Copy the message', `Hello. I want to use ${name()} with Loop (useloop.sh), and our ${windowOf(work)} does not let me sign in. Can you please allow Loop?`)
          : work.said ? tip('What it said', work.said.slice(-200), 'Copy', work.said) : '',
        foot: work.code === 'broken' || work.quiet ? '' : sendFoot(),
      }),
    }),
    broken() {
      const problem = work.problem || inWords(accountOf(ui, work.id)?.lastError);
      return { title: `${name()} ${/^It answers/.test(problem) ? 'has a problem' : 'does not answer'}`, body: box({ state: 'error', size: 'md', cls: 'is-bad', text: plain(problem), buttons: [main('Try again', 'look'), btn('Open it', { act: 'open', kind: 'o' })] }) };
    },
    tools: () => ({ title: `${name()} has no tools yet`, body: box({ state: 'idle', size: 'md', text: `${accountOf(ui, work.id)?.hasOAuth ? 'The sign-in worked. ' : ''}Loop looks again by itself.`, buttons: [main('Look again', 'look'), btn('Remove', { act: 'remove', kind: 'g' })] }) }),
    off: () => ({ title: `${name()} is off`, body: box({ state: 'idle', size: 'md', text: 'Your agents cannot use it now.', buttons: [main('Turn it on', 'on'), btn('Not now', { act: 'leave', kind: 'g' })] }) }),
    asleep() {
      const account = accountOf(ui, work.id);
      const { text } = accountState(account || {});
      return { title: text === 'Not lent now' ? `${name()} is not lent now` : text, body: box({ state: 'idle', size: 'md', text: account?.place === 'computer' ? `${name()} runs on that computer. It works again when the computer is on.` : `Your agents cannot use ${name()} now.`, buttons: [main('Done', 'leave')] }) };
    },
    unsure: () => ({ title: `Did you sign in to ${name()}?`, body: box({ state: 'idle', size: 'md', text: 'Loop cannot see it from here.', buttons: [main('I signed in', 'sure'), btn('Try again', { act: 'again', kind: 'o' })] }) }),
    elsewhere: () => ({ title: `Do you know ${work.site}?`, body: box({ state: 'idle', size: 'md', text: `Its description says that ${name()} is there. Your key goes there, too.`, buttons: [main('Yes, connect it', 'there'), btn('Use a different app', { act: 'different', kind: 'o' })] }) }),
    first: () => ({ title: `Two quick steps for ${name()}`, body: box({ state: 'idle', size: 'md', text: `${name()} comes through Composio, with your own Composio account. Sign in to Composio one time, then to ${name()}. After that the other Popular apps are one click.`, buttons: [main('Start step 1', 'first'), btn('Use a different app', { act: 'different', kind: 'o' })] }) }),
    have() {
      const app = appsOf(ui.peek(OVERVIEW)).find((a) => a.accounts.some((m) => m.id === work.id));
      const good = (app?.accounts || []).filter((m) => accountState(m).state === 'works');
      const text = good.length > 1 ? `Its ${good.length} accounts work.` : good.length ? `${good[0].accountLabel || 'It'} works.` : 'Your agents cannot use it now.';
      return { title: `${name()} is in your Loop`, body: box({ state: good.length ? 'done' : 'idle', size: 'md', text, buttons: [main('Open', 'open'), canHaveMore(app?.main) ? btn('Add another account', { act: 'another', kind: 'o' }) : btn('Use a different app', { act: 'different', kind: 'o' })] }) };
    },

    key() {
      const way = work.save ? 'key' : s.way;
      if (work.hint === 'refused' && !s.error) s.error = refused();
      const website = accountOf(ui, work.id)?.websiteUrl || '';
      const key = KEY_PAGE[work.app.id] || (/^https:\/\//.test(website) ? website : '');
      const two = (n, label) => h`<div class="ad-two">${field({ label: 'Its name', name: `n${n}`, value: label, placeholder: 'X-Api-Key', mono: true })}${field({ label: 'The key', name: `v${n}`, type: 'password', mono: true })}</div>`;
      const body = {
        key: () => h`<div class="FD"><span class="ad-lb"><label for="ad-key">Your ${name()} key</label>${key ? h`<a class="lk" href="${key}" target="_blank" rel="noopener noreferrer">Where is it?</a>` : ''}</span><span class="IN mo ${s.error ? 'er' : ''}"><input type="password" id="ad-key" name="token" autocomplete="off" spellcheck="false" data-1p-ignore data-lpignore="true" data-focus></span></div>`,
        keys: () => h`${two(1, 'X-Api-Key')}${two(2, '')}`,
        login: () => h`${field({ label: 'The website where you sign in', name: 'origin', type: 'url', value: website, placeholder: 'https://', data: { focus: '' } })}<div class="ad-two">${field({ label: 'Email or user name', name: 'username' })}${field({ label: 'Password', name: 'password', type: 'password' })}</div>`,
        client: clientFields,
      }[way];
      return {
        title: `Connect ${name()}`,
        body: h`<div class="ad-box ${s.error ? 'is-bad' : ''}"><form class="ad-col ${PRIVATE}" data-form="${way}" data-key="form:${way}">
          ${loop(s.error ? 'error' : 'idle', way === 'key' ? '' : 'md')}
          ${s.ways ? h`<div class="ad-ways">${segment([['key', 'A key'], ['keys', 'Two keys'], ['login', 'A login'], ['client', 'An OAuth app']], way, 'way', { label: 'What it wants' })}</div>` : ''}
          ${body()}
          ${s.error ? h`<p class="er" role="alert">${s.error}</p>` : h`<p class="Q">${way === 'login' ? 'It goes to your Vault. An agent signs in with it and never sees it.' : way === 'client' ? 'The secret goes to your Vault.' : 'It goes to your Vault. Your agents use it by its name and never see it.'}</p>`}
          ${btn(way === 'client' ? 'Sign in' : way === 'login' ? 'Save' : 'Connect', { type: 'submit', size: 'lg fw' })}
        </form>${work.save || accountOf(ui, work.id)?.isHubParent ? '' : s.asking ? askName() : s.ways ? sendFoot('key') : h`<div class="PF"><span>Is it a login, or two keys?</span>${lk('Other ways', 'ways')}${canSend() ? h`<span class="z">Is it the key of another person?</span>${lk('Send them a link', 'send')}` : ''}</div>`}</div>`,
      };
    },
    client: () => ({
      title: `Connect ${name()}`,
      body: h`<div class="ad-box"><form class="ad-col ${PRIVATE}" data-form="client" data-key="form:client">${loop('idle', 'md')}${clientFields()}${s.error ? h`<p class="er" role="alert">${s.error}</p>` : h`<p class="Q">The secret goes to your Vault.</p>`}${btn('Sign in', { type: 'submit', size: 'lg fw' })}</form>${sendFoot()}</div>`,
    }),

    link() {
      const { link } = work;
      const left = link ? Math.max(0, Math.round((link.until - Date.now()) / 60000)) : 0;
      const who = link?.who || '';
      const they = who || 'The other person';
      if (!link?.url || !left) {
        return { title: 'The link is over', body: box({ state: 'idle', size: 'md', text: `${they} did not sign in to ${name()} yet.`, buttons: [main('Make a new link', 'new-link'), btn('Remove', { act: 'drop', kind: 'g' })] }) };
      }
      const say = `Please sign in to ${name()} for me: ${link.url}`;
      return {
        title: who ? `Send this to ${who}` : 'Send this link',
        body: h`<div class="ad-box"><div class="ad-col link ${PRIVATE}">${loop('loading')}<p role="status">${they} signs in to ${name()}, and your agents can use it.<br>Loop waits here.</p>
          ${command(link.url.replace(/^https?:\/\//, ''), { act: 'copy-link' })}
          <div class="ct mt">${btn('Text it', { kind: 'o', size: 'sm', icon: 'msg', href: `sms:?&body=${encodeURIComponent(say)}` })}${btn('Email it', { kind: 'o', size: 'sm', icon: 'mail', href: `mailto:?subject=${encodeURIComponent(`Sign in to ${name()}`)}&body=${encodeURIComponent(say)}` })}</div>
          <p class="Q c">${LOCAL.test(link.url) ? 'This Loop is on this computer, so the link works only here.' : `It works one time, for ${plural(left, 'minute')}. ${they} does not need a Loop.`}</p>
        </div><div class="PF"><span>You can leave this page. Home shows when ${who || 'the person'} is done.</span>${lk('Cancel the link', 'drop', { kind: 'm z' })}</div></div>`,
      };
    },
  };
  const refused = () => `${name()} did not accept the key. Copy it again. A space at the end is the usual cause.`;
  const clientFields = () => h`<p class="ad-p">${name()} knows Loop only by an app of your own. Make one at ${name()}, and give it this address:</p>${command(`${location.origin}/oauth/callback`)}${field({ label: 'Its client ID', name: 'clientId', mono: true, data: { focus: '' } })}${field({ label: 'Its client secret, if it has one', name: 'clientSecret', type: 'password', mono: true })}`;

  function draw() {
    if (s.gone) return;
    const { title, body } = (VIEW[work.state] || VIEW.idle)();
    ui.title(title);
    const at = `${work.state}:${work.id}`;
    const hadFocus = root.contains(document.activeElement);
    paint(root, sheet({ title, body }));
    const il = root.querySelector('.il');
    const state = /data-state="(\w+)"/.exec(String(body))?.[1] || '';
    if (il && state && il.dataset.state !== state) setInfinity(il, state);
    startInfinity(root);
    tools.ready(work.state === 'done' && !work.next);
    if (shown && at !== shown && (hadFocus || document.activeElement === document.body)) root.querySelector('[data-focus]')?.focus({ preventScroll: true });
    shown = at;
    const open = openIn(root.querySelector('.sh-b'));
    if (open) paint(open.el, whoRows());
  }
  const offWork = onWork((w) => {
    if (w !== work && w.id !== work.id) return; // another app ('' = a new one, and this page is #add/new)
    if (w !== work || w.state !== work.state) Object.assign(s, { asking: false, error: '', naming: false });
    work = w;
    draw();
  });

  /* ---------- what the person does ---------- */

  const sorry = (err) => ui.toast(err.message || 'That did not work.', { kind: 'err' });
  /** Saves a value of the account: on screen at once, and back when the server says no. */
  async function save(body) {
    const account = accountOf(ui, work.id);
    const was = { ...account };
    Object.assign(account, body);
    draw();
    try { await ui.send('PATCH', pathOf(work.id), body); } catch (err) { Object.assign(account, was); draw(); sorry(err); }
  }
  const leave = () => ui.go(ui.lastPlace());

  acts(root, {
    again(hit) { const wait = again(ui, work); if (wait) busy(hit, () => wait).catch(sorry); },
    cancel: () => cancel(ui, work),
    different: () => cancel(ui, work, { to: work.from.startsWith('#add') ? work.from : '#add' }),
    leave,
    open: () => ui.go(`#home?app=${encodeURIComponent(work.id)}`),
    sure: () => change(work, 'done'),
    there: () => { work.sure = true; again(ui, work); },
    first: () => addComposio(ui, work),
    next: () => addApp(ui, work.next),
    another: () => anotherAccount(ui, accountOf(ui, work.id)),
    look: (hit) => busy(hit, async () => { if (!await lookAgain(ui, work)) ui.toast(`${name()} is not ready yet.`, { kind: 'err' }); }).catch(sorry),
    remove: (hit) => busy(hit, () => removeIt(ui, work)).catch(sorry),
    on: (hit) => busy(hit, async () => { await ui.send('POST', pathOf(work.id, '/toggle'), { enabled: true }); await ui.fresh(OVERVIEW); change(work, 'done'); }).catch(sorry),
    copy: (hit) => ui.copy(hit.dataset.text),
    async use(hit) {
      const { value } = hit.dataset;
      Object.assign(s, { use: value, chose: true });
      draw();
      await use(value).catch(sorry);
      await ui.fresh(OVERVIEW).catch(() => null);
      if (s.use === value) s.use = '';
      draw();
    },
    rename: () => { s.naming = true; draw(); const input = root.querySelector('[name=label]'); input?.focus(); input?.select(); },
    who: (hit) => openRow(hit, () => whoRows()),
    tag: (hit) => {
      const account = accountOf(ui, work.id);
      const on = hit.getAttribute('aria-checked') !== 'true';
      const rest = (account.profiles || []).filter((p) => p !== hit.dataset.value && !isGeneral(p));
      save({ profiles: ['all', ...rest, ...(on ? [hit.dataset.value] : [])] });
    },
    ways: () => { Object.assign(s, { ways: true, way: 'keys', error: '' }); draw(); },
    way: (hit) => { Object.assign(s, { way: hit.dataset.value, error: '' }); draw(); root.querySelector('[data-focus]')?.focus(); },
    send: () => { s.asking = true; draw(); root.querySelector('[name=who]')?.focus(); },
    'send-no': () => { s.asking = false; draw(); root.querySelector('[data-act=send]')?.focus(); },
    'new-link': (hit) => busy(hit, () => sendLink(ui, { work, who: work.link?.who || '' })).catch(sorry),
    'copy-link': () => ui.copy(work.link.url, 'The link is copied'),
    drop: (hit) => busy(hit, () => dropLink(ui, work)).catch(sorry),
  });

  const text = (form, key) => String(new FormData(form).get(key) || '').trim();
  const FORM = {
    send: (form, button) => busy(button, () => sendLink(ui, { work, who: text(form, 'who') })),
    async name(form) {
      const label = text(form, 'label');
      s.naming = false;
      if (label === (accountOf(ui, work.id)?.accountLabel || '')) { draw(); return; }
      await save({ accountLabel: label });
    },
    key: (form, button) => keep(button, form, { token: text(form, 'token') }),
    keys(form, button) {
      const headersPatch = Object.fromEntries([1, 2].map((n) => [text(form, `n${n}`), text(form, `v${n}`)]).filter(([k, v]) => k && v));
      if (Object.keys(headersPatch).some((k) => /[\s:]/.test(k))) { s.error = 'The name of a key has no spaces.'; draw(); return undefined; }
      return keep(button, form, Object.keys(headersPatch).length ? { headersPatch } : { token: '' });
    },
    async login(form, button) {
      const body = { origin: text(form, 'origin'), username: text(form, 'username'), password: String(new FormData(form).get('password') || '') };
      const missing = ['origin', 'password'].find((key) => !body[key]);
      if (missing) { form.elements[missing].focus(); return; }
      await busy(button, () => ui.send('POST', pathOf(work.id, '/login'), body));
      ui.toast('The login is in your Vault');
      leave();
    },
    client(form) {
      const body = { clientId: text(form, 'clientId'), clientSecret: text(form, 'clientSecret') };
      if (body.clientId) saveClient(ui, work, body);
      else form.elements.clientId.focus();
    },
  };
  /** Gives the app its key. The key is in the form and in this call, and nowhere else. */
  async function keep(button, form, body, rebind = false) {
    if (!body.token && !body.headersPatch) { form.querySelector('input')?.focus(); return; }
    s.error = '';
    work.hint = '';
    let end = '';
    try {
      end = await busy(button, () => saveKey(ui, work, body, { rebind, host: form }));
    } catch (err) {
      if (!rebind && err.status === 409 && /BINDING|SINK/.test(err.data?.code || '')) { otherSite(form, body, err.data); return; }
      if (err.status === 401) end = 'refused';
      else s.error = inWords(err.message);
    }
    if (end === 'refused') s.error = refused();
    if (s.error) { draw(); form.querySelector('[type=password]')?.select(); }
  }
  /** "Send your Stripe key to acme.com?": the key of the Vault may go to one site only. */
  function otherSite(form, body, data) {
    const site = (url) => String(url || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    form.querySelector('.ad-q')?.remove();
    const ask = document.createElement('div');
    ask.className = 'ad-q';
    ask.setAttribute('role', 'alertdialog');
    ask.innerHTML = String(h`${tile('key')}<div class="T wr"><b>Send your ${name()} key to ${site(data.destination) || 'this site'}?</b><s>You saved it for ${site(data.website) || 'another site'}.</s><span class="BS">${btn('Keep it', { size: 'sm' })}${btn('Send it', { kind: 'rd', size: 'sm' })}</span></div>`);
    const [no, yes] = ask.querySelectorAll('button');
    no.addEventListener('click', () => ask.remove());
    yes.addEventListener('click', () => { ask.remove(); keep(form.querySelector('[type=submit]'), form, body, true).catch(sorry); });
    form.append(ask);
    no.focus();
  }
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const run = FORM[e.target.dataset.form];
    Promise.resolve(run?.(e.target, e.target.querySelector('[type=submit]'))).catch(sorry);
  });
  root.addEventListener('focusout', (e) => { if (e.target.name === 'label' && s.naming) FORM.name(e.target.form).catch(sorry); });
  root.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (s.naming) s.naming = false;
    else if (s.asking) s.asking = false;
    else return;
    e.preventDefault();
    draw();
  });

  /* ---------- the page ---------- */

  draw();
  ui.load('/api/people', (got) => { s.send = got?.available !== false; draw(); }).catch(() => {});
  if (work.id && (work.state === 'idle' || work.state === 'key')) findLink(ui, work).then((at) => { if (at === 'waits' && (work.state === 'idle' || work.state === 'key')) change(work, 'link'); });
  const clock = setInterval(() => { if (work.state === 'link') draw(); }, 30000);

  return {
    async refresh(kinds) {
      if (![...kinds].some((k) => ['apps', 'agents', 'profiles', 'all'].includes(k))) return;
      await ui.fresh(OVERVIEW).catch(() => null);
      if (s.gone) return;
      if (work.state === 'link' && work.hub && await findLink(ui, work) === 'used') change(work, 'done');
      else settle(ui, work);
      draw();
    },
    route: (next) => next.sub === work.id && next.sub !== '' && !next.params.has('signin') && (draw(), true),
    busy: () => AT_WORK.has(work.state) || s.naming || s.asking,
    shown: () => startInfinity(root),
    destroy() { s.gone = true; clearInterval(clock); offWork(); },
  };
}
