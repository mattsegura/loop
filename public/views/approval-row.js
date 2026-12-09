// One approval in Home "Needs you" (Doop frame C2): the logo of the agent that asked, what it wants,
// a tag (Ask, Guard) with the agent and the time, then Deny and Allow once. Everything else shows
// under it, only when the user opens the line.
// This row is the only place where the owner approves a request. Away from Home, the page shows one
// short line that links here (renderApprovalBanner in app.js), never the request itself.
// A request that uses a Vault secret (a card, a key) is not approved from the closed line: its button
// says Review and opens the details first, so the owner sees the recipient and the amount before the
// OK (audit finding G7-02). setHomeApprovalOpen (approval-rows.js) turns Review into Approve.
// The helpers from app.js come in `helpers`, so a test can draw a row with the live code.
import { esc } from '../core/utils.js';

const CHEVRON = '<svg class="hm-ap-chev" width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 8l5 5 5-5"/></svg>';

// A call that waits because "Other computers" of an account on a computer is Ask (lib/loop-connect.mjs
// relayAskText). The owner can answer "Always allow": it sets Other computers to Allow for that account.
// Only the Loop that keeps the computers can do that; GET /api/approvals says so (`otherComputersAllow`).
let otherComputersAllow = false;
export function setOtherComputersAllow(on) {
  otherComputersAllow = on === true;
}
export function canAllowOtherComputers(item) {
  return Boolean(
    otherComputersAllow && item && item.kind === 'run' && !item.guard &&
    item.detail?.rule === 'remote_access:ask_approval',
  );
}

/** True when the request sends a Vault secret: the owner must open it before the OK. */
export function approvalNeedsLook(item) {
  if (!item || item.guard) return false;
  const refs = item.detail?.referencedSecrets;
  return Array.isArray(refs) ? refs.length > 0 : Boolean(refs);
}

// The Vault kinds in words, for "Why it asks".
const VAULT_KINDS = { card: 'cards', api_key: 'API keys', login: 'logins', note: 'notes' };

/**
 * Why Loop asks, from the rule that matched (`detail.rule`, lib/policies.mjs): the mode (Ask or Guard) and
 * what the rule is on. Null when the rule says nothing the owner can use; the row then shows the reason.
 */
export function approvalWhy(item) {
  const rule = String(item?.detail?.rule || '');
  const conn = String(item?.detail?.connection || '').trim();
  const target = String(item?.target || '');
  const tool = target.includes('__') ? target.split('__').slice(1).join('__') : '';
  const mode = item?.guard ? 'Guard' : 'Ask';
  const after = (prefix) => rule.slice(prefix.length);
  if (rule === 'remote_access:ask_approval') return { mode: 'Ask', on: 'Other computers, for this account' };
  if (rule === 'default') return { mode, on: 'every tool (the default)' };
  if (rule.startsWith('tool:')) return { mode, on: [conn, tool].filter(Boolean).join(' · ') || 'this tool' };
  if (rule.startsWith('connection:')) return { mode, on: conn || 'this connection' };
  if (rule.startsWith('secret:')) return { mode, on: `the Vault item ${after('secret:')}` };
  if (rule.startsWith('vaultType:')) return { mode, on: `Vault ${VAULT_KINDS[after('vaultType:')] || after('vaultType:')}` };
  if (rule.startsWith('action:')) return { mode, on: `the action “${after('action:')}”` };
  if (rule.startsWith('argRule:')) return { mode, on: 'a rule for these inputs' };
  if (rule === 'paymentTool') return { mode, on: 'payments' };
  if (rule === 'item') return { mode, on: 'this item' };
  return null;
}

/**
 * The HTML of one approval row.
 * `when` is how long ago it was asked ("just now", "5m"); `mark` is the agent logo HTML.
 */
export function approvalRowHtml(item, { open = false, busy = false, mark = '', when = '', helpers }) {
  const {
    isAddQuestion,
    isDeleteApproval,
    isInternalApprovalTarget,
    extractApprovalDestination,
    cleanDisplayDestination,
    renderApprovalDetail,
    humanApprovalReason,
    alwaysAllowActionName,
    alwaysAllowActionLabel,
    canAlwaysAllowConnection,
    canAlwaysAllowApproval,
    approvalConnectionName,
  } = helpers;
  const title = String(item.title || item.target || 'Approval requested');
  const addAsk = isAddQuestion(item);
  const isDel = isDeleteApproval(item);
  const showTarget = Boolean(
    item.target &&
    !addAsk &&
    !isInternalApprovalTarget(item.target) &&
    !title.includes(String(item.target)),
  );
  const rawDestination = extractApprovalDestination(item.detail);
  const destination = cleanDisplayDestination(rawDestination, { isDelete: isDel });
  const accountLabel = typeof item.detail?.account === 'string' && item.detail.account.trim()
    ? item.detail.account.trim()
    : '';
  const showAccountBanner = Boolean(accountLabel && !title.toLowerCase().includes(accountLabel.toLowerCase()));
  const detail = renderApprovalDetail(item.detail, { isDelete: isDel });
  const reasonText = humanApprovalReason(item.reason);
  const more = showTarget || detail || reasonText;
  // The detail box puts the destination at its top. Then the line above it is not needed.
  const destInDetail = typeof detail === 'string' && (detail.includes('<dt>Destination</dt>') || detail.includes('<dt>Source</dt>'));
  const allowAction = alwaysAllowActionName(item);
  const agentName = item.agentName || 'An agent';
  const asked = when === 'just now' ? 'asked just now' : when ? `asked ${when} ago` : 'asked';
  // Other computers is Ask: the row has "Always allow", "Deny" and "Allow once".
  const otherAsk = canAllowOtherComputers(item);
  // The three answers to an ask: Allow once, Deny and Always allow. A Guard request opens first: its yes
  // needs the Vault PIN (handleApprovalDecision opens the dialog), and its Deny is in there.
  const okLabel = item.guard ? 'Open' : addAsk ? 'Add' : 'Allow once';
  const tag = item.guard ? 'Guard' : addAsk ? 'Add' : 'Ask';
  const whenText = when === 'just now' ? 'just now' : when ? `${when} ago` : '';
  const sub = [agentName, accountLabel, whenText].filter(Boolean).join(' · ');
  const needsLook = approvalNeedsLook(item);
  const review = needsLook && !open;
  const id = esc(item.id);
  const off = busy ? 'disabled' : '';
  // handleApprovalDecision (approval-banner.js) sends "other_computers" for this kind of request.
  const alwaysOther = otherAsk
    ? `<button type="button" class="vd-act" data-hm-approve-always="${id}" title="Sets Other computers to Allow for this account" ${off}>Always allow</button>`
    : '';
  const always = [
    alwaysOther,
    allowAction ? `<button type="button" class="vd-act" data-hm-approve-always-action="${id}" title="Approve and turn on automatic mode for this action" ${off}>${esc(alwaysAllowActionLabel(allowAction))}</button>` : '',
    canAlwaysAllowConnection(item) ? `<button type="button" class="vd-act" data-hm-approve-always-conn="${id}" title="Stop asking for any tool on this connection" ${off}>Always allow ${esc(approvalConnectionName(item))}</button>` : '',
    canAlwaysAllowApproval(item) ? `<button type="button" class="vd-act" data-hm-approve-always="${id}" ${off}>Always allow</button>` : '',
  ].filter(Boolean).join('');
  const dId = `hm-ap-d-${String(item.id).replace(/[^a-z0-9_-]/gi, '')}`;
  // With the first sentence (frame C3), the agent, the account and the tool are in it: no rows for them.
  const hasSay = Boolean(String(item.detail?.connection || '').trim() && String(item.target || '').includes('__'));
  // Frame C3: one sentence says who wants what, with which account.
  const conn = String(item.detail?.connection || '').trim();
  const tool = String(item.target || '').includes('__') ? String(item.target).split('__').slice(1).join('__') : '';
  const say = hasSay && conn && tool
    ? `${esc(agentName)} wants to run <b>${esc(conn)} · ${esc(tool)}</b>${accountLabel ? ` with the <b>${esc(accountLabel)}</b> account` : ''}.`
    : '';
  const why = approvalWhy(item);
  // "Always allow" writes a rule for every agent (lib/routes/approvals-and-policies.mjs): the note says so.
  const alwaysNote = canAlwaysAllowApproval(item) && conn && tool
    ? `Always allow: every agent can run ${conn} · ${tool} with no ask.`
    : '';
  const alwaysCount = (always.match(/<button /g) || []).length;
  const alwaysHtml = alwaysCount > 1
    ? `<details class="hm-ap-always"><summary class="btn sm">Always allow</summary><div class="hm-ap-menu">${always}</div></details>`
    : always.replace('class="vd-act"', 'class="btn sm"');
  const detailRows = [
    hasSay ? '' : `<div class="vd-row"><span class="vd-k">Agent</span><span class="vd-v">${esc(agentName)} · ${esc(asked)}</span></div>`,
    showAccountBanner && !hasSay ? `<div class="vd-row"><span class="vd-k">Account</span><span class="vd-v">${esc(accountLabel)}</span></div>` : '',
    showTarget && !hasSay ? `<div class="vd-row"><span class="vd-k">Tool</span><span class="vd-v mono">${esc(item.target)}</span></div>` : '',
    destination && !destInDetail ? `<div class="vd-row"><span class="vd-k">${isDel ? 'Source' : 'Target'}</span><span class="vd-v${isDel ? '' : ' mono'}">${esc(destination)}</span></div>` : '',
  ].filter(Boolean).join('');
  return `
        <li class="hm-ap${open ? ' is-open' : ''}" data-hm-ap="${id}"${needsLook ? ' data-needs-look' : ''}>
          <div class="row ctl-row hm-need hm-ap-row">
            <span class="hm-lane hm-ap-lane" title="${esc(agentName)}">${mark}</span>
            <button type="button" class="hm-ap-open" data-hm-ap-open="${id}" aria-expanded="${open}" aria-controls="${dId}">
              <span class="hm-ap-tx">
                <span class="t">${esc(title)}</span>
                <span class="hm-need-d"><span class="hm-tag ${item.guard ? 'is-no' : 'is-warn'}">${esc(tag)}</span>${esc(sub)}</span>
              </span>
              <span class="sr-only">, ${esc(asked)}</span>
              ${CHEVRON}
            </button>
            <div class="hm-acts">
              ${otherAsk ? `<button type="button" class="btn sm" data-hm-approve-always="${id}" title="Sets Other computers to Allow for this account" ${off}>Always allow</button>` : ''}
              ${item.guard ? '' : `<button type="button" class="btn sm" data-hm-deny="${id}" ${off}>${addAsk ? 'Not now' : 'Deny'}</button>`}
              ${item.guard
                ? `<button type="button" class="btn sm" data-hm-ap-open="${id}" data-hm-guard-open aria-controls="${dId}" ${off}>Open</button>`
                : `<button type="button" class="btn sm${isDel ? '' : ' fill'}" data-hm-approve="${id}" data-ok-label="${esc(okLabel)}"${review ? ' data-hm-review' : ''} ${off}>${review ? 'Review' : esc(okLabel)}</button>`}
            </div>
          </div>
          <div class="hm-ap-d" id="${dId}" ${open ? '' : 'hidden'}>
            ${say ? `<p class="hm-ap-say">${say}</p>` : ''}
            <div class="vd">
              ${reasonText && !why ? `<p class="vd-note">${esc(reasonText)}</p>` : ''}
              ${otherAsk ? '<p class="vd-note">“Always allow” sets Other computers to Allow for this account.</p>' : ''}
              ${detailRows}
              ${detail || ''}
            </div>
            ${why ? `<p class="hm-ap-why">Why it asks: <b>${esc(why.mode)}</b> on ${esc(why.on)}</p>` : ''}
            ${item.guard ? `<div class="hm-ap-pin ph-no-record ph-no-capture" data-hm-guard-pin="${id}"></div>` : ''}
            <div class="hm-ap-foot">
              <button type="button" class="btn sm ghost" data-hm-deny="${id}" ${off}>${addAsk ? 'Not now' : 'Deny'}</button>
              ${item.guard ? '' : alwaysHtml}
              ${item.guard ? '' : `<button type="button" class="btn sm${isDel ? '' : ' fill'}" data-hm-approve="${id}" data-ok-label="${esc(okLabel)}" ${off}>${esc(okLabel)}</button>`}
            </div>
            ${item.guard ? '<p class="hm-ap-note">Guard asks every time. Only you can take it off, with your Vault PIN.</p>' : alwaysNote ? `<p class="hm-ap-note">${esc(alwaysNote)}</p>` : ''}
          </div>
        </li>`;
}
