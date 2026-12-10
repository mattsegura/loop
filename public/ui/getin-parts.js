// What the pages before Loop share: the sign-in (getin.js), the first steps (getin-welcome.js), an agent or a
// computer that wants to connect (getin-agent.js, getin-computer.js), the page of a link for an agent (agent-link.js).
import { btn, h } from './kit.js';

const { navigator: nav = {}, location: at = {} } = globalThis; // a test in Node has none

const MAC = /Mac/.test(nav.platform || '') && !(nav.maxTouchPoints > 1);
export const PHONE = /Android|iPhone|iPad/.test(nav.userAgent || '') || (/Mac/.test(nav.platform || '') && !MAC);
/** "This Mac", in the middle of a sentence: "this computer" when it is not a Mac, "one computer" on a phone. */
export const thisComputer = MAC ? 'This Mac' : PHONE ? 'one computer' : 'this computer';
/** The same at the start of a sentence. */
export const ThisComputer = MAC ? 'This Mac' : 'This computer';

/** Loop runs on the computer that shows this page. */
export const onThisComputer = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(at.hostname || '');

const WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];
/** 3 → "three". From 11 on: the number. */
export const inWords = (n) => WORDS[n] || String(n);

/** This account can use Loop now. `billing` is GET /api/billing. Hosted Loop is free (2026-12-10), so the server's
 *  loopConnectActive is true for every hosted account; a Loop that sells no plans is always open. */
export const hasPlan = (billing) => !billing?.billingEnabled || Boolean(billing.invited || billing.loopConnectActive);

/** Numbered steps: steps([['Copy this', command('…')], ['Say yes', 'Your agent asks you one time.']]). */
export const steps = (all) => h`<ol class="gi-st">${all.map(([title, what], i) => h`<li><i class="F p" aria-hidden="true">${i + 1}</i><div><b>${title}</b>${typeof what === 'string' ? h`<p>${what}</p>` : what}</div></li>`)}</ol>`;

/** The three named steps under the first steps: 1 Your agent, 2 Its first app, 3 Try it. */
const STEP_NAMES = ['Your agent', 'Its first app', 'Try it'];
export const dots = (now) => h`<ol class="gi-dt" aria-label="Step ${now} of 3">${STEP_NAMES.map((name, i) => h`<li class="${i + 1 === now ? 'y' : i + 1 < now ? 'k' : ''}"${i + 1 === now ? ' aria-current="step"' : ''}>${i + 1} ${name}</li>`)}</ol>`;

/** A line to say to an agent: sayThis('Try it. Say this to Cursor:', 'What is new in my inbox?'). The click gives data-act "copy". */
export const sayThis = (label, line) => h`<div class="L"><div class="R st"><div class="T wr"><s>${label}</s><b>${line}</b></div>${btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { text: line } })}</div></div>`;

/** One state of these pages: an icon or a face, what it is, what to do now. */
export const state = ({ lead, title, text = '', more = '', action = '' }) => h`<div class="gi-x" role="status">${lead}<b>${title}</b>${text ? h`<p>${text}</p>` : ''}${more}${action ? h`<div class="ct">${action}</div>` : ''}</div>`;
