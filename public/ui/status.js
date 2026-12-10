// What goes on in Loop now, for the menu: how many things need the person, which agents are at work, and the
// line of an agent that waits for a yes. It reads the same answers that the pages load (ui/data.js).
import { isAtWork } from './facts.js';
import { needsOf } from './needs.js';

export const OVERVIEW = '/api/overview';
export const APPROVALS = '/api/approvals';
const PLAN = '/api/billing';

export function startStatus({ data, shell, isSignedIn, section }) {
  let soon = null;
  let clock = null;

  const draw = () => {
    if (!isSignedIn()) return;
    const overview = data.peek(OVERVIEW);
    const asks = data.peek(APPROVALS);
    shell.setAtWork((overview?.agentKeys || []).filter(isAtWork));
    shell.setNeeds(needsOf(overview, asks, { billing: data.peek(PLAN) }).length);
    const first = asks?.pending?.[0];
    const here = section();
    if (!first || here === 'home' || here === 'approvals' || document.body.classList.contains('bare')) { shell.hideAsk(); return; }
    const agent = (overview?.agentKeys || []).find((a) => a.id === first.agentId) || { name: first.agentName || 'An agent' };
    const more = asks.pending.length - 1;
    shell.showAsk({ id: first.id, agent, text: more ? `and ${more} more wait` : 'waits', tail: ' for you', href: `#approvals?id=${encodeURIComponent(first.id)}` });
  };
  data.watch(OVERVIEW, draw);
  data.watch(APPROVALS, draw);
  data.watch(PLAN, draw);

  const ask = (url) => data.fresh(url).catch(() => {});
  return {
    /** Something changed (a Set of kinds). */
    refresh(kinds) {
      if (!isSignedIn()) return;
      ask(APPROVALS);
      if ([...kinds].some((k) => k !== 'approvals')) {
        clearTimeout(soon);
        soon = setTimeout(() => ask(OVERVIEW), section() === 'home' ? 0 : 1200);
      }
    },
    /** Another page is on screen. */
    place() {
      if (data.peek(OVERVIEW) === undefined) ask(OVERVIEW);
      if (data.peek(APPROVALS) === undefined) ask(APPROVALS);
      draw();
      clearInterval(clock);
      clock = setInterval(draw, 30000); // an agent that does nothing for 3 minutes is at work no more
    },
    clear() {
      clearTimeout(soon);
      clearInterval(clock);
      shell.setNeeds(0);
      shell.setAtWork([]);
      shell.hideAsk();
      shell.setVaultOpen(false);
    },
  };
}
