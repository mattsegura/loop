// Loop's loader: a line runs along the infinity sign between Loop and an app. It turns green when it works.
//   host.innerHTML = infinity({ logo: '/catalog-logos/gmail.svg', name: 'Gmail' });  startInfinity(host);
//   setInfinity(host, 'done');   // or 'error', 'idle', 'loading'
import { h, logoSrc, raw, newId } from './kit.js';

const THIN = 'M774 20C730 25 697 38 657 65C632 82 611 102 583 135C571 148 555 169 543 184C538 192 533 197 533 197C532 197 526 190 519 181C486 141 453 105 432 87C391 52 346 31 296 25C245 19 196 23 156 38C96 59 51 109 31 173C19 214 17 267 25 311C32 344 45 375 64 400C100 449 147 476 206 483C217 484 240 485 252 484C295 480 328 467 374 437C390 427 399 419 420 401C436 388 470 357 485 343C490 338 495 334 497 333C499 331 497 329 514 348C551 390 590 425 623 445C634 452 656 462 668 466C687 473 708 478 729 480C748 482 784 481 807 477C868 467 921 438 961 391C1002 344 1022 284 1020 219C1018 177 1008 141 987 109C953 58 907 31 838 22C829 20 781 19 774 20ZM240 69C263 71 290 80 311 94C335 110 361 137 382 169C384 173 405 202 428 235C468 292 470 294 469 296C467 299 455 314 446 324C416 356 381 385 349 405C304 431 257 441 215 432C193 428 171 417 153 402C145 396 132 383 125 375C107 352 94 323 89 293C86 274 85 244 88 220C95 167 115 126 150 97C170 80 192 71 215 69C223 68 226 68 240 69ZM799 69C835 71 863 84 889 108C918 137 933 169 939 215C941 226 941 264 939 278C933 328 916 366 887 395C873 409 859 418 842 424C804 436 754 428 710 402C689 390 670 376 656 362C647 353 598 293 578 266C567 252 557 237 557 235C557 234 572 214 583 200C597 182 606 172 623 156C677 102 729 72 778 69C785 69 792 69 799 69Z';
const LOOP = 'M278 50C372 50 430 164 512 262C594 360 657 451 749 451C877 451 980 361 980 249C980 139 877 49 749 49C657 49 594 164 512 262C430 360 372 456 278 456C154 456 53 365 53 252C53 140 154 50 278 50Z';
const MARK = 'M60 2815 c0 -19 6 -26 28 -31 100 -21 169 -73 204 -152 43 -97 47 -164 48 -804 0 -380 -4 -636 -11 -685 -11 -84 -35 -148 -74 -199 -27 -35 -107 -77 -167 -88 -31 -6 -38 -11 -38 -30 0 -13 7 -27 16 -30 23 -9 1527 -7 1541 2 17 11 99 520 85 534 -18 18 -39 2 -61 -46 -55 -126 -167 -237 -298 -297 -124 -57 -211 -73 -393 -74 -236 0 -243 6 -260 242 -12 170 -13 1123 -1 1290 16 209 65 279 234 328 49 14 57 20 57 41 l0 24 -455 0 -455 0 0 -25z';

/** state: loading, done, error or idle. size: '' (360px) or 'md' (272px). */
export function infinity({ state = 'loading', logo = '', name = '', size = '', label = '' } = {}) {
  const a = newId('il'); const b = newId('il');
  const src = logoSrc({ logo, name });
  return h`<div class="il" data-state="${state}" data-size="${size}" role="img" aria-label="${label || (name ? `Loop connects to ${name}` : 'Loop')}"><svg class="il-svg" viewBox="0 0 1040 504" fill="none" aria-hidden="true"><defs><mask id="${a}" maskUnits="userSpaceOnUse" x="0" y="0" width="1040" height="504"><path fill="#fff" fill-rule="evenodd" stroke="#000" stroke-width="26" d="${raw(THIN)}"/></mask><mask id="${b}" maskUnits="userSpaceOnUse" x="0" y="0" width="1040" height="504"><path class="il-reveal" pathLength="100" fill="none" stroke="#fff" stroke-width="140" d="${raw(LOOP)}"/></mask></defs><g class="il-form" mask="url(#${b})"><rect class="il-shape" width="1040" height="504" mask="url(#${a})"/></g><g class="il-br"><path class="il-line" pathLength="100" d="${raw(LOOP)}"/><path class="il-ink" d=""/></g><path class="il-cut" pathLength="100" d="${raw(LOOP)}"/></svg><span class="il-tile il-a"><svg viewBox="3 3 170 210" aria-hidden="true"><g transform="translate(0,289) scale(.1,-.1)"><path fill="currentColor" d="${raw(MARK)}"/></g></svg></span><span class="il-tile il-b">${src ? h`<img src="${src}" alt="">` : h`<b>${(name || '?').trim().slice(0, 1).toUpperCase()}</b>`}</span></div>`;
}

const STROKE = { turn: 2600, share: 0.64, thin: 1.6, thick: 11, steps: 180 };

/** Runs the line. It stops by itself when the loader leaves the page or is no longer loading. */
export function startInfinity(root) {
  for (const il of root.matches?.('.il') ? [root] : root.querySelectorAll('.il')) {
    const line = il.querySelector('.il-line');
    const ink = il.querySelector('.il-ink');
    if (!line || !ink || il.dataset.runs) continue;
    il.dataset.runs = '1';
    let len = 0;
    try { len = line.getTotalLength(); } catch { /* not drawn yet: the plain line turns by CSS */ }
    const still = Boolean(globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
    if (!len) { delete il.dataset.runs; continue; }
    line.style.visibility = 'hidden';
    const at = (d) => line.getPointAtLength(((d % len) + len) % len);
    const draw = (t) => {
      if (!il.isConnected || il.dataset.state !== 'loading') { delete il.dataset.runs; return; }
      const head = (still ? 0 : (t / STROKE.turn) * len) + len * 0.3;
      const left = []; const right = [];
      let w = 0;
      for (let i = 0; i <= STROKE.steps; i += 1) {
        const k = i / STROKE.steps;
        const d = head - len * STROKE.share * (1 - k);
        const a = at(d - 3); const p = at(d); const b = at(d + 3);
        const dx = b.x - a.x; const dy = b.y - a.y; const m = Math.hypot(dx, dy) || 1;
        w = STROKE.thin + STROKE.thick * Math.sin((k * Math.PI) / 2);
        left.push(`${(p.x - (dy / m) * w).toFixed(2)} ${(p.y + (dx / m) * w).toFixed(2)}`);
        right.push(`${(p.x + (dy / m) * w).toFixed(2)} ${(p.y - (dx / m) * w).toFixed(2)}`);
      }
      ink.setAttribute('d', `M${left.join('L')}A${w} ${w} 0 0 0 ${right[STROKE.steps]}L${right.reverse().join('L')}Z`);
      if (!still) requestAnimationFrame(draw);
    };
    requestAnimationFrame(draw);
  }
}

/** done: the sign draws itself in green. error: it turns red, with a cut. */
export function setInfinity(root, state) {
  for (const il of root.matches?.('.il') ? [root] : root.querySelectorAll('.il')) {
    il.dataset.state = state;
    if (state === 'loading') startInfinity(il);
  }
}
