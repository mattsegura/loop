// The Loop infinity as a loader (Catalog screens): the Loop "L" in the left lobe and a service in the
// right one. loading = a white brush stroke runs around; done = the logo shape draws once, then turns green;
// error = a red shape with a cut; idle = the quiet shape. The shapes come from public/logo.svg.
// No inline styles: the page has style-src 'self'.

const SHAPE = 'M774 20C730 25 697 38 657 65C632 82 611 102 583 135C571 148 555 169 543 184C538 192 533 197 533 197C532 197 526 190 519 181C486 141 453 105 432 87C391 52 346 31 296 25C245 19 196 23 156 38C96 59 51 109 31 173C19 214 17 267 25 311C32 344 45 375 64 400C100 449 147 476 206 483C217 484 240 485 252 484C295 480 328 467 374 437C390 427 399 419 420 401C436 388 470 357 485 343C490 338 495 334 497 333C499 331 497 329 514 348C551 390 590 425 623 445C634 452 656 462 668 466C687 473 708 478 729 480C748 482 784 481 807 477C868 467 921 438 961 391C1002 344 1022 284 1020 219C1018 177 1008 141 987 109C953 58 907 31 838 22C829 20 781 19 774 20ZM240 69C263 71 290 80 311 94C335 110 361 137 382 169C384 173 405 202 428 235C468 292 470 294 469 296C467 299 455 314 446 324C416 356 381 385 349 405C304 431 257 441 215 432C193 428 171 417 153 402C145 396 132 383 125 375C107 352 94 323 89 293C86 274 85 244 88 220C95 167 115 126 150 97C170 80 192 71 215 69C223 68 226 68 240 69ZM799 69C835 71 863 84 889 108C918 137 933 169 939 215C941 226 941 264 939 278C933 328 916 366 887 395C873 409 859 418 842 424C804 436 754 428 710 402C689 390 670 376 656 362C647 353 598 293 578 266C567 252 557 237 557 235C557 234 572 214 583 200C597 182 606 172 623 156C677 102 729 72 778 69C785 69 792 69 799 69Z';
const LINE = 'M278 50C372 50 430 164 512 262C594 360 657 451 749 451C877 451 980 361 980 249C980 139 877 49 749 49C657 49 594 164 512 262C430 360 372 456 278 456C154 456 53 365 53 252C53 140 154 50 278 50Z';
const ELL = 'M60 2815 c0 -19 6 -26 28 -31 100 -21 169 -73 204 -152 43 -97 47 -164 48 -804 0 -380 -4 -636 -11 -685 -11 -84 -35 -148 -74 -199 -27 -35 -107 -77 -167 -88 -31 -6 -38 -11 -38 -30 0 -13 7 -27 16 -30 23 -9 1527 -7 1541 2 17 11 99 520 85 534 -18 18 -39 2 -61 -46 -55 -126 -167 -237 -298 -297 -124 -57 -211 -73 -393 -74 -236 0 -243 6 -260 242 -12 170 -13 1123 -1 1290 16 209 65 279 234 328 49 14 57 20 57 41 l0 24 -455 0 -455 0 0 -25z';

let nextId = 0;
const attr = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const BOX = 'maskUnits="userSpaceOnUse" x="0" y="0" width="1040" height="504"';

export function loaderHtml({ state = 'idle', size = 'md', logo = '', letter = '', fresh = false } = {}) {
  const n = ++nextId;
  const thin = `ilt${n}`;
  const rev = `ilr${n}`;
  const draws = state === 'done' && fresh;
  const shape = `<g mask="url(#${thin})"><path class="il-shape" d="${SHAPE}"/></g>`;
  let art = shape;
  if (state === 'loading') art = `<path class="il-line" d="${LINE}"/><path class="il-ink" d=""/>`;
  else if (state === 'error') art = `${shape}<path class="il-cut" d="${LINE}" pathLength="100"/>`;
  else if (draws) art = `<g mask="url(#${rev})">${shape}</g>`;
  const mark = logo ? `<img src="${attr(logo)}" alt="">` : `<span>${attr(letter).slice(0, 1).toUpperCase()}</span>`;
  return `<div class="il il-${size === 'lg' ? 'lg' : 'md'} is-${state}${draws ? ' is-fresh' : ''}" data-state="${state}" aria-hidden="true">
    <svg class="il-svg" viewBox="0 0 1040 504">
      <defs>
        <mask id="${thin}" ${BOX}><path d="${SHAPE}" fill="#fff" stroke="#000" stroke-width="26"/></mask>
        <mask id="${rev}" ${BOX}><path class="il-reveal" d="${LINE}" fill="none" stroke="#fff" stroke-width="140" pathLength="100"/></mask>
      </defs>
      ${art}
    </svg>
    <span class="il-l"><svg viewBox="3 3 170 210"><g transform="translate(0,289) scale(.1,-.1)"><path fill="currentColor" d="${ELL}"/></g></svg></span>
    <span class="il-tile">${mark}</span>
  </div>`;
}

// The brush stroke is one filled shape: thin at the tail, round at the head. It is drawn again for each
// frame, and stops when the loader leaves the page.
export function startLoaders(root) {
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  root.querySelectorAll('.il[data-state="loading"]').forEach((il) => {
    const line = il.querySelector('.il-line');
    const ink = il.querySelector('.il-ink');
    if (!line || !ink || il.dataset.on) return;
    il.dataset.on = '1';
    let len = 0;
    let seen = false;
    const N = 180;
    const at = (d) => line.getPointAtLength(((d % len) + len) % len);
    const draw = (t) => {
      if (il.isConnected) seen = true;
      else if (seen) return;
      // A view that is not on screen yet has no length to measure.
      if (!len) len = il.isConnected ? line.getTotalLength() : 0;
      if (len) {
        line.classList.add('is-hidden');
        const head = (calm ? 0 : (t / 2600) * len) + len * 0.3;
        const span = len * 0.64;
        const left = [];
        const right = [];
        let h = 0;
        for (let i = 0; i <= N; i += 1) {
          const k = i / N;
          const d = head - span * (1 - k);
          const a = at(d - 3);
          const p = at(d);
          const b = at(d + 3);
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const m = Math.hypot(dx, dy) || 1;
          h = 1.6 + 11 * Math.sin((k * Math.PI) / 2);
          left.push(`${(p.x - (dy / m) * h).toFixed(2)} ${(p.y + (dx / m) * h).toFixed(2)}`);
          right.push(`${(p.x + (dy / m) * h).toFixed(2)} ${(p.y - (dx / m) * h).toFixed(2)}`);
        }
        const end = right[N];
        ink.setAttribute('d', `M${left.join('L')}A${h} ${h} 0 0 0 ${end}L${right.reverse().join('L')}Z`);
      }
      if (!calm || !len) requestAnimationFrame(draw);
    };
    requestAnimationFrame(draw);
  });
}
