// Loads before the page paints: applies the Look (Midnight, Ivory, Paper, Night, Moss, Tide or Graphite).
// tokens.css has one full palette for each Look under :root[data-look="..."].
//   data-look         the palette that shows now (Midnight when Auto Night is on and the computer is dark)
//   data-look-choice  the Look the person picked
//   data-theme        light or dark, what shows now (core/tone.js and old CSS read it)
//   data-dark         set when what shows now is dark (for images and canvas)
// The choice is kept on this device (loop.look, loop.autoNight). The account keeps a copy too
// (PATCH /api/onboarding), and the dashboard applies it with loopTheme.set on a new device.
// Old choices (loop.theme = light, dark or system) move to the new keys once.
(function () {
  var LOOKS = ['midnight', 'ivory', 'paper', 'night', 'moss', 'tide', 'graphite'];
  var DARK = { midnight: true, night: true, graphite: true };
  var BG = { midnight: '#0C1424', ivory: '#F5F3EC', paper: '#FDFCFB', night: '#1A1614', moss: '#F3F6EF', tide: '#F2F6F9', graphite: '#1B1F24' };
  var LOOK_KEY = 'loop.look';
  var AUTO_KEY = 'loop.autoNight';
  var LEGACY_KEY = 'loop.theme';
  var root = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function read(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function write(k, v) {
    try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) {}
  }
  function isLook(v) { return LOOKS.indexOf(v) !== -1; }
  // A Look name, or an old theme name: light = Ivory, dark = Midnight, system = Ivory with Auto Midnight.
  function fromLegacy(v) {
    if (v === 'light') return { look: 'ivory', autoNight: false };
    if (v === 'dark') return { look: 'midnight', autoNight: false };
    if (v === 'system') return { look: 'ivory', autoNight: true };
    return null;
  }

  function migrate() {
    var legacy = read(LEGACY_KEY);
    if (legacy === null) return;
    var old = fromLegacy(legacy);
    if (old && !isLook(read(LOOK_KEY))) {
      write(LOOK_KEY, old.look);
      write(AUTO_KEY, old.autoNight ? '1' : '0');
    }
    write(LEGACY_KEY, null);
  }

  function choice() {
    var look = read(LOOK_KEY);
    return { look: isLook(look) ? look : 'midnight', autoNight: read(AUTO_KEY) !== '0' };
  }
  function effectiveOf(c) {
    if (c.autoNight && !DARK[c.look] && mq && mq.matches) return 'midnight';
    return c.look;
  }
  function state() {
    var c = choice();
    var eff = effectiveOf(c);
    return { look: c.look, autoNight: c.autoNight, effective: eff, dark: Boolean(DARK[eff]) };
  }

  function apply() {
    var s = state();
    root.setAttribute('data-look', s.effective);
    root.setAttribute('data-look-choice', s.look);
    root.setAttribute('data-theme', s.dark ? 'dark' : 'light');
    root.style.colorScheme = s.dark ? 'dark' : 'light';
    if (s.dark) root.setAttribute('data-dark', ''); else root.removeAttribute('data-dark');
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', BG[s.effective]);
    try {
      window.dispatchEvent(new CustomEvent('loop-theme', {
        detail: { look: s.look, effective: s.effective, autoNight: s.autoNight, dark: s.dark, theme: s.dark ? 'dark' : 'light' },
      }));
    } catch (e) {}
    return s;
  }
  // A later change: every part changes at once, with no color fades.
  function change() {
    root.setAttribute('data-theme-switch', '');
    var s = apply();
    if (document.body) void document.body.offsetHeight; // the new colors land now, with fades off
    setTimeout(function () { root.removeAttribute('data-theme-switch'); }, 50);
    return s;
  }

  migrate();
  apply();
  if (mq) {
    var onChange = function () { if (choice().autoNight) change(); };
    if (mq.addEventListener) mq.addEventListener('change', onChange); else if (mq.addListener) mq.addListener(onChange);
  }
  // Another tab changed the choice.
  window.addEventListener('storage', function (e) {
    if (e.key === LOOK_KEY || e.key === AUTO_KEY) change();
  });

  window.loopTheme = {
    LOOKS: LOOKS.slice(),
    BG: BG,
    isDark: function (look) { return Boolean(DARK[look]); },
    // { look, autoNight, effective, dark }
    get: state,
    // set('moss'), set('moss', { autoNight: false }), or an old name: set('dark').
    set: function (v, opts) {
      var c = choice();
      var old = fromLegacy(v);
      if (old) c = old;
      else if (isLook(v)) c.look = v;
      if (opts && typeof opts.autoNight === 'boolean') c.autoNight = opts.autoNight;
      write(LOOK_KEY, c.look);
      write(AUTO_KEY, c.autoNight ? '1' : '0');
      return change();
    },
    setAutoNight: function (on) {
      write(AUTO_KEY, on ? '1' : '0');
      return change();
    },
  };
})();
