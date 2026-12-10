// What the pages load, kept in this window: a page shows the last answer at once, and then the fresh one.
// Never for an answer with a secret in it (a key of the Vault, a login): those go through api() only.

export function createData(request) {
  const kept = new Map(); // url → { value, text, at }
  const flights = new Map(); // url → the request on its way
  const watchers = new Map(); // url → Set of functions
  let turn = 0;
  let minValidTurn = 0; // an answer to a request from before this turn is old: something was saved after it
  let person = 0; // clear() starts for another person: an answer for the one before is kept for nobody

  /** Asks the server now. Two askers at the same time share one request. */
  const fresh = (url) => flights.get(url) || ask(url);
  function ask(url, tries = 0) {
    const at = (turn += 1);
    const whose = person;
    const end = () => { if (flights.get(url) === asked) flights.delete(url); };
    const asked = request(url).then((value) => {
      end();
      if (whose !== person) return value;
      if (at < minValidTurn) { // it can be from before the change: no page gets it. Loop asks again, but not without end.
        const newer = flights.get(url);
        if (newer) return newer;
        return tries < 2 ? ask(url, tries + 1) : kept.get(url)?.value ?? value;
      }
      const was = kept.get(url);
      if (was && was.at > at) return was.value; // a newer answer came first
      const text = JSON.stringify(value);
      if (was && was.text === text) { was.at = at; return was.value; }
      kept.set(url, { value, text, at });
      for (const fn of [...(watchers.get(url) || [])]) fn(value);
      return value;
    }, (err) => { end(); throw err; });
    flights.set(url, asked);
    return asked;
  }

  return {
    fresh,
    /** The last answer, or undefined. */
    peek: (url) => kept.get(url)?.value,
    /** Runs fn with each new answer for this url, whoever asked. Gives a function that stops it. */
    watch(url, fn) {
      const set = watchers.get(url) || new Set();
      watchers.set(url, set);
      set.add(fn);
      return () => set.delete(fn);
    },
    /** Something was saved: an answer that is on its way may be old. */
    changed() { flights.clear(); minValidTurn = turn += 1; },
    clear() { kept.clear(); flights.clear(); person += 1; },
  };
}
