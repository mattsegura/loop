// The use of a Vault item on the dashboard (lib/secret-kinds.mjs, arch-v2 step 1.7):
// - a connection sign-in: only the connection that uses it reads it, never a tool argument;
// - a tool argument: an agent puts {{vault:KEY}} in a tool argument, and Loop fills it at once only in
//   the places that the owner allows (one connection, one tool, one argument path). Any other place
//   asks the owner first.
// Pure functions: the Vault view (vault-view.js) renders and wires them.

export const KIND_NAMES = Object.freeze({
  connection_auth: 'Connection sign-in',
  explicit_arg_secret: 'Tool argument',
});

export const KIND_HELP = Object.freeze({
  connection_auth: 'Only the connection that uses it reads it. Agents cannot put it in a tool argument.',
  explicit_arg_secret: 'Agents can put it in a tool argument. Loop fills it at once only in the places below. Any other place asks you first.',
});

const POINTER_RE = /^(\/([^~/]|~[01])*)*$/;

/** The kind that Loop applies to the item: its own kind, else the one that the server worked out. */
export function effectiveKindOf(item) {
  if (item?.kind === 'connection_auth' || item?.kind === 'explicit_arg_secret') return item.kind;
  return item?.effectiveKind === 'connection_auth' ? 'connection_auth' : 'explicit_arg_secret';
}

/** "GitHub · create_issue · /body": a place where Loop fills the item at once. */
export function bindingLabel(binding, connections = []) {
  const conn = connections.find((c) => c?.id === binding?.connectionId);
  const where = conn?.name || binding?.connectionId || binding?.sink || 'A connection';
  return `${where} · ${binding?.tool || '?'} · ${binding?.path || '/'}`;
}

/**
 * The bindings to send to PATCH /api/vault/:key ({ connectionId, tool, path }). A binding that has no
 * connection (it came from somewhere other than this page) cannot be sent again: then this returns null.
 */
export function bindingsForSave(bindings) {
  const list = Array.isArray(bindings) ? bindings : [];
  if (list.some((b) => typeof b?.connectionId !== 'string' || !b.connectionId)) return null;
  return list.map((b) => ({ connectionId: b.connectionId, tool: b.tool, path: b.path }));
}

/** A new place from the form, or { error } in words for the owner. */
export function bindingFromForm({ connectionId, tool, path }) {
  const conn = String(connectionId || '').trim();
  const name = String(tool || '').trim();
  let pointer = String(path ?? '').trim();
  if (!conn) return { error: 'Choose a connection.' };
  if (!name) return { error: 'Enter the name of the tool.' };
  if (pointer && !pointer.startsWith('/')) pointer = `/${pointer}`;
  if (!POINTER_RE.test(pointer)) return { error: 'Write the argument as a path such as /card/number.' };
  return { connectionId: conn, tool: name, path: pointer };
}

/** The places where Loop fills the item at once. Only an item for tool arguments has them. */
export function placesRowHtml(item, esc, connections = []) {
  if (effectiveKindOf(item) !== 'explicit_arg_secret') return '';
  const key = String(item?.key || '');
  const bindings = Array.isArray(item?.argBindings) ? item.argBindings : [];
  return `
    <div class="vd-binds" data-binds="${esc(key)}">
      <span class="vd-k">Allowed places</span>
      ${bindings.length ? '' : '<span class="vd-none">None, each use asks you first</span>'}
      <button type="button" class="vd-act" data-bind-add="${esc(key)}">Add<span class="sr-only"> a place</span></button>
      ${bindings.length
        ? `<ul class="vd-bind-list">${bindings.map((b, i) => `
          <li><span class="vd-v mono">${esc(bindingLabel(b, connections))}</span><button type="button" class="vd-act is-no" data-bind-remove="${esc(key)}" data-bind-index="${i}">Remove<span class="sr-only"> ${esc(bindingLabel(b, connections))}</span></button></li>`).join('')}</ul>`
        : ''}
    </div>`;
}

/** What the item is used for. What the choice means is the hover text of the row. */
export function useRowHtml(item, esc, chev = '') {
  const key = String(item?.key || '');
  const effective = effectiveKindOf(item);
  const own = item?.kind === 'connection_auth' || item?.kind === 'explicit_arg_secret' ? item.kind : '';
  const option = (value, label) => `<option value="${value}" ${own === value ? 'selected' : ''}>${esc(label)}</option>`;
  return `
    <label class="vd-row" title="${esc(KIND_HELP[effective])}">
      <span class="vd-k">Use</span>
      <span class="ln-sel"><select data-vault-kind="${esc(key)}" data-prev="${esc(own)}" aria-label="Use of ${esc(key)}">
        <option value="" ${own ? '' : 'selected'}>Automatic (${esc(KIND_NAMES[effective])})</option>
        ${option('connection_auth', KIND_NAMES.connection_auth)}
        ${option('explicit_arg_secret', KIND_NAMES.explicit_arg_secret)}
      </select>${chev}</span>
    </label>`;
}

/** The two rows for the use of one Vault item. */
export function kindRowsHtml(item, esc, chev = '', connections = []) {
  return useRowHtml(item, esc, chev) + placesRowHtml(item, esc, connections);
}

/** The form to add a place, inside the panel of the item: a connection, a tool of it and an argument path. */
export function bindingFormHtml(item, esc, chev = '', connections = []) {
  const key = String(item?.key || '');
  const options = connections
    .filter((c) => c && typeof c.id === 'string')
    .map((c) => `<option value="${esc(c.id)}">${esc(c.name || c.id)}</option>`)
    .join('');
  return `
    <form class="vd-bind-form" data-bind-form="${esc(key)}" autocomplete="off">
      <p class="vd-note">Loop fills this item at once when an agent puts it in this argument of this tool.</p>
      <label class="vd-row"><span class="vd-k">Connection</span><span class="ln-sel"><select name="connectionId" required aria-label="Connection"><option value="">Choose…</option>${options}</select>${chev}</span></label>
      <label class="vd-row"><span class="vd-k">Tool</span><input class="vd-in" name="tool" list="vault-bind-tools-${esc(key)}" required placeholder="create_payment" aria-label="Tool"></label>
      <datalist id="vault-bind-tools-${esc(key)}" data-bind-tools></datalist>
      <label class="vd-row"><span class="vd-k">Argument</span><input class="vd-in" name="path" placeholder="/card/number" aria-label="Argument path"></label>
      <p class="vd-note is-err" data-bind-error role="alert" hidden></p>
      <div class="vd-foot">
        <button type="submit" class="vd-act">Allow</button>
        <button type="button" class="vd-act" data-bind-cancel>Cancel</button>
      </div>
    </form>`;
}

/** The tool names of a connection, for the list of the tool field. */
export function toolNamesOf(connection) {
  const tools = Array.isArray(connection?.tools) ? connection.tools : [];
  return [...new Set(tools.map((t) => (typeof t === 'string' ? t : t?.name)).filter((n) => typeof n === 'string' && n))].slice(0, 500);
}
