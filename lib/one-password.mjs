// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Secrets that stay in 1Password. Loop keeps only where each one is (sealed, in the Vault) and reads it with the
// program of 1Password on this computer (`op`) when an agent needs it. A value is never on disk: it stays in memory
// for a few minutes, so that the next call does not ask the person again, and so that Loop can mask it in an answer.

import { execFile } from 'node:child_process';
import { access, constants } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const KEEP_MS = 5 * 60 * 1000;
const WAIT_MS = 45 * 1000; // the person may have to say yes in 1Password
const ID = /^[A-Za-z0-9]{10,64}$/;
const FOLDERS = ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', path.join(os.homedir(), '.local', 'bin')];
// What the program needs of this process, and nothing else: no key of Loop goes to it.
const PASSES = /^(PATH|HOME|USER|LOGNAME|LANG|LC_ALL|TMPDIR|TEMP|TMP|SystemRoot|APPDATA|LOCALAPPDATA|USERPROFILE|XDG_[A-Z_]+|OP_(ACCOUNT|SERVICE_ACCOUNT_TOKEN|CONNECT_HOST|CONNECT_TOKEN|CONFIG_DIR|BIOMETRIC_UNLOCK_ENABLED))$/i;

const SAYS = {
  no_program: 'The 1Password program is not on this computer.',
  no_account: '1Password does not let other programs in yet.',
  locked: '1Password is locked. Open it on the computer that has Loop, then try again.',
  gone: 'This secret is not in 1Password any more.',
  empty: 'There is no password or key in it.',
  no_vault: '1Password has no vault that Loop can read.',
  elsewhere: 'This secret is in 1Password, on the computer of the owner. It works only for a program on that computer.',
  off: 'The owner turned 1Password off in Loop.',
  failed: '1Password did not answer.',
};

/** Why a secret of 1Password cannot be read. `reason` is one of SAYS; the text is for a person and for an agent. */
export function sourceError(reason) {
  return Object.assign(new Error(SAYS[reason] || SAYS.failed), { code: 'VAULT_SOURCE', reason, status: 409 });
}

function reasonOf(err) {
  const said = String(err?.stderr || '');
  if (err?.code === 'ENOENT') return 'no_program';
  if (/no accounts configured|not integrated with|turn on the 1Password (desktop )?app integration/i.test(said)) return 'no_account';
  if (err?.killed || /locked|not (currently )?signed in|session expired|authorization (prompt )?(dismissed|denied|timeout)|LostConnectionToApp|connectionreset|connect(ing)? to (the )?(1Password )?(desktop )?app/i.test(said)) return 'locked';
  if (/isn't an? (item|vault)|couldn't find|no item found|not found/i.test(said)) return 'gone';
  return 'failed';
}

/* ---------- an item of 1Password, as a secret of Loop ---------- */

const TYPES = {
  LOGIN: 'login', PASSWORD: 'login', SERVER: 'login', DATABASE: 'login', WIRELESS_ROUTER: 'login', EMAIL_ACCOUNT: 'login',
  API_CREDENTIAL: 'api_key', SSH_KEY: 'api_key', CREDIT_CARD: 'payment',
};
const typeOf = (category) => TYPES[String(category || '').toUpperCase()] || 'note';

const listed = (item) => ({
  id: item.id,
  title: String(item.title || 'No name').slice(0, 120),
  type: typeOf(item.category),
  site: String((item.urls || []).find((u) => u?.primary)?.href || item.urls?.[0]?.href || '').slice(0, 300),
});

function cardOf(get) {
  const number = String(get('ccnum') || '').replace(/\D/g, '');
  if (!number) return '';
  const until = String(get('expiry') || '');
  const [, year, month] = /^(?:20)?(\d{2})(\d{2})$/.exec(until) || [];
  const [, m, y] = /^(\d{1,2})\D+(?:20)?(\d{2})$/.exec(until) || [];
  const mm = month || m || '';
  return JSON.stringify({ number, expiryMonth: mm && mm.padStart(2, '0'), expiryYear: year || y || '', cvv: String(get('cvv') || ''), billingZip: '', lastFour: number.slice(-4) });
}

/** What `op item get` said → { type, title, site, value, username, otp }. */
export function secretOf(item) {
  const fields = (Array.isArray(item?.fields) ? item.fields : []).filter((f) => f?.value !== undefined && f.value !== null && f.value !== '');
  const get = (id) => fields.find((f) => f.id === id)?.value;
  const { title, type, site } = listed(item);
  let value = '';
  if (type === 'payment') value = cardOf(get);
  else if (type === 'note') value = String(item.category).toUpperCase() === 'SECURE_NOTE' && fields.length === 1 ? fields[0].value : fields.map((f) => `${f.label || f.id}: ${f.value}`).join('\n');
  else value = get('password') ?? get('credential') ?? get('private_key') ?? get('wireless_password') ?? fields.find((f) => f.type === 'CONCEALED')?.value ?? '';
  return {
    type, title, site,
    value: String(value),
    username: type === 'login' ? String(get('username') || '').slice(0, 320) : '',
    otp: type === 'login' ? String(fields.find((f) => f.type === 'OTP')?.value || '') : '',
  };
}

/* ---------- the program ---------- */

export class OnePassword {
  constructor({ program = null, keepMs = KEEP_MS, env = process.env } = {}) {
    this._program = program;
    this.keepMs = keepMs;
    this.env = env;
    this._items = new Map(); // "vault/item" -> { at, promise, value }
    /** Why the last read did not work ('locked', …), or ''. */
    this.problem = '';
  }

  /** The path of the program, or null. */
  async program() {
    if (this._program) return this._program;
    const folders = [...new Set([...String(this.env.PATH || '').split(path.delimiter).filter((dir) => path.isAbsolute(dir)), ...FOLDERS])];
    for (const dir of folders) {
      const file = path.join(dir, process.platform === 'win32' ? 'op.exe' : 'op');
      if (await access(file, constants.X_OK).then(() => true, () => false)) {
        this._program = file;
        return file;
      }
    }
    return null;
  }

  async _ask(args) {
    const program = await this.program();
    if (!program) throw sourceError('no_program');
    const env = Object.fromEntries(Object.entries(this.env).filter(([name]) => PASSES.test(name)));
    const run = (list) => new Promise((resolve, reject) => {
      const child = execFile(program, list, { env, timeout: WAIT_MS, maxBuffer: 16 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => (err ? reject(Object.assign(err, { stderr })) : resolve(stdout)));
      child.stdin?.end();
    });
    try {
      let out;
      try {
        out = await run([...args, '--format', 'json', ...(args[1] === 'get' ? ['--reveal'] : [])]);
      } catch (err) {
        if (!/unknown flag/i.test(String(err?.stderr || ''))) throw err;
        out = await run([...args, '--format', 'json']); // an older program shows the value without the flag
      }
      this.problem = '';
      return JSON.parse(out || 'null');
    } catch (err) {
      if (err?.code === 'ENOENT') this._program = null;
      const reason = err instanceof SyntaxError ? 'failed' : reasonOf(err);
      if (reason !== 'gone') this.problem = reason;
      throw sourceError(reason);
    }
  }

  /** The vaults of 1Password: [{ id, name }]. */
  async vaults() {
    const found = await this._ask(['vault', 'list']);
    return (Array.isArray(found) ? found : []).filter((v) => ID.test(v?.id)).map((v) => ({ id: v.id, name: String(v.name || 'No name').slice(0, 120) }));
  }

  /** What is in one vault, without any value: [{ id, title, type, site }]. */
  async items(vaultId) {
    if (!ID.test(vaultId)) throw sourceError('gone');
    const found = await this._ask(['item', 'list', '--vault', vaultId]);
    return (Array.isArray(found) ? found : [])
      .filter((item) => ID.test(item?.id) && String(item.category).toUpperCase() !== 'DOCUMENT')
      .map(listed)
      .sort((a, b) => a.title.localeCompare(b.title));
  }

  /** One secret: { type, title, site, value, username, otp }. A second read in the next minutes does not ask again. */
  async read({ vault, item } = {}, { fresh = false } = {}) {
    if (!ID.test(vault) || !ID.test(item)) throw sourceError('gone');
    const key = `${vault}/${item}`;
    const there = this._items.get(key);
    if (there && !fresh && Date.now() - there.at < this.keepMs) return there.promise;
    const kept = { at: Date.now(), value: '' };
    kept.promise = this._ask(['item', 'get', item, '--vault', vault]).then((got) => {
      const secret = secretOf(got);
      if (!secret.value) throw sourceError('empty');
      kept.value = secret.value;
      kept.at = Date.now();
      return secret;
    });
    this._items.set(key, kept);
    kept.promise.catch(() => { if (this._items.get(key) === kept) this._items.delete(key); });
    setTimeout(() => { if (this._items.get(key) === kept) this._items.delete(key); }, this.keepMs + WAIT_MS).unref();
    return kept.promise;
  }

  /** A value that is in memory now, or null: to mask it. Never asks 1Password. */
  known({ vault, item } = {}) {
    return this._items.get(`${vault}/${item}`)?.value || null;
  }

  forget() {
    this._items.clear();
    this.problem = '';
  }
}
