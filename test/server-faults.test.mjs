// A full or read-only data folder, or a locked Vault, is a fault of the server (lib/server-faults.mjs): one stable
// code, a status that is not a client error, whether a retry helps, and a plain next step. The answer never shows a
// path of the data folder, a key or a key id.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatErrorResponse } from '../lib/http/transport.mjs';
import { STORAGE_UNAVAILABLE, rethrowServerFault, serverFaultOf, serverFaultRecovery } from '../lib/server-faults.mjs';

const DATA_PATH = '/private/var/folders/xx/T/loop-data-7f3a/memory.json';

function fsError(code, syscall = 'open') {
  return Object.assign(new Error(`${code}: permission denied, ${syscall} '${DATA_PATH}'`), { code, syscall, path: DATA_PATH });
}

test('each storage errno and SQLite write fault maps to one retryable STORAGE_UNAVAILABLE (503)', () => {
  for (const code of ['EACCES', 'EPERM', 'EROFS', 'ENOSPC', 'EDQUOT']) {
    const fault = serverFaultOf(fsError(code));
    assert.equal(fault?.code, STORAGE_UNAVAILABLE, code);
    assert.equal(fault.status, 503, code);
    assert.equal(fault.retryable, true, code);
    assert.doesNotMatch(fault.message, /\/var\/|\/private\/|loop-data|EACCES|EROFS/, code);
  }
  for (const errcode of [8, 10, 13, 14, 8 | (1 << 8)]) {
    assert.equal(serverFaultOf(Object.assign(new Error('attempt to write a readonly database'), { code: 'ERR_SQLITE_ERROR', errcode }))?.code, STORAGE_UNAVAILABLE, String(errcode));
  }
  assert.equal(serverFaultOf(Object.assign(new Error('x'), { code: 'SQLITE_READONLY' }))?.code, STORAGE_UNAVAILABLE);
  // A cause is followed when the outer error has no status of its own.
  assert.equal(serverFaultOf(new Error('Could not save.', { cause: fsError('ENOSPC') }))?.code, STORAGE_UNAVAILABLE);
});

test('other errors are not server faults: input errors, missing files, a constraint, an error with its own status', () => {
  assert.equal(serverFaultOf(new TypeError('x is not a function')), null);
  assert.equal(serverFaultOf(fsError('ENOENT')), null);
  assert.equal(serverFaultOf(Object.assign(new Error('UNIQUE constraint failed'), { code: 'ERR_SQLITE_ERROR', errcode: 19 })), null);
  const answered = Object.assign(new Error('Loop could not save the sign-out.'), { status: 500, code: 'sign_out_not_saved', cause: fsError('EACCES') });
  assert.equal(serverFaultOf(answered), null);
  assert.equal(serverFaultOf(null), null);
  assert.doesNotThrow(() => rethrowServerFault(Object.assign(new Error('Name is required.'), { status: 400 })));
  assert.throws(() => rethrowServerFault(fsError('EROFS')), (err) => err.code === 'EROFS');
});

test('a locked Vault gives its own code, 503, no retry, and the step that opens it, without the key id', () => {
  const mismatch = Object.assign(new Error('This Vault is sealed with another key (id 08a223c55aa65f1e). Set LOOP_VAULT_KEK to that key.'), { code: 'VAULT_KEK_MISMATCH' });
  const fault = serverFaultOf(mismatch);
  assert.equal(fault.code, 'VAULT_KEK_MISMATCH');
  assert.equal(fault.status, 503);
  assert.equal(fault.retryable, false);
  assert.match(fault.message, /Restore the LOOP_VAULT_KEK that sealed this Vault/);
  assert.doesNotMatch(fault.message, /08a223c55aa65f1e/);
  assert.equal(serverFaultOf(Object.assign(new Error('sealed'), { code: 'VAULT_SEALED' }))?.code, 'VAULT_SEALED');
  assert.equal(serverFaultRecovery(fault).action, 'tell_user');
  assert.equal(serverFaultRecovery(serverFaultOf(fsError('EACCES'))).action, 'tell_user_then_retry');
});

test('formatErrorResponse answers a server fault with its status, code and retryable, and never the raw message', () => {
  const quiet = console.error;
  console.error = () => {};
  try {
    const storage = formatErrorResponse(fsError('EROFS'));
    assert.equal(storage.status, 503);
    assert.deepEqual(storage.fields, { code: STORAGE_UNAVAILABLE, retryable: true });
    assert.equal(storage.extraHeaders['Retry-After'], '30');
    assert.doesNotMatch(storage.message, /loop-data|\/var\//);

    const vault = formatErrorResponse(Object.assign(new Error('sealed with another key (id abc)'), { code: 'VAULT_KEK_MISMATCH' }));
    assert.equal(vault.status, 503);
    assert.deepEqual(vault.fields, { code: 'VAULT_KEK_MISMATCH', retryable: false });

    // Everything else is as before: a 4xx keeps its message, an unknown error is the generic 500.
    assert.equal(formatErrorResponse(Object.assign(new Error('Name is required.'), { status: 400 })).status, 400);
    assert.equal(formatErrorResponse(new TypeError('boom')).status, 500);
  } finally {
    console.error = quiet;
  }
});
