// Remove a thing, and bring it back. Loop keeps what was removed for 30 days (GET /api/removed); the DELETE answer
// holds `undo`, the id to bring it back with.
//
//   await remove(ui, `/api/memory/${id}`, { text: 'The note is gone', after: () => draw() });

/** Removes it in Loop, says so, and offers Undo. `app` ({ name, logo }) shows its logo. `after` runs after the remove and after the undo. */
export async function remove(ui, url, { text, app = null, after = null, body, back = '' } = {}) {
  const res = await ui.send('DELETE', url, body);
  const id = typeof res?.undo === 'string' ? res.undo : '';
  ui.toast(text, {
    app,
    ...(id ? {
      undo: async () => {
        try {
          const got = await ui.send('POST', `/api/removed/${encodeURIComponent(id)}/restore`);
          ui.toast(back || got?.say || 'It is back');
          await (after || ui.redraw)({ undone: true });
        } catch (err) {
          ui.toast(err.message || 'Loop could not bring it back.', { kind: 'err' });
        }
      },
    } : {}),
  });
  await after?.({ undone: false });
  return res;
}
