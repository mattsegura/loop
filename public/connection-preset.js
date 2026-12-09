// This is a one-time tightening of existing tool switches, not a promise about future tools.
export function readOnlyPresetTargets(mcp) {
  const disabled = new Set(mcp.disabledTools || []);
  return (mcp.tools || []).filter(t => t.enabled !== false && !disabled.has(t.name) && t.annotations?.readOnlyHint !== true).map(t => t.name);
}

export function readOnlyPresetHtml(mcp, esc) {
  const targets = readOnlyPresetTargets(mcp);
  if (!targets.length) return '';
  const disabled = new Set(mcp.disabledTools || []);
  const enabledCount = (mcp.tools || []).filter(t => t.enabled !== false && !disabled.has(t.name)).length;
  const remaining = Math.max(0, enabledCount - targets.length);
  const targetWord = targets.length === 1 ? 'tool' : 'tools';
  const remainText = remaining === 0
    ? '0 read-only stay on'
    : `${remaining} read-only stay on`;
  const shown = targets.slice(0, 5).map(esc).join(', ');
  const extra = targets.length > 5 ? ` +${targets.length - 5} more` : '';
  return `<div class="vd-row"><span class="vd-k">Read-only preset</span><span class="vd-v" title="${esc(targets.join(', '))}">${targets.length} non-read-only ${targetWord} · ${remainText}</span><button type="button" class="vd-act" data-cp-apply-read-only>Turn off ${targets.length} ${targetWord}</button></div><div class="vd-row"><span class="vd-k">Turns off</span><span class="vd-v mono" title="${esc(targets.join(', '))}">${shown}${extra}</span></div>`;
}
