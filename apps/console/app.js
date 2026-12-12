"use strict";
const $ = s => document.querySelector(s);
const token = location.hash.slice(1);
history.replaceState(null, "", "/");

let page = "My Loop", resourceFilter = "all", state, busy = false, pending = [];
let notify = false, expiryTimer, closed = false;

const content = $("#content"), dialog = $("dialog"), section = $("dialog section"), toolbar = $("#toolbar");
const expiredMessage = "This private link is missing or has expired. Open the current link from Loop.";

const NAV = {
  "My Loop": "M12 2L3 7V17L12 22L21 17V7ZM3 7L12 12L21 7M12 12V22",
  "Network": "M16 21V19A5 5 0 0 0 11 14H7A5 5 0 0 0 2 19V21M13 7A4 4 0 1 1 5 7A4 4 0 1 1 13 7M17 11A3 3 0 1 0 17 5M22 21V19A4 4 0 0 0 18 15",
  "Requests": "M3 14L6 4H18L21 14V20H3ZM3 14H9L10 16H14L15 14H21",
  "Shares": "M6 13L17 19M6 11L17 5M8 12A3 3 0 1 1 2 12A3 3 0 1 1 8 12M22 5A3 3 0 1 1 16 5A3 3 0 1 1 22 5M22 19A3 3 0 1 1 16 19A3 3 0 1 1 22 19",
  "Activity": "M2 12H7L10 4L14 20L17 12H22"
};

const TIER_LABEL = {
  scoped_action: "Scoped action",
  protocol_stream: "Protocol stream",
  machine_access: "Machine access",
  cloud_connection: "Cloud"
};

function el(tag, cls = "", txt = "") {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (txt !== "") e.textContent = txt;
  return e;
}
function box(cls, ...children) {
  const e = el("div", cls);
  e.append(...children.filter(Boolean));
  return e;
}
const p = txt => el("p", "", txt);
const pre = data => el("pre", "", typeof data === "string" ? data : JSON.stringify(data, null, 2));
const badge = (cls, txt = cls) => el("span", "badge " + cls, txt);
const time = t => t ? new Date(t * 1000).toLocaleString() : "No expiry";
const text = s => String(s ?? "").replace(/[\u202a-\u202e\u2066-\u2069\u200e\u200f]/gu, c => "\\u" + c.charCodeAt(0).toString(16));
const label = key => state?.devices?.find(d => d.endpointId === key)?.name || (key ? key.slice(0, 12) : "Unknown");

function field(name, control, hint = "") {
  const l = el("label", "", name);
  if (hint) l.append(el("small", "", hint));
  l.append(control);
  return l;
}
function choice(items) {
  const s = el("select");
  for (const [id, title] of items) s.add(new Option(text(title), id));
  return s;
}
function number(value, max, min = 1) {
  const n = el("input");
  n.type = "number";
  n.min = min;
  n.max = max;
  n.value = value;
  return n;
}
function checkbox(caption, checked = false) {
  const l = el("label", "checkline");
  const c = el("input");
  c.type = "checkbox";
  c.checked = checked;
  l.append(c, document.createTextNode(caption));
  return { wrap: l, input: c };
}

function closeSession() {
  clearTimeout(expiryTimer);
  closed = true;
  dialog.close();
  section.replaceChildren();
  content.replaceChildren();
  $("nav").replaceChildren();
  toolbar.replaceChildren();
  pending = [];
  state = null;
  notify = false;
  $("#title").textContent = $("#error").textContent = "";
  $("#identity").textContent = "Disconnected";
  $("h1").textContent = "Session closed";
  $("#context").textContent = "LOOP";
  $("#message").textContent = expiredMessage;
}

async function api(op, data = {}) {
  const response = await fetch("/api", {
    method: "POST",
    headers: { "Authorization": "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ ...data, op })
  });
  if (response.status === 403 || closed) throw Object.assign(Error(expiredMessage), { code: "expired_session" });
  const body = await response.json();
  const ttl = response.headers.get("X-Loop-Remaining-Ms");
  if (closed || ttl === "0") throw Object.assign(Error(expiredMessage), { code: "expired_session" });
  if (ttl !== null && !expiryTimer) expiryTimer = setTimeout(closeSession, Number(ttl));
  if (!response.ok) throw Object.assign(Error(body.error || "Loop could not complete the request."), { code: body.code });
  return body;
}

async function execute(fn) {
  if (busy) return;
  busy = true;
  $("#message").textContent = $("#error").textContent = "";
  try { await fn(); } catch (e) {
    if (e.code === "expired_session" || closed) return closeSession();
    $(dialog.open ? "#error" : "#message").textContent = text(e.message);
  } finally { busy = false; }
}

function button(name, fn, cls = "") {
  const b = el("button", cls, name);
  b.onclick = () => execute(async () => { b.disabled = true; try { await fn(); } finally { b.disabled = false; } });
  return b;
}
const primary = (title, fn) => button(title, fn, "primary");

function row(title, detail, metaNodes = [], ...actions) {
  const left = box("", el("h3", "", text(title)), detail ? p(text(detail)) : null);
  if (metaNodes.length) left.append(box("meta", ...metaNodes));
  return box("row", left, box("buttons", ...actions));
}
function list(items, empty) {
  return items.length ? box("list", ...items) : box("card", p(empty));
}
function title(name, more) {
  return box("title", el("h2", "", name), more);
}
function show(name, ...nodes) {
  $("#title").textContent = name;
  $("#error").textContent = "";
  section.replaceChildren(...nodes);
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
$("#close").onclick = () => dialog.close();
dialog.onclose = () => { if (!dialog.open) section.replaceChildren(); };

async function update(op, params) {
  await api(op, params);
  dialog.close();
  await refresh();
}
function confirmChange(name, detail, fn, danger = false) {
  show(name, pre(detail), box("buttons", button("Cancel", () => dialog.close()), button(name, fn, danger ? "danger" : "primary")));
}
function budget(name, nodes, fn) {
  const uses = number(10, 100), minutes = number(60, 1440);
  show(name, ...nodes,
    field("Total attempts · 1 to 100", uses),
    field("Duration in minutes · up to 24 hours", minutes),
    p("Additional calls can send new validated input within this budget."),
    box("buttons", primary(name, () => fn({ uses: uses.valueAsNumber, seconds: minutes.valueAsNumber * 60 }))));
}

/* ---------- Auto-generated controls from capability JSON Schema ---------- */

function hasObjectSchema(schema) {
  return schema && typeof schema === "object" && (schema.type === "object" || (schema.properties && typeof schema.properties === "object"));
}

function schemaForm(schema, { requireObject = false, placeholder = "Enter input" } = {}) {
  const wrap = box("");
  if (!hasObjectSchema(schema)) {
    if (requireObject) {
      const area = el("textarea");
      area.value = "{}";
      wrap.append(field("Input · JSON object", area));
      return {
        node: wrap,
        read() {
          const parsed = JSON.parse(area.value);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw Error("Enter a JSON object.");
          return parsed;
        }
      };
    }
    const area = el("textarea");
    area.maxLength = 4096;
    area.placeholder = placeholder;
    wrap.append(field("Input", area));
    return { node: wrap, read: () => area.value };
  }

  const props = schema.properties || {};
  const required = new Set(Array.isArray(schema.required) ? schema.required : []);
  const entries = Object.entries(props);
  const getters = [];

  if (!entries.length) {
    wrap.append(p("This capability requires no parameters."));
  }

  for (const [key, specRaw] of entries) {
    const spec = specRaw && typeof specRaw === "object" ? specRaw : {};
    const labelText = key + (required.has(key) ? " *" : "");
    const hint = spec.description || "";
    const type = Array.isArray(spec.type) ? spec.type.find(t => t !== "null") || "string" : spec.type;

    if (Array.isArray(spec.enum) && spec.enum.length) {
      const opts = required.has(key) ? [] : [["", "— Select —"]];
      for (const v of spec.enum) opts.push([JSON.stringify(v), String(v)]);
      const sel = choice(opts);
      if (spec.default !== undefined) sel.value = JSON.stringify(spec.default);
      wrap.append(field(labelText, sel, hint));
      getters.push(() => {
        if (!sel.value) {
          if (required.has(key)) throw Error(`Select a value for ${key}.`);
          return undefined;
        }
        return [key, JSON.parse(sel.value)];
      });
    } else if (type === "boolean") {
      const chk = checkbox(labelText + (hint ? ` — ${hint}` : ""), Boolean(spec.default));
      wrap.append(chk.wrap);
      getters.push(() => [key, chk.input.checked]);
    } else if (type === "integer" || type === "number") {
      const inp = el("input");
      inp.type = "number";
      if (type === "number") inp.step = "any";
      if (typeof spec.minimum === "number") inp.min = spec.minimum;
      if (typeof spec.maximum === "number") inp.max = spec.maximum;
      if (spec.default !== undefined) inp.value = String(spec.default);
      wrap.append(field(labelText, inp, hint));
      getters.push(() => {
        if (inp.value === "") {
          if (required.has(key)) throw Error(`Enter a number for ${key}.`);
          return undefined;
        }
        const n = type === "integer" ? Number.parseInt(inp.value, 10) : Number(inp.value);
        if (!Number.isFinite(n)) throw Error(`Invalid number for ${key}.`);
        return [key, n];
      });
    } else if (type === "array" || type === "object") {
      const area = el("textarea");
      area.placeholder = type === "array" ? "[]" : "{}";
      if (spec.default !== undefined) area.value = JSON.stringify(spec.default, null, 2);
      wrap.append(field(labelText + ` · ${type}`, area, hint));
      getters.push(() => {
        const raw = area.value.trim();
        if (!raw) {
          if (required.has(key)) throw Error(`Provide JSON for ${key}.`);
          return undefined;
        }
        const parsed = JSON.parse(raw);
        if (type === "array" && !Array.isArray(parsed)) throw Error(`${key} must be a JSON array.`);
        if (type === "object" && (!parsed || typeof parsed !== "object" || Array.isArray(parsed))) throw Error(`${key} must be a JSON object.`);
        return [key, parsed];
      });
    } else {
      const multiline = /body|prompt|message|text|content|query|notes|description/i.test(key) || (spec.maxLength && spec.maxLength > 180);
      const inp = el(multiline ? "textarea" : "input");
      if (!multiline) inp.type = "text";
      if (spec.default !== undefined) inp.value = String(spec.default);
      if (typeof spec.maxLength === "number") inp.maxLength = spec.maxLength;
      wrap.append(field(labelText, inp, hint));
      getters.push(() => {
        if (inp.value === "" && !required.has(key)) return undefined;
        if (!inp.value.trim() && required.has(key)) throw Error(`Enter a value for ${key}.`);
        return [key, inp.value];
      });
    }
  }

  const rawDetails = el("details");
  const rawToggle = checkbox("Use raw JSON override", false);
  const rawArea = el("textarea");
  rawArea.value = "{}";
  rawDetails.append(el("summary", "", "Advanced JSON"), rawToggle.wrap, rawArea);
  rawDetails.ontoggle = () => {
    if (rawDetails.open && !rawToggle.input.checked) {
      try { rawArea.value = JSON.stringify(collectFields(), null, 2); } catch {}
    }
  };
  wrap.append(rawDetails);

  function collectFields() {
    const out = {};
    for (const get of getters) {
      const pair = get();
      if (pair) out[pair[0]] = pair[1];
    }
    return out;
  }

  return {
    node: wrap,
    read() {
      if (rawToggle.input.checked) {
        const parsed = JSON.parse(rawArea.value);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw Error("Enter a valid JSON object.");
        return parsed;
      }
      return collectFields();
    }
  };
}

function formatResult(value) {
  if (value == null) return null;
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

/* ---------- Capability execution & Cloud tools ---------- */

function runCapabilityDialog(res) {
  const form = schemaForm(res.inputs, { requireObject: Boolean(res.class), placeholder: "Enter input" });
  const srcLabel = res.source === "local" ? "Runs locally on this device." : `Runs on ${text(res.machine)} using your active share.`;
  show(text(res.name),
    box("meta", badge(res.source, res.source === "local" ? "This device" : res.machine), badge(res.trustTier, TIER_LABEL[res.trustTier] || res.trustTier)),
    p(text(res.summary || srcLabel)),
    form.node,
    box("buttons", primary("Run", async () => {
      const input = form.read();
      const id = crypto.randomUUID().replaceAll("-", "");
      show("Running " + text(res.name), pre(id));
      const result = await api("run", {
        id,
        target: res.name,
        ...(res.source === "peer" && res.peer ? { peer: res.peer } : {}),
        input
      });
      show("Result · " + text(res.name), pre(result));
    })));
}

async function cloudToolsDialog(connection, { onResult = null } = {}) {
  const group = await api("cloud-tools", { connection });
  show(text(connection),
    box("meta", badge("cloud", "Cloud"), badge("scoped_action", text(group.hub))),
    p(onResult ? "Choose a Cloud tool to run and return its output to fulfill this request." : "Inspect and run tools on this Cloud connection. Credentials remain in Cloud."),
    list(group.tools.map(tool => row(tool, "Cloud tool", [], button("Open", async () => {
      const details = await api("cloud-inspect", { connection, tool });
      const form = schemaForm(details.inputSchema, { requireObject: true });
      show(text(tool),
        box("meta", badge("cloud", text(connection))),
        p(text(details.description || "Connected via Loop Cloud.")),
        form.node,
        p("Preview sends these inputs to Cloud for policy review before execution."),
        box("buttons", primary("Preview", async () => {
          const args = form.read();
          const r = await api("cloud-preview", { connection, tool, arguments: args });
          show("Confirm Cloud run",
            pre([r.plan.hub, r.plan.connection, r.plan.tool].join("\n")),
            pre(r.arguments),
            p("Runs with your Cloud connection. This can read or modify external data."),
            box("buttons",
              button("Back", () => cloudToolsDialog(connection, { onResult })),
              primary(onResult ? "Run and return result" : "Run in Cloud", async () => {
                show("Running in Cloud", p("If interrupted, check Cloud activity before retrying."));
                const out = await api("cloud-run", { token: r.token });
                if (onResult) {
                  await onResult(out, `cloud:${connection}/${tool}`);
                } else {
                  show("Cloud response", pre(out));
                }
              })));
        })));
    }))), "No tools available on this Cloud connection."));
}

/* ---------- Universal Request Review & Fulfillment ---------- */

function formatCloudOutput(out) {
  if (typeof out === "string") return out;
  if (out && typeof out.text === "string" && out.text.trim()) return out.text;
  return JSON.stringify(out, null, 2);
}

async function review(ticket) {
  const r = await api("review", { ticket });
  if (r.open) return reviewOpenRequest(r, ticket);
  const nodes = [
    box("meta",
      badge(r.status),
      r.trustTier ? badge(r.trustTier, TIER_LABEL[r.trustTier] || r.trustTier) : null),
    p(text(r.target) + " · from " + text(label(r.peer))),
    pre(r.peer),
    p("Decision deadline · " + time(r.decisionDeadline))
  ];
  if (r.execute) nodes.push(title("Reviewed input"), pre(formatResult(r.input)));
  else nodes.push(p("Access-only request. Nothing executes on approval."));
  if (r.action) {
    const d = el("details");
    d.append(el("summary", "", "Capability configuration"), pre(r.action));
    nodes.push(d);
  }
  if (r.status !== "waiting") {
    show("Request · " + r.status, ...nodes, r.result == null ? p("No retained output.") : pre(formatResult(r.result)));
    return;
  }
  const actions = [button("Decline", () => update("decline", { ticket }), "danger")];
  if (r.execute) {
    actions.push(primary("Run once", () => update("fulfill", { ticket, fulfillment: { mode: "approve_target" } })));
  }
  if (state.mode === "owner") {
    const name = r.execute ? "Run and share" : "Grant access";
    actions.push(button(name, () => budget(name, [...nodes, p(r.execute ? "The first run counts toward the budget." : "")],
      limits => update("fulfill", { ticket, fulfillment: { mode: "approve_target", limit: limits } }))));
  }
  show(r.execute ? "Review capability request" : "Review access request", ...nodes, box("buttons", ...actions));
}

function reviewOpenRequest(r, ticket) {
  const headerNodes = [
    box("meta", badge(r.status), r.fulfillmentMode ? badge("local", "Fulfilled: " + r.fulfillmentMode) : null),
    p("From " + text(label(r.peer))),
    pre(r.peer)
  ];
  if (r.input != null) headerNodes.push(title("Request"), pre(formatResult(r.input)));
  if (r.sharedOffer) headerNodes.push(p("Offered capability · " + text(r.sharedOffer.target)));
  if (r.sharedGrant) headerNodes.push(p("Granted capability · " + text(r.sharedGrant.target)));

  if (r.status !== "waiting") {
    show("Request · " + r.status,
      ...headerNodes,
      r.fulfillmentSource ? p("Source · " + text(r.fulfillmentSource)) : null,
      r.result == null ? p("No retained result.") : pre(formatResult(r.result)));
    return;
  }

  let activeMode = "text";
  const body = box("");
  const tabBar = box("tabs");
  const localShareable = (state.resources || []).filter(x => x.source === "local" && x.shareable);
  const cloudConns = (state.resources || []).filter(x => x.source === "cloud");

  function drawMode() {
    tabBar.replaceChildren(
      button("Reply with text", () => { activeMode = "text"; drawMode(); }, "pill" + (activeMode === "text" ? " active" : "")),
      button("Fulfill with tool", () => { activeMode = "tool"; drawMode(); }, "pill" + (activeMode === "tool" ? " active" : "")),
      button("Share capability", () => { activeMode = "share"; drawMode(); }, "pill" + (activeMode === "share" ? " active" : ""))
    );
    body.replaceChildren();

    if (activeMode === "text") {
      const answer = el("textarea");
      answer.maxLength = 16384;
      answer.placeholder = "Write a manual response…";
      body.append(
        p("Manual response only. Grants no standing access."),
        field("Your response", answer),
        box("buttons",
          button("Decline", () => update("decline", { ticket }), "danger"),
          primary("Send response", () => update("fulfill", { ticket, fulfillment: { mode: "text", text: answer.value } }))));
      return;
    }

    if (activeMode === "tool") {
      const items = [
        ...localShareable.map(c => ["local:" + c.name, `${c.name} · This device`]),
        ...cloudConns.map(c => ["cloud:" + c.id, `${c.name} · Cloud`])
      ];
      if (!items.length) {
        body.append(p("No local scoped capabilities or Cloud connections are ready yet."),
          box("buttons", button("+ Add capability", () => addPrivate()), button("Decline", () => update("decline", { ticket }), "danger")));
        return;
      }
      const sel = choice(items);
      const area = box("");
      function drawSelectedTool() {
        area.replaceChildren();
        const val = sel.value;
        if (val.startsWith("cloud:")) {
          const connId = val.slice(6);
          area.append(
            p("Choose a tool from this Cloud connection. You will review and confirm inputs before anything runs. Its output returns on this request with no standing Cloud grant."),
            box("buttons",
              button("Decline", () => update("decline", { ticket }), "danger"),
              primary("Browse Cloud tools", () => cloudToolsDialog(connId, {
                onResult: async (out, src) => {
                  const formatted = formatCloudOutput(out).slice(0, 16384);
                  const edit = el("textarea");
                  edit.maxLength = 16384;
                  edit.value = formatted;
                  show("Send Cloud output",
                    p("Review the output from " + text(src) + " before sending it to " + text(label(r.peer)) + "."),
                    field("Result to deliver", edit),
                    box("buttons",
                      button("Cancel", () => review(ticket)),
                      primary("Deliver result", () => update("fulfill", {
                        ticket,
                        fulfillment: { mode: "text", text: edit.value, source: src }
                      }))));
                }
              }))));
          return;
        }
        const capName = val.slice(6);
        const cap = localShareable.find(c => c.name === capName);
        const form = schemaForm(cap.inputs, { requireObject: Boolean(cap.class), placeholder: "Owner-reviewed input to run" });
        const offerNext = checkbox("Also offer this capability for future requests", false);
        const shareNext = checkbox("Also grant a bounded share (uses + duration)", false);
        const limitBox = box("");
        const uses = number(5, 100), mins = number(60, 1440);
        limitBox.hidden = true;
        limitBox.append(field("Total attempts (first run counts)", uses), field("Duration in minutes", mins));
        shareNext.input.onchange = () => {
          limitBox.hidden = !shareNext.input.checked;
          if (shareNext.input.checked) offerNext.input.checked = false;
        };
        offerNext.input.onchange = () => {
          if (offerNext.input.checked) { shareNext.input.checked = false; limitBox.hidden = true; }
        };
        area.append(
          p("You supply the exact reviewed input. The requester's raw text is never executed automatically."),
          form.node,
          offerNext.wrap,
          shareNext.wrap,
          limitBox,
          box("buttons",
            button("Decline", () => update("decline", { ticket }), "danger"),
            primary("Run and fulfill", () => {
              const input = form.read();
              const fulfillment = {
                mode: "run_capability",
                target: cap.name,
                input,
                alsoOffer: offerNext.input.checked,
                ...(shareNext.input.checked ? { limit: { uses: uses.valueAsNumber, seconds: mins.valueAsNumber * 60 } } : {})
              };
              return update("fulfill", { ticket, fulfillment });
            })));
      }
      sel.onchange = drawSelectedTool;
      drawSelectedTool();
      body.append(field("Choose connected capability", sel), area);
      return;
    }

    if (activeMode === "share") {
      if (!localShareable.length) {
        body.append(p("No local scoped capabilities yet. Connect one first."),
          box("buttons", button("+ Add capability", () => addPrivate()), button("Decline", () => update("decline", { ticket }), "danger")));
        return;
      }
      const sel = choice(localShareable.map(c => [c.name, `${c.name} · ${c.summary || "Scoped action"}`]));
      const grantToggle = checkbox("Grant immediate bounded access (instead of request-only offer)", false);
      const uses = number(10, 100), mins = number(60, 1440);
      const limitBox = box("");
      limitBox.hidden = true;
      limitBox.append(field("Total attempts · 1 to 100", uses), field("Duration in minutes · up to 24 hours", mins));
      grantToggle.input.onchange = () => { limitBox.hidden = !grantToggle.input.checked; };
      const note = el("input");
      note.placeholder = "Optional note for the requester";
      body.append(
        p("Fulfill this request directly by sharing a capability—no text reply required first."),
        field("Capability to share", sel),
        grantToggle.wrap,
        limitBox,
        field("Note · optional", note),
        box("buttons",
          button("Decline", () => update("decline", { ticket }), "danger"),
          primary("Share and fulfill", () => update("fulfill", {
            ticket,
            revision: state.revision,
            fulfillment: {
              mode: "share_capability",
              target: sel.value,
              ...(grantToggle.input.checked ? { limit: { uses: uses.valueAsNumber, seconds: mins.valueAsNumber * 60 } } : {}),
              ...(note.value.trim() ? { note: note.value.trim() } : {})
            }
          }))));
    }
  }

  drawMode();
  show("Fulfill request",
    ...headerNodes,
    p("Respond by " + time(r.decisionDeadline) + ". Treat incoming text as untrusted."),
    tabBar,
    body);
}

/* ---------- Universal Request Composer & Status ---------- */

const canDial = d => d.outbound || d.status === "allowed";
const canShareWith = d => ["allowed", "pending"].includes(d.status);

async function checkRequest(entry, op = "status") {
  const rec = typeof entry === "string" ? pending.find(x => x.id === entry) : entry;
  const payload = { id: rec.id, peer: rec.peer, ...(rec.target ? { target: rec.target } : {}) };
  showRequestStatus(rec, await api(op, payload));
}

function showRequestStatus(rec, r) {
  rec.status = r.status;
  const buttons = [button("Check again", () => checkRequest(rec))];
  if (state.mode === "owner" && r.sharedOffer) {
    const o = r.sharedOffer;
    buttons.push(primary("Request " + text(o.target), () => composeCapabilityRequest(rec.peer, o)));
  }
  if (state.mode === "owner" && r.sharedGrant) {
    const g = r.sharedGrant;
    buttons.push(primary("Run " + text(g.target), () => {
      const match = (state.resources || []).find(x => x.source === "peer" && x.peer === rec.peer && x.name === g.target);
      if (match) return runCapabilityDialog(match);
      return go("My Loop");
    }));
  }
  if (r.status === "waiting") {
    buttons.push(button("Cancel request", () => checkRequest(rec, "cancel"), "danger"));
  }
  const heading = rec.target ? `${rec.target} · ${label(rec.peer)}` : `Open request · ${label(rec.peer)}`;
  const note = r.status === "waiting"
    ? "Keep the request ID above to check results later in Requests."
    : r.status === "unknown"
      ? "Outcome uncertain. Verify with the provider before trying again."
      : "No retained output.";
  show("Request · " + r.status,
    box("meta", badge(r.status), r.fulfillmentMode ? badge("local", r.fulfillmentMode) : null),
    pre(heading + "\n" + rec.peer + "\n" + rec.id),
    r.fulfillmentSource ? p("Fulfilled via " + text(r.fulfillmentSource)) : null,
    r.sharedOffer ? p("Offered capability · " + text(r.sharedOffer.target)) : null,
    r.sharedGrant ? p("Granted capability · " + text(r.sharedGrant.target) + " (" + r.sharedGrant.remaining + " uses left)") : null,
    r.result == null ? p(note) : pre(formatResult(r.result)),
    box("buttons", ...buttons));
  if (["Requests", "Activity"].includes(page) || state.mode !== "owner") draw();
}

function composeCapabilityRequest(peer, offerObj) {
  const form = schemaForm(offerObj.inputs, { requireObject: Boolean(offerObj.class), placeholder: "Input for " + offerObj.target });
  const queueOffline = state.mode === "owner" ? checkbox("Queue for offline delivery if peer is unreachable", false) : null;
  const submit = async accessOnly => {
    const id = crypto.randomUUID().replaceAll("-", "");
    const input = accessOnly ? null : form.read();
    const record = { id, peer, target: offerObj.target, open: false, status: "submitting" };
    if (queueOffline?.input.checked) {
      await api("queue", { peer, id, target: offerObj.target, offer: offerObj.offer, ...(input !== null ? { input } : {}) });
      dialog.close();
      await refresh();
      $("#message").textContent = "Queued request for one-shot offline delivery.";
      return;
    }
    pending.unshift(record);
    show("Submitting request", pre(id), button("Check status", () => checkRequest(record)));
    const result = await api("submit", { peer, id, target: offerObj.target, offer: offerObj.offer, ...(input !== null ? { input } : {}) });
    record.status = result.status;
    showRequestStatus(record, result);
  };
  show("Request · " + text(offerObj.target),
    box("meta", badge("peer", text(label(peer))), offerObj.trustTier ? badge(offerObj.trustTier, TIER_LABEL[offerObj.trustTier] || offerObj.trustTier) : null),
    p(text(offerObj.summary || "The provider owner reviews your input before running.")),
    pre(peer),
    form.node,
    queueOffline?.wrap,
    box("buttons",
      primary("Send request", () => submit(false)),
      state.mode === "owner" && button("Request access only", () => submit(true))));
}

async function openRequestDialog(preselectedPeer = null) {
  const guestOpen = state.mode === "questions";
  const peers = guestOpen ? [{ name: "Recipient", endpointId: state.peer }] : state.devices.filter(canDial);
  if (!peers.length) {
    show("Connect a peer first",
      p("Pair with a device or person in Network before sending a request."),
      button("Open Network", () => { dialog.close(); return go("Network"); }));
    return;
  }
  const pick = choice(peers.map(d => [d.endpointId, d.name + " · " + d.endpointId.slice(0, 10)]));
  pick.disabled = guestOpen;
  if (preselectedPeer) pick.value = preselectedPeer.endpointId || preselectedPeer;
  const keyBox = pre(pick.value);
  const body = box("");

  async function loadPeerOptions() {
    const peer = pick.value;
    keyBox.textContent = peer;
    body.replaceChildren(p("Checking peer capabilities…"));
    if (guestOpen) {
      drawOpenComposer(peer, true);
      return;
    }
    let disc = null;
    try { disc = await api("discover", { peer }); } catch {}
    body.replaceChildren();
    if (!disc) {
      body.append(p("Peer is currently offline or unreachable. You can queue a one-shot open request for delivery when they return."));
      drawOpenComposer(peer, false, true);
      return;
    }
    const items = [];
    for (const o of (disc.offers || [])) items.push(["offer:" + o.offer, `${o.target} · Requestable capability`]);
    if (disc.acceptsOpenRequests) items.push(["open", "Open request · Let recipient choose how to fulfill"]);
    if (!items.length) {
      body.append(p("This peer has no requestable offers and has not enabled open requests for your device."));
      return;
    }
    const kindSel = choice(items);
    const formSlot = box("");
    function drawKind() {
      formSlot.replaceChildren();
      if (kindSel.value === "open") {
        drawOpenComposer(peer, false, false, formSlot);
      } else {
        const offerId = kindSel.value.slice(6);
        const offerObj = disc.offers.find(o => o.offer === offerId);
        const form = schemaForm(offerObj.inputs, { requireObject: Boolean(offerObj.class), placeholder: "Input for " + offerObj.target });
        const q = checkbox("Queue for one-shot offline delivery", false);
        const sendCap = async accessOnly => {
          const id = crypto.randomUUID().replaceAll("-", "");
          const input = accessOnly ? null : form.read();
          if (q.input.checked) {
            await api("queue", { peer, id, target: offerObj.target, offer: offerObj.offer, ...(input !== null ? { input } : {}) });
            dialog.close();
            await refresh();
            $("#message").textContent = "Request queued for one-shot delivery.";
            return;
          }
          const rec = { id, peer, target: offerObj.target, open: false, status: "submitting" };
          pending.unshift(rec);
          const res = await api("submit", { peer, id, target: offerObj.target, offer: offerObj.offer, ...(input !== null ? { input } : {}) });
          showRequestStatus(rec, res);
        };
        formSlot.append(
          offerObj.summary ? p(text(offerObj.summary)) : null,
          form.node,
          q.wrap,
          box("buttons",
            primary("Send request", () => sendCap(false)),
            button("Request access only", () => sendCap(true))));
      }
    }
    kindSel.onchange = drawKind;
    drawKind();
    body.append(field("What are you requesting?", kindSel), formSlot);
  }

  function drawOpenComposer(peer, isGuest, defaultQueue = false, container = body) {
    const draft = el("textarea");
    draft.maxLength = 4096;
    draft.placeholder = "Describe the data, result, or capability you need…";
    const q = isGuest ? null : checkbox("Queue for one-shot delivery when peer comes online", defaultQueue);
    const send = async () => {
      if (!draft.value.trim()) throw Error("Enter your request.");
      const id = crypto.randomUUID().replaceAll("-", "");
      if (q?.input.checked) {
        await api("queue", { peer, id, input: draft.value });
        dialog.close();
        await refresh();
        $("#message").textContent = "Request queued for one-shot offline delivery.";
        return;
      }
      const rec = { id, peer, target: null, open: true, status: "unconfirmed" };
      draft.readOnly = true;
      pick.disabled = true;
      try {
        const res = await api("submit", { peer, id, input: draft.value });
        pending.unshift(rec);
        showRequestStatus(rec, res);
      } catch (err) {
        if (err.code === "request_not_sent") {
          draft.readOnly = false;
          pick.disabled = isGuest;
          draft.focus();
        } else {
          pending.unshift(rec);
          show("Check delivery", pre(id), p("Delivery is uncertain. Check this ID before sending again."), button("Check status", () => checkRequest(rec)));
        }
        throw err;
      }
    };
    container.append(
      field("What do you need?", draft, "The recipient can reply with text, run a connected tool, or share a capability directly."),
      q?.wrap,
      box("buttons", primary("Send request", send)));
  }

  pick.onchange = () => execute(loadPeerOptions);
  show("New request", field("Recipient", pick), keyBox, body);
  await loadPeerOptions();
}

function findRequestDialog() {
  const peers = state.devices.filter(canDial);
  if (!peers.length) {
    show("No paired peers", p("Pair with a device first."));
    return;
  }
  const pick = choice(peers.map(d => [d.endpointId, d.name + " · " + d.endpointId.slice(0, 10)]));
  const idInput = el("input");
  idInput.placeholder = "Original request ID";
  const targetInput = el("input");
  targetInput.placeholder = "Leave empty for open requests";
  show("Find a request",
    field("Peer", pick),
    field("Request ID", idInput),
    field("Capability name · optional", targetInput),
    box("buttons", primary("Check status", async () => {
      const id = idInput.value.trim();
      if (!/^[a-zA-Z0-9.:_-]{1,128}$/.test(id)) throw Error("Enter a valid request ID.");
      const target = targetInput.value.trim() || null;
      const rec = { id, peer: pick.value, target, open: !target, status: "unconfirmed" };
      const res = await api("status", { id, peer: pick.value, ...(target ? { target } : {}) });
      if (!pending.some(x => x.id === id && x.peer === pick.value)) pending.unshift(rec);
      showRequestStatus(rec, res);
    })));
}

/* ---------- + Add & Share Dialogs ---------- */

function addDialog() {
  show("Add to your Loop",
    p("Connect a local scoped capability or pair another device/person into your Network."),
    list([
      row("Connect a local capability", "Register a fixed or structured executable on this machine (private by default).", [], primary("Connect", addPrivate)),
      row("Create a pairing invitation", "Generate a single-use 1-hour ticket. Pairing grants zero access.", [], button("Create ticket", createInvite)),
      row("Join with an invitation", "Pair with another person or device using their private ticket.", [], button("Join", joinInvite))
    ], ""));
}

function addPrivate() {
  const program = el("input"), name = el("input"), description = el("input"), args = el("textarea");
  program.placeholder = "/absolute/path/to/program";
  name.placeholder = "build.status";
  description.placeholder = "Return the latest build summary";
  args.placeholder = "One fixed argument per line";
  show("Connect a local capability",
    p("Use a trusted executable. It runs with your local account permissions and stays private until you explicitly share it."),
    field("Program or installed command", program),
    field("Capability name", name),
    field("Description", description),
    field("Fixed arguments · optional", args),
    box("buttons", primary("Preview capability", async () => {
      const report = await api("preview", {
        program: program.value,
        target: name.value,
        description: description.value,
        args: args.value ? args.value.split("\n") : []
      });
      show("Review private capability",
        pre(report.action),
        p("Private registration only. No peer receives access until you explicitly share or offer it."),
        box("buttons", primary("Connect privately", () => update("connect", { token: report.token }))));
    })));
}

function createInvite() {
  confirmChange("Create invitation", "One use, expires in one hour. Pairing alone grants no capabilities.", async () => {
    const r = await api("invite");
    show("Private invitation",
      p("Send this ticket privately. Verify the full endpoint ID with the recipient before sharing access."),
      pre(r.ticket));
  });
}

function joinInvite() {
  const t = el("textarea");
  t.placeholder = "Paste loop1_... ticket";
  show("Join a device or Loop",
    field("Private invitation", t),
    p("Verify who sent this invitation before connecting."),
    box("buttons", primary("Join", async () => {
      const reply = await api("join", { invitation: t.value });
      await refresh();
      show("Paired · Verify endpoint", pre(reply));
    })));
}

function shareDialog(preselectedTarget = null) {
  const shareable = (state.resources || []).filter(r => r.source === "local" && r.shareable);
  const contacts = state.devices.filter(canShareWith);
  if (!shareable.length) {
    show("Nothing shareable yet",
      p("Bounded sharing supports local scoped actions (fixed or schema-typed capabilities). Protocol streams and open shells require explicit CLI access."),
      box("buttons", primary("+ Add capability", addPrivate)));
    return;
  }
  if (!contacts.length) {
    show("Pair a peer first",
      p("Invite or join a device in Network, then verify their full endpoint ID before sharing."),
      box("buttons", primary("Create invitation", createInvite)));
    return;
  }
  const capPick = choice(shareable.map(c => [c.name, `${c.name} · ${c.summary || "Scoped action"}`]));
  if (preselectedTarget) capPick.value = preselectedTarget;
  const peerPick = choice(contacts.map(d => [d.endpointId, d.name + " · " + d.endpointId.slice(0, 10)]));
  const selectedPeer = () => contacts.find(d => d.endpointId === peerPick.value);

  function applyPermission(op) {
    const d = selectedPeer();
    const t = capPick.value;
    const info = { peer: d.endpointId, target: t, revision: state.revision };
    const subject = pre(text(d.name) + "\n" + d.endpointId + "\n" + t);
    if (op === "grant") {
      budget("Grant bounded access", [subject, p("Permits future calls within this limit. Nothing runs now.")], v => update("grant", { ...info, ...v }));
    } else {
      confirmChange("Allow requests", subject.textContent + "\nLets this peer request runs for your review. No standing execution grant.", () => update("publish", info));
    }
  }

  show("Share a capability",
    field("Capability", capPick),
    field("Recipient", peerPick),
    p("Allow requests to review each call, or grant a bounded budget of future calls."),
    box("buttons",
      primary("Allow requests", () => applyPermission("publish")),
      button("Grant bounded access", () => applyPermission("grant"))));
}

async function discoverPeerDialog(d) {
  const r = await api("discover", { peer: d.endpointId });
  const grantedNames = new Set((r.granted || []).map(g => g.name));
  const rows = [
    ...(r.granted || []).map(g => row(g.name, g.summary || "Shared with you",
      [badge("peer", "Active share"), badge(g.trustTier, TIER_LABEL[g.trustTier] || g.trustTier)],
      g.runnable && primary("Run", () => runCapabilityDialog({ ...g, peer: d.endpointId })))),
    ...(r.offers || []).filter(o => !grantedNames.has(o.target)).map(o => row(o.target, o.summary || "Requestable capability",
      [badge("waiting", "Requestable"), o.class ? badge("local", o.class) : null],
      button("Request", () => composeCapabilityRequest(d.endpointId, o))))
  ];
  show(text(d.name),
    pre(r.provider),
    box("meta", badge(r.acceptsOpenRequests ? "local" : "waiting", r.acceptsOpenRequests ? "Accepts open requests" : "Open requests off")),
    list(rows, "No shared or requestable capabilities on this peer."),
    r.acceptsOpenRequests && box("buttons", primary("Send open request", () => openRequestDialog(d))));
}

/* ---------- Section Renderers (5 tabs) ---------- */

function incomingRow(r) {
  const heading = r.open ? "Open request · " + label(r.peer) : `${r.target} · ${label(r.peer)}`;
  const detail = (r.open ? "Open" : r.execute ? "Run" : "Access") + " · " + time(r.created);
  const meta = [badge(r.status)];
  if (r.fulfillmentMode) meta.push(badge("local", r.fulfillmentMode));
  return row(heading, detail, meta, button(r.status === "waiting" ? "Review" : "Details", () => review(r.ticket)));
}

function outgoingRows(onlyCompleted = false) {
  const saved = state.mode === "owner"
    ? (state.sent || []).filter(r => !pending.some(x => x.peer === r.peer && x.id === r.id))
    : [];
  const combined = [...pending, ...saved].sort((a, b) => (b.created || 0) - (a.created || 0));
  const filtered = onlyCompleted
    ? combined.filter(r => !["waiting", "submitting", "unconfirmed", "dispatching"].includes(r.status))
    : combined;
  return filtered.map(r => row(
    r.target ? `${r.target} · ${label(r.peer)}` : `Open request · ${label(r.peer)}`,
    r.created ? time(r.created) : "This session",
    [badge(r.status)],
    button("Check", () => checkRequest(r))
  ));
}

function shareRows() {
  const rows = [];
  for (const item of (state.access || [])) {
    const peers = state.devices.filter(d => d.deviceId === item.deviceId);
    for (const [target, g] of Object.entries(item.grants || {})) {
      const paused = g.pausedRemaining != null;
      const active = (g.expiresAt == null || g.expiresAt * 1000 > Date.now()) && g.remaining !== 0;
      const left = g.pausedRemaining ?? g.remaining;
      const actions = [];
      if (peers.length === 1 && item.source !== "network") {
        const peer = peers[0].endpointId;
        const info = { peer, target, revision: state.revision };
        const details = text(item.peer) + "\n" + peer + "\n" + text(target);
        const control = (name, op) => button(name, () => confirmChange(name, details, () => update(op, info), op === "revoke"), op === "revoke" ? "danger" : "");
        if (paused) actions.push(control("Resume", "resume"));
        else if (active && left != null && !g.parent && !g.delegatable) actions.push(control("Pause", "pause"));
        if (left > 1 && (active || paused)) {
          actions.push(button("Reduce", () => {
            const count = number(left - 1, left - 1);
            show("Reduce balance", pre(details), field("New remaining attempts", count),
              box("buttons", primary("Save reduction", () => update("reduce", { ...info, remaining: count.valueAsNumber }))));
          }));
        }
        actions.push(control("Revoke", "revoke"));
      }
      rows.push(row(
        target + " · " + item.peer,
        (left ?? "Unlimited") + " remaining · " + time(g.expiresAt) + " · " + item.source,
        [badge(paused ? "paused" : active ? "active" : "ended")],
        ...actions));
    }
  }
  return rows;
}

function drawMyLoop() {
  const all = state.resources || [];
  const waitingCount = state.requests.filter(r => r.status === "waiting").length;
  const activeGrants = shareRows().length;
  content.append(
    box("stats",
      stat("Connected resources", all.length),
      stat("Network peers", state.devices.length, "Network"),
      stat("Waiting requests", waitingCount, "Requests"),
      stat("Active shares", activeGrants, "Shares")));

  const counts = {
    all: all.length,
    local: all.filter(r => r.source === "local").length,
    peer: all.filter(r => r.source === "peer").length,
    cloud: all.filter(r => r.source === "cloud").length
  };
  content.append(
    title("Connected resources"),
    box("filters",
      ...[["all", `All (${counts.all})`], ["local", `This device (${counts.local})`], ["peer", `From peers (${counts.peer})`], ["cloud", `Cloud (${counts.cloud})`]]
        .map(([k, lbl]) => button(lbl, () => { resourceFilter = k; draw(); }, "pill" + (resourceFilter === k ? " active" : "")))));

  if (resourceFilter === "cloud" && state.cloudStatus !== "ready") {
    const msg = state.cloudStatus === "off"
      ? "Core-only mode. Start with loop web --cloud to include Cloud connections alongside local and peer resources."
      : state.cloudStatus === "unconfigured"
        ? "Configure LOOP_HUB_URL and a Hub token on this host to view Cloud connections."
        : "Loop Cloud is currently unreachable. Local and peer capabilities continue working normally.";
    content.append(box("card", p(msg)));
    return;
  }

  const visible = resourceFilter === "all" ? all : all.filter(r => r.source === resourceFilter);
  const rows = visible.map(r => {
    if (r.source === "cloud") {
      return row(r.name,
        (r.summary || "Cloud connection") + (r.toolCount != null ? ` · ${r.toolCount} tools` : ""),
        [badge("cloud", "Cloud")],
        primary("Browse tools", () => cloudToolsDialog(r.id)));
    }
    const meta = [
      badge(r.source, r.source === "local" ? "This device" : r.machine),
      badge(r.trustTier, TIER_LABEL[r.trustTier] || r.trustTier)
    ];
    if (r.class) meta.push(badge("local", r.class));
    const actions = [];
    if (r.runnable) actions.push(button("Run", () => runCapabilityDialog(r)));
    if (r.shareable) actions.push(primary("Share", () => shareDialog(r.name)));
    if (!r.shareable && r.source === "local") {
      actions.push(button("Boundary", () => show(text(r.name),
        box("meta", badge(r.trustTier, TIER_LABEL[r.trustTier] || r.trustTier)),
        p("This capability exposes a broader boundary than a single scoped action (" + (TIER_LABEL[r.trustTier] || r.kind) + ")."),
        p("It is intentionally excluded from casual bounded sharing. Grant access explicitly via CLI `loop allow` after reviewing its full scope."))));
    }
    return row(r.name, r.summary || r.kind, meta, ...actions);
  });

  content.append(list(rows, "Nothing connected yet. Use + Add to connect a local capability or pair a peer."));
}

function drawNetwork() {
  content.append(
    box("card",
      title("This Loop"),
      p(text(state.name)),
      pre(state.owner),
      box("buttons", primary("Create invitation", createInvite), button("Join invitation", joinInvite))));

  const acceptOpen = new Set(state.acceptOpen || []);
  const rows = state.devices.map(d => {
    const peer = d.endpointId;
    const allowsOpen = acceptOpen.has(peer);
    const toggleLabel = allowsOpen ? "Open requests: On" : "Open requests: Off";
    const toggleDetail = allowsOpen
      ? "Pending open requests from this peer will close. Existing capability shares remain unchanged."
      : "Allows this verified peer to send open requests to your Requests inbox. Grants no capability access.";
    const actions = [];
    if (canDial(d)) {
      actions.push(button("Browse", () => discoverPeerDialog(d)));
      actions.push(primary("Request", () => openRequestDialog(d)));
    }
    if (canShareWith(d)) {
      actions.push(button(toggleLabel, () => confirmChange(
        allowsOpen ? "Disable open requests" : "Allow open requests",
        text(d.name) + "\n" + peer + "\n" + toggleDetail,
        () => update("allow-open", { peer, enabled: !allowsOpen }),
        allowsOpen
      )));
    }
    return row(d.name, peer, [badge(d.status)], ...actions);
  });
  content.append(
    title("People, devices & Loops"),
    p("Verify the full 64-character endpoint ID with the other party before sharing capabilities."),
    list(rows, "No paired peers yet. Create or join an invitation above."));
}

function drawRequests() {
  const waiting = state.requests.filter(r => r.status === "waiting");
  if ("Notification" in window && window.isSecureContext) {
    content.append(title("Incoming · Waiting for you",
      button(notify ? "Turn off alerts" : "Turn on alerts", toggleNotifications)));
  } else {
    content.append(title("Incoming · Waiting for you"));
  }
  content.append(list(waiting.map(incomingRow), "No incoming requests waiting for you."));

  const activeOutbox = (state.outbox || []).filter(item => ["queued", "sending"].includes(item.state));
  if (activeOutbox.length) {
    content.append(
      title("Queued for offline delivery"),
      list(activeOutbox.map(item => row(
        (item.target ? item.target + " · " : "Open request · ") + label(item.peer),
        "Expires " + time(item.expiresAt),
        [badge(item.state)],
        button("Stop", () => confirmChange("Stop offline delivery", item.id + "\n" + item.peer, () => update("stop-queue", { id: item.id }), true), "danger")
      )), ""));
  }

  content.append(
    title("Outgoing requests", box("buttons", button("Find by ID", findRequestDialog), primary("New request", () => openRequestDialog()))),
    list(outgoingRows(false), "No outgoing requests yet."));
}

function drawShares() {
  const offers = (state.offers || []).map(o => row(
    o.target + " · " + label(o.peer),
    o.summary || "Peer can request runs for your review",
    [badge("waiting", "Requestable"), o.class ? badge("local", o.class) : null],
    button("Hide offer", () => confirmChange("Hide offer", o.peer + "\n" + o.target + "\nExisting grants remain unchanged.", () => update("hide", { peer: o.peer, target: o.target, revision: state.revision })))
  ));
  content.append(
    title("Active grants", primary("Share capability", () => shareDialog())),
    list(shareRows(), "No active grants yet."),
    title("Requestable offers"),
    list(offers, "No published offers yet."));
}

function drawActivity() {
  const completedIn = state.requests.filter(r => r.status !== "waiting").sort((a, b) => b.created - a.created).map(incomingRow);
  const closedOutbox = (state.outbox || []).filter(item => !["queued", "sending"].includes(item.state)).map(item => row(
    (item.target ? item.target + " · " : "Open request · ") + label(item.peer),
    "Offline delivery · " + item.operationId,
    [badge(item.state)],
    item.state === "delivered" && button("Check status", () => checkRequest({ id: item.operationId, peer: item.peer, target: item.target, open: !item.target }))
  ));
  content.append(
    title("Completed incoming requests"),
    list(completedIn, "No completed incoming requests yet."),
    title("Outgoing & offline deliveries"),
    list([...outgoingRows(true), ...closedOutbox], "No completed outgoing requests yet."));
}

/* ---------- Shell & Lifecycle ---------- */

function stat(name, value, dest = null) {
  const e = dest ? button("", () => go(dest), "stat") : box("stat");
  e.append(el("span", "", name), el("strong", "", String(value)));
  return e;
}

async function toggleNotifications() {
  if (!notify && await Notification.requestPermission() !== "granted") {
    throw Error("Allow browser notifications to receive alerts in this tab.");
  }
  notify = !notify;
  await draw();
}

function draw() {
  const owner = state.mode === "owner";
  $("#identity").textContent = owner ? text(state.name) : "Restricted view";
  $("#context").textContent = owner ? "LOOP NETWORK" : "LOOP · " + state.mode.toUpperCase();
  $("h1").textContent = page;
  $("nav").replaceChildren();
  toolbar.replaceChildren();
  content.replaceChildren();

  if (state.mode === "display") {
    document.body.className = "display";
    content.append(
      box("stats", stat("Waiting", state.waiting), stat("Network", state.devices), stat("Offers", state.offers), stat("Activity", state.activity)),
      p("Updated " + new Date().toLocaleTimeString()));
    return;
  }

  if (owner) {
    toolbar.append(
      button("+ Add", addDialog),
      button("Share", () => shareDialog()),
      primary("Request", () => openRequestDialog()),
      button("↻", refresh, "ghost"));

    const waiting = state.requests.filter(r => r.status === "waiting").length;
    for (const [name, d] of Object.entries(NAV)) {
      const b = button("", () => go(name), name === page ? "active" : "");
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.setAttribute("stroke", "currentColor");
      svg.setAttribute("stroke-width", "1.7");
      const path = document.createElementNS(svg.namespaceURI, "path");
      path.setAttribute("d", d);
      svg.append(path);
      b.append(svg, el("span", "", name));
      if (name === page) b.setAttribute("aria-current", "page");
      if (name === "Requests" && waiting) b.append(el("b", "", String(waiting)));
      $("nav").append(b);
    }
  } else {
    toolbar.append(button("Refresh", refresh));
  }

  if (state.mode === "review") {
    const waiting = (state.requests || []).filter(r => r.status === "waiting");
    content.append(
      p(`Reviewing requests for ${text(state.target)} from ${text(state.peer.slice(0, 12))}…`),
      pre(state.peer),
      list(waiting.map(incomingRow), "No pending requests for this capability."));
    return;
  }
  if (state.mode === "questions") {
    content.append(
      box("card",
        p("Send a request through this pinned guest link. The recipient sees your device identity and a guest label."),
        pre(state.peer),
        primary("New request", () => openRequestDialog())),
      title("This session"),
      list(outgoingRows(false), "No requests sent from this tab."));
    return;
  }
  if (state.mode === "companion") {
    const offers = state.offers || [];
    content.append(
      p("Requests use this Loop device's identity."),
      pre(state.peer),
      list(offers.map(o => row(o.target, o.summary || "Requestable capability", [], primary("Request", () => composeCapabilityRequest(state.peer, o)))), "This capability is currently unavailable."),
      title("This session"),
      list(outgoingRows(false), "No requests sent yet."));
    return;
  }

  if (page === "My Loop") drawMyLoop();
  else if (page === "Network") drawNetwork();
  else if (page === "Requests") drawRequests();
  else if (page === "Shares") drawShares();
  else if (page === "Activity") drawActivity();
}

async function refresh() {
  const known = notify && state ? new Set(state.requests.map(r => r.ticket)) : null;
  state = await api("snapshot");
  if (known && state.mode === "owner" && state.requests.some(r => r.status === "waiting" && !known.has(r.ticket))) {
    try {
      const alert = new Notification("Loop · New request", { body: "Open Requests to review.", tag: "loop-requests" });
      alert.onclick = () => { window.focus(); execute(() => go("Requests")); };
    } catch {
      notify = false;
      $("#message").textContent = "Browser alerts are unavailable. Check Requests here.";
    }
  }
  if (state.mode !== "owner") {
    page = ({ review: "Requests", companion: "Request capability", display: "Overview", questions: "New request" })[state.mode];
  }
  draw();
}

async function go(next) { page = next; await refresh(); window.scrollTo(0, 0); }
execute(refresh);
setInterval(() => {
  if (!dialog.open && state && (notify || (!document.hidden && (state.mode !== "owner" || page === "Requests" || page === "My Loop")))) {
    execute(refresh);
  }
}, 15000);
