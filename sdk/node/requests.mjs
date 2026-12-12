// Local owner applications only. A Loop socket allows owner operations.
// Never expose the socket to an untrusted app.
import { createConnection } from "node:net";
import { realpathSync } from "node:fs";

const frameLimit = 1024 * 1024;

export function requests(socketPath, cwd = process.cwd()) {
  const workspace = realpathSync(cwd);
  async function remote(peer, query) {
    const action = { kind: "remote", cwd: workspace, peer, query };
    const payload = JSON.stringify({ cmd: "requests", action });
    if (Buffer.byteLength(payload) > frameLimit) {
      throw new Error("Request too large");
    }
    const socket = createConnection({ path: socketPath });
    const deadline = setTimeout(() => {
      socket.destroy(new Error("Request timed out. Check the original operation ID."));
    }, 45000);
    try {
      socket.write(payload + "\n");
      let size = 0;
      const chunks = [];
      for await (const chunk of socket) {
        const end = chunk.indexOf(10);
        const block = end === -1 ? chunk : chunk.subarray(0, end);
        size += block.length;
        if (size > frameLimit) throw new Error("Oversized Loop reply");
        chunks.push(block);
        if (end === -1) continue;
        const reply = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (reply.ok !== true) throw new Error(reply.error || "Request failed");
        if (reply.data?.replyType !== "report" || !reply.data.report) {
          throw new Error("Expected a Loop request report");
        }
        return reply.data.report;
      }
      throw new Error("Incomplete reply. Check the original operation ID.");
    } finally {
      clearTimeout(deadline);
      socket.destroy();
    }
  }

  return {
    list: (peer) => remote(peer, { kind: "list" }),
    submit: (peer, id, { target, offer, input } = {}) =>
      remote(peer, {
        kind: "submit",
        id,
        ...(target ? { target } : {}),
        ...(offer ? { offer } : {}),
        ...(input !== undefined ? { input } : {}),
      }),
    status: (peer, id, target) =>
      remote(peer, { kind: "status", id, ...(target ? { target } : {}) }),
    cancel: (peer, id, target) =>
      remote(peer, { kind: "cancel", id, ...(target ? { target } : {}) }),
  };
}
