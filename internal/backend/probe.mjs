// Reads one JSON request on stdin and writes one JSON line: the versions, and for
// each group whether a real loopback handshake restricted to it negotiated it.
import tls from "node:tls";

const MAX_REQUEST = 64 * 1024;

let input = "";
for await (const chunk of process.stdin) {
  input += chunk;
  if (input.length > MAX_REQUEST) throw new Error("request too long");
}
const { ca, cert, key, groups, timeoutMs } = JSON.parse(input);

function probe(group) {
  return new Promise((resolve) => {
    let server;
    let client;
    let settled = false;
    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      client?.destroy();
      server?.close();
      resolve({ name: group, ok, detail: detail.slice(0, 300) });
    };
    const timer = setTimeout(() => finish(false, "timeout"), timeoutMs);
    const options = { ecdhCurve: group, minVersion: "TLSv1.3" };
    try {
      server = tls.createServer({ ...options, cert, key }, (socket) => {
        socket.on("error", () => {});
        socket.end("ok\n");
      });
      server.on("tlsClientError", () => {});
      server.on("error", (e) => finish(false, e.message));
      server.listen(0, "127.0.0.1", () => {
        try {
          client = tls.connect({
            ...options,
            host: "127.0.0.1",
            port: server.address().port,
            ca,
            rejectUnauthorized: true,
          });
          client.on("error", (e) => finish(false, e.code ?? e.message));
          client.once("data", () => {
            const name = client.getEphemeralKeyInfo().name ?? "";
            finish(name === group, `negotiated ${name || "no group"}`);
          });
        } catch (e) {
          finish(false, e.message);
        }
      });
    } catch (e) {
      finish(false, e.message);
    }
  });
}

const results = [];
for (const group of groups) results.push(await probe(group));
process.stdout.write(
  JSON.stringify({ node: process.version, openssl: process.versions.openssl, groups: results }) + "\n",
);
