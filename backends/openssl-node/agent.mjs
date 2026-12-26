// The openssl backend of SwapBench: OpenSSL through Node's tls module. It is not
// nginx. Experimental. Not audited. Not for production use.
//
// One JSON object per line on stdin and stdout; every request gets one reply with
// the same id. It listens and connects on 127.0.0.1 only, and exits when stdin
// closes, which also happens when the parent dies.
import tls from "node:tls";

const MAX_LINE = 64 * 1024; // bytes, both directions
const MAX_DETAIL = 500; // characters of an error text
const MAX_TIMEOUT_MS = 60_000;
const LINE_TIMEOUT_MS = 5_000; // to receive the rest of a started request
const HOST = "127.0.0.1";

const servers = new Map(); // id -> { server, sockets }
let nextServer = 1;
let failed = false;

function send(message) {
  const line = JSON.stringify(message) + "\n";
  if (Buffer.byteLength(line) > MAX_LINE) return fatal("reply too long");
  process.stdout.write(line);
}

// fatal reports why and exits. The input is never quoted: a request can hold the
// server's key.
function fatal(reason) {
  if (failed) return;
  failed = true;
  process.stdout.write(JSON.stringify({ error: reason }) + "\n", () => process.exit(2));
  setTimeout(() => process.exit(2), 1_000);
}

function classify(error) {
  const negotiation =
    /ALERT_HANDSHAKE_FAILURE|ALERT_PROTOCOL_VERSION|NO_SHARED|NO_SUITABLE|NO_PROTOCOLS_AVAILABLE|UNSUPPORTED_PROTOCOL|WRONG_CURVE/;
  return negotiation.test(error.code ?? "") ? "handshake_failure" : "other";
}

function describe(error) {
  return `${error.code ?? "error"}: ${error.message}`.trim().slice(0, MAX_DETAIL);
}

// An empty ecdhCurve would silently mean Node's default groups, so it is refused.
function checkSettings({ ecdhCurve, minVersion }) {
  if (typeof ecdhCurve !== "string" || ecdhCurve === "") throw new Error("ecdhCurve is empty");
  if (minVersion !== "TLSv1.2" && minVersion !== "TLSv1.3") throw new Error("unknown minVersion");
  return { ecdhCurve, minVersion };
}

function serve(id, request) {
  const { cert, key, timeoutMs } = request;
  const sockets = new Set();
  let server;
  try {
    server = tls.createServer(
      { ...checkSettings(request), cert, key, honorCipherOrder: true, handshakeTimeout: timeoutMs },
      (socket) => {
        socket.on("error", () => {});
        socket.setTimeout(timeoutMs, () => socket.destroy());
        socket.end("ok\n"); // tells the client that this side finished the handshake too
      },
    );
  } catch (error) {
    return send({ id, error_class: "config_rejected", detail: describe(error) });
  }
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  server.on("tlsClientError", () => {}); // the client reports the failure
  server.on("error", (error) => send({ id, error: describe(error) }));
  server.listen(0, HOST, () => {
    const serverId = nextServer++;
    servers.set(serverId, { server, sockets });
    send({ id, server: serverId, port: server.address().port });
  });
}

function close(id, { server: serverId }) {
  const entry = servers.get(serverId);
  if (!entry) return send({ id, error: "no such server" });
  servers.delete(serverId);
  for (const socket of entry.sockets) socket.destroy();
  entry.server.close(() => send({ id }));
}

function dial(id, request) {
  const { port, ca, timeoutMs } = request;
  const started = process.hrtime.bigint();
  const elapsed = () => Number(process.hrtime.bigint() - started) / 1e6;
  let socket;
  let done = false;
  let handshake; // what was negotiated, once this side finished

  const finish = (result) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    socket?.destroy();
    send({
      id,
      ok: false,
      group: "",
      tls_version: "",
      error_class: "",
      duration_ms: handshake?.duration_ms ?? elapsed(),
      ...result,
    });
  };
  const fail = (error_class, detail) => finish({ error_class, detail });
  const timer = setTimeout(() => fail("timeout", "no handshake in time"), timeoutMs);

  try {
    socket = tls.connect({
      ...checkSettings(request),
      host: HOST,
      port,
      ca,
      rejectUnauthorized: true,
    });
  } catch (error) {
    return fail("config_rejected", describe(error));
  }
  socket.once("secureConnect", () => {
    handshake = {
      group: socket.getEphemeralKeyInfo().name ?? "",
      tls_version: socket.getProtocol(),
      duration_ms: elapsed(),
    };
  });
  socket.once("data", () => finish({ ok: true, ...handshake }));
  socket.on("error", (error) => fail(classify(error), describe(error)));
  socket.on("close", () => fail("other", "closed before the server confirmed the handshake"));
}

function handle(line) {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return fatal("request is not JSON");
  }
  const { id, op, timeoutMs } = request ?? {};
  if (!Number.isInteger(id)) return fatal("request has no id");
  if (op === "serve" || op === "dial") {
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
      return send({ id, error: "timeoutMs out of range" });
    }
  }
  switch (op) {
    case "hello":
      return send({ id, node: process.version, openssl: process.versions.openssl });
    case "serve":
      return serve(id, request);
    case "close":
      return close(id, request);
    case "dial":
      return dial(id, request);
    default:
      return send({ id, error: "unknown op" });
  }
}

let pending = Buffer.alloc(0);
let lineTimer;

process.stdin.on("data", (chunk) => {
  if (failed) return;
  pending = Buffer.concat([pending, chunk]);
  for (let end = pending.indexOf(10); end >= 0; end = pending.indexOf(10)) {
    if (end >= MAX_LINE) return fatal("request too long");
    const line = pending.subarray(0, end).toString("utf8");
    pending = pending.subarray(end + 1);
    clearTimeout(lineTimer);
    lineTimer = undefined;
    handle(line);
    if (failed) return;
  }
  if (pending.length >= MAX_LINE) return fatal("request too long");
  if (pending.length > 0) {
    lineTimer ??= setTimeout(() => fatal("request not finished in time"), LINE_TIMEOUT_MS);
  }
});
process.stdin.on("end", () => process.exit(0));
process.stdin.on("error", () => process.exit(1));
process.stdout.on("error", () => process.exit(1));
process.on("uncaughtException", (error) => fatal(`internal error: ${error.code ?? error.name}`));
