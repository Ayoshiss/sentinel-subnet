// The agent's way to the internet: everything goes through the Tor network, so a website sees a Tor address and never this box.
// An ordinary http(s) proxy on 127.0.0.1:9060 (curl, git, python and node all know how to use one) in front of Tor's own door on 9050.
import http from "node:http"; import net from "node:net";
const TOR = { host: "127.0.0.1", port: 9050 }, INSIDE = /^(localhost|.*\.(local|internal|localhost)|\[?[0-9a-f:]*:[0-9a-f:]*\]?|\d+(\.\d+){0,3})$/i;  // names only: no addresses, nothing next door
const via = (host, port) => new Promise((ok, no) => {  // SOCKS5: Tor looks the name up at the far end, so nobody near us sees it
  const n = Buffer.from(host), s = net.connect(TOR.port, TOR.host, () => s.write(Buffer.from([5, 1, 0]))); let b = Buffer.alloc(0), step = 0; s.setTimeout(60000, () => s.destroy(new Error("slow"))); s.once("error", no);
  s.on("data", function read(d) { b = Buffer.concat([b, d]);
    if (step === 0 && b.length >= 2) { if (b[1]) return s.destroy(new Error("refused")); b = b.subarray(2); step = 1; s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, n.length]), n, Buffer.from([port >> 8, port & 255])])); }
    if (step === 1 && b.length >= 5) { if (b[1]) return s.destroy(new Error(["", "failed", "not allowed", "network", "unreachable", "refused", "slow"][b[1]] || "failed")); const len = b[3] === 1 ? 10 : b[3] === 4 ? 22 : 7 + b[4]; if (b.length < len) return; s.off("data", read); s.off("error", no); s.setTimeout(0); s.pause(); if (b.length > len) s.unshift(b.subarray(len)); ok(s); } });
  s.once("close", () => no(new Error("closed")));
});
const why = (e) => `Tor could not reach this website (${e.message}).\n`, good = (h, p) => h && h.length < 256 && !INSIDE.test(h) && p > 0 && p < 65536;
const server = http.createServer(async (q, r) => {
  let u; try { u = new URL(q.url); } catch { return r.writeHead(400).end(); } const port = +u.port || 80; if (u.protocol !== "http:" || !good(u.hostname, port)) return r.writeHead(403).end("Not from here.\n");
  try { const s = await via(u.hostname, port), h = { ...q.headers, host: u.host, connection: "close" }; delete h["proxy-connection"]; delete h["proxy-authorization"];
    const p = http.request({ agent: Object.assign(new http.Agent(), { createConnection: () => s }), method: q.method, path: u.pathname + u.search, headers: h }, (a) => { r.writeHead(a.statusCode, a.headers); a.pipe(r); }); p.once("socket", (x) => setImmediate(() => x.resume())); p.on("error", (e) => r.headersSent ? r.destroy() : r.writeHead(502).end(why(e))); r.on("close", () => p.destroy()); q.pipe(p); } catch (e) { r.writeHead(502).end(why(e)); }
});
server.on("connect", async (q, c, head) => { c.on("error", () => {}); const m = q.url.match(/^(.+):(\d+)$/); if (!m || !good(m[1], +m[2])) return c.end("HTTP/1.1 403 Forbidden\r\n\r\n");
  try { const s = await via(m[1], +m[2]); c.write("HTTP/1.1 200 OK\r\n\r\n"); if (head.length) s.write(head); s.pipe(c); c.pipe(s); for (const [a, b] of [[s, c], [c, s]]) a.on("error", () => b.destroy()).on("close", () => b.destroy()); } catch (e) { c.end(`HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\n\r\n${why(e)}`); } });
server.listen(9060, "127.0.0.1", () => console.log("away: ready"));
