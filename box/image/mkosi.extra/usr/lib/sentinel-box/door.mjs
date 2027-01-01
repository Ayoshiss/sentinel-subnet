// The only way into the box. The https key is made here at every start and never leaves; its fingerprint is in the chip's proof.
// The owner's browser made a random key and the box keeps only its hash, so whoever starts the machine cannot open it. Two ways:
//   {owner: <sha-256 of a key>}  the owner is known before the start
//   {owner: "first"}             the first key that arrives owns the box, once and for good. The chip signs whose it is, so a stranger who was faster is seen
// {name: "box.example.com"} besides: a normal web certificate for that address (cert.mjs). {ca: "staging"}: a practice one, browsers refuse it.
//   GET  /box/proof?nonce=<64 hex>   anybody: the chip's proof (proof.py says what is signed)
//   POST /box/enter  <owner's key>   gives this browser a pass (201: and from now on the box is yours)
//   GET  /box/<file>                 anybody: the start page (start/) and the checker it uses
import https from "node:https"; import http from "node:http"; import net from "node:net"; import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs"; import { execFileSync } from "node:child_process"; import { createHash, randomBytes, timingSafeEqual, X509Certificate } from "node:crypto"; import { authority, print, request } from "./cert.mjs";
const UP = { host: "127.0.0.1", port: 38886 }, up = `${UP.host}:${UP.port}`, READY = "/run/box-screen/ready", DIR = "/run/box-door", NAME = "__Host-box=", HOURS = 12;
const sha = (x) => createHash("sha256").update(x).digest("hex"), sleep = (ms) => new Promise((r) => setTimeout(r, ms)), same = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && timingSafeEqual(a, b); };

const metadata = async () => { for (;;) { try { const r = await fetch("http://169.254.169.254/computeMetadata/v1/instance/attributes/sentinel-box", { headers: { "Metadata-Flavor": "Google" }, signal: AbortSignal.timeout(5000) }); if (r.ok) return JSON.parse(await r.text()); console.log("door: no settings yet,", r.status); } catch (e) { console.log("door: waiting for settings,", e.name); } await sleep(4000); } };
const conf = await metadata(), FORM = { owner: /^([0-9a-f]{64}|first)$/, name: /^(?=.{4,64}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/, ca: /^staging$/, keyserver: /^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/, answers: /^[1-9]\d{0,3}$/, dollars: /^[1-9]\d{0,2}$/ };  // keyserver is for key.py; answers a day and dollars in all are for the sealed AI (ai/real.py)
if (!conf?.owner || Object.entries(conf).some(([k, v]) => typeof v !== "string" || !Object.hasOwn(FORM, k) || !FORM[k].test(v))) { console.log("door: the settings must be {owner: <sha-256> or first}, and name, ca, keyserver, answers or dollars if wanted. Staying shut."); await sleep(3e5); process.exit(1); }
const TAKEN = `${DIR}/owner`, NOBODY = "0".repeat(64); let owner = conf.owner !== "first" ? conf.owner : existsSync(TAKEN) ? readFileSync(TAKEN, "utf8") : null;  // kept in memory only: a restart of this program must not open the box to a new owner

execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `${DIR}/key.pem`, "-out", `${DIR}/cert.pem`, "-days", "90", "-subj", "/CN=sentinel-box"], { stdio: "ignore" });
const csr = conf.name && request(`${DIR}/key.pem`, conf.name, `${DIR}/csr`), key = readFileSync(`${DIR}/key.pem`), cert = readFileSync(`${DIR}/cert.pem`); unlinkSync(`${DIR}/key.pem`);  // from here on the key is only in this program's memory
const spki = print(cert);

const passes = new Map(); let wrong = 0; setInterval(() => { wrong = 0; for (const [k, t] of passes) if (Date.now() > t) passes.delete(k); }, 6e4).unref();
const mine = (q) => (q.headers.cookie || "").split(/; */).some((c) => c.startsWith(NAME) && passes.get(sha(c.slice(NAME.length))) > Date.now());
const own = (q) => !q.headers.origin || q.headers.origin === `https://${q.headers.host}`;  // no other web page may talk through the door
const inner = (h) => { const o = { ...h, host: up }; for (const k of Object.keys(o)) if (/^(x-forwarded|forwarded|x-real)/.test(k)) delete o[k]; if (o.origin) o.origin = `http://${up}`; if (o.referer) o.referer = `http://${up}/`; o.cookie = (o.cookie || "").split(/; */).filter((c) => c && !c.startsWith(NAME)).join("; "); if (!o.cookie) delete o.cookie; return o; };
const SAFE = { "strict-transport-security": "max-age=31536000", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff", "x-frame-options": "SAMEORIGIN" };
const page = (words, script) => `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Sentinel Chat</title><style>html{background:#151515;color:#c1c1c1}body{margin:0;height:100dvh;display:grid;place-items:center;font:500 16px/1.5 system-ui,sans-serif}</style><p>${words}</p><script>${script}</script>`;
const WAIT = page("Starting your box…", "setTimeout(()=>location.reload(),2000)"), START = new URL("start/", import.meta.url), TYPE = { js: "text/javascript", css: "text/css", svg: "image/svg+xml", woff2: "font/woff2" };
const open = new Map(["start.js", "start.css", "mark.svg", "inter.woff2", "box-check.js", "sentinel-verify.js", "dcap-qvl-0.7.0.js"].map((f) => ["/box/" + f, [TYPE[f.split(".").pop()], readFileSync(new URL(f, START))]])), HTML = readFileSync(new URL("start.html", START), "utf8");
const RULES = { "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' https://raw.githubusercontent.com https://pccs.phala.network; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" };

let asking = Promise.resolve(), asked = 0; setInterval(() => { asked = 0; }, 6e4).unref();
const proof = (nonce) => (asking = asking.catch(() => {}).then(() => new Promise((ok, no) => { let b = ""; const s = net.connect("/run/box-proof/sock", () => s.write(JSON.stringify({ nonce, spki, owner: owner ?? NOBODY }) + "\n")); s.setTimeout(30000, () => s.destroy(new Error("slow"))); s.on("data", (d) => { b += d; }).on("end", () => { try { ok(JSON.parse(b)); } catch (e) { no(e); } }).on("error", no); })));

const server = https.createServer({ key, cert, minVersion: "TLSv1.3", ALPNProtocols: ["http/1.1", "acme-tls/1"] }, async (q, r) => {
  const say = (code, type, body, more) => r.writeHead(code, { ...SAFE, "content-type": type, "cache-control": "no-store", ...more }).end(body), u = new URL(q.url, "https://box");
  if (u.pathname === "/box/proof" && q.method === "GET") {
    const nonce = u.searchParams.get("nonce") || "", any = { "access-control-allow-origin": "*" };
    if (!/^[0-9a-f]{64}$/.test(nonce)) return say(400, "application/json", '{"error":"nonce must be 64 hex characters"}', any); if (++asked > 30) return say(429, "application/json", '{"error":"too many questions, wait a minute"}', any);
    try { const p = await proof(nonce); return say(p.error ? 503 : 200, "application/json", JSON.stringify(p), any); } catch { return say(503, "application/json", '{"error":"no answer from the chip"}', any); }
  }
  if (q.method === "GET" && open.has(u.pathname)) return say(200, ...open.get(u.pathname));
  if (!own(q)) return say(403, "text/plain", "");
  if (u.pathname === "/box/enter" && q.method === "POST") {
    let b = ""; q.on("data", (d) => { if ((b += d).length > 200) q.destroy(); }).on("end", () => {
      if (wrong >= 10) return say(429, "text/plain", ""); if (!/^[\w-]{43}$/.test(b)) { wrong++; return say(403, "text/plain", ""); }
      const mineNow = owner === null; if (mineNow) { writeFileSync(TAKEN, sha(b), { flag: "wx", mode: 0o600 }); owner = sha(b); } if (!same(sha(b), owner)) { wrong++; return say(403, "text/plain", ""); }
      const k = randomBytes(32).toString("base64url"); if (passes.size > 20) passes.delete(passes.keys().next().value); passes.set(sha(k), Date.now() + HOURS * 36e5); r.writeHead(mineNow ? 201 : 204, { ...SAFE, "set-cookie": `${NAME}${k}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=${HOURS * 3600}` }).end(); }); return;
  }
  if (!mine(q)) return u.pathname === "/" ? say(200, "text/html", HTML.replace("TAKEN", owner ? "yes" : "no"), RULES) : say(403, "text/plain", "");
  if (!existsSync(READY)) return u.pathname === "/" ? say(200, "text/html", WAIT) : say(503, "text/plain", "starting");
  const p = http.request({ ...UP, method: q.method, path: q.url, headers: inner(q.headers) }, (a) => { r.writeHead(a.statusCode, { ...a.headers, ...SAFE }); a.pipe(r); });
  p.on("error", () => r.headersSent ? r.destroy() : say(502, "text/plain", "")); r.on("close", () => p.destroy()); q.pipe(p);
});
server.on("upgrade", (q, s, head) => {
  if (!q.headers.origin || !own(q) || !mine(q) || !existsSync(READY)) return s.end("HTTP/1.1 403 Forbidden\r\n\r\n");
  const u = net.connect(UP.port, UP.host, () => { u.write(`GET ${q.url} HTTP/1.1\r\n` + Object.entries(inner(q.headers)).map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n"); u.write(head); u.pipe(s); s.pipe(u); });
  for (const [a, b] of [[u, s], [s, u]]) a.on("error", () => b.destroy()).on("close", () => b.destroy());
});
server.on("tlsClientError", () => {}); server.listen(443, "::", () => { console.log("door: open, lock", spki.slice(0, 16)); if (conf.name) dress(); });

// The same lock with a normal certificate. Without one the door still opens, only browsers warn. Few tries: Let's Encrypt allows five wrong answers an hour.
async function dress() {
  let own = { key, cert }, n = 0; const show = (x) => server.setSecureContext({ ...(x ?? own), minVersion: "TLSv1.3" }), get = authority(conf.ca ?? "live");
  for (;;) try { own = { key, cert: await get({ name: conf.name, csr, lock: spki, dir: DIR, show }) }; show(); n = 0; const end = Date.parse(new X509Certificate(own.cert).validTo), again = Date.now() + (end - Date.now()) * 2 / 3; console.log("door: web certificate for", conf.name, "until", new Date(end).toISOString().slice(0, 10)); while (Date.now() < again) await sleep(Math.min(36e5, again - Date.now())); }
  catch (e) { show(); console.log("door: no web certificate yet,", String(e.message).replace(/[^ -~]/g, " ").slice(0, 200)); await sleep([1, 5, 15, 60][Math.min(n++, 3)] * 6e4); }
}
