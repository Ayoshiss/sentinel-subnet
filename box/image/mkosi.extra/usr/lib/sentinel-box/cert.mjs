// A normal web certificate for the https key that was made in this box, so browsers show no warning. From Let's Encrypt, a free public service.
// Only a request signed by that key goes out; the key itself never does (RFC 8555). Their question is answered on port 443 itself (RFC 8737), so no other port opens. No name and no e-mail is given.
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto"; import { execFileSync } from "node:child_process"; import { readFileSync, rmSync } from "node:fs";
const WHERE = { live: "https://acme-v02.api.letsencrypt.org/directory", staging: "https://acme-staging-v02.api.letsencrypt.org/directory" };
const sha = (x) => createHash("sha256").update(x), b64 = (x) => Buffer.from(JSON.stringify(x)).toString("base64url"), sleep = (ms) => new Promise((r) => setTimeout(r, ms)), openssl = (...a) => execFileSync("openssl", a, { stdio: "ignore" });
export const print = (cert) => sha(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).digest("hex");
export const request = (keyFile, name, tmp) => { openssl("req", "-new", "-key", keyFile, "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`, "-outform", "DER", "-out", tmp); const r = readFileSync(tmp).toString("base64url"); rmSync(tmp); return r; };
// what the door shows for a few seconds while Let's Encrypt looks: a throwaway certificate that carries the answer
const reply = (name, hash, dir) => { const k = `${dir}/answer.key`, c = `${dir}/answer.pem`; openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", k, "-out", c, "-days", "3", "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`, "-addext", `1.3.6.1.5.5.7.1.31=critical,DER:0420${hash}`); const r = { key: readFileSync(k), cert: readFileSync(c) }; rmSync(k); rmSync(c); return r; };

export const authority = (which, pause = 2000) => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" }), { crv, kty, x, y } = publicKey.export({ format: "jwk" }), jwk = { crv, kty, x, y }, thumb = sha(JSON.stringify(jwk)).digest("base64url"); let at, nonce, kid;
  const ask = (url, o = {}) => fetch(url, { ...o, redirect: "error", signal: AbortSignal.timeout(30000), headers: { "user-agent": "acme-client/1", ...o.headers } });
  const post = async (url, body, tries = 3) => {  // body null: only read
    nonce ??= (await ask(at.newNonce, { method: "HEAD" })).headers.get("replay-nonce"); const head = b64({ alg: "ES256", nonce, url, ...(kid ? { kid } : { jwk }) }), load = body === null ? "" : b64(body); nonce = null;
    const r = await ask(url, { method: "POST", headers: { "content-type": "application/jose+json" }, body: JSON.stringify({ protected: head, payload: load, signature: sign("sha256", Buffer.from(`${head}.${load}`), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url") }) });
    nonce = r.headers.get("replay-nonce"); const text = await r.text(); let j = null; try { j = JSON.parse(text); } catch { /* a certificate is not JSON */ }
    if (r.ok) return { j, text, where: r.headers.get("location") }; if (tries && String(j?.type).endsWith(":badNonce")) return post(url, body, tries - 1);
    throw new Error(`${String(j?.type ?? r.status).split(":").pop()}: ${j?.detail ?? ""}`);
  };
  const until = async (url) => { for (let i = 0; i < 60; i++) { const { j } = await post(url, null); if (j.status === "valid") return j; if (!["pending", "processing", "ready"].includes(j.status)) throw new Error(`${j.status}: ${(j.error ?? j.challenges?.find((c) => c.error)?.error)?.detail ?? ""}`); await sleep(pause); } throw new Error("no answer in time"); };
  return async ({ name, csr, lock, dir, show }) => {  // show(x): the door wears x; show(): its own again
    if (!at) { const r = await ask(WHERE[which]); if (!r.ok) throw new Error(`directory: ${r.status}`); at = await r.json(); } kid ??= (await post(at.newAccount, { termsOfServiceAgreed: true })).where;
    const order = await post(at.newOrder, { identifiers: [{ type: "dns", value: name }] });
    try { for (const a of order.j.authorizations) { const { j } = await post(a, null); if (j.status === "valid") continue; const c = j.challenges.find((c) => c.type === "tls-alpn-01"); if (!c) throw new Error("they cannot ask on port 443"); show(reply(name, sha(`${c.token}.${thumb}`).digest("hex"), dir)); await post(c.url, {}); await until(a); } } finally { show(); }
    await post(order.j.finalize, { csr }); const cert = (await post((await until(order.where)).certificate, null)).text;
    if (print(cert) !== lock || !new X509Certificate(cert).checkHost(name)) throw new Error("that certificate is not for our lock"); return cert;
  };
};
