// Checks a box's proof in the visitor's own browser. The same steps as ../check_box.py, on top of the website's open checker.
// Every step gives { id, ok, title, detail }. ok null = this page cannot show it, and says so.
import { registers, events, replay, bootPolicy, recordProblem, hex, unhex } from "./sentinel-verify.js";
const HEX64 = /^[0-9a-f]{64}$/, IMAGE_LOADED = 0x80000003, REPORT = 48 + 520, FLAGS = 48 + 120, MAX_LOG = 1 << 20, bytes = (s) => new TextEncoder().encode(s);
export const newNonce = () => hex(crypto.getRandomValues(new Uint8Array(32)));
export const message = (p) => bytes(`sentinel-box-v1\n${p.nonce}\n${p.spki}\n${p.owner}\n`);

export async function gunzip(b64) {
  const reader = new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))]).stream().pipeThrough(new DecompressionStream("gzip")).getReader(), parts = []; let size = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.length; if (size > MAX_LOG) { reader.cancel(); throw new Error("the start-up record is too big"); } parts.push(value); }
  const out = new Uint8Array(size); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out;
}

// The machine: a real chip, no peeking mode, our system and nothing else. `want` = { images: [fingerprints], certs: [hex], firmware: [hex] }, `intel` = async (quote) => ({ status }).
export async function checkMachine(quote, log, said, want, intel) {
  const steps = [], add = (id, ok, title, detail) => steps.push({ id, ok, title, detail });
  if (quote.length < 48 + 584) { add("chip", false, "Real Intel chip", "This is not a chip's proof."); return { ok: false, steps }; }
  const regs = registers(quote);
  try { const r = await intel(quote); add("chip", r.status === "UpToDate", "Real Intel chip", r.status === "UpToDate" ? "Intel signed this proof, and the chip's security is up to date." : `Intel signed it, but calls the chip's security “${r.status}”.`); }
  catch (e) { add("chip", e?.offline ? null : false, "Real Intel chip", e?.offline ? "Intel's certificates could not be loaded." : "Intel did not sign this."); }
  const open = new DataView(quote.buffer, quote.byteOffset).getBigUint64(FLAGS, true) & 1n;
  const firmware = want.firmware.includes(regs.MRTD);
  add("memory", open === 0n && firmware, "Locked memory", open ? "This machine was started in a mode that lets its host look inside." : firmware ? "The chip keeps the machine's memory away from the company that runs it." : "The machine started with firmware we don't know.");
  try {
    const list = events(log), again = await replay(list); for (const r of ["RTMR0", "RTMR1", "RTMR2"]) if (again[r] !== regs[r]) throw new Error("The start-up record is not the one the chip signed.");
    const wrong = await recordProblem(list); if (wrong) throw new Error(wrong === "Secure Boot was off" ? "The start-up lock was off." : "The start-up record is not what the chip signed.");
    const started = list.filter((e) => e.type === IMAGE_LOADED).map((e) => hex(e.digest)), image = started.find((i) => want.images.includes(i)); if (!image) throw new Error("It is running something that is not on our list.");
    if (!want.certs.some((c) => !bootPolicy(list, image, unhex(c)).length)) throw new Error("It did not start the way our system starts."); add("system", true, "Our system and nothing else", image);
  } catch (e) { add("system", false, "Our system and nothing else", e instanceof RangeError ? "The start-up record can't be read." : e.message); }
  const signed = hex(quote.subarray(REPORT, REPORT + 64)) === hex(new Uint8Array(await crypto.subtle.digest("SHA-512", said)));
  return { ok: signed && steps.every((s) => s.ok), signed, steps, regs };
}

// A box: the machine above, answering THIS question, for THIS owner. `asked` = { nonce, owner? }.
export async function checkBox(p, asked, want, intel) {
  if (!p || p.v !== 1 || ![p.nonce, p.spki, p.owner].every((x) => typeof x === "string" && HEX64.test(x)) || typeof p.quote !== "string" || !/^([0-9a-f]{2})+$/.test(p.quote) || p.quote.length > 40000 || typeof p.log !== "string") return { ok: false, steps: [{ id: "read", ok: false, title: "A proof", detail: "The box did not send a proof this page can read." }] };
  let log; try { log = await gunzip(p.log); } catch { log = new Uint8Array(0); }
  const m = await checkMachine(unhex(p.quote), log, message(p), want, intel), fresh = m.signed === true && p.nonce === asked.nonce;
  m.steps.push({ id: "fresh", ok: fresh, title: "Made just now", detail: fresh ? "It answers a random number your browser made a moment ago." : "This proof was made for another question, or changed afterwards." });
  if (asked.owner) { const yours = m.signed === true && p.owner === asked.owner; m.steps.push({ id: "owner", ok: yours, title: "Yours", detail: yours ? "Only your key opens it. The chip signed that too." : "This box belongs to somebody else." }); }
  return { ok: m.steps.every((s) => s.ok), steps: m.steps, lock: m.signed ? p.spki : null, unsure: m.steps.some((s) => s.ok === null) && !m.steps.some((s) => s.ok === false) };
}
