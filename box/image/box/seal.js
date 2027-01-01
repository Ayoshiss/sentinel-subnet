/* Asks the box for its chip's proof and checks it in this browser. The checker is only loaded when somebody taps the mark.
   Throws when there is no chip to ask (a box on somebody's own computer): the panel then says "Not sealed". */
window.__checkSeal = async () => {
  const LIST = "https://raw.githubusercontent.com/Ayoshiss/sentinel-subnet/main/measurements-box.json";  // our published systems, from outside the box on purpose
  const unsure = (detail) => ({ ok: false, unsure: true, lock: null, steps: [{ id: "read", ok: null, title: "A proof", detail }] });
  const nonce = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join("");
  let r; try { r = await fetch("/box/proof?nonce=" + nonce, { cache: "no-store" }); } catch { return unsure("The box didn't answer."); }
  if (!/json/.test(r.headers.get("content-type") || "") || r.status === 404) throw new Error("no chip"); if (!r.ok) return unsure("The chip is busy.");
  const [proof, check, q] = await Promise.all([r.json(), import("/seal/box-check.js"), import("/seal/dcap-qvl-0.7.0.js")]);
  let list; try { const l = await fetch(LIST, { cache: "no-store" }); if (!l.ok && l.status !== 404) throw 0; list = l.ok ? await l.json() : {}; } catch { return unsure("Our published list could not be loaded."); }
  const want = { images: (list.measurements || []).map((m) => m.measurement), certs: list.tdx?.secure_boot_db || [], firmware: list.tdx?.mrtd || [] };
  const intel = async (quote) => { const b = q.Buffer.from(quote); let c; try { c = await q.getCollateral(q.PHALA_PCCS_URL, b); } catch { throw Object.assign(new Error("offline"), { offline: true }); } return q.verify(b, c, Math.floor(Date.now() / 1000)); };
  return check.checkBox(proof, { nonce }, want, intel);
};
