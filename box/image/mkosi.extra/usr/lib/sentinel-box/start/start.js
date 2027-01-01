// Sign up without a name. Your browser makes the key; the box keeps only its hash; the chip signs that hash, so you can see that the box is yours.
const $ = (q) => document.querySelector(q), title = $("h1"), say = $(".say"), list = $("ul"), keyBox = $(".key"), form = $("form"), field = $("input"), go = $(".go"), sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LIST = "https://raw.githubusercontent.com/Ayoshiss/sentinel-subnet/main/measurements-box.json";  // our published systems, from outside the box on purpose
const b64 = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), hash = async (t) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map((x) => x.toString(16).padStart(2, "0")).join("");
const show = (t, s, button, on) => { title.textContent = t; say.textContent = s; say.hidden = !s; go.hidden = !button; go.disabled = false; if (button) { go.textContent = button; go.onclick = on; } };
const only = (...on) => { for (const e of [list, keyBox, form]) e.hidden = !on.includes(e); };
const enter = (key) => fetch("/box/enter", { method: "POST", body: key }).catch(() => ({ status: 0 }));
const ICON = { yes: '<path d="m5 12.5 4.5 4.5L19 7.5"/>', no: '<path d="M7 7l10 10M17 7 7 17"/>', dash: '<path d="M7 12h10"/>' };
const row = (s) => { const li = document.createElement("li"), d = document.createElement("div"); li.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${s.ok ? ICON.yes : s.ok === false ? ICON.no : ICON.dash}</svg>`; d.textContent = s.ok && { owner: "Only your key opens it", fresh: "Proof made just now" }[s.id] || s.title; if (!s.ok) { const p = document.createElement("small"); p.textContent = s.detail; d.append(p); li.className = s.ok === false ? "no" : ""; } li.append(d); return li; };

async function check(owner) {  // the same steps as "Is this box sealed?" in the chat, plus: is it mine?
  const [{ checkBox, newNonce }, q] = await Promise.all([import("/box/box-check.js"), import("/box/dcap-qvl-0.7.0.js")]), nonce = newNonce(), unsure = (detail) => ({ ok: false, unsure: true, steps: [{ ok: null, title: "Not checked", detail }] });
  let r, l; try { r = await fetch("/box/proof?nonce=" + nonce, { cache: "no-store" }); if (!r.ok) throw 0; r = await r.json(); } catch { return unsure("The chip gave no proof."); }
  try { l = await fetch(LIST, { cache: "no-store" }); if (!l.ok && l.status !== 404) throw 0; l = l.ok ? await l.json() : {}; } catch { return unsure("Our published list could not be loaded."); }
  const want = { images: (l.measurements || []).map((m) => m.measurement), certs: l.tdx?.secure_boot_db || [], firmware: l.tdx?.mrtd || [] };
  return checkBox(r, { nonce, owner }, want, async (quote) => { const b = q.Buffer.from(quote); let c; try { c = await q.getCollateral(q.PHALA_PCCS_URL, b); } catch { throw Object.assign(new Error("offline"), { offline: true }); } return q.verify(b, c, Math.floor(Date.now() / 1000)); });
}

async function prove(key) {
  only(list); list.replaceChildren(); show("Checking your box", "Your browser is asking the chip."); let r; try { r = await check(await hash(key)); } catch { r = { ok: false, unsure: true, steps: [{ ok: null, title: "Not checked", detail: "The check could not run in this browser." }] }; }
  for (const s of r.steps) { list.append(row(s)); await sleep(280); }
  if (r.ok) return show("It's sealed, and it's yours", "Your browser checked this itself.", "Next", () => save(key));
  if (r.unsure) return show("Can't tell right now", "One part of the check could not be done.", "Try again", () => prove(key));
  show("Do not trust this box", "Don't put anything private in here.");
}

function save(key) {
  only(keyBox); show("Save your key", "It's the only way back in. We don't have it, so we can't send you a new one.", "Open my box", () => location.replace("/")); go.disabled = true; $("code").textContent = key; const done = (b, t) => { go.disabled = false; const was = b.textContent; b.textContent = t; setTimeout(() => { b.textContent = was; }, 1600); };
  $("#save").onclick = (e) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([`Your Sentinel Chat key. Keep it private: whoever has it can open your box.\n\n${key}\n\nTo get back in, open this address:\n${location.origin}/#${key}\n`], { type: "text/plain" })); a.download = "sentinel-chat-key.txt"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); done(e.target, "Saved"); };
  $("#copy").onclick = async (e) => { try { await navigator.clipboard.writeText(key); done(e.target, "Copied"); } catch { getSelection().selectAllChildren($("code")); e.target.textContent = "Press Cmd or Ctrl + C"; go.disabled = false; } }; title.focus();
}

async function start() {
  go.disabled = true; const key = b64(crypto.getRandomValues(new Uint8Array(32))), r = await enter(key);
  if (r.status === 201) return prove(key); if (r.status === 403) return back("Somebody else just took this box."); show("That didn't work", "The box didn't answer.", "Try again", start);
}

function back(why = "Paste your key to open your box.") {
  only(form); const open = async () => { go.disabled = true; const r = await enter(field.value.trim().replace(/^.*#/, "")); if (r.status === 204) return location.replace("/"); go.disabled = false; say.textContent = r.status === 429 ? "Too many tries. Wait a minute." : r.status ? "That key does not open this box." : "The box didn't answer. Try again."; field.select(); };
  show("Welcome back", why, "Open", open); form.onsubmit = (e) => { e.preventDefault(); open(); };
}

const given = location.hash.slice(1); if (given) history.replaceState(null, "", "/");  // the key must not stay in the address bar
if (document.body.dataset.taken === "yes") { if (given && (await (show("Opening your box", ""), enter(given))).status === 204) location.replace("/"); else back(given ? "That key does not open this box." : undefined); }
else show("Your private AI", "No email. No name. A box only you can open.", "Start", start);
