/* The seal: tap the mark and this browser asks the chip for a proof, checks it here and says what it found. Nothing new on the first screen.
   window.__checkSeal = async () => result of checkBox (box-check.js), or throws when the box has no chip to ask. */
(() => {
  const OK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>', NO = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7l10 10M17 7 7 17"/></svg>', DASH = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 12h10"/></svg>';
  const page = document.createElement("div"); page.className = "sc-set sc-seal"; page.hidden = true;
  page.innerHTML = '<div class="sc-set-card" role="dialog" aria-modal="true" aria-labelledby="sc-seal-t" tabindex="-1"><header><h1 id="sc-seal-t" aria-live="polite"></h1><button type="button" class="sc-set-close" aria-label="Close"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></header><p class="sc-seal-say"></p><ul></ul><details><summary>Fingerprints</summary><dl></dl></details><footer><button type="button">Check again</button></footer></div>';
  const $ = (q) => page.querySelector(q), title = $("h1"), say = $(".sc-seal-say"), list = $("ul"), more = $("details"), again = $("footer button"); let from, turn = 0;
  const show = (t, s, steps = [], prints = {}) => {
    title.textContent = t; say.textContent = s;
    list.replaceChildren(...steps.map((x) => { const li = document.createElement("li"), b = document.createElement("b"), p = document.createElement("p"); li.innerHTML = x.ok === null ? DASH : x.ok ? OK : NO; li.className = x.ok === false ? "no" : ""; b.textContent = x.title; p.textContent = x.id === "system" && x.ok ? "It started from the system we published. Nobody can log in to it, us included." : x.detail; const d = document.createElement("div"); d.append(b, p); li.append(d); return li; }));
    const rows = Object.entries(prints).filter(([, v]) => v); more.hidden = !rows.length; $("dl").replaceChildren(...rows.flatMap(([k, v]) => { const a = document.createElement("dt"), b = document.createElement("dd"); a.textContent = k; b.textContent = v; return [a, b]; }));
  };
  const check = async () => {
    const me = ++turn; again.disabled = true; show("Checking…", "Your browser is asking the chip."); let r, why; try { r = await window.__checkSeal(); } catch (e) { why = e; } if (me !== turn) return; again.disabled = false;
    if (!r) return show("Not sealed", "This box has no chip that can prove anything. Treat it like any other computer.");
    const prints = { System: r.steps.find((s) => s.id === "system" && s.ok)?.detail, "Lock (https key)": r.lock };
    r.ok ? show("Sealed", "Your browser checked this itself, just now.", r.steps, prints) : r.unsure ? show("Can't tell right now", "One part of the check could not be done. Try again in a moment.", r.steps, prints) : show("Do not trust this box", "The check failed. Don't put anything private in here.", r.steps, prints);
  };
  const open = () => { if (!page.hidden) return; from = document.activeElement; if (!page.isConnected) document.body.append(page); page.hidden = false; more.open = false; $(".sc-set-card").focus(); check(); }, shut = () => { if (page.hidden) return; turn++; page.hidden = true; from?.focus?.(); };
  page.onclick = (e) => { if (e.target === page || e.target.closest(".sc-set-close")) shut(); else if (e.target === again) check(); };
  addEventListener("keydown", (e) => { if (page.hidden) return; if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); return shut(); } if (e.key !== "Tab") return; const all = [...page.querySelectorAll("button:not(:disabled), details:not([hidden]) summary")], a = document.activeElement; if (e.shiftKey ? a === all[0] || !all.includes(a) : a === all.at(-1)) { e.preventDefault(); (e.shiftKey ? all.at(-1) : all[0]).focus(); } }, true);
  const arm = () => { const m = document.querySelector(".sc-hero .sc-mark"); if (!m || m.dataset.seal) return; m.dataset.seal = ""; m.setAttribute("role", "button"); m.tabIndex = 0; m.setAttribute("aria-label", "Is this box sealed?"); m.title = "Is this box sealed?"; m.onclick = open; m.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } }; };
  new MutationObserver(arm).observe(document.documentElement, { childList: true, subtree: true }); arm(); window.__openSeal = open;
})();
