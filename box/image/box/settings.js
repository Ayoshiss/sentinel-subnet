/* One settings page instead of bb's twenty-five: what it should know about you, archived chats. One grey look for everybody (const, 31 Dec 2026). */
(() => {
  const API = "/api/v1/", get = (p) => fetch(API + p).then((r) => r.ok ? r.json() : Promise.reject(r.status)), send = (method, p, body) => fetch(API + p, { method, headers: { "content-type": "application/json" }, body: body && JSON.stringify(body) }).then((r) => r.ok ? r : Promise.reject(r.status));
  const page = document.createElement("div"); page.className = "sc-set"; page.hidden = true;
  page.innerHTML = `<div class="sc-set-card" role="dialog" aria-modal="true" aria-labelledby="sc-set-title" tabindex="-1">
    <header><h1 id="sc-set-title">Settings</h1><button type="button" class="sc-set-close" aria-label="Close settings"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></header>
    <section><h2 id="sc-about">About you</h2><p id="sc-about-help">Tell it who you are and how you like your answers. It reads this in every new chat.</p><textarea rows="4" aria-labelledby="sc-about" aria-describedby="sc-about-help" placeholder="For example: I run a small bakery in Pokhara. Keep answers short."></textarea><p class="sc-saved" role="status"></p></section>
    <section><h2>Archived chats</h2><div class="sc-old"></div></section></div>`;
  const $ = (s) => page.querySelector(s), field = $("textarea"), saved = $(".sc-saved"), old = $(".sc-old");
  const sorry = "That didn't work. Check your connection.";

  page.addEventListener("click", async (e) => {
    const b = e.target.closest("button"); if (e.target === page || b?.classList.contains("sc-set-close")) return shut(); if (!b) return;
    if (b.dataset.back) { b.disabled = true; await send("POST", `threads/${encodeURIComponent(b.dataset.back)}/unarchive`).then(chats, () => { b.disabled = false; b.textContent = "Try again"; }); }
  });

  // About you: saved while typing, and "Saved" only once the box has it.
  let wait, last = ""; const ABOUT = "plugins/custom-instructions/settings";
  const keep = async (leaving) => {
    clearTimeout(wait); const words = field.value; if (words === last) return;
    try { await fetch(API + ABOUT, { method: "PUT", keepalive: !!leaving, headers: { "content-type": "application/json" }, body: JSON.stringify({ values: { instructions: words } }) }).then((r) => { if (!r.ok) throw r.status; }); last = words; if (field.value === words) saved.textContent = "Saved"; }
    catch { if (field.value === words) saved.textContent = "Not saved. Check your connection."; }
  };
  field.addEventListener("input", () => { saved.textContent = ""; clearTimeout(wait); wait = setTimeout(keep, 700); }); field.addEventListener("blur", () => keep());
  addEventListener("visibilitychange", () => { if (document.hidden && !page.hidden) keep(true); });

  // Archived chats
  const chats = async () => {
    const say = (t) => { const p = document.createElement("p"); p.textContent = t; old.replaceChildren(p); };
    try {
      const list = await get("threads?archived=true&limit=50&offset=0"); if (!list.length) return say("No archived chats yet.");
      old.replaceChildren(...list.map((t) => { const row = document.createElement("div"), name = document.createElement("span"), b = document.createElement("button"); name.textContent = t.title || t.titleFallback || "Untitled chat"; b.type = "button"; b.dataset.back = t.id; b.textContent = "Bring back"; b.setAttribute("aria-label", "Bring back " + name.textContent); row.append(name, b); return row; }));
    } catch { say(sorry); }
  };

  let from = null; const inside = () => location.pathname.startsWith("/settings");
  const open = async () => {
    if (!page.hidden) return; from = document.activeElement; page.hidden = false; saved.textContent = ""; $(".sc-set-card").scrollTop = 0; $(".sc-set-card").focus(); history.pushState({ ...history.state, scSettings: true }, "");
    chats();
    get(ABOUT).then((d) => { if (document.activeElement !== field) { last = d.values?.instructions ?? ""; field.value = last; } }, () => { saved.textContent = sorry; });
  };
  const shut = () => { if (page.hidden) return; keep(); page.hidden = true; if (history.state?.scSettings) history.back(); from?.focus?.(); };
  addEventListener("popstate", () => { if (!page.hidden && !history.state?.scSettings) { keep(); page.hidden = true; } });
  addEventListener("keydown", (e) => {
    if (page.hidden) return; if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); return shut(); }
    if (e.key !== "Tab") return; const all = [...page.querySelectorAll("button:not(:disabled), textarea")], a = document.activeElement; // keep the Tab key inside
    if (e.shiftKey && (a === all[0] || !all.includes(a))) { e.preventDefault(); all.at(-1).focus(); } else if (!e.shiftKey && a === all.at(-1)) { e.preventDefault(); all[0].focus(); }
  }, true);
  addEventListener("click", (e) => { if (e.target.closest?.('[aria-label^="Settings"]') && !page.contains(e.target)) { e.preventDefault(); e.stopImmediatePropagation(); if (matchMedia("(max-width: 767px)").matches) document.querySelector('[data-sidebar-mobile-backdrop][data-state="open"]')?.click(); open(); } }, true);
  // bb's own settings addresses (shortcut or typed) lead here too.
  let home = "/"; const guard = () => { if (!page.isConnected && document.body) document.body.append(page); if (!inside()) { home = location.pathname + location.search; return; } history.replaceState(history.state, "", home); dispatchEvent(new PopStateEvent("popstate", { state: history.state })); open(); };
  new MutationObserver(guard).observe(document.documentElement, { childList: true, subtree: true }); guard();
})();
