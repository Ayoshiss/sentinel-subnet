/* Tabs: one per open chat, like in a browser, on a computer only (the user, 31 Dec 2026: "not practical on mobile"). Closing a tab only closes the tab; Burn deletes. The page keeps the ids of open chats, never their names. */
(() => {
  const KEY = "sc.tabs", MAX = 10, LIST = "/api/v1/threads?limit=100&offset=0&sc=1", wide = matchMedia("(min-width: 768px)"), here = () => location.pathname.match(/\/threads\/(thr_[a-z0-9]+)/)?.[1];
  const icon = (d) => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${d}"/></svg>`, X = icon("M7 7l10 10M17 7 7 17"), PLUS = icon("M12 5v14M5 12h14");
  let ids = [], last, drawn = "", asking = false, asked = 0, soon = 0, later = 0, turn = 0; const info = new Map(), used = new Map();
  try { ids = JSON.parse(localStorage.getItem(KEY)).filter((i) => /^thr_[a-z0-9]+$/.test(i)).slice(0, MAX); } catch { /* first visit */ }
  const save = () => ids.length ? localStorage.setItem(KEY, JSON.stringify(ids)) : localStorage.removeItem(KEY);
  const drop = (id) => { ids = ids.filter((i) => i !== id); info.delete(id); used.delete(id); save(); };
  const go = (path) => { if (path === location.pathname) return; history.pushState({}, "", path); dispatchEvent(new PopStateEvent("popstate")); };
  const latest = () => [...ids].sort((a, b) => (used.get(b) || 0) - (used.get(a) || 0))[0];
  const close = (id) => { const at = ids.indexOf(id), open = here() === id; drop(id); if (open) { const next = ids[at] ?? ids[at - 1]; go(next ? "/threads/" + next : "/"); } draw(); };

  const strip = document.createElement("nav"), top = document.createElement("div"); strip.className = "sc-tabs"; strip.setAttribute("aria-label", "Open chats"); top.className = "sc-tabs-top";
  strip.onclick = (e) => {
    const tab = e.target.closest(".sc-tab"), b = e.target.closest("button"), a = e.target.closest("a");
    if (b && !tab) return go("/");
    if (b) return tab.dataset.id ? close(tab.dataset.id) : go(latest() ? "/threads/" + latest() : "/");
    if (a && !(e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) { e.preventDefault(); go(a.getAttribute("href")); }
  };
  strip.onmousedown = (e) => { if (e.button === 1) e.preventDefault(); };
  strip.onauxclick = (e) => { const id = e.button === 1 && e.target.closest(".sc-tab")?.dataset.id; if (id) { e.preventDefault(); close(id); } };
  const tab = (id, name, on, mark) => {
    const t = document.createElement("div"), a = document.createElement("a"), n = document.createElement("span"), x = document.createElement("button");
    t.className = "sc-tab" + (on ? " on" : "") + (mark ? " " + mark : ""); if (id) t.dataset.id = id; a.href = id ? "/threads/" + id : "/"; a.draggable = false; a.title = name; if (on) a.setAttribute("aria-current", "page");
    n.textContent = name; a.append(n); if (mark) { const s = document.createElement("i"); s.setAttribute("role", "img"); s.setAttribute("aria-label", mark === "busy" ? "Working" : "New answer"); a.prepend(s); }
    x.type = "button"; x.innerHTML = X; x.title = "Close tab"; x.setAttribute("aria-label", "Close tab: " + name); t.append(a, x); return t;
  };
  // On a chat the strip sits in the header. On the first screen, and while a chat is still loading, there is no header yet: then it lies on top, in the same place.
  const draw = () => {
    if (document.documentElement.classList.contains("sc-burning")) { clearTimeout(later); later = setTimeout(draw, 150); return; }  // the chat is turning to ash: come back when it is gone
    const id = here(), first = location.pathname === "/", title = id && document.querySelector('[data-testid="app-page-header-content-row"] .bb-thread-title')?.closest("div"), shell = (first || (id && !title)) && document.querySelector('[data-testid="app-layout-content-shell"]');
    if (!wide.matches || !ids.length || !(title || shell)) { strip.remove(); top.remove(); return; }
    const all = ids.map((i) => { const t = info.get(i); return [i, t?.name || (i === id && title?.textContent) || "\u00a0", i === id, t?.busy ? "busy" : t?.news && i !== id ? "news" : ""]; }); if (first) all.push(["", "New chat", true, ""]);
    const now = JSON.stringify(all);
    if (now !== drawn) {
      const had = strip.contains(document.activeElement) && document.activeElement.closest(".sc-tab")?.dataset.id; drawn = now; strip.replaceChildren(...all.map((t) => tab(...t)));
      if (!first) { const plus = document.createElement("button"); plus.type = "button"; plus.innerHTML = PLUS; plus.title = "New chat"; plus.setAttribute("aria-label", "New chat"); strip.append(plus); }
      if (had) strip.querySelector(`[data-id="${had}"] a`)?.focus();
    }
    if (title) { top.remove(); if (title.previousElementSibling !== strip) title.before(strip); } else { if (strip.parentElement !== top) top.append(strip); if (top.parentElement !== shell) shell.append(top); }
  };
  // Names and "working" come from the box. Asked when something happens in the chat, every 3 seconds while a tab is at work, otherwise every 20.
  const get = async (u) => { const r = await fetch(u); return r.status === 404 ? null : r.ok ? r.json() : undefined; };
  const refresh = async () => {
    if (asking || !ids.length || !wide.matches || document.hidden) return; asking = true; asked = Date.now();
    try {
      const l = await get(LIST), all = l && new Map((l.threads || l).map((t) => [t.id, t]));
      if (all) for (const id of [...ids]) {
        const t = all.get(id) ?? await get(`/api/v1/threads/${id}?sc=1`); if (t === null || t?.archivedAt || t?.deletedAt) { if (id !== here()) drop(id); }
        else if (t && ids.includes(id)) info.set(id, { name: (t.title || t.titleFallback || "New chat").trim().slice(0, 120), busy: !["idle", "error"].includes(t.runtime?.displayStatus ?? t.status), news: (t.lastReadAt ?? 0) < t.latestAttentionAt });
      }
    } catch { /* the box is away for a moment */ } finally { asking = false; draw(); }
  };
  const hurry = () => { clearTimeout(soon); soon = setTimeout(refresh, Math.max(250, 1200 - (Date.now() - asked))); };
  const note = () => {
    if (location.pathname === last) return; last = location.pathname; const id = here(); if (!id || !wide.matches) return;
    used.set(id, ++turn); if (!ids.includes(id)) { ids.push(id); if (ids.length > MAX) drop(ids.filter((i) => i !== id && !info.get(i)?.busy).sort((a, b) => (used.get(a) || 0) - (used.get(b) || 0))[0] ?? ids[0]); save(); } hurry();
  };
  window.__untab = (id) => { drop(id); draw(); };
  let due = 0; new MutationObserver(() => { due ||= requestAnimationFrame(() => { due = 0; note(); draw(); }); }).observe(document.documentElement, { childList: true, subtree: true });
  try { new PerformanceObserver((l) => { if (l.getEntries().some((e) => e.name.includes("/api/v1/threads") && !e.name.includes("sc=1"))) hurry(); }).observe({ type: "resource" }); } catch { /* the timer below is enough */ }
  setInterval(() => { if (Date.now() - asked > ([...info.values()].some((t) => t.busy) ? 2900 : 19900)) refresh(); }, 1000);
  addEventListener("visibilitychange", hurry); wide.addEventListener("change", () => { last = null; note(); hurry(); draw(); }); hurry();
})();
