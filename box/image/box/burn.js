/* Burn: a chat, its files and every copy of them in the box, gone for good. burn.py does the part that bb leaves behind. */
(() => {
  const FLAME = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.5c.5 3.2 2.6 4.9 4.2 6.9 1.3 1.6 2.3 3.4 2.3 5.6a6.5 6.5 0 0 1-13 0c0-2.4 1.2-4.2 2.6-5.6.2 1.6.9 2.8 2.1 3.4-.4-3.9.8-7.3 1.8-10.3Z"/></svg>';
  const here = () => location.pathname.match(/\/threads\/(thr_[a-z0-9]+)/)?.[1], calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches, nap = (ms) => new Promise((r) => setTimeout(r, ms));
  const ask = document.createElement("div"); ask.className = "sc-ask"; ask.hidden = true;
  ask.innerHTML = '<div role="alertdialog" aria-modal="true" aria-labelledby="sc-ask-t" aria-describedby="sc-ask-p"><h2 id="sc-ask-t"></h2><p id="sc-ask-p"></p><div><button type="button">Keep it</button><button type="button"></button></div></div>';
  const [title, text] = ask.querySelectorAll("h2, p"), [keep, go] = ask.querySelectorAll("button"); let id, from, busy = false;
  const say = (t, p, g) => { title.textContent = t; text.textContent = p; go.textContent = g; };
  const shut = () => { if (busy) return; ask.hidden = true; from?.isConnected && from.focus(); };
  window.__burn = (which) => { id = which; from = document.activeElement; keep.hidden = false; say("Burn this chat?", "The chat and its files are gone for good. Save anything you want to keep first.", "Burn it"); if (!ask.isConnected) document.body.append(ask); ask.hidden = false; keep.focus(); };
  // One request: the box deletes the chat and clears every copy, about 12 seconds, also when the page is closed. The tao says it is gone only when the box says so.
  const clear = async (which) => {
    sessionStorage.setItem("sc.burning", which); sessionStorage.removeItem("sc.burned"); window.__untab?.(which); let why = 0;
    try { why = (await fetch("/api/v1/plugins/pdf-preview/http/burn", { method: "POST", keepalive: true, headers: { "content-type": "application/json" }, body: JSON.stringify({ id: which, delete: true }) })).status; } catch { why = 1; }
    sessionStorage.removeItem("sc.burning");
    if (why === 204) { for (const store of [localStorage, sessionStorage]) for (const k of Object.keys(store)) if (k.includes(which) || store.getItem(k)?.includes(which)) store.removeItem(k); sessionStorage.setItem("sc.burned", Date.now()); return window.__peek?.(); }
    id = which; keep.hidden = false; window.__peek?.();
    if (why === 409 || why === 1) say("That didn't work", "The chat was not burned. Check your connection and try again.", "Try again"); else say("Almost gone", "A copy of the chat may still be in the box. Try again to clear it.", "Try again");
    if (!ask.isConnected) document.body.append(ask); ask.hidden = false; go.focus();
  };
  go.onclick = async () => {
    if (busy) return; busy = true; ask.hidden = true; const open = here() === id, rows = open ? [...document.querySelectorAll("[data-timeline-items] > [data-timeline-row-id]")].filter((r) => { const b = r.getBoundingClientRect(); return b.bottom > 0 && b.top < innerHeight; }) : [];
    if (open && !calm()) { rows.reverse().forEach((r, i) => { r.style.animationDelay = Math.min(i * 60, 400) + "ms"; r.classList.add("sc-ash"); }); document.documentElement.classList.add("sc-burning"); }
    clear(id); if (open && !calm()) await nap(1000);
    if (open && here() === id) { history.pushState({}, "", "/"); dispatchEvent(new PopStateEvent("popstate")); }
    busy = false; document.documentElement.classList.remove("sc-burning");
  };
  if (sessionStorage.getItem("sc.burning")) addEventListener("load", () => clear(sessionStorage.getItem("sc.burning")));  // the page was reloaded halfway
  keep.onclick = shut; ask.onclick = (e) => { if (e.target === ask) shut(); };
  ask.addEventListener("keydown", (e) => { if (e.key === "Escape") shut(); if (e.key === "Tab") { e.preventDefault(); (document.activeElement === go && !keep.hidden ? keep : go).focus(); } e.stopPropagation(); });
  const flame = document.createElement("button"); flame.type = "button"; flame.className = "sc-burn"; flame.setAttribute("aria-label", "Burn this chat"); flame.title = "Burn this chat"; flame.innerHTML = FLAME + "<span>Burn</span>"; flame.onclick = () => here() && window.__burn(here());
  const put = () => { const more = here() && document.querySelector('[data-testid="app-page-header-content-row"] button[aria-label="Thread actions"]'); if (!more) return flame.remove(); if (more.previousElementSibling !== flame) more.before(flame); };
  let due = 0; new MutationObserver(() => { due ||= requestAnimationFrame(() => { due = 0; put(); }); }).observe(document.documentElement, { childList: true, subtree: true });
})();
