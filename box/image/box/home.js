/* The first screen: our mark, one line and the message box, nothing else (const, 31 Dec 2026: the headline and the three starters went). bb draws everything else. */
(() => {
  const hero = document.createElement("div"); hero.className = "sc-hero"; hero.innerHTML = '<i class="sc-mark" role="img" aria-label="Sentinel Chat"></i>';
  const LINE = "We only think outside the box.", promise = document.createElement("p"); promise.className = "sc-private"; promise.textContent = LINE;
  const place = () => {
    if (document.querySelector('[data-sidebar-mobile-backdrop][data-state="open"], .sc-set:not([hidden])')) document.querySelector(".sc-tao")?.remove();
    const wide = document.querySelector('[data-testid="root-compose-compact-home"]'), tall = document.querySelector('[data-testid="root-compose-compact-scroll-content"]');
    if (tall && matchMedia("(max-width: 767px)").matches) { if (hero.parentElement !== tall) tall.prepend(hero); if (promise.parentElement !== hero) hero.append(promise); }  // phone: the line under the mark, the tao alone on the box
    else if (wide) { if (hero.parentElement !== wide) wide.prepend(hero); if (promise.parentElement !== wide || promise.nextSibling) wide.append(promise); }
  };
  const TAO = '<svg viewBox="0 0 100 100" aria-hidden="true"><path d="M28.9 14.5H83.1C83.1 21.3 77.8 26.7 71.2 26.7H16.9C16.9 20 22.3 14.5 28.9 14.5ZM44 26.7C51.4 26.7 57.2 32.6 57.2 39.9V68.9C57.2 77.7 58.1 82.2 65.5 82.8C63.6 84.5 61.1 85.5 58.2 85.5H55.9C49.4 85.5 44 80.1 44 73.2Z"/></svg>';
  // While the page loads: the same tao, breathing, over a clean page in the colours of last time. It then glides to the first screen and fades there.
  const wait = document.createElement("div"), veil = document.createElement("div"), born = performance.now(), root = document.documentElement, mode = () => root.classList.contains("dark") ? "dark" : "light"; let loading = true, giveUp = 0;
  veil.className = "sc-load"; wait.className = "sc-tao sc-wait"; wait.innerHTML = TAO + TAO; root.append(veil, wait);
  try { const l = JSON.parse(localStorage.getItem("sc.look")); if (l?.mode === mode()) for (const e of [veil, wait]) { e.style.setProperty("--background", l.bg); e.style.setProperty("--sc-ink", l.ink); } } catch { /* first visit */ }
  addEventListener("pagehide", () => { if (!loading) { const s = getComputedStyle(root); localStorage.setItem("sc.look", JSON.stringify({ mode: mode(), bg: s.getPropertyValue("--background"), ink: s.getPropertyValue("--sc-ink") })); } });
  const loaded = () => {
    if (!loading) return; const grey = document.querySelector('[data-testid="route-loading-skeleton"]');
    if (grey || !document.querySelector("form[data-promptbox], [data-timeline-items]")) { if (!grey && !giveUp && document.getElementById("root")?.innerText.trim()) giveUp = setTimeout(() => open(), 3000); return; }  // some other page: do not hide it for long
    open();
  };
  const open = () => { if (!loading) return; loading = false; veil.classList.add("sc-go"); setTimeout(() => veil.remove(), 450); if (!hero.isConnected) { wait.classList.add("sc-go"); setTimeout(() => wait.remove(), 450); } else hello(); };
  let met = false; const hello = () => {
    if (met || loading || !hero.isConnected || document.hidden) return;
    met = true; const a = hero.getBoundingClientRect(), b = (promise.isConnected ? promise : hero).getBoundingClientRect(), late = wait.isConnected && performance.now() - born > 450, t = wait.isConnected ? wait : document.createElement("div"), size = Math.min(520, Math.max(320, (b.bottom - a.top) * 1.15));
    t.className = "sc-tao" + (late ? " sc-late" : ""); if (t !== wait) t.innerHTML = TAO + TAO; Object.assign(t.style, { left: a.x + a.width / 2 + "px", top: (a.top + b.bottom) / 2 + "px", width: size + "px", height: size + "px" });
    if (t !== wait) document.body.append(t); setTimeout(() => t.remove(), late ? 2200 : 3500);
  };
  // An error row says what it means for the person, not the provider's code.
  const oops = () => { for (const row of document.querySelectorAll('[data-timeline-row-id*=":error:"]')) { const t = row.textContent; if (!t) continue; const say = /today's limit/i.test(t) ? "That's all the answers for today. You can carry on tomorrow." : /budget is used up/i.test(t) ? "Your box is out of AI answers. Ask us for more, then carry on here." : "That didn't work. Send it again in a moment."; if (row.dataset.scSay !== say) row.dataset.scSay = say; } };
  // While it works: a tao with comets racing round it. When the word changes they dive in, it flares, and they fly out again.
  const race = () => { for (const word of document.querySelectorAll('[data-motion="shine"]')) { const row = word.parentElement; if (!/…$/.test(word.textContent) || row.querySelector(".sc-orb")) continue;
    const orb = document.createElement("span"); orb.className = "sc-orb"; orb.setAttribute("aria-hidden", "true"); orb.style.setProperty("--at", -((Date.now() - (window.__busy?.t0 ?? 0)) % 4500) + "ms");
    orb.innerHTML = TAO + '<span class="sc-rings">' + [[-32, 0], [32, -700], [90, -1300]].map(([r, d]) => `<span style="--r:${r}deg;--d:${d}ms">${[0, 1, 2, 3, 4].map((n) => `<i style="--n:${n}"></i>`).join("")}</span>`).join("") + "</span>"; row.dataset.scBusy = ""; word.before(orb); } };
  // The one line also says what happens to a chat you burned.
  promise.setAttribute("role", "status"); const note = () => {
    const left = 4200 - (Date.now() - sessionStorage.getItem("sc.burned")), word = sessionStorage.getItem("sc.burning") ? "Burning…" : left > 0 ? "Never saw a thing." : LINE;
    if (promise.textContent !== word) promise.textContent = word; if (left > 0) setTimeout(soon, left + 30);
  };
  window.__peek = () => soon();
  addEventListener("visibilitychange", () => soon());
  let due = 0; const soon = () => { if (!due) due = requestAnimationFrame(() => { due = 0; place(); loaded(); hello(); oops(); race(); note(); }); };
  new MutationObserver(soon).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["data-state", "hidden"] }); addEventListener("resize", soon); soon();
})();
