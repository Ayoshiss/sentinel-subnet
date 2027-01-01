/* Every file it made gets a card under the answer: the first page, its name, and Save. The words of the answer stay as they are. */
(() => {
  const KIND = { pdf: "PDF", docx: "Word document", xlsx: "Excel sheet", csv: "Spreadsheet", pptx: "Slides", txt: "Text", md: "Text", png: "Picture", jpg: "Picture", jpeg: "Picture", webp: "Picture", gif: "Picture", html: "Web page", zip: "Zip file" }, PIC = /^(png|jpe?g|webp|gif)$/;
  const PAPER = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6"/></svg>', SHEET = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><path d="M4 5h16v14H4zM4 10h16M4 14.500h16M10 5v14"/></svg>';
  const homes = new Map(), files = new Map(), newest = new Map(); let busy = false, due = 0;
  const soon = () => { if (!due) due = requestAnimationFrame(() => { due = 0; draw(); }); };
  // Where this chat keeps its files. undefined = still asking.
  const homeOf = (id) => { if (!homes.has(id)) { homes.set(id, undefined); fetch("/api/v1/threads/" + id).then((r) => r.ok ? r.json() : Promise.reject()).then((t) => fetch("/api/v1/environments/" + (t.thread || t).environmentId)).then((r) => r.ok ? r.json() : Promise.reject()).then((e) => { homes.set(id, { url: `/api/v1/environments/${e.id}/files/`, path: e.path + "/" }); soon(); }, () => homes.delete(id)); } return homes.get(id); };
  const base64 = (b) => new Promise((ok, no) => { const f = new FileReader(); f.onload = () => ok(f.result.split(",")[1]); f.onerror = no; f.readAsDataURL(b); });
  // What we know of a file: there or not, its version, and for a PDF its first page as a picture.
  const ask = async (url) => {
    const was = files.get(url); const r = await fetch(url, { method: "HEAD" }).catch(() => null); if (!r) return; if (!r.ok) { files.set(url, { there: false }); return soon(); }
    const v = r.headers.get("etag") || r.headers.get("last-modified"); if (was?.v === v) return; const now = { there: true, v, pic: was?.pic, pages: was?.pages }; files.set(url, now); soon();
    if (/\.pdf$/i.test(url) && +r.headers.get("content-length") < 8e6) try { const pdf = await base64(await (await fetch(url)).blob()), p = await fetch("/api/v1/plugins/pdf-preview/http/pages", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ pdf, first: true }) }).then((x) => x.ok ? x.json() : Promise.reject()); now.pic = "data:image/jpeg;base64," + p.pages[0]; now.pages = p.total; soon(); } catch { /* the card keeps its paper icon */ }
  };
  const fileOf = (url) => { if (!files.has(url)) { files.set(url, undefined); ask(url); } return files.get(url); };

  // The same file named in three answers gets one card, under the newest. Older answers keep their link. bb numbers the turns in the row's id.
  const turn = (row) => +(row.dataset.timelineRowId.match(/-t(\d+)\b/)?.[1] ?? 0);
  const card = (row, f) => {
    const el = document.createElement("div"), open = document.createElement("button"), pic = document.createElement("span"), text = document.createElement("span"), name = document.createElement("b"), kind = document.createElement("small"), save = document.createElement("span");
    el.className = "sc-file"; open.type = "button"; open.className = "sc-file-open"; pic.className = "sc-pic"; save.className = "sc-save"; name.textContent = f.base; open.setAttribute("aria-label", "Open " + f.name);
    open.onclick = () => [...row.querySelectorAll("a")].find((a) => a.getAttribute("href") === f.href)?.click();
    if (f.pic) { const i = new Image(); i.src = f.pic; i.alt = ""; pic.append(i); } else pic.innerHTML = /^(csv|xlsx)$/.test(f.ext) ? SHEET : PAPER;
    kind.textContent = (f.word ? "PDF and Word" : KIND[f.ext] || f.ext.toUpperCase()) + (f.pages ? `, ${f.pages} page${f.pages > 1 ? "s" : ""}` : "");
    for (const [label, url, as] of [[f.word ? "Save PDF" : "Save", f.url, f.name], ...(f.word ? [["Save Word", f.word, f.base + ".docx"]] : [])]) { const a = document.createElement("a"); a.href = url; a.download = as; a.textContent = label; a.setAttribute("aria-label", "Save " + as); save.append(a); }
    text.append(name, kind); open.append(pic, text); el.append(open, save); return el;
  };
  const draw = () => {
    const chat = location.pathname.match(/\/threads\/(thr_\w+)/)?.[1]; if (!chat) return;
    const now = !!document.querySelector('[data-promptbox-submit-action][aria-label^="Stop"], [data-motion="shine"]:not([data-motion-offscreen])'); if (busy && !now) for (const [url, f] of files) if (f) ask(url); busy = now;  // it may have changed a file
    const rows = [...document.querySelectorAll('[data-timeline-row-list="top-level"] > [data-timeline-items] > [data-timeline-row-id]')], last = rows.findLastIndex((r) => /:user/.test(r.dataset.timelineRowId));
    rows.forEach((row, n) => {
      const box = row.querySelector('[data-message-column="assistant"]'); if (!box || (busy && n > last)) return;  // not while it is still working on this answer
      const links = [...box.querySelectorAll('a[href^="file:///"]')]; if (!links.length) return; const home = homeOf(chat); if (!home) return;
      const seen = new Map(); let waiting = false;
      for (const a of links) {
        const href = a.getAttribute("href"); let path; try { path = decodeURIComponent(href.slice(7)).replace(/[?#].*$/, ""); } catch { continue; } if (!path.startsWith(home.path)) continue;
        const rest = path.slice(home.path.length), name = rest.split("/").pop(), dot = name.lastIndexOf("."); if (dot < 1) continue;
        const ext = name.slice(dot + 1).toLowerCase(), base = name.slice(0, dot), url = home.url + rest.split("/").map(encodeURIComponent).join("/"), f = fileOf(url); if (!f) { waiting = true; continue; } if (!f.there) continue;
        const at = turn(row); if (at < (newest.get(url) ?? 0)) continue; if (at > (newest.get(url) ?? 0)) { newest.set(url, at); soon(); }
        seen.set(rest, { href, name, base, ext, url, stem: rest.slice(0, rest.lastIndexOf(".")), pic: PIC.test(ext) ? url : f.pic, pages: f.pages, v: f.v });
      }
      for (const f of [...seen.values()]) if (f.ext === "pdf") { const url = f.url.replace(/\.pdf$/i, ".docx"), w = fileOf(url); if (!w) waiting = true; else if (w.there) f.word = url; for (const e of [".docx", ".md"]) seen.delete(f.stem + e); }  // the same document
      if (waiting) return; const list = [...seen.values()].slice(0, 6), key = JSON.stringify(list.map((f) => [f.url, f.v, !!f.pic, f.word]));
      let wrap = box.querySelector(":scope .sc-files"); if (!list.length) return wrap?.remove(); if (wrap?.dataset.key === key) return;
      const words = links[0].closest("[data-markdown-preview]") || links[0].closest("p")?.parentElement; if (!words) return;
      const fresh = document.createElement("div"); fresh.className = "sc-files"; fresh.dataset.key = key; fresh.append(...list.map((f) => card(row, f))); if (wrap) wrap.replaceWith(fresh); else words.after(fresh);
    });
  };
  // "Finished" only changes a label (Stop to Send). Without the attributes, on a slow line the card would wait for the next change of the page.
  new MutationObserver(soon).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["aria-label", "data-motion", "data-motion-offscreen"] }); soon();
})();
