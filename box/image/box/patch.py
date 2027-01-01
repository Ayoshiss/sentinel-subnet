"""Our changes to bb's own files, at build time. bb is MIT; its licence file stays where it is. Stops the build if bb changed."""
import base64, glob, json, re, sys, time
START = time.time() - 1
from PIL import Image
R = "/opt/node/lib/node_modules/bb-app/"; A = R + "app/dist/"; P = R + "server/dist/builtin-plugins/pdf-preview/dist/"
def swap(path, old, new, n=1):
    s = open(path, encoding="utf8").read(); assert s.count(old) == n, (path, old[:60], s.count(old)); open(path, "w", encoding="utf8").write(s.replace(old, new))
# Name and icons
swap(A + "index.html", "<title>bb</title>", "<title>Sentinel Chat</title>"); swap(A + "index.html", 'apple-mobile-web-app-title" content="bb"', 'apple-mobile-web-app-title" content="Sentinel"')
m = json.load(open(A + "manifest.webmanifest")); m.update(name="Sentinel Chat", short_name="Sentinel"); m["icons"] = [i for i in m["icons"] if i.get("purpose") != "monochrome"]; json.dump(m, open(A + "manifest.webmanifest", "w"))
mark = Image.open("/tmp/box/mark.png").convert("RGBA")
for f in glob.glob(A + "*.png"):
    if re.search(r"/(apple-touch-icon|favicon-|icon-(192|512))", f): size = Image.open(f).size; mark.resize(size, Image.LANCZOS).save(f)
J = glob.glob(A + "assets/index-*.js"); main = [f for f in J if '"/":{title:`bb`}' in open(f, encoding="utf8").read()]; assert len(main) == 1, main
swap(main[0], '"/":{title:`bb`}', '"/":{title:`Sentinel Chat`}')
# While it works: small words that make sense to anyone, and a wink to those who know Bittensor
D = glob.glob(A + "assets/thread-detail-*.js"); assert len(D) == 1, D
swap(D[0], "return e===void 0?t?Rf(n)??`Thinking…`:`Working...`:e}", "return e===void 0?window.__busy():e}")
swap(A + "index.html", "</head>", """<script>{const W=["Cooking…","Mining for an answer…","Validating…","Weighing it up…","Reaching consensus…"],t0=Date.now();window.__busy=()=>W[Math.floor((Date.now()-t0)/4500)%W.length];window.__busy.t0=t0;setInterval(()=>{for(const e of document.querySelectorAll('[data-motion="shine"]')){const w=document.createTreeWalker(e,4);for(let n;n=w.nextNode();)if(W.includes(n.data))n.data=window.__busy()}},500)}</script></head>""")
# Settings for a person, not a programmer: light or dark, colours, custom instructions, archived chats. bb has 25 pages; the rest is taken out of the menu.
swap(main[0], "general:{data:FC,component:iw(`GeneralSettings`)}", "general:{data:RC,component:iw(`AppearanceSettings`)}"); swap(main[0], "lw=[...Object.entries(ow).map(", "lw=[...Object.entries(ow).filter(([e])=>e===`general`||e===`archived`).map(")
V = glob.glob(A + "assets/settings-section-views-*.js"); assert len(V) == 1, V
swap(V[0], "children:[w,B,V]", "children:[w,B]"); swap(V[0], "children:[H,U,K]", "children:[H]"); swap(V[0], "label:`Palette`", "label:`Colors`"); swap(V[0], "ol=`Palettes change bb's colors, including syntax colors in diffs and file previews. Choose a built-in palette or create one from a prompt.`", "ol=`The colors of the whole app.`")
C = R + "server/dist/builtin-plugins/custom-instructions/"; TELL = "Tell it who you are and how you like your answers. It reads this in every new chat."
swap(C + "dist/server.js", "Give agents extra instructions and context for tasks on this bb host.", "For example: I run a small bakery in Pokhara. Keep answers short."); swap(C + "package.json", "Add persistent custom instructions to agent tasks on this bb host.", TELL, 2)
# Plain words: a chat, not a thread
WORDS = {"New thread": "New chat", "Starting thread...": "Starting…", "Threads": "Chats", "No threads": "No chats yet", "Archived threads": "Archived chats", "Ask anything. @ to mention files, folders, or sections": "Message Sentinel Chat", "Ask anything.": "Message Sentinel Chat", "Ask a follow-up": "Go on, we can't read it", "Ask for a follow-up. @ to mention files, folders, sections, or threads": "Go on, we can't read it"}
done = 0
for f in glob.glob(A + "assets/*.js") + [R + "server/dist/builtin-plugins/" + p + "/dist/app.js" for p in ("navigation", "thread-list", "composer")]:
    s = t0 = open(f, encoding="utf8").read()
    for a, b in WORDS.items():
        for q in '"`': done += s.count(q + a + q); s = s.replace(q + a + q, q + b + q)
    if s != t0: open(f, "w", encoding="utf8").write(s)
assert done >= 20, done
s = open(R + "server/dist/start-server.js", encoding="utf8").read(); assert "Provider connection failed" in s; open(R + "server/dist/start-server.js", "w", encoding="utf8").write(s.replace("Provider connection failed", "I couldn't reach the AI"))
# Burn: what bb deletes is overwritten on disk, burn.py takes away the rest, and the menu says so
swap(R + "server/dist/start-server.js", 'sqlite.pragma("journal_mode = WAL");\n  sqlite.pragma("foreign_keys = ON");', 'sqlite.pragma("journal_mode = WAL");\n  sqlite.pragma("secure_delete = ON");\n  sqlite.pragma("foreign_keys = ON");')
swap(main[0], "title:`Delete`,icon:`Trash2`,item:({thread:e,threadRequests:t})=>({label:`Delete`,icon:`Trash2`,variant:`destructive`,run:()=>NB(()=>void t.requestDelete([e.id]))})", "title:`Burn`,icon:`Trash2`,item:({thread:e,threadRequests:t})=>({label:`Burn`,icon:`Trash2`,variant:`destructive`,run:()=>NB(()=>void window.__burn(e.id))})")
# PDFs: pages as pictures and a real save button, on phones and computers alike. The browser's own viewer is a black box in the middle of the chat, and phones have none.
swap(P + "server.js", "F=f({apply(){}})", '''F=f({inject:[Object.freeze({id:"http",on:"server",core:!0,members:Object.freeze({})})],apply(e){e.http.route("POST","/burn",async c=>{const q=await c.req.raw.json().catch(()=>({})),id=String(q.id||"");if(!/^thr_[a-z0-9]{6,40}$/.test(id))return new Response(null,{status:400});const{spawn:s}=await import("node:child_process");return await new Promise(r=>{const k=s("python3",["-I","/usr/local/share/box/burn.py",id,...(q.delete===!0?["delete"]:[])],{stdio:"ignore",timeout:9e4});k.on("error",()=>r(new Response(null,{status:500})));k.on("close",x=>r(new Response(null,{status:x===0?204:x===3?409:500})))})});e.http.route("POST","/pages",async c=>{const q=await c.req.raw.json(),b=Buffer.from(String(q.pdf||""),"base64");if(!b.length||b.length>25e6)return new Response(null,{status:413});const{spawn:s}=await import("node:child_process");return await new Promise(r=>{const k=s("python3",["-I","/usr/local/share/box/pages.py",...(q.first===!0?["first"]:[])],{stdio:["pipe","pipe","ignore"],timeout:25e3}),o=[];k.stdout.on("data",d=>o.push(d));k.stdin.on("error",()=>{});k.on("error",()=>r(new Response(null,{status:500})));k.on("close",x=>r(x===0?new Response(Buffer.concat(o),{headers:{"content-type":"application/json","cache-control":"no-store"}}):new Response(null,{status:422})));k.stdin.end(b)})})}})''')
swap(P + "app.js", 'p("iframe",{src:l.url,title:e,', '!0?p("div",{className:"h-full w-full overflow-auto",ref:n=>sentinelPages(n,l.url,e,()=>c(o=>o.status==="ready"&&!o.frameLoaded?{...o,frameLoaded:!0}:o))}):p("iframe",{src:l.url,title:e,')
s = open(P + "app.js", encoding="utf8").read()
s += '''
async function sentinelPages(box,url,name,shown){if(!box||box.dataset.url===url)return;box.dataset.url=url;const a=document.createElement("a");a.href=url;a.download=/\\.pdf$/i.test(name)?name.split("/").pop():"document.pdf";a.textContent="Save PDF";a.style.cssText="position:sticky;top:10px;z-index:2;display:block;width:max-content;margin:10px auto;padding:10px 20px;border-radius:99px;background:var(--sc-ink);color:var(--background);font-size:15px;font-weight:600;text-decoration:none";box.replaceChildren(a);
try{const r=await fetch("/api/v1/plugins/pdf-preview/http/pages",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({pdf:await(await fetch(url)).blob().then(b=>new Promise((y,n)=>{const f=new FileReader;f.onload=()=>y(f.result.split(",")[1]);f.onerror=n;f.readAsDataURL(b)}))})});if(!r.ok)throw 0;const d=await r.json();for(const x of d.pages){const i=new Image;i.src="data:image/jpeg;base64,"+x;i.alt="Page";i.style.cssText="display:block;width:calc(100% - 24px);max-width:860px;margin:12px auto;border-radius:6px;box-shadow:0 0 0 1px #0001,0 2px 14px #0002";box.append(i)}if(d.total>d.pages.length){const p=document.createElement("p");p.textContent="Save the PDF to see all "+d.total+" pages.";p.style.cssText="text-align:center;padding:12px";box.append(p)}}catch{const p=document.createElement("p");p.textContent="I can't show this one here. Save it to open it.";p.style.cssText="text-align:center;padding:24px";box.append(p)}shown()}
'''
open(P + "app.js", "w", encoding="utf8").write(s)
# bb loads a PDF once and keeps showing that copy, also after the agent changed the file. Tapping the file's name now loads it fresh.
swap(P + "app.js", "[l,c]=v({status:\"loading\"}),i=P(()=>G(e,t),[e,t.environmentId,t.hostId,t.kind,t.projectId,t.threadId]);return ", "[l,c]=v({status:\"loading\"}),i=P(()=>G(e,t),[e,t.environmentId,t.hostId,t.kind,t.projectId,t.threadId]);S(()=>{const g=()=>d(n=>n+1);addEventListener(\"sentinel-fresh\",g);return()=>removeEventListener(\"sentinel-fresh\",g)},[]);return ")
swap(A + "index.html", "</head>", """<script>document.addEventListener("click",e=>{if(e.target.closest&&e.target.closest("[data-timeline-row-id] a"))setTimeout(()=>dispatchEvent(new Event("sentinel-fresh")),0)})</script></head>""")
# One look for everybody: grey on dark (const, 31 Dec 2026). Set before bb reads it, so nothing flashes white.
swap(A + "index.html", '<meta charset="UTF-8" />', '<meta charset="UTF-8" /><script>try{localStorage.setItem("bb.theme","dark")}catch{}document.documentElement.classList.add("dark")</script>'); swap(A + "index.html", '<meta name="theme-color" content="#ffffff"', '<meta name="theme-color" content="#151515"')
# Our look goes into the page itself, with the mark inside it. In a bb theme it would vanish as soon as somebody picks another theme.
from urllib.parse import quote
look = (open("/tmp/box/look.css", encoding="utf8").read() + open("/tmp/box/tabs.css", encoding="utf8").read() + open("/tmp/box/panel.css", encoding="utf8").read()).replace("MARK", "data:image/svg+xml," + quote(open("/tmp/box/mark.svg").read())); home = open("/tmp/box/home.js", encoding="utf8").read() + open("/tmp/box/settings.js", encoding="utf8").read() + open("/tmp/box/files.js", encoding="utf8").read() + open("/tmp/box/burn.js", encoding="utf8").read() + open("/tmp/box/tabs.js", encoding="utf8").read() + open("/tmp/box/seal.js", encoding="utf8").read() + open("/tmp/box/panel.js", encoding="utf8").read(); assert "</" not in look and "</script" not in home
swap(A + "index.html", "</head>", '<style id="sentinel-look">' + look + '</style><script id="sentinel-home">' + home + "</script></head>")
# "Is this box sealed?": the checker, loaded only when somebody taps the mark
import shutil; shutil.copytree("/tmp/box/seal", A + "seal", copy_function=shutil.copy)
# bb also keeps compressed copies of each file. Drop those of the files we changed, so the changed ones are served.
import os
for f in glob.glob(A + "**/*", recursive=True):
    if f.endswith((".br", ".gz")) and os.path.getmtime(f[:-3]) > START: os.remove(f)
print("bb patched")
