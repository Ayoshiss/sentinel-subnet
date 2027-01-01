"""burn.py <chat id> [delete]: with "delete" it first asks bb to delete the chat. bb's own delete leaves the chat's files, the agent's copy of the talk, its words in the search index, its repeating jobs and old pages of the database. This takes them away.
Only for chats that bb has already deleted; a chat that still exists is never touched. Exit 0 = all of it is gone (bb itself needs about 12 seconds)."""
import json, os, re, shutil, sqlite3, subprocess, sys, time
ID = re.compile(r"thr_[a-z0-9]{6,40}"); me = sys.argv[1]; assert ID.fullmatch(me)
B = os.path.expanduser("~/.bb/"); TALKS = B + "plugins/provider-pi/bridge-data/sessions/"; FOLDERS = (B + "plugins/environment-personal-workspace/host-data/workspaces/", B + "thread-storage/")
JOBS, NOTES = B + "plugins/automations/data.db", B + "plugins/automations/scripts/"
db = sqlite3.connect(B + "bb.db", timeout=15, isolation_level=None)
def names(d): return os.listdir(d) if os.path.isdir(d) else []
def owner(path):
    try:
        with open(path, encoding="utf8") as f: n = os.path.basename(json.loads(f.readline())["cwd"].rstrip("/"))
        return n if ID.fullmatch(n) else None
    except Exception: return None
def sweep():
    folders = [(n, d + n) for d in FOLDERS for n in names(d) if ID.fullmatch(n)]; talks = [(owner(TALKS + n), TALKS + n) for n in names(TALKS)]
    live = {r[0] for r in db.execute("select id from threads where deleted_at is null")}  # read after the lists, so a chat that starts meanwhile is never taken for a deleted one
    for n, path in folders:
        if n not in live: shutil.rmtree(path, ignore_errors=True)
    for n, path in talks:
        if n and n not in live and os.path.exists(path): os.remove(path)
    return not any(n not in live and os.path.exists(p) for n, p in folders)
def alive(): return db.execute("select status from threads where id = ? and deleted_at is null", (me,)).fetchone()
def jobs():  # repeating jobs that write into this chat: their names and prompts are its words too
    if not os.path.exists(JOBS): return
    d = sqlite3.connect(JOBS, timeout=15, isolation_level=None); find = lambda: d.execute("select id, project_id from automations where target_thread_id = ?", (me,)).fetchall(); mine = find()
    for job, project in mine: subprocess.run(["bb", "automation", "delete", job, "--project", project, "--yes"], capture_output=True, timeout=20)
    if find(): sys.exit("a repeating job is still there")
    if mine: d.execute("vacuum"); d.execute("pragma wal_checkpoint(truncate)").fetchall()  # nothing in this small database counts rows, so here a full clean is safe
    if not d.execute("select 1 from automations").fetchone():
        for n in names(NOTES): shutil.rmtree(NOTES + n, ignore_errors=True) if os.path.isdir(NOTES + n) else os.remove(NOTES + n)  # files that jobs left in their shared folder
now = alive()
if now and sys.argv[2:] == ["delete"]:
    jobs()  # first, so that none of them wakes the chat again
    if now[0] not in ("idle", "error"): subprocess.run(["bb", "thread", "stop", me], capture_output=True, timeout=20)
    subprocess.run(["bb", "thread", "delete", me, "--yes", "--confirm-child-threads"], capture_output=True, timeout=30)
if alive(): sys.exit(3)  # still there: nothing was burned
jobs()
sweep()
for _ in range(250):
    if not db.execute("select 1 from threads where id = ?", (me,)).fetchone(): break
    time.sleep(.2)
else: sys.exit("bb is still deleting")
if not sweep(): sys.exit("a folder is still there")
db.execute("pragma secure_delete = on"); db.execute("insert into thread_search_segments_fts(thread_search_segments_fts) values('optimize')")  # writes the index again without the deleted words
db.execute("pragma incremental_vacuum").fetchall()  # gives free pages back. Never VACUUM: it renumbers rows and breaks the search of the other chats
for _ in range(60):
    if db.execute("pragma wal_checkpoint(truncate)").fetchone()[0] == 0: break
    time.sleep(.1)
else: sys.exit("the database is busy")
