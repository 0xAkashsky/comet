"""Transactional assessment state. No dependencies on the previous scanner."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from datetime import datetime, timezone
import uuid
import weakref

_STORES=weakref.WeakSet()

def close_all():
    """Close every cached SQLite connection (tests, shutdown). Stores reopen lazily on next use."""
    for store in list(_STORES):store.close()

def now():
    return datetime.now(timezone.utc).isoformat()

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()

def replace_generated(tmp, path):
    """A Windows reader may briefly block replacement. Retry only the completed file rename."""
    for delay in (0.01, 0.03, 0.08, 0.16, None):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:
            if delay is None or getattr(exc, "winerror", None) not in (5, 32, 33):
                raise
            time.sleep(delay)


def atomic(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2) if not isinstance(value, str) else value)
        f.flush()
        os.fsync(f.fileno())
    replace_generated(tmp, path)

class Store:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.locations={};self.task_locations={};self.action_locations={};self.log_indexes=set()
        # One long-lived connection per database file. Reopening SQLite (and re-checking links) on every
        # call cost 150-300 ms on a Windows drive mounted in WSL and serialized every scan thread.
        self.connections={};self.verified=set();self.usage_cache={};self.evidence_cache={};self.cost_cache={};self.workflow_cache={};self.task_cache={};self.findings_cache={}
        _STORES.add(self)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, session TEXT NOT NULL,
              stage TEXT NOT NULL, state TEXT NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, session TEXT NOT NULL,
              task TEXT NOT NULL, state TEXT NOT NULL, request TEXT NOT NULL,
              response TEXT, reservation REAL NOT NULL, cost REAL, remote TEXT, created TEXT);
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
              session TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, session TEXT NOT NULL,
              data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, session TEXT NOT NULL,
              data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS heartbeats(session TEXT PRIMARY KEY, at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS workflow(id TEXT PRIMARY KEY, session TEXT NOT NULL,
              task TEXT NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS session_locations(id TEXT PRIMARY KEY, directory TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS task_locations(id TEXT PRIMARY KEY, session TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS action_locations(id TEXT PRIMARY KEY, session TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS action_usage(id TEXT PRIMARY KEY, counts TEXT);
            """)
            db.execute("CREATE INDEX IF NOT EXISTS actions_meta ON actions(session,id,task,state,cost,created,"+ANSWERED+")")
            for statement in SESSION_INDEXES:db.execute(statement)
    @contextlib.contextmanager
    def db(self, sid=None, durable=False):
        """Transaction on a cached connection. durable=True forces fsync (synchronous=FULL) for the
        idempotency journal (prepare/remote/response/commit); routine writes use WAL synchronous=NORMAL,
        which survives a process crash and only risks the last writes on OS power loss."""
        with self.lock:
            directory=self._location(sid) if sid is not None else None
            path=directory/"state.sqlite3" if directory else self.root/"comet.db"
            if directory is not None:
                if path not in self.verified:
                    for component in (directory,directory.parent,directory.parent.parent):
                        if component.is_symlink() or getattr(component,"is_junction",lambda:False)():
                            raise ValueError("Assessment output paths cannot be redirected through links")
                    if not directory.is_dir() or not path.is_file():
                        raise FileNotFoundError("Assessment output/state is unavailable; no replacement state created")
                    if path.is_symlink():raise ValueError("Assessment database cannot be a link")
                elif not path.is_file():
                    self._drop(path)
                    raise FileNotFoundError("Assessment output/state is unavailable; no replacement state created")
            db=self.connections.get(path)
            if db is None:
                db = sqlite3.connect(path, timeout=30, check_same_thread=False)
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA cache_size=-65536")
                db.execute("PRAGMA temp_store=MEMORY")
                if directory is not None:
                    db.execute("CREATE INDEX IF NOT EXISTS actions_by_task ON actions(task)")
                    # Each action row holds its full prompt (megabytes on a large scan), stored before cost/response/
                    # remote/created: reading any of those walked every prompt (~45 s for 150 MB on a Windows drive
                    # mounted in WSL), under the store lock. This covering index answers usage, cost and checkpoint
                    # queries without touching the rows. Built once per database (one pass over the table).
                    db.execute("CREATE INDEX IF NOT EXISTS actions_meta ON actions(session,id,task,state,cost,created,"
                        +ANSWERED+")")
                    # Small indexes so per-session row counts (the evidence/ledger cache checks) never read the rows
                    # themselves: counting 48 MB of evidence took ~16 s on a Windows drive in WSL, several times per
                    # applied answer, under the store lock (every scan thread waited behind it).
                    for statement in SESSION_INDEXES:db.execute(statement)
                    # Token counts parsed from each answer, kept so they are never re-read from the answer itself.
                    db.execute("CREATE TABLE IF NOT EXISTS action_usage(id TEXT PRIMARY KEY, counts TEXT)")
                    db.commit()
                    self.verified.add(path)
                self.connections[path]=db
            db.execute("PRAGMA synchronous="+("FULL" if durable else "NORMAL"))
            try:
                with db:
                    yield db
            except sqlite3.DatabaseError:
                self._drop(path);raise
    def _drop(self,path):
        db=self.connections.pop(path,None);self.verified.discard(path)
        if db is not None:
            try:db.close()
            except sqlite3.Error:pass
    def close(self):
        with self.lock:
            for path in list(self.connections):self._drop(path)
    def __del__(self):
        # sqlite3.Connection objects sit in reference cycles; close them now rather than at the next GC pass.
        try:self.close()
        except Exception:pass
    def _location(self,sid):
        if sid in self.locations:return self.locations[sid]
        with self.db() as db:row=db.execute("SELECT directory FROM session_locations WHERE id=?",(sid,)).fetchone()
        if row:self.locations[sid]=Path(row[0]);return self.locations[sid]
        return None
    def _locate(self,kind,key):
        cache=self.task_locations if kind=="task" else self.action_locations
        if key in cache:return cache[key]
        table="task_locations" if kind=="task" else "action_locations"
        with self.db() as db:row=db.execute(f"SELECT session FROM {table} WHERE id=?",(key,)).fetchone()
        if row:cache[key]=row[0];return row[0]
        return None  # Legacy records reside in the original independent database.
    def _remember(self,kind,key,sid):
        cache=self.task_locations if kind=="task" else self.action_locations
        if key in cache:return
        table="task_locations" if kind=="task" else "action_locations"
        with self.db() as db:db.execute(f"INSERT OR IGNORE INTO {table} VALUES(?,?)",(key,sid))
        cache[key]=sid
    def register(self,sid,repo):
        """New assessments own only an excluded .comet subtree, never source files."""
        if not sid or any(x not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for x in sid):
            raise ValueError("Invalid assessment id")
        repo=Path(repo).resolve();base=repo/".comet"
        self._safe_directory(base,repo)
        owner=base/"owner.json"
        if owner.exists():
            if owner.is_symlink() or json.loads(owner.read_text()).get("owner")!="comet2":
                raise ValueError("Existing .comet directory is not owned by Comet2")
        else:
            if any(base.iterdir()):raise ValueError("Refusing to overwrite an existing non-Comet .comet directory")
            atomic(owner,{"owner":"comet2","layout_version":1})
        ignore=base/".gitignore"
        if not ignore.exists():
            with ignore.open("x",encoding="utf-8") as f:f.write("*\n")
        scans=base/"scans";self._safe_directory(scans,repo)
        directory=scans/sid
        if directory.exists():raise ValueError("Assessment directory already exists")
        self._safe_directory(directory,repo)
        # Initialize the same schema without importing any historical scan records.
        with self.db() as db:
            schema=[r[0] for r in db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        local=sqlite3.connect(directory/"state.sqlite3")
        try:
            with local:
                for statement in schema:local.execute(statement)
        finally:local.close()
        with self.db() as db:db.execute("INSERT INTO session_locations VALUES(?,?)",(sid,str(directory)))
        self.locations[sid]=directory
        for name in ("source","test-plans","tests","sandbox"):self.output_dir(sid,name)
        return directory
    @staticmethod
    def _safe_directory(path,repo):
        if path.is_symlink() or getattr(path,"is_junction",lambda:False)():raise ValueError("Output directories cannot be links")
        if not path.resolve().is_relative_to(repo):raise ValueError("Output path escapes the selected repository")
        if path.exists() and not path.is_dir():raise ValueError("Output path must be a directory")
        path.mkdir(exist_ok=True)
    def session_dir(self,sid):
        return self._location(sid) or self.root/"sessions"/sid
    def output_dir(self,sid,name):
        if name not in ("source","test-plans","tests","sandbox"):raise ValueError("Unknown assessment output directory")
        root=self.session_dir(sid);directory=root/name
        self._safe_directory(directory,root)
        return directory
    def paths(self,sid):
        directory=self.session_dir(sid)
        return {"scan_root":str(directory),"state_database":str(directory/"state.sqlite3" if self._location(sid) else self.root/"comet.db"),
            "source_snapshot":str(directory/"source"),"sandbox_root":str(directory/"sandbox"),
            "reports_root":str(directory),"scope_file":str(directory/"scope.json")}
    def emit(self, sid, kind, data):
        with self.db(sid) as db:
            db.execute("INSERT INTO events(session,ts,kind,data) VALUES(?,?,?,?)",
                       (sid, now(), kind, json.dumps(data)))
    def emit_batch(self,sid,kind,items):
        if not items:return
        with self.db(sid) as db:
            db.executemany("INSERT INTO events(session,ts,kind,data) VALUES(?,?,?,?)",
                [(sid,at,kind,json.dumps(data)) for at,data in items])
    def log_tail(self,sid,limit=2000):
        with self.db(sid) as db:
            if sid not in self.log_indexes:
                db.execute("CREATE INDEX IF NOT EXISTS events_log_tail ON events(session,kind,seq)")
                self.log_indexes.add(sid)
            rows=db.execute("SELECT data FROM events WHERE session=? AND kind='log' ORDER BY seq DESC LIMIT ?",(sid,limit)).fetchall()
        return [json.loads(r[0])["line"] for r in reversed(rows)]
    def save_session(self, d):
        with self.db(d["id"]) as db:
            db.execute("INSERT OR REPLACE INTO sessions VALUES(?,?)", (d["id"], json.dumps(d)))
    def session(self, sid):
        with self.db(sid) as db:
            r = db.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()
            return json.loads(r[0]) if r else None
    def sessions(self):
        with self.db() as db:
            legacy=[json.loads(r[0]) for r in db.execute("SELECT data FROM sessions ORDER BY rowid DESC")]
            ids=[r[0] for r in db.execute("SELECT id FROM session_locations ORDER BY rowid DESC")]
        rows=[]
        for sid in ids:
            try:s=self.session(sid)
            except (FileNotFoundError,sqlite3.Error):continue
            if s:rows.append(s)
        return rows+[s for s in legacy if s["id"] not in ids]
    def patch(self, sid, **updates):
        with self.lock:
            d = self.session(sid)
            if d is None: raise KeyError(sid)
            d.update(updates)
            self.save_session(d)
            return d
    def tasks(self, sid, shared=False):
        """Every task in insertion order, each a fresh copy. The raw rows are cached: tasks are only inserted (never
        removed) and every update goes through this store (set_task, commit, retry_batch), which writes the cache
        through. Each call reads only rows added since, so a step no longer re-reads the whole table (tens of MB on a
        large scan, many seconds on a Windows drive mounted in WSL). Parsing happens outside the store lock."""
        with self.lock:
            cached = self.task_cache.get(sid)
            with self.db(sid) as db:
                if cached is None:
                    rows = db.execute("SELECT rowid,id,session,stage,state,data FROM tasks WHERE session=? ORDER BY rowid", (sid,)).fetchall()
                    cached = {"last": 0, "rows": {}}
                else:
                    top = db.execute("SELECT max(rowid) FROM tasks").fetchone()[0] or 0
                    rows = db.execute("SELECT rowid,id,session,stage,state,data FROM tasks WHERE session=? AND rowid>? ORDER BY rowid",
                        (sid, cached["last"])).fetchall() if top > cached["last"] else []
            for r in rows:
                cached["rows"][r[1]] = (r[2], r[3], r[4], r[5]);cached["last"] = max(cached["last"], r[0])
            self.task_cache[sid] = cached
            snapshot = list(cached["rows"].items())
            parsed = cached.setdefault("parsed", {}) if shared else None
        if not shared:
            return [{"id": tid, "session": se, "stage": st, "state": state, "data": json.loads(raw)} for tid, (se, st, state, raw) in snapshot]
        # Read-only view: one parsed object per task revision, handed to every reader (24 MB of task JSON took up to
        # seconds to re-parse, several times per step). Callers MUST NOT modify these; writers use tasks()/get_task().
        out = []
        for tid, (se, st, state, raw) in snapshot:
            hit = parsed.get(tid)
            if hit is None or hit[0] is not raw or hit[1]["state"] != state:
                hit = (raw, {"id": tid, "session": se, "stage": st, "state": state, "data": json.loads(raw)})
                with self.lock:parsed[tid] = hit
            out.append(hit[1])
        return out
    def _cache_task(self, sid, tid, state, raw):
        """Write-through after a successful task update (called with the store lock held). A task not cached yet is
        read from the database on the next tasks() call."""
        # A legacy task (in the shared registry database) has no located session: update whichever cache holds it.
        for cached in ([self.task_cache[sid]] if sid in self.task_cache else []) if sid is not None else list(self.task_cache.values()):
            row = cached["rows"].get(tid)
            if row:cached["rows"][tid] = (row[0], row[1], state, raw)
    def get_task(self, sid, tid):
        """One task by id (None when absent), without reading the whole task table."""
        with self.db(sid) as db:
            row = db.execute("SELECT * FROM tasks WHERE session=? AND id=?", (sid, tid)).fetchone()
            row = dict(row) if row else None
        return row | {"data": json.loads(row["data"])} if row else None
    def task(self, sid, stage, data, key=None):
        tid = digest([sid, stage, key or data])
        self._remember("task",tid,sid)
        with self.db(sid) as db:
            db.execute("INSERT OR IGNORE INTO tasks VALUES(?,?,?,?,?)",
                       (tid, sid, stage, "pending", json.dumps(data)))
        return tid
    def set_task(self, tid, state, data):
        sid=self._locate("task",tid);raw=json.dumps(data)
        with self.lock:
            with self.db(sid) as db:
                db.execute("UPDATE tasks SET state=?,data=? WHERE id=?", (state, raw, tid))
            self._cache_task(sid,tid,state,raw)
    def actions(self, sid, task=None, uncommitted=False):
        # uncommitted=True skips finished actions (their large prompts are never needed on the hot path).
        with self.db(sid) as db:
            sql = ("SELECT * FROM actions WHERE session=?" + (" AND task=?" if task else "") +
                   (" AND state!='committed'" if uncommitted else "") + " ORDER BY rowid")
            rows = db.execute(sql, (sid, task) if task else (sid,)).fetchall()
            return [dict(r) for r in rows]
    def waiting_calls(self,sid):
        # The live view asks for this every second: read only the waiting calls' task names, never every task
        # (parsing all tasks of a large scan each second starved the scan's own threads).
        with self.db(sid) as db:
            rows=db.execute("SELECT a.id,a.task,a.created,t.stage,json_extract(t.data,'$.name') AS name FROM actions a "
                "LEFT JOIN tasks t ON t.id=a.task WHERE a.session=? AND a.state='sent' AND a.response IS NULL ORDER BY a.rowid",(sid,)).fetchall()
        current=datetime.now(timezone.utc)
        return [{"id":r["id"],"task":r["task"],"stage":r["stage"],"name":r["name"],
            "elapsed_seconds":max(0,int((current-datetime.fromisoformat(r["created"])).total_seconds()))} for r in rows]
    def task_costs(self,sid,with_open=False):
        """List-price dollars spent per task. A finished action's cost never changes, so it is read once; only newer or
        still-open actions are re-read (reading cost walks past each saved prompt, megabytes on a large scan).
        with_open=True also returns the tasks that have an action not yet committed."""
        # The cursor and its accumulated costs must advance together. A report refresh can
        # otherwise add the same newly committed rows as the scheduler a second time.
        final_states=("committed","discarded","superseded")
        with self.db(sid) as db:
            cache=self.cost_cache.setdefault(sid,{"last":0,"final":{},"open":{}})
            last=cache["last"];reopen=list(cache["open"])
            rows=[dict(r) for r in db.execute("SELECT rowid AS n,id,task,state,cost FROM actions WHERE session=? AND rowid>? ORDER BY rowid",(sid,last))]
            for i in range(0,len(reopen),500):
                chunk=reopen[i:i+500]
                rows+=[dict(r) for r in db.execute(f"SELECT rowid AS n,id,task,state,cost FROM actions WHERE session=? AND id IN ({','.join('?'*len(chunk))})",[sid]+chunk)]
            for r in rows:
                cache["last"]=max(cache["last"],r["n"])
                cost=r["cost"] if isinstance(r["cost"],(int,float)) else 0.0
                if r["state"] in final_states:
                    cache["open"].pop(r["id"],None)
                    cache["final"][r["task"]]=cache["final"].get(r["task"],0.0)+cost
                else:cache["open"][r["id"]]=(r["task"],cost)
            out=dict(cache["final"])
            for task,cost in cache["open"].values():out[task]=out.get(task,0.0)+cost
            started={task for task,_ in cache["open"].values()}
        return (out,started) if with_open else out
    def task_count(self,sid):
        with self.db(sid) as db:return db.execute("SELECT count(*) FROM tasks WHERE session=?",(sid,)).fetchone()[0]
    def change_marker(self,sid):
        """Cheap fingerprint of what the live view shows (session row, newest event, findings): it is only rebuilt
        and sent when this changes."""
        with self.db(sid) as db:
            session=db.execute("SELECT data FROM sessions WHERE id=?",(sid,)).fetchone()
            # Walks the rowid backwards: constant time in a per-assessment database.
            row=db.execute("SELECT seq FROM events WHERE session=? ORDER BY seq DESC LIMIT 1",(sid,)).fetchone()
            seq=row[0] if row else 0
            found=db.execute("SELECT count(*),sum(length(data)) FROM findings WHERE session=?",(sid,)).fetchone()
        return (hashlib.sha256((session[0] if session else "").encode()).hexdigest(),seq,tuple(found))
    def prepare(self, sid, tid, request):
        """Journal before dispatch; the action identity is independent of usage."""
        aid = digest([sid, tid, request])
        self._remember("action",aid,sid)
        with self.db(sid,durable=True) as db:
            old = db.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
            if old: return dict(old)
            # Legacy columns remain to preserve existing databases, not as active
            # financial controls. New actions have no estimated dollar amount.
            db.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,?,?,?)",
              (aid,sid,tid,"prepared",json.dumps(request),None,0,None,None,now()))
            return dict(db.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone())
    def remote(self, aid, value):
        with self.db(self._locate("action",aid),durable=True) as db:
            db.execute("UPDATE actions SET state='sent',remote=? WHERE id=?", (json.dumps(value),aid))
    def response(self, aid, value, cost=None):
        """Save the answer and its list-price cost (a meter, not a budget; None when the model is unpriced)."""
        with self.db(self._locate("action",aid),durable=True) as db:
            db.execute("UPDATE actions SET state='received',response=?,cost=COALESCE(?,cost) WHERE id=?",
                       (json.dumps(value),cost,aid))
            counts=action_counts(value)
            db.execute("INSERT OR REPLACE INTO action_usage VALUES(?,?)",(aid,json.dumps(counts)))
            self.usage_cache[aid]=counts
    def retry_batch(self,sid,tasks,actions):
        raws=[(task["id"],json.dumps(task["data"])) for task in tasks]
        with self.lock:
            with self.db(sid,durable=True) as db:
                for tid,raw in raws:
                    db.execute("UPDATE tasks SET state='pending',data=? WHERE id=? AND session=?",(raw,tid,sid))
                for action in actions:
                    db.execute("UPDATE actions SET state=? WHERE id=? AND session=? AND state IN ('sent','prepared')",("discarded" if action["state"]=="prepared" else "superseded",action["id"],sid))
            for tid,raw in raws:self._cache_task(sid,tid,"pending",raw)
    def commit(self, aid, tid, data, *, done=False, evidence=(), findings=(), workflow=(), task_state=None):
        if task_state not in (None,"pending","done","blocked"):raise ValueError("Invalid committed task state")
        # Application result and continuation pointer commit together.
        sid=self._locate("task",tid);raw=json.dumps(data);state=task_state or ("done" if done else "pending")
        with self.lock:
          with self.db(sid,durable=True) as db:
            for table, items in [("evidence", evidence), ("findings", findings)]:
                for item in items:
                    db.execute(f"INSERT OR REPLACE INTO {table} VALUES(?,?,?)",
                               (item["id"], item["session"], json.dumps(item)))
            for item in workflow:
                db.execute("INSERT OR IGNORE INTO workflow VALUES(?,?,?,?)",
                           (item["id"], item["session"], tid, json.dumps(item)))
            db.execute("UPDATE tasks SET state=?,data=? WHERE id=?",
                       (state, raw, tid))
            db.execute("UPDATE actions SET state='committed' WHERE id=?", (aid,))
          self._cache_task(sid,tid,state,raw)
          if findings:self.forget_findings(sid)
    def records(self, table, sid):
        if table not in ("evidence", "findings"): raise ValueError(table)
        if table == "evidence":return self._evidence(sid)
        # Cached by (row count, newest rowid): every insert and every INSERT OR REPLACE gets a new rowid, so any write,
        # through this store or not, changes the key. Both come from indexes, never from the rows.
        with self.db(sid) as db:
            key = tuple(db.execute("SELECT count(*), (SELECT max(rowid) FROM findings) FROM findings WHERE session=?", (sid,)).fetchone())
            with self.lock:cached = self.findings_cache.get(sid)
            if cached is None or cached[0] != key:
                cached = (key, [r[0] for r in db.execute("SELECT data FROM findings WHERE session=?", (sid,))])
                with self.lock:self.findings_cache[sid] = cached
        return [json.loads(r) for r in cached[1]]
    def forget_findings(self, sid=None):
        with self.lock:
            if sid is None:self.findings_cache.clear()
            else:self.findings_cache.pop(sid, None)
    def _evidence(self, sid):
        """Evidence is only ever inserted (or replaced with the same id), so parsed rows are cached and each read
        fetches just the rows added since (the last seen row is re-read in case a replace reused its rowid).
        A large scan holds ~15K rows / 20 MB: re-parsing them on every submit check took seconds."""
        with self.db(sid) as db:
            cached = self.evidence_cache.get(sid)
            last = cached[0] if cached else 0
            rows = db.execute("SELECT rowid,data FROM evidence WHERE session=? AND rowid>=? ORDER BY rowid", (sid, last)).fetchall()
            count = db.execute("SELECT count(*) FROM evidence WHERE session=?", (sid,)).fetchone()[0]
        items = dict(cached[1]) if cached else {}
        for rowid, data in rows:
            e = json.loads(data);items[e["id"]] = e;last = max(last, rowid)
        if len(items) != count:
            # Defensive: anything unexpected (rows removed by hand) reloads the whole table.
            with self.db(sid) as db:
                rows = db.execute("SELECT rowid,data FROM evidence WHERE session=? ORDER BY rowid", (sid,)).fetchall()
            items = {};last = 0
            for rowid, data in rows:
                e = json.loads(data);items[e["id"]] = e;last = max(last, rowid)
        with self.lock:self.evidence_cache[sid] = (last, items)
        return [dict(e) for e in items.values()]
    def save_finding(self,finding):
        with self.db(finding["session"]) as db:
            db.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?)",(finding["id"],finding["session"],json.dumps(finding)))
        self.forget_findings(finding["session"])
    def workflow(self, sid, task=None):
        """Workflow records in insertion order. Rows are only ever inserted (INSERT OR IGNORE), so the parsed list is cached
        and each call reads just the rows added since: every research step reads the whole ledger two or three times,
        which re-parsed tens of thousands of rows per step on a large scan. Callers get a new list of shared dicts and
        never modify them in place."""
        if task:
            with self.db(sid) as db:
                rows = db.execute("SELECT data FROM workflow WHERE session=? AND task=? ORDER BY rowid", (sid, task)).fetchall()
            return [json.loads(r[0]) for r in rows]
        with self.lock:cached = self.workflow_cache.get(sid)
        last, items = cached if cached else (0, [])
        with self.db(sid) as db:
            rows = db.execute("SELECT rowid,data FROM workflow WHERE session=? AND rowid>? ORDER BY rowid", (sid, last)).fetchall()
            count = db.execute("SELECT count(*) FROM workflow WHERE session=?", (sid,)).fetchone()[0]
        items = items + [json.loads(r[1]) for r in rows]
        last = max([last] + [r[0] for r in rows])
        if len(items) != count:
            # Defensive: anything unexpected (rows removed by hand, another process) reloads the whole table.
            with self.db(sid) as db:
                rows = db.execute("SELECT rowid,data FROM workflow WHERE session=? ORDER BY rowid", (sid,)).fetchall()
            items = [json.loads(r[1]) for r in rows];last = max([0] + [r[0] for r in rows])
        with self.lock:
            current = self.workflow_cache.get(sid)
            if current is None or current[0] <= last:self.workflow_cache[sid] = (last, items)
        return list(items)
    def tests(self, sid, finding_id=None):
        directory=self.session_dir(sid)/"tests"
        if directory.is_symlink() or getattr(directory,"is_junction",lambda:False)():raise ValueError("Test outputs cannot be redirected")
        rows = [json.loads(p.read_text(encoding="utf-8")) for p in
                sorted(directory.glob("*.json"))]
        return [r for r in rows if finding_id is None or r.get("finding_id") == finding_id]
    def test_plans(self, sid):
        directory=self.session_dir(sid)/"test-plans"
        if directory.is_symlink() or getattr(directory,"is_junction",lambda:False)():raise ValueError("Test plans cannot be redirected")
        return [json.loads(p.read_text(encoding="utf-8")) for p in
                sorted(directory.glob("*.json"))]
    def events(self, sid, after=0):
        with self.db(sid) as db:
            return [dict(r) | {"data":json.loads(r["data"])} for r in db.execute(
                "SELECT * FROM events WHERE session=? AND seq>? ORDER BY seq", (sid,after))]
    def heartbeat(self, sid):
        """Checkpoint marker plus a readable recovery summary. state.sqlite3 is the source of truth;
        full prompts/answers are no longer duplicated here (the file reached ~50 MB, rewritten every minute)."""
        with self.db(sid,durable=True) as db:
            db.execute("INSERT OR REPLACE INTO heartbeats VALUES(?,?)", (sid,now()))
            # Covered by actions_meta: prompts, answers and run handles stay in state.sqlite3 (reading them walked every saved prompt).
            actions=[dict(r) for r in db.execute("SELECT id,task,state,created FROM actions "
                "WHERE session=? ORDER BY rowid",(sid,))]
        self.patch(sid, last_checkpoint=now())
        # Tasks are summarized and evidence counted: the full rows (tens of MB on a large scan) stay in state.sqlite3.
        tasks=[{"id":t["id"],"stage":t["stage"],"state":t["state"],
            **{k:t["data"].get(k) for k in ("name","disposition","reason","turn") if t["data"].get(k) is not None}} for t in self.tasks(sid)]
        atomic(self.session_dir(sid) / "recovery.json",
               {"session":self.session(sid),"tasks":tasks,"actions":actions,
                "workflow_records":len(self.workflow(sid)),"evidence_records":len(self.records("evidence",sid)),
                "findings":self.records("findings",sid),"tests":self.tests(sid),"test_plans":self.test_plans(sid),
                "notice":"Prompts, answers and workflow records are in state.sqlite3; this file is a summary."})
    def usage(self, sid, runs_by_task=None):
        # Usage does not need to read/parse every saved prompt.
        # Received answers are immutable, so their parsed usage is cached instead of re-reading every answer.
        with self.db(sid) as db:
            a=[dict(r) for r in db.execute(f"SELECT id,task,state,{ANSWERED} AS answered,cost FROM actions WHERE session=?",(sid,))]
            todo=[x["id"] for x in a if x["answered"] and x["id"] not in self.usage_cache]
            for i in range(0,len(todo),500):
                chunk=todo[i:i+500]
                for r in db.execute(f"SELECT id,counts FROM action_usage WHERE id IN ({','.join('?'*len(chunk))})",chunk):
                    counts=json.loads(r["counts"]) if r["counts"] else None
                    # Older null rows conflate missing telemetry with local batch application.
                    if counts is not None:self.usage_cache[r["id"]]=counts
            todo=[x for x in todo if x not in self.usage_cache]
            # Answers saved before action_usage existed are parsed once and recorded.
            for i in range(0,len(todo),500):
                chunk=todo[i:i+500]
                for r in db.execute(f"SELECT id,response FROM actions WHERE id IN ({','.join('?'*len(chunk))})",chunk):
                    counts=action_counts(json.loads(r["response"]))
                    self.usage_cache[r["id"]]=counts
                    db.execute("INSERT OR REPLACE INTO action_usage VALUES(?,?)",(r["id"],json.dumps(counts)))
        totals={"input_tokens":0,"output_tokens":0,"cache_read_tokens":0}
        known=0;missing=0;inflight=0;unresolved=0;local=0;priced=[]
        for action in a:
            if action["state"] in ("prepared","discarded"):continue
            counts=self.usage_cache.get(action["id"])
            if counts=="local":
                local+=1
                continue
            if runs_by_task is not None:
                task=action["task"]
                runs_by_task[task]=runs_by_task.get(task,0)+1
            if not action["answered"]:
                if action["state"]=="sent":inflight+=1
                else:unresolved+=1
                continue
            if not counts:missing+=1
            else:
                known+=1
                for key,value in counts.items():totals[key]+=value
            if measured_cost(action,counts):priced.append(action["cost"])
        calls=known+missing+inflight+unresolved
        return {"requests":len(a),"calls":calls,"local_replays":local,
                "cost_usd":round(sum(priced),6) if priced else None,"priced_calls":len(priced),
                "cost_complete":calls==len(priced),
                "usage_reported_calls":known,"missing_usage_calls":missing,
                "in_flight_calls":inflight,"completed_calls":known+missing,
                "unresolved_prior_calls":unresolved,
                **{key:value if known else None for key,value in totals.items()}}

    def efficiency(self,sid):
        from collections import Counter
        from .skills import parse_response
        started=time.perf_counter()
        windows=set()
        policies=set()
        stage_for={t["id"]:t["stage"] for t in self.tasks(sid)}
        stages={};seen=Counter();duplicate_reads=0;malformed=0
        for a in self.actions(sid):
            req=json.loads(a["request"]);stage=req.get("stage",stage_for.get(a["task"],"unknown"))
            row=stages.setdefault(stage,{"actions":0,"prompt_characters":0,"policy_characters":0,"context_characters":0,
                "reused_slots_observed":0,"usage_reported_calls":0,"missing_usage_calls":0,"input_tokens":0,
                "output_tokens":0,"cache_read_tokens":0,"cache_usage_reported_calls":0,"response_actions":{},"context_fields":{},
                "calls":0,"local_replays":0,"priced_calls":0,"cost_usd":0.0,"interrupted_calls":0,"tool_calls":0,
                "window_profiled_calls":0,"source_windows":0,"repeated_source_windows":0,"repeated_policy_characters":0,
                "interrupted_prompt_characters":0,"interrupted_cost_usd":None,"interrupted_priced_calls":0})
            row["actions"]+=1
            if a["state"] in ("prepared","discarded"):continue
            payload=json.loads(a["response"]) if a.get("response") else {}
            if payload.get("batched"):
                row["local_replays"]+=1
                continue
            row["calls"]+=1
            row["prompt_characters"]+=len(req.get("prompt",""));profile=req.get("profile",{})
            for key in ("policy_characters","context_characters"):row[key]+=profile.get(key,0)
            # Use existing dispatch metadata. Do not load source, rebuild prompts or parse context JSON.
            spans=profile.get("source_windows")
            if isinstance(spans,list):
                row["window_profiled_calls"]+=1
                for span in spans:
                    if not isinstance(span,dict):continue
                    file,start,end=span.get("file"),span.get("start"),span.get("end")
                    if not isinstance(file,str) or type(start)!=int or type(end)!=int or start<1 or end<start:continue
                    window=(file,start,end)
                    row["source_windows"]+=1
                    if window in windows:row["repeated_source_windows"]+=1
                    else:windows.add(window)
            size=profile.get("policy_characters",0)
            if 0<size<=len(req.get("prompt","")):
                fingerprint=hashlib.sha256(req["prompt"][:size].encode("utf-8","surrogatepass")).digest()
                if fingerprint in policies:row["repeated_policy_characters"]+=size
                else:policies.add(fingerprint)
            row["reused_slots_observed"]+=profile.get("reused_slots",0)
            for key,size in profile.get("context_fields",{}).items():row["context_fields"][key]=row["context_fields"].get(key,0)+size
            if not a.get("response"):continue
            usage=payload.get("usage");counts=token_counts(usage)
            if measured_cost(a,counts):
                row["priced_calls"]+=1
                row["cost_usd"]=round(row["cost_usd"]+a["cost"],6)
            row["interrupted_calls"]+=bool(payload.get("transient"));row["tool_calls"]+=len(payload.get("tool_calls") or [])
            if payload.get("transient"):
                row["interrupted_prompt_characters"]+=len(req.get("prompt",""))
                if measured_cost(a,counts):
                    row["interrupted_priced_calls"]+=1
                    row["interrupted_cost_usd"]=round((row["interrupted_cost_usd"] or 0)+a["cost"],6)
            if counts is None:row["missing_usage_calls"]+=1
            else:
                row["usage_reported_calls"]+=1
                for key in ("input_tokens","output_tokens"):row[key]+=counts[key]
                if "cache_read_tokens" in usage or "cacheReadTokens" in usage:
                    row["cache_usage_reported_calls"]+=1;row["cache_read_tokens"]+=counts["cache_read_tokens"]
            if payload.get("transient") and not payload.get("text"):continue
            try:
                reply=parse_response(payload.get("text",""));kind=reply.get("action","invalid")
                if not isinstance(kind,str):kind="invalid"
            except (ValueError,AttributeError,TypeError,IndexError):
                reply={};kind="invalid"
            malformed+=kind=="invalid";row["response_actions"][kind]=row["response_actions"].get(kind,0)+1
            reads=([reply] if kind=="read" else reply.get("reads",[]) if kind=="read_batch" else [])
            if not isinstance(reads,list):reads=[]
            for read in reads:
                if not isinstance(read,dict):continue
                key=(str(read.get("file")),str(read.get("start",1)),str(read.get("end")))
                duplicate_reads+=seen[key]>0;seen[key]+=1
        for row in stages.values():
            if not row["priced_calls"]:row["cost_usd"]=None
            if not row["usage_reported_calls"]:row["input_tokens"]=row["output_tokens"]=None
            if not row["cache_usage_reported_calls"]:row["cache_read_tokens"]=None
        calls=sum(x["calls"] for x in stages.values())
        priced=sum(x["priced_calls"] for x in stages.values())
        overhead={key:sum(row[key] for row in stages.values()) for key in (
            "window_profiled_calls","source_windows","repeated_source_windows","policy_characters",
            "repeated_policy_characters","context_characters")}
        overhead["analysis_ms"]=round((time.perf_counter()-started)*1000,2)
        overhead["notice"]="Exact repeats in dispatch order across stages. Independent review may need repeated input. Character counts do not measure cost or provider cache hits."
        return {"by_stage":stages,"prompt_characters":sum(x["prompt_characters"] for x in stages.values()),
            "overhead":overhead,
            "calls":calls,"local_replays":sum(x["local_replays"] for x in stages.values()),"priced_calls":priced,"cost_complete":priced==calls,
            "cost_usd":round(sum(x["cost_usd"] or 0 for x in stages.values()),6) if priced else None,"interrupted_calls":sum(x["interrupted_calls"] for x in stages.values()),
            "actions":sum(x["actions"] for x in stages.values()),"duplicate_exact_read_requests":duplicate_reads,
            "malformed_responses":malformed,"notice":"Calls count journaled model runs, including unresolved sends. SDK attempts may differ. Usage and list price may be partial. Local batch replays are excluded. Fixture counters are not provider measurements."}

SESSION_INDEXES=("CREATE INDEX IF NOT EXISTS evidence_by_session ON evidence(session)",
    "CREATE INDEX IF NOT EXISTS workflow_by_session ON workflow(session,task)",
    "CREATE INDEX IF NOT EXISTS findings_by_session ON findings(session)")

# The exact expression the covering index stores (queries must spell it the same way to use the index).
ANSWERED="(response IS NOT NULL)"


def action_counts(payload):
    """Compact cache values distinguish local applications, missing usage and measured calls."""
    if not isinstance(payload,dict):return {}
    if payload.get("batched"):return "local"
    return token_counts(payload.get("usage")) or {}

def measured_cost(action,counts):
    # Older versions priced absent usage at zero. Preserve explicit nonzero journal costs.
    cost=action.get("cost")
    return isinstance(cost,(int,float)) and (cost>0 or (cost==0 and bool(counts)))

def token_counts(usage):
    """Normalize exposed token counters without inventing prices or usage."""
    if not isinstance(usage,dict):return None
    values={}
    for key,alias in (("input_tokens","inputTokens"),("output_tokens","outputTokens"),("cache_read_tokens","cacheReadTokens")):
        value=usage.get(key,usage.get(alias,0 if key=="cache_read_tokens" else None))
        if isinstance(value,bool) or (isinstance(value,float) and not value.is_integer()):return None
        try:value=int(value)
        except (ValueError,TypeError,OverflowError):return None
        if value<0:return None
        values[key]=value
    values["cache_read_tokens"]=min(values["cache_read_tokens"],values["input_tokens"])
    return values

class ReconciliationRequired(Exception): pass
class Paused(Exception): pass
class QuotaStop(Exception): pass

@contextlib.contextmanager
def worker_lock(root, stop):
    """OS lock survives across processes and is released automatically on crash."""
    f=(Path(root)/"worker.lock").open("a+b")
    if f.tell()==0:f.write(b"0");f.flush()
    acquired=False
    try:
        while not acquired:
            if stop.is_set():raise Paused()
            try:
                if os.name=="nt":
                    import msvcrt
                    f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                acquired=True
            except (BlockingIOError,OSError):stop.wait(.2)
        yield
    finally:
        if acquired:
            if os.name=="nt":
                import msvcrt
                f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(f,fcntl.LOCK_UN)
        f.close()
