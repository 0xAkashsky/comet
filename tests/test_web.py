import json
import tempfile
from pathlib import Path
import threading
import unittest
import urllib.request
import urllib.parse
from comet.state import close_all
import urllib.error
from unittest.mock import patch
from comet.state import Store
from comet.engine import Engine
from comet.web import App,Server
from comet.source import Sources
from comet.state import atomic
from test_core import Fake

class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        store=Store(Path(self.tmp.name)/"state");f=Fake()
        self.server=Server(("127.0.0.1",0),App(store,Engine(store,f),f))
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.url=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();close_all();self.tmp.cleanup()
    def test_shell_and_api(self):
        for path in ["/","/app.js","/static/app.js","/static/app.css","/api/config","/api/sessions","/api/cursor/models"]:
            with urllib.request.urlopen(self.url+path) as r:self.assertEqual(r.status,200)
    def source_fixture(self):
        repo=Path(self.tmp.name)/"repo";repo.mkdir()
        code="\n".join(f"const value{i} = {i};" for i in range(1,201))+"\n"
        (repo/"server.js").write_text(code,encoding="utf-8")
        session=self.server.app.engine.create(repo,max_calls=0)
        root=self.server.app.store.session_dir(session["id"])
        source=Sources(repo,root/"source");source.inventory()
        atomic(root/"inventory.json",source.index)
        return session,repo,source
    def get_source(self,sid,**query):
        with urllib.request.urlopen(self.url+f"/api/sessions/{sid}/source?"+urllib.parse.urlencode(query)) as r:
            return json.loads(r.read())
    def test_source_preview_uses_pinned_code_with_bounded_context(self):
        s,repo,source=self.source_fixture()
        # The inspected target may change or disappear: previews must retain saved evidence.
        (repo/"server.js").unlink()
        data=self.get_source(s["id"],file="server.js",start=50,end=51)
        self.assertEqual((data["start"],data["end"]),(42,59))
        self.assertEqual((data["focus_start"],data["focus_end"]),(50,51))
        self.assertEqual(data["lines"][8],"const value50 = 50;")
        self.assertEqual(data["total_lines"],200)
        self.assertEqual(data["sha256"],source.index["server.js"]["sha256"])
        self.assertTrue(data["snapshot"])
        data=self.get_source(s["id"],file="server.js",start=1,end=999999)
        self.assertEqual((data["focus_end"],data["start"],data["end"]),(80,1,88))
        data=self.get_source(s["id"],file="server.js",start=200)
        self.assertEqual((data["start"],data["end"]),(192,200))
        self.assertEqual(self.server.app.transport.calls,0)
    def test_source_preview_rejects_unknown_paths_lines_and_missing_snapshots(self):
        s,repo,source=self.source_fixture()
        for query in [{"file":"../server.js"},{"file":str(repo/"server.js")},{"file":".env"},
                      {"file":"server.js","start":0},{"file":"server.js","start":201},
                      {"file":"server.js","start":"NaN"},{"file":"server.js","start":8,"end":3}]:
            with self.subTest(query=query),self.assertRaises(urllib.error.HTTPError) as error:
                self.get_source(s["id"],**query)
            self.assertEqual(error.exception.code,400);error.exception.close()
        (source.directory/source.index["server.js"]["sha256"]).unlink()
        with self.assertRaises(urllib.error.HTTPError) as error:self.get_source(s["id"],file="server.js")
        self.assertEqual(error.exception.code,400);error.exception.close()
        self.assertEqual(self.server.app.transport.calls,0)
    def test_no_budget_control_or_financial_resume_prompt_in_ui(self):
        with urllib.request.urlopen(self.url+"/") as r:html=r.read().decode()
        with urllib.request.urlopen(self.url+"/app.js") as r:script=r.read().decode()
        self.assertNotIn("budgetInput",html)
        self.assertNotIn("Estimated / reserved",script)
        self.assertNotIn("New total research budget",script)
    def test_legacy_request_field_is_ignored_without_creating_a_budget(self):
        repo=Path(self.tmp.name)/"repo";repo.mkdir()
        req=urllib.request.Request(self.url+"/api/sessions",data=json.dumps({
            "repo":str(repo),"budget_usd":"invalid legacy value"}).encode(),headers={"Content-Type":"application/json"})
        with patch.object(self.server.app.engine,"start") as start:
            with urllib.request.urlopen(req) as r:session=json.loads(r.read())["session"]
            start.assert_called_once()
        self.assertNotIn("budget_usd",session)
    def test_run_limit_is_cumulative_and_validated_before_retry(self):
        repo=Path(self.tmp.name)/"repo";repo.mkdir()
        def post(path,**body):
            req=urllib.request.Request(self.url+"/api/sessions"+path,data=json.dumps(body).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req) as r:return json.loads(r.read())["session"]
        app=self.server.app
        with patch.object(app.engine,"start") as start,patch.object(app.engine,"retry_incomplete") as retry:
            s=post("",repo=str(repo),max_calls=0)
            self.assertEqual(s["options"]["max_calls"],0)
            url=f"/{s['id']}/resume"
            app.store.patch(s["id"],status="paused")
            self.assertEqual(post(url,max_calls=4)["options"]["max_calls"],4)
            self.assertEqual(post(url)["options"]["max_calls"],4)
            with self.assertRaises(urllib.error.HTTPError) as e:post(url,max_calls=-1,retry_incomplete=True)
            self.assertEqual(e.exception.code,400);e.exception.close()
            self.assertEqual(app.store.session(s["id"])["options"]["max_calls"],4)
            self.assertEqual(start.call_count,3)
            retry.assert_not_called()

    def test_cross_origin_paid_dispatch_rejected(self):
        req=urllib.request.Request(self.url+"/api/sessions",data=b"{}",headers={
            "Content-Type":"application/json","Origin":"http://hostile.invalid"})
        with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req)
        self.assertEqual(e.exception.code,403)
        e.exception.close()

    def test_rules_are_validated_and_pinned_before_dispatch(self):
        rules=[{"function":"song.advance","initial":0,"chunks":[5,8],"expected":13}]
        def post(items):
            req=urllib.request.Request(self.url+"/api/sessions",data=json.dumps({
                "repo":self.tmp.name,"rules":items,"max_calls":0}).encode(),headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req) as response:return json.loads(response.read())["session"]
        with patch.object(self.server.app.engine,"start") as start:
            with self.assertRaises(urllib.error.HTTPError) as error:post([{"function":"bad"}])
            self.assertEqual(error.exception.code,400);error.exception.close()
            start.assert_not_called()
            session=post(rules)
            self.assertEqual(session["options"]["rules"],rules)
            start.assert_called_once()
