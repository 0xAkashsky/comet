"""Repo-local output, path binding, isolation and restart recovery."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from comet.state import Store,close_all,replace_generated
from comet.engine import Engine
from comet.source import Sources
from comet.skills import bundle,prompt,runtime_skill
from test_core import Fake


class ReplacementTests(unittest.TestCase):
    def test_transient_windows_locks_retry_the_same_rename_only(self):
        locked=PermissionError("busy")
        locked.winerror=5
        with patch("comet.state.os.replace",side_effect=[locked,None]) as rename,patch("comet.state.time.sleep"):
            replace_generated("scope.tmp","scope.json")
            self.assertEqual(rename.call_count,2)
            self.assertTrue(all(call.args==("scope.tmp","scope.json") for call in rename.call_args_list))

    def test_permanent_errors_propagate(self):
        locked=PermissionError("busy")
        locked.winerror=32
        for error,count in ((locked,5),(PermissionError("access"),1)):
            with patch("comet.state.os.replace",side_effect=error) as rename,patch("comet.state.time.sleep"):
                with self.assertRaises(PermissionError):replace_generated("tmp","out")
                self.assertEqual(rename.call_count,count)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.repo=self.root/"repo with spaces";self.repo.mkdir()
        (self.repo/"service.py").write_text("def read(user, docs, id):\n    return docs[id]\n")
        self.store=Store(self.root/"application-registry")
        self.engine=Engine(self.store,Fake())
    def tearDown(self):close_all();self.tmp.cleanup()

    def test_all_assessment_state_and_artifacts_are_repo_local(self):
        session=self.engine.create(self.repo)
        sid=session["id"];directory=self.store.session_dir(sid)
        self.assertEqual(directory,self.repo/".comet"/"scans"/sid)
        self.assertTrue((directory/"state.sqlite3").is_file())
        tid=self.store.task(sid,"trace",{"files":["service.py"],"turn":0})
        action=self.store.prepare(sid,tid,{"prompt":"fixture","model":"composer-2.5"})
        self.store.response(action["id"],{"text":"{}","usage":{}})
        self.store.emit(sid,"log",{"line":"fixture log"})
        self.store.heartbeat(sid)
        self.engine.update(sid)
        for filename in ("scope.json","recovery.json","report.md","findings.json","coverage.json","manifest.json","workflow.json","tests.json"):
            self.assertTrue((directory/filename).is_file(),filename)
        with self.store.db() as db:
            for table in ("sessions","tasks","actions","events","workflow","evidence","findings"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0],0,table)
        self.assertEqual((self.repo/".comet"/".gitignore").read_text(),"*\n")
        self.assertFalse((self.repo/".gitignore").exists())

    def test_inventory_never_ingests_its_own_artifacts_or_prior_assessment_outputs(self):
        session=self.engine.create(self.repo)
        directory=self.store.session_dir(session["id"])
        (directory/"generated.py").write_text("raise Exception('do not scan this')")
        source=Sources(self.repo,directory/"source");source.inventory()
        self.assertEqual(set(source.index),{"service.py"})
        self.store.heartbeat(session["id"])
        self.assertFalse(source.changed())
        second=self.engine.create(self.repo)
        source=Sources(self.repo,self.store.session_dir(second["id"])/"source");source.inventory()
        self.assertEqual(set(source.index),{"service.py"})

    def test_restart_reuses_received_answer_and_routes_existing_ids(self):
        transport=Fake([{"action":"read","file":"service.py","start":1,"end":2}])
        engine=Engine(self.store,transport);s=engine.create(self.repo);sid=s["id"]
        source=Sources(self.repo,self.store.session_dir(sid)/"source");source.inventory()
        self.store.task(sid,"trace",{"name":"fixture","files":["service.py"],"turn":0})
        with patch.object(self.store,"commit",side_effect=RuntimeError("simulated crash")):
            with self.assertRaises(RuntimeError):engine.step(sid,self.store.tasks(sid)[0],source,threading.Event())
        reopened=Store(self.store.root);model=Fake();engine=Engine(reopened,model)
        engine.step(sid,reopened.tasks(sid)[0],source,threading.Event())
        self.assertEqual(model.calls,0)
        self.assertEqual(reopened.actions(sid)[0]["state"],"committed")
        self.assertEqual(reopened.tasks(sid)[0]["data"]["turn"],1)
        self.assertEqual(len(reopened.records("evidence",sid)),1)
        self.assertEqual(reopened.sessions()[0]["id"],sid)

    def test_two_repositories_keep_separate_databases(self):
        a=self.engine.create(self.repo)
        other=self.root/"other repo";other.mkdir();b=self.engine.create(other)
        self.store.task(a["id"],"trace",{"name":"only A"})
        self.store.emit(b["id"],"log",{"line":"only B"})
        self.assertEqual(len(self.store.tasks(a["id"])),1)
        self.assertEqual(self.store.tasks(b["id"]),[])
        self.assertNotEqual(self.store.session_dir(a["id"]),self.store.session_dir(b["id"]))
        self.assertEqual(len(Store(self.store.root).sessions()),2)

    def test_legacy_independent_assessment_is_not_moved_or_changed(self):
        legacy={"id":"legacy-fixture","repo":str(self.repo),"status":"paused"}
        self.store.save_session(legacy)
        tid=self.store.task(legacy["id"],"trace",{"turn":2,"name":"saved legacy task"})
        action=self.store.prepare(legacy["id"],tid,{"prompt":"saved legacy prompt"})
        self.store.response(action["id"],{"text":"saved legacy answer","usage":{}})
        fresh=self.engine.create(self.repo)
        reopened=Store(self.store.root)
        self.assertEqual(reopened.session(legacy["id"]),legacy)
        self.assertEqual(reopened.actions(legacy["id"])[0]["response"],json.dumps({"text":"saved legacy answer","usage":{}}))
        self.assertEqual(reopened.session_dir(legacy["id"]),self.store.root/"sessions"/legacy["id"])
        self.assertNotEqual(reopened.session_dir(fresh["id"]),reopened.session_dir(legacy["id"]))

    def test_redirected_sandbox_is_rejected(self):
        session=self.engine.create(self.repo);sid=session["id"]
        sandbox=self.store.output_dir(sid,"sandbox");sandbox.rename(sandbox.with_name("sandbox.saved"))
        outside=self.root/"outside";outside.mkdir()
        try:sandbox.symlink_to(outside,target_is_directory=True)
        except OSError:self.skipTest("Directory symlinks unavailable")
        with self.assertRaises(ValueError):self.store.output_dir(sid,"sandbox")
        self.assertEqual(list(outside.iterdir()),[])

    def test_existing_unowned_output_directory_is_preserved(self):
        directory=self.repo/".comet";directory.mkdir();existing=directory/"user.txt";existing.write_text("keep")
        with self.assertRaises(ValueError):self.engine.create(self.repo)
        self.assertEqual(existing.read_text(),"keep")
        self.assertFalse((directory/"owner.json").exists())

    def test_output_symlink_is_rejected_without_writes_outside_repo(self):
        outside=self.root/"outside";outside.mkdir()
        try:(self.repo/".comet").symlink_to(outside,target_is_directory=True)
        except OSError:self.skipTest("Directory symlinks unavailable")
        with self.assertRaises(ValueError):self.engine.create(self.repo)
        self.assertEqual(list(outside.iterdir()),[])

    def test_missing_assessment_database_is_not_silently_replaced(self):
        s=self.engine.create(self.repo);directory=self.store.session_dir(s["id"])
        dbfile=directory/"state.sqlite3";close_all();dbfile.rename(directory/"state.saved")
        with self.assertRaises(FileNotFoundError):Store(self.store.root).session(s["id"])
        self.assertFalse(dbfile.exists())

    def test_skill_paths_are_rebound_for_each_assessment_without_changing_originals(self):
        originals=bundle();before=originals.copy()
        s=self.engine.create(self.repo);context={"paths":self.store.paths(s["id"])}
        # Env (sandbox paths) is sent only where a test runtime is configured: the reproduce stage.
        context["test_execution"]={"configured":True}
        actual=prompt("reproduce",context)
        self.assertNotIn("downloads/workspace",actual.lower().replace("\\","/"))
        self.assertIn(self.store.paths(s["id"])["scan_root"].replace("\\","/"),actual)
        self.assertIn(runtime_skill("Env",originals["Env"],context),actual)
        self.assertEqual(before,bundle())
        alt={"paths":{"scan_root":"D:/Source/project/.comet/scans/another","sandbox_root":"D:/Source/project/.comet/scans/another/sandbox"}}
        self.assertIn(alt["paths"]["scan_root"],prompt("trace",alt))
        self.assertNotIn(str(self.repo),prompt("trace",alt))


if __name__=="__main__":unittest.main()
