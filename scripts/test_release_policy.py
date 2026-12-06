import copy
import unittest
from release_policy import release_tag, REQUIRED, DESKTOP

SHA = "a" * 40
REPO = "owner/FluxByte"

def job(name, steps):
    return {"name": name, "status": "completed", "conclusion": "success",
            "steps": [{"name": step, "status": "completed", "conclusion": "success"} for step in steps]}

class ReleasePolicyTests(unittest.TestCase):
    def setUp(self):
        self.run = {"head_sha": SHA, "head_repository": {"full_name": REPO},
                    "event": "push", "head_branch": "main", "path": ".github/workflows/ci.yml",
                    "status": "completed", "conclusion": "success", "run_number": 42}
        self.jobs = [job(name, steps) for name, steps in REQUIRED.items()]
    def tag(self, desktop=False, version="0.1.0", sha=SHA):
        return release_tag(self.run, self.jobs, REPO, sha, version, desktop)
    def test_green_main(self):
        self.assertEqual(self.tag(), "v0.1.0-alpha.42")
        self.assertEqual(self.tag(version="1.0.0"), "v1.0.0-alpha.42")
    def test_wrong_source(self):
        for field, value in (("event", "pull_request"), ("head_branch", "feature"),
                             ("head_repository", {"full_name": "fork/FluxByte"}),
                             ("path", ".github/workflows/other.yml"),
                             ("head_sha", "b"*40)):
            with self.subTest(field=field):
                original = copy.deepcopy(self.run)
                self.run[field] = value
                with self.assertRaises(ValueError): self.tag()
                self.run = original
    def test_failed_pending_or_skipped(self):
        for state in ("failure", "cancelled", "skipped", None):
            with self.subTest(state=state):
                self.run["conclusion"] = state
                with self.assertRaises(ValueError): self.tag()
                self.run["conclusion"] = "success"
                self.jobs[0]["conclusion"] = state
                with self.assertRaises(ValueError): self.tag()
                self.jobs[0]["conclusion"] = "success"
    def test_missing_mount(self):
        for name in ("Linux FUSE smoke test (required)", "Windows mount smoke test"):
            step = next(s for j in self.jobs for s in j["steps"] if s["name"] == name)
            step["conclusion"] = "skipped"
            with self.assertRaises(ValueError): self.tag()
            step["conclusion"] = "success"
    def test_missing_audit_and_duplicate(self):
        self.jobs.pop()
        with self.assertRaises(ValueError): self.tag()
        self.jobs.append(copy.deepcopy(self.jobs[0]))
        with self.assertRaises(ValueError): self.tag()
    def test_desktop_required_when_present(self):
        with self.assertRaises(ValueError): self.tag(desktop=True)
        self.jobs.append(job("desktop-windows", DESKTOP))
        self.assertEqual(self.tag(desktop=True), "v0.1.0-alpha.42")
        self.jobs[-1]["steps"][-1]["conclusion"] = "failure"
        with self.assertRaises(ValueError): self.tag(desktop=True)
    def test_stale_and_invalid_version(self):
        with self.assertRaises(ValueError): self.tag(sha="b"*40)
        for value in ("1.0", "1.0.0\n", "01.0.0", "1.0.0-beta.1"):
            with self.subTest(value=value), self.assertRaises(ValueError): self.tag(version=value)
    def test_rerun_same_tag(self):
        self.run["run_attempt"] = 2
        self.assertEqual(self.tag(), "v0.1.0-alpha.42")

if __name__ == "__main__":
    unittest.main()
