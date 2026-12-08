import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

import workflow_autofix as wa  # noqa: E402

FX = os.path.join(HERE, "fixtures")
SHA_MAP = json.load(open(os.path.join(FX, "sha-map.json")))

try:
    import yaml  # only used to double-check that fixes keep the workflow's structure
except ImportError:  # pragma: no cover
    yaml = None


def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def resolver():
    return wa.Resolver(dict(SHA_MAP), offline=True)


def fix(text, checks=wa.ALL_CHECKS, res=None):
    return wa.analyze(text, "x.yml", checks, res if res is not None else resolver())


class NoNetwork(wa.Resolver):
    def _resolve_api(self, *a):  # pragma: no cover - must never be reached in tests
        raise AssertionError("network used")


class RoundTrip(unittest.TestCase):
    """before + fix == after, and the after fixtures are clean and stable."""

    def test_round_trips(self):
        for check in wa.ALL_CHECKS:
            bdir, adir = os.path.join(FX, check, "before"), os.path.join(FX, check, "after")
            for name in os.listdir(bdir):
                with self.subTest(check=check, name=name):
                    before, after = read(os.path.join(bdir, name)), read(os.path.join(adir, name))
                    _, new = fix(before)
                    self.assertEqual(new, after)
                    # fixing again changes nothing (idempotent)
                    self.assertEqual(fix(after)[1], after)
                    # the after file has no findings left
                    self.assertEqual(wa.findings_for(after, name, wa.ALL_CHECKS, None), [])

    def test_report_only_fixtures_are_never_rewritten(self):
        d = os.path.join(FX, "report-only")
        for name in os.listdir(d):
            with self.subTest(name=name):
                text = read(os.path.join(d, name))
                findings, new = fix(text)
                self.assertEqual(new, text)
                self.assertTrue(findings)
                self.assertTrue(all(f.fixable is False for f in findings), [f.message for f in findings])

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_fixes_keep_structure_on_real_workflows(self):
        """Only allowed changes: SHA in uses:, added persist-credentials, env moves."""
        def norm(o):
            if isinstance(o, dict):
                d = {k: norm(v) for k, v in o.items()}
                if isinstance(d.get("uses"), str):
                    d["uses"] = d["uses"].split("@")[0]
                w = d.get("with")
                if isinstance(w, dict):
                    w.pop("persist-credentials", None)
                    if not w:
                        d.pop("with")
                return d
            if isinstance(o, list):
                return [norm(x) for x in o]
            return o
        base = os.path.join(FX, "regression")
        for repo in sorted(os.listdir(base)):
            for name in sorted(os.listdir(os.path.join(base, repo))):
                with self.subTest(repo=repo, name=name):
                    text = read(os.path.join(base, repo, name))
                    _, new = fix(text, res=wa.Resolver({}, offline=True))
                    self.assertEqual(norm(yaml.safe_load(text)), norm(yaml.safe_load(new)))
                    # nothing is ever removed: every original line is still there, in order
                    old_lines = [l for l in text.splitlines() if "uses:" not in l]
                    new_lines = [l for l in new.splitlines() if "uses:" not in l]
                    it = iter(new_lines)
                    self.assertTrue(all(any(l == n for n in it) for l in old_lines))

    def test_preserves_missing_final_newline(self):
        text = "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: make"
        _, new = fix(text)
        self.assertFalse(new.endswith("\n"))


class Pin(unittest.TestCase):
    def test_skips_local_docker_and_sha(self):
        text = read(os.path.join(FX, "pin", "before", "ci.yml"))
        refs = {f.message.split("`")[1] for f in wa.findings_for(text, "ci.yml", ("pin",), None)}
        self.assertEqual(refs, {"actions/checkout@v4", "actions/setup-node@v4", "github/codeql-action/init@v3",
                                "octo-org/shared/.github/workflows/build.yml@v1"})

    def test_comment_and_quotes(self):
        _, new = fix('jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: "actions/setup-node@v4"  # node\n', ("pin",))
        self.assertIn('uses: "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020" # v4 # node\n', new)

    def test_unresolved_is_reported_not_rewritten(self):
        text = "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: octo-org/x@v1\n"
        fs, new = fix(text, ("pin",))
        self.assertEqual(new, text)
        self.assertFalse(fs[0].fixable)

    def test_branch_ref_not_pinned(self):
        r = wa.Resolver({"octo-org/x@main": ""})
        text = "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: octo-org/x@main\n"
        fs, new = wa.analyze(text, "x.yml", ("pin",), r)
        self.assertEqual(new, text)
        self.assertIn("not a tag", fs[0].message)

    def test_check_mode_never_resolves(self):
        text = read(os.path.join(FX, "pin", "before", "ci.yml"))
        fs = wa.findings_for(text, "ci.yml", ("pin",), None)
        self.assertTrue(all(f.fixable is None for f in fs))

    def test_uses_inside_run_script_ignored(self):
        text = ("jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
                "          cat > x.yml <<'Y'\n          uses: actions/checkout@v4\n          Y\n")
        self.assertEqual(wa.findings_for(text, "x.yml", ("pin",), None), [])

    def test_split_ref(self):
        self.assertEqual(wa.split_action_ref("a/b/c/d@v1"), ("a", "b", "v1"))
        for r in ("./local", "docker://alpine:3", "a/b@${{ env.V }}", "noref"):
            self.assertIsNone(wa.split_action_ref(r))


class Injection(unittest.TestCase):
    def wf(self, run, extra=""):
        return ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                f"      - name: s\n{extra}        run: {run}\n")

    def test_quoting_contexts(self):
        _, new = fix(self.wf('echo "T: ${{ github.event.issue.title }}"'), ("injection",))
        self.assertIn('run: echo "T: ${ISSUE_TITLE}"', new)
        self.assertIn("ISSUE_TITLE: ${{ github.event.issue.title }}", new)
        _, new = fix(self.wf("echo ${{ github.event.issue.title }}"), ("injection",))
        self.assertIn('run: echo "${ISSUE_TITLE}"', new)

    def test_single_quotes_reported_only(self):
        text = self.wf("echo '${{ github.event.issue.title }}'")
        fs, new = fix(text, ("injection",))
        self.assertEqual(new, text)
        self.assertFalse(fs[0].fixable)

    def test_trusted_expressions_ignored(self):
        text = self.wf('echo "${{ github.event.issue.number }} ${{ github.sha }} ${{ github.event.pull_request.base.sha }}"')
        self.assertEqual(wa.findings_for(text, "x", ("injection",), None), [])

    def test_env_name_collision(self):
        text = self.wf('echo "${{ github.event.issue.title }} $ISSUE_TITLE"', "        env:\n          ISSUE_TITLE: other\n")
        _, new = fix(text, ("injection",))
        self.assertIn("ISSUE_TITLE_2: ${{ github.event.issue.title }}", new)
        self.assertIn("          ISSUE_TITLE: other\n", new)

    def test_reuses_existing_env(self):
        text = self.wf('echo "${{ github.event.issue.title }}"', "        env:\n          T: ${{ github.event.issue.title }}\n")
        _, new = fix(text, ("injection",))
        self.assertIn('run: echo "${T}"', new)
        self.assertEqual(new.count("github.event.issue.title"), 1)

    def test_env_not_in_with_or_if(self):
        text = ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/github-script@0000000000000000000000000000000000000000 # v7\n"
                "        with:\n          title: ${{ github.event.issue.title }}\n")
        self.assertEqual(wa.findings_for(text, "x", ("injection",), None), [])

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_fixed_injection_is_valid_yaml(self):
        text = read(os.path.join(FX, "injection", "after", "triage.yml"))
        steps = yaml.safe_load(text)["jobs"]["triage"]["steps"]
        self.assertEqual(steps[1]["env"], {"EXISTING": "1", "HEAD_REF": "${{ github.head_ref }}"})
        self.assertNotIn("${{ github.event.issue.title }}", steps[0]["run"])


class Credentials(unittest.TestCase):
    def test_push_jobs_reported_only(self):
        text = read(os.path.join(FX, "report-only", "credentials-push.yml"))
        fs, new = fix(text, ("credentials",))
        self.assertEqual(new, text)
        self.assertEqual(len(fs), 2)
        self.assertTrue(all("not fixed" in f.message for f in fs))

    def test_explicit_true_is_respected(self):
        text = read(os.path.join(FX, "credentials", "before", "build.yml"))
        jobs = {f.job for f in wa.findings_for(text, "b", ("credentials",), None)}
        self.assertEqual(jobs, {"test"})

    def test_comment_kept_and_key_added(self):
        new = read(os.path.join(FX, "credentials", "after", "build.yml"))
        self.assertIn("          path: tools   # keep this comment\n          persist-credentials: false\n", new)


class Cli(unittest.TestCase):
    def run_cli(self, *args, cwd=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"), *args],
                              capture_output=True, text=True, cwd=cwd)

    def test_check_exit_codes(self):
        self.assertEqual(self.run_cli("check", os.path.join(FX, "pin", "before")).returncode, 1)
        self.assertEqual(self.run_cli("check", os.path.join(FX, "pin", "after")).returncode, 0)
        self.assertEqual(self.run_cli("check", "--warn-only", os.path.join(FX, "pin", "before")).returncode, 0)

    def test_checks_flag(self):
        p = os.path.join(FX, "pin", "before")
        self.assertEqual(self.run_cli("check", "--checks", "injection,credentials", p).returncode, 0)
        r = self.run_cli("check", "--checks", "bogus", p)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(wa.parse_checks("credentials, pin"), ("pin", "credentials"))

    def test_diff_writes_nothing_fix_writes(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(os.path.join(FX, "injection", "before"), os.path.join(t, "w"))
            f = os.path.join(t, "w", "triage.yml")
            before = read(f)
            r = self.run_cli("diff", os.path.join(t, "w"), "--offline")
            self.assertEqual(r.returncode, 0)
            self.assertIn("+          ISSUE_TITLE:", r.stdout)
            self.assertEqual(read(f), before)
            self.assertEqual(self.run_cli("fix", os.path.join(t, "w"), "--offline").returncode, 0)
            self.assertEqual(read(f), read(os.path.join(FX, "injection", "after", "triage.yml")))

    def test_json(self):
        r = self.run_cli("check", "--json", os.path.join(FX, "report-only"))
        data = json.loads(r.stdout)
        self.assertEqual({d["check"] for d in data}, set(wa.ALL_CHECKS))


class Action(unittest.TestCase):
    def run_action(self, mode, path, extra=None):
        env = dict(os.environ, WA_MODE=mode, WA_PATH=path, WA_FAIL_ON="findings")
        env.pop("GITHUB_STEP_SUMMARY", None)
        env.pop("GITHUB_OUTPUT", None)
        env.update(extra or {})
        return subprocess.run(["bash", os.path.join(ROOT, "action-run.sh")], capture_output=True, text=True, env=env)

    def test_fix_mode_rejected_and_nothing_changes(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(os.path.join(FX, "credentials", "before"), os.path.join(t, "w"))
            before = read(os.path.join(t, "w", "build.yml"))
            r = self.run_action("fix", os.path.join(t, "w"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("not available in the GitHub Action", r.stdout)
            self.assertEqual(read(os.path.join(t, "w", "build.yml")), before)

    def test_diff_mode_writes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(os.path.join(FX, "credentials", "before"), os.path.join(t, "w"))
            before = read(os.path.join(t, "w", "build.yml"))
            summary = os.path.join(t, "summary.md")
            r = self.run_action("diff", os.path.join(t, "w"), {"GITHUB_STEP_SUMMARY": summary})
            self.assertEqual(r.returncode, 1)
            self.assertEqual(read(os.path.join(t, "w", "build.yml")), before)
            s = read(summary)
            self.assertIn("persist-credentials: false", s)
            self.assertTrue(s.rstrip().endswith(
                "<sub>workflow-autofix is maintained by @fitzyracing1. Sponsor: https://github.com/sponsors/fitzyracing1</sub>"))
            r2 = self.run_action("check", os.path.join(t, "w"),
                                 {"GITHUB_STEP_SUMMARY": summary + "2", "WA_SPONSOR_NOTE": "false"})
            self.assertEqual(r2.returncode, 1)  # sponsor note never changes the result
            self.assertNotIn("Sponsor", read(summary + "2"))


if __name__ == "__main__":
    unittest.main()
