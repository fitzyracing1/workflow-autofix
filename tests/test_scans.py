"""Tests for the "look further back" scans: --branches, --history and --org / --repos-file.

Everything runs on fixture git repos built here (a bare "origin" plus clones) and on a mocked GitHub API;
nothing touches the network. Secret-looking values are generated at run time so that no real-looking
token is stored in this file (GitHub push protection would reject it).
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

import workflow_autofix as wa  # noqa: E402

TOOL = os.path.join(ROOT, "src", "workflow_autofix", "__init__.py")
SHA = "a" * 40
B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def rnd(n, seed, alphabet=B62):
    """Deterministic high-entropy string (looks random, is not a literal in the source)."""
    out, i = "", 0
    while len(out) < n:
        for b in hashlib.sha256(f"{seed}:{i}".encode()).digest():
            out += alphabet[b % len(alphabet)]
        i += 1
    return out[:n]


def secrets_by_type():
    return {
        "github-token": "gh" + "p_" + rnd(36, "gh"),
        "github-fine-grained-token": "github" + "_pat_" + rnd(22, "pat1") + "_" + rnd(59, "pat2"),
        "aws-access-key-id": "AK" + "IA" + rnd(16, "aws", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
        "slack-token": "xo" + "xb-" + rnd(12, "sl1", "0123456789") + "-" + rnd(24, "sl2"),
        "stripe-live-key": "sk" + "_live_" + rnd(30, "st"),
        "npm-token": "npm" + "_" + rnd(36, "npm"),
        "google-api-key": "AI" + "za" + rnd(35, "goog"),
    }


def fake_private_key(seed="key"):
    body = [rnd(64, f"{seed}{i}", B62 + "+/") for i in range(6)]
    return ["-----BEGIN " + "RSA PRIVATE KEY-----"] + body + ["-----END " + "RSA PRIVATE KEY-----"], body


# --------------------------------------------------------------------------- workflow samples

CI = """name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@%s # v4
        with:
          persist-credentials: false
      - run: make test
""" % SHA

VULN_PRT = """name: PR build
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@%s # v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: npm test
        env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
""" % SHA

FIXED_PRT = VULN_PRT.replace("${{ github.event.pull_request.head.sha }}", "${{ github.event.pull_request.base.sha }}")

VULN_WFRUN = """name: Report
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: write
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@%s # v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
          persist-credentials: false
      - run: ./build.sh
        env:
          TOKEN: ${{ secrets.PUBLISH_TOKEN }}
""" % SHA

VULN_COMMENT = """name: Comment bot
on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@%s # v4
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
          persist-credentials: false
      - run: make
        env:
          TOKEN: ${{ secrets.BOT_TOKEN }}
""" % SHA

INJECTION = """name: Triage
on:
  issues:
    types: [opened]
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""

# --------------------------------------------------------------------------- helpers


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "WA_", "GH_TOKEN"))}
    env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.com", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    env.update(extra)
    return env


def git(cwd, *args, date=None, check=True):
    env = clean_env()
    if date:
        env.update(GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    p = subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always", *args], cwd=cwd,
                       capture_output=True, text=True, env=env)
    if check and p.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {p.stderr}")
    return p.stdout.strip()


def commit(repo, files, msg="c", date="2024-01-01T12:00:00+0000"):
    """files: {relative path: text or None (delete)}"""
    for rel, text in files.items():
        p = os.path.join(repo, rel)
        if text is None:
            if os.path.exists(p):
                os.remove(p)
            continue
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", msg, date=date)
    return git(repo, "rev-parse", "HEAD")


def wf(name):
    return f".github/workflows/{name}"


class Fixture(unittest.TestCase):
    """A tmp dir per test with the environment scrubbed of GITHUB_* variables."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, clean_env(), clear=True)
        p.start()
        self.addCleanup(p.stop)

    def path(self, *p):
        return os.path.join(self.tmp, *p)

    def make_origin(self):
        """work clone + bare origin; main has the default branch with FIXED workflows."""
        origin, work = self.path("origin.git"), self.path("work")
        git(self.tmp, "init", "-q", "--bare", "-b", "main", origin)
        git(self.tmp, "init", "-q", "-b", "main", work)
        git(work, "remote", "add", "origin", origin)
        return work

    def push_all(self, work):
        git(work, "push", "-q", "origin", "--all")

    def ci_clone(self, name=None, depth=None):
        """What actions/checkout leaves: only remote-tracking refs for the other branches."""
        self._clones = getattr(self, "_clones", 0) + 1
        dest = self.path(name or f"ci{self._clones}")
        args = ["clone", "-q"] + (["--depth", str(depth), "file://" + self.path("origin.git")] if depth else [self.path("origin.git")])
        git(self.tmp, *args, dest)
        return dest

    def run_cli(self, *args, cwd=None, env=None):
        return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True, cwd=cwd,
                              env=env or clean_env())

    def snapshot(self, repo):
        return (git(repo, "for-each-ref", "--format=%(refname) %(objectname)"), git(repo, "status", "--porcelain"))


class FakeApi:
    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        if path in self.routes:
            v = self.routes[path]
            return v if isinstance(v, tuple) else (200, v)
        return 404, None


def blob_sha(text):
    return hashlib.sha1(text.encode()).hexdigest()


def api_repo_routes(slug, branches, default="main", protected=(), pushed=None, fork=False, archived=False, size=100,
                    dates=None):
    """Routes for one repo. branches: {branch: {workflow file name: text}}"""
    r = {f"repos/{slug}": {"full_name": slug, "default_branch": default, "pushed_at": pushed, "fork": fork,
                           "archived": archived, "size": size}}
    r[f"repos/{slug}/branches?per_page=100&page=1"] = [
        {"name": b, "commit": {"sha": hashlib.sha1(b.encode()).hexdigest()}, "protected": b in protected} for b in branches]
    r[f"repos/{slug}/branches?per_page=100&page=1&protected=true"] = [
        {"name": b, "commit": {"sha": hashlib.sha1(b.encode()).hexdigest()}, "protected": True} for b in branches if b in protected]
    for b, files in branches.items():
        listing = [{"type": "file", "name": n, "path": f".github/workflows/{n}", "sha": blob_sha(t)} for n, t in files.items()]
        r[f"repos/{slug}/contents/.github/workflows?ref={quote(b, safe='')}"] = listing if files else (404, None)
        for n, t in files.items():
            r[f"repos/{slug}/git/blobs/{blob_sha(t)}"] = {"encoding": "base64", "content": base64.b64encode(t.encode()).decode()}
        sha = hashlib.sha1(b.encode()).hexdigest()
        if dates and b in dates:
            r[f"repos/{slug}/commits/{sha}"] = {"commit": {"committer": {"date": dates[b]}}}
    return r


# --------------------------------------------------------------------------- branch scan


class BranchSelectorTests(unittest.TestCase):
    def test_default_and_presets(self):
        s = wa.parse_branch_selector("")
        self.assertTrue(s.release)
        now = time.time()
        for name in ("release/1.x", "release-2.3", "releases/v4", "v1.x", "v12", "2.x", "1.4", "maintenance/lts", "lts",
                     "stable", "hotfix/urgent", "support/3.0", "release"):
            self.assertTrue(s.matches(name, None, None, now), name)
        for name in ("main", "feature/x", "dependabot/npm/x", "vanilla", "fix-release-notes", "v-next"):
            self.assertFalse(s.matches(name, None, None, now), name)

    def test_globs_all_protected_recent_and_excludes(self):
        now = time.time()
        s = wa.parse_branch_selector("deploy/*, !deploy/old-*  release")
        self.assertTrue(s.matches("deploy/prod", None, None, now))
        self.assertFalse(s.matches("deploy/old-1", None, None, now))
        self.assertTrue(s.matches("release/2", None, None, now))
        self.assertTrue(wa.parse_branch_selector("all").matches("anything", None, None, now))
        self.assertFalse(wa.parse_branch_selector("all,!wip/*").matches("wip/a", None, None, now))
        p = wa.parse_branch_selector("protected")
        self.assertTrue(p.matches("x", True, None, now))
        self.assertFalse(p.matches("x", False, None, now))
        r = wa.parse_branch_selector("recent:30")
        self.assertTrue(r.matches("x", None, int(now - 5 * 86400), now))
        self.assertFalse(r.matches("x", None, int(now - 60 * 86400), now))
        self.assertFalse(r.matches("x", None, None, now))
        self.assertEqual(wa.parse_branch_selector("recent").recent_days, 90)

    def test_bad_selectors(self):
        for bad in ("recent:abc", "recent:0", "!"):
            with self.assertRaises(ValueError):
                wa.parse_branch_selector(bad)


class BranchScanLocal(Fixture):
    def build(self):
        """main is fixed; release/1.x and v2.x still carry the pwn request; feature/x is also vulnerable."""
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI, wf("pr.yml"): VULN_PRT, wf("report.yml"): VULN_WFRUN, wf("comment.yml"): VULN_COMMENT},
               "old", "2022-01-01T12:00:00+0000")
        git(work, "branch", "release/1.x")
        git(work, "branch", "v2.x")
        git(work, "branch", "feature/x")
        commit(work, {wf("pr.yml"): FIXED_PRT, wf("report.yml"): None, wf("comment.yml"): None}, "fix", "2024-06-01T12:00:00+0000")
        self.push_all(work)
        return work

    def scan(self, root, sel="release", **kw):
        return wa.branch_scan(root, wa.parse_branch_selector(sel), wa.ALL_CHECKS, **kw)

    def test_flags_holes_fixed_on_default_but_live_on_release_branches(self):
        self.build()
        ci = self.ci_clone()
        fs, notices, summary = self.scan(ci)
        self.assertEqual(summary["default"], "main")
        self.assertEqual(sorted(summary["scanned"]), ["release/1.x", "v2.x"])  # feature/x does not match
        by = {(f.branch, f.file, f.check): f for f in fs}
        prt = by[("release/1.x", wf("pr.yml"), "pwn-request")]
        self.assertTrue(prt.info["fixed_on_default"])
        self.assertIn("fixed on main but still live on release/1.x", prt.message)
        self.assertIn("pull_request_target use the workflow file of the branch the PR targets", prt.message)
        self.assertEqual(prt.info["triggers"], ["pull_request_target"])
        self.assertEqual(prt.fixable, False)
        self.assertEqual(prt.branch, "release/1.x")
        self.assertEqual(prt.as_dict()["branch"], "release/1.x")
        self.assertEqual(summary["stale"], len([f for f in fs if f.info.get("fixed_on_default")]))
        self.assertIn(("v2.x", wf("pr.yml"), "pwn-request"), by)

    def test_workflow_run_and_issue_comment_copies_are_dormant_on_other_branches(self):
        self.build()
        ci = self.ci_clone()
        fs, _, _ = self.scan(ci)
        wr = [f for f in fs if f.file == wf("report.yml") and f.check == "pwn-request"]
        ic = [f for f in fs if f.file == wf("comment.yml") and f.check == "pwn-request"]
        self.assertTrue(wr and ic)
        for f in wr + ic:
            self.assertTrue(f.info["fixed_on_default"])
            self.assertTrue(f.info["workflow_missing_on_default"])
            self.assertIn("no longer exists on main but is still present on", f.message)
            self.assertIn("dormant", f.message)
            self.assertIn("backported into main", f.message)
        self.assertEqual(wr[0].info["triggers"], ["workflow_run"])
        self.assertEqual(ic[0].info["triggers"], ["issue_comment"])

    def test_not_flagged_when_default_branch_has_the_same_hole(self):
        work = self.make_origin()
        commit(work, {wf("pr.yml"): VULN_PRT})
        git(work, "branch", "release/1.x")
        self.push_all(work)
        fs, _, summary = self.scan(self.ci_clone())
        self.assertEqual(len(fs), 1)
        self.assertFalse(fs[0].info["fixed_on_default"])
        self.assertNotIn("fixed on main", fs[0].message)
        self.assertEqual(summary["stale"], 0)

    def test_selectors_choose_branches(self):
        self.build()
        ci = self.ci_clone()
        _, _, s = self.scan(ci, "all")
        self.assertEqual(sorted(s["scanned"]), ["feature/x", "release/1.x", "v2.x"])
        _, _, s = self.scan(ci, "feature/*")
        self.assertEqual(s["scanned"], ["feature/x"])
        _, _, s = self.scan(ci, "all,!feature/*,!v2.*")
        self.assertEqual(s["scanned"], ["release/1.x"])
        fs, _, s = self.scan(ci, "release/9.*")
        self.assertEqual((fs, s["scanned"]), ([], []))

    def test_recent_selector_uses_the_tip_commit_date(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "init", "2022-01-01T12:00:00+0000")
        git(work, "checkout", "-q", "-b", "old-work")
        commit(work, {wf("pr.yml"): VULN_PRT}, "old", "2022-02-01T12:00:00+0000")
        git(work, "checkout", "-q", "main")
        git(work, "checkout", "-q", "-b", "new-work")
        fresh = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+0000")
        commit(work, {wf("pr.yml"): VULN_PRT}, "new", fresh)
        git(work, "checkout", "-q", "main")
        self.push_all(work)
        _, _, s = self.scan(self.ci_clone(), "recent:30")
        self.assertEqual(s["scanned"], ["new-work"])

    def test_identical_branches_are_each_reported_with_their_own_branch_name(self):
        work = self.make_origin()
        commit(work, {wf("pr.yml"): VULN_PRT})
        git(work, "branch", "release/1.0")
        git(work, "branch", "release/1.1")
        commit(work, {wf("pr.yml"): FIXED_PRT})
        self.push_all(work)
        fs, _, _ = self.scan(self.ci_clone())
        self.assertEqual(sorted(f.branch for f in fs), ["release/1.0", "release/1.1"])

    def test_current_branch_and_default_are_skipped_and_dev_clone_uses_local_branches(self):
        work = self.build()
        # the dev checkout: local branches only matter when there is no remote-tracking copy
        git(work, "checkout", "-q", "release/1.x")
        fs, _, s = self.scan(work)
        self.assertNotIn("release/1.x", s["scanned"])  # it is the checked-out one: the normal scan covers it
        self.assertIn("v2.x", s["scanned"])

    def test_branch_without_workflows_dir_and_unknown_default(self):
        work = self.make_origin()
        commit(work, {"README.md": "x"})
        git(work, "branch", "release/1")
        self.push_all(work)
        fs, notices, s = self.scan(self.ci_clone())
        self.assertEqual((fs, s["scanned"]), ([], ["release/1"]))
        fs, notices, s = self.scan(self.ci_clone(), default_branch="nope")
        self.assertTrue(any("could not read the default branch" in n for n in notices))
        self.assertTrue(all("fixed_on_default" not in (f.info or {}) for f in fs))

    def test_only_single_file_scanned_when_a_file_path_is_given(self):
        self.build()
        ci = self.ci_clone()
        fs, _, _ = self.scan(ci, only_path=wf("pr.yml"))
        self.assertEqual({f.file for f in fs}, {wf("pr.yml")})

    def test_no_other_branches_notice_and_shallow_notice(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI})
        commit(work, {wf("ci.yml"): CI + "# x\n"})
        self.push_all(work)
        shallow = self.ci_clone("shallow", depth=1)
        fs, notices, s = self.scan(shallow)
        self.assertEqual(fs, [])
        self.assertTrue(any("fetch-depth: 0" in n for n in notices))
        self.assertTrue(any("shallow" in n for n in notices))

    def test_scan_is_read_only(self):
        self.build()
        ci = self.ci_clone()
        before = self.snapshot(ci)
        self.scan(ci, "all")
        wa.history_scan(ci, wa.ALL_CHECKS)
        self.assertEqual(self.snapshot(ci), before)
        self.assertFalse(os.path.exists(os.path.join(ci, ".git", "index.lock")))

    def test_cli_text_json_and_annotations(self):
        self.build()
        ci = self.ci_clone()
        r = self.run_cli("check", "--branches", cwd=ci)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[release/1.x] .github/workflows/pr.yml:", r.stdout)
        self.assertIn("branch scan: 2 branch(es) scanned (", r.stdout)
        self.assertIn("fixed on the default branch but still live here", r.stdout)
        r = self.run_cli("check", "--branch-glob", "v*.x", "--json", cwd=ci)  # --branch-glob implies --branches
        data = json.loads(r.stdout)
        self.assertTrue(data and all(d["branch"] == "v2.x" for d in data))
        self.assertTrue(any(d.get("fixed_on_default") for d in data))
        r = self.run_cli("check", "--branches", "--github", cwd=ci)
        ann = [ln for ln in r.stdout.splitlines() if ln.startswith("::error")]
        self.assertTrue(ann)
        self.assertTrue(all("file=" not in ln for ln in ann))  # not a file of this checkout
        self.assertTrue(all("[release/1.x]" in ln or "[v2.x]" in ln for ln in ann))
        r = self.run_cli("check", "--branches", "--warn-only", "--github", cwd=ci)
        self.assertEqual(r.returncode, 0)
        self.assertIn("::warning title=workflow-autofix pwn-request::", r.stdout)

    def test_cli_without_branch_flags_is_unchanged(self):
        self.build()
        ci = self.ci_clone()
        r = self.run_cli("check", cwd=ci)
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("branch", r.stdout)

    def test_cli_diff_and_fix_never_touch_other_branches(self):
        self.build()
        ci = self.ci_clone()
        before = self.snapshot(ci)
        for mode in ("diff", "fix"):
            r = self.run_cli(mode, "--branches", "--offline", cwd=ci)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("not fixed [release/1.x]", r.stdout + r.stderr)
        self.assertEqual(self.snapshot(ci), before)

    def test_cli_errors(self):
        d = self.path("plain")
        os.makedirs(d)
        r = self.run_cli("check", "--branches", "--offline", d)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a git repository", r.stderr)
        self.assertEqual(self.run_cli("check", "--branch-glob", "recent:x", d).returncode, 2)
        self.assertEqual(self.run_cli("check", "--max-branches", "0", d).returncode, 2)
        r = self.run_cli("check", "--history", d)
        self.assertEqual(r.returncode, 2)
        self.assertIn("needs a git repository", r.stderr)


TAGGED = """name: Tagged
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
        with:
          persist-credentials: false
      - run: make test
"""

LOCK = """# This file is machine-generated by `gh actions-lock`.
version: 'v0.0.3'
workflows:
    '.github/workflows/tagged.yml':
        - 'actions/checkout@v7.0.1'
dependencies:
    'actions/checkout@v7.0.1':
        ref: 'v7.0.1'
        commit: 'sha1-3d3c42e5aac5ba805825da76410c181273ba90b1'
        owner_id: 44036562
        repo_id: 197814629
"""


class BranchScanLockfile(Fixture):
    """An actions.lock on a branch keeps that branch's lockfile-pinned tags out of the pin findings."""

    def test_local_branches_honour_their_own_lockfile(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI})
        git(work, "checkout", "-q", "-b", "release/1.x")
        commit(work, {wf("tagged.yml"): TAGGED, wf("actions.lock"): LOCK}, "locked")
        git(work, "checkout", "-q", "main")
        git(work, "checkout", "-q", "-b", "release/2.x")
        commit(work, {wf("tagged.yml"): TAGGED}, "unlocked")
        git(work, "checkout", "-q", "main")
        self.push_all(work)
        fs, _, summary = wa.branch_scan(self.ci_clone(), wa.parse_branch_selector("release"), ("pin",), offline=True)
        self.assertEqual(sorted(summary["scanned"]), ["release/1.x", "release/2.x"])
        self.assertEqual([(f.branch, f.file, f.check) for f in fs], [("release/2.x", wf("tagged.yml"), "pin")])

    def test_api_branches_honour_their_own_lockfile(self):
        slug = "acme/widgets"
        routes = api_repo_routes(slug, {"main": {"ci.yml": CI},
                                        "release/1.x": {"tagged.yml": TAGGED, "actions.lock": LOCK},
                                        "release/2.x": {"tagged.yml": TAGGED}})
        fs, _, summary = wa.branch_scan(None, wa.parse_branch_selector("release"), ("pin",), repo=slug,
                                        api=FakeApi(routes))
        self.assertEqual(sorted(summary["scanned"]), ["release/1.x", "release/2.x"])
        self.assertEqual([(f.branch, f.file, f.check) for f in fs], [("release/2.x", wf("tagged.yml"), "pin")])


class BranchScanApi(Fixture):
    SLUG = "acme/widgets"

    def routes(self, **kw):
        return api_repo_routes(self.SLUG, {"main": {"ci.yml": CI, "pr.yml": FIXED_PRT},
                                           "release/1.x": {"ci.yml": CI, "pr.yml": VULN_PRT},
                                           "feature/x": {"ci.yml": CI, "pr.yml": VULN_PRT},
                                           "legacy": {}}, **kw)

    def test_api_fallback_when_the_checkout_has_no_other_branches(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI, wf("pr.yml"): FIXED_PRT})
        self.push_all(work)
        shallow = self.ci_clone("shallow", depth=1)
        api = FakeApi(self.routes())
        fs, notices, s = wa.branch_scan(shallow, wa.parse_branch_selector("release"), wa.ALL_CHECKS, repo=self.SLUG, api=api)
        self.assertEqual(s["scanned"], ["release/1.x"])
        self.assertEqual([f.branch for f in fs], ["release/1.x"])
        self.assertTrue(fs[0].info["fixed_on_default"])
        self.assertIn(f"repos/{self.SLUG}", api.calls)

    def test_api_only_without_a_checkout(self):
        api = FakeApi(self.routes())
        fs, notices, s = wa.branch_scan(None, wa.parse_branch_selector("all"), wa.ALL_CHECKS, repo=self.SLUG, api=api)
        self.assertEqual(sorted(s["scanned"]), ["feature/x", "legacy", "release/1.x"])
        self.assertEqual(s["default"], "main")
        self.assertEqual(sorted({f.branch for f in fs}), ["feature/x", "release/1.x"])

    def test_nothing_to_read_is_reported_as_unavailable(self):
        fs, notices, s = wa.branch_scan(None, wa.parse_branch_selector("release"), wa.ALL_CHECKS, api=FakeApi())
        self.assertFalse(s["available"])
        self.assertTrue(any("--repo" in n for n in notices))

    def test_offline_never_calls_the_api(self):
        api = FakeApi(self.routes())
        fs, notices, s = wa.branch_scan(None, wa.parse_branch_selector("release"), wa.ALL_CHECKS, repo=self.SLUG,
                                        offline=True, api=api)
        self.assertEqual(api.calls, [])
        self.assertFalse(s["available"])

    def test_protected_selector_asks_the_api_even_when_refs_are_local(self):
        work = self.make_origin()
        commit(work, {wf("pr.yml"): FIXED_PRT})
        git(work, "branch", "prod")
        git(work, "checkout", "-q", "-b", "other")
        commit(work, {wf("pr.yml"): VULN_PRT})
        git(work, "checkout", "-q", "main")
        self.push_all(work)
        ci = self.ci_clone()
        routes = self.routes(protected=("prod",))
        routes[f"repos/{self.SLUG}/branches?per_page=100&page=1&protected=true"] = [
            {"name": "other", "commit": {"sha": "x"}, "protected": True}]
        api = FakeApi(routes)
        fs, _, s = wa.branch_scan(ci, wa.parse_branch_selector("protected"), wa.ALL_CHECKS, repo=self.SLUG, api=api)
        self.assertEqual(s["scanned"], ["other"])  # read from the local ref, not through the API
        self.assertFalse(any("contents" in c for c in api.calls))
        self.assertEqual([f.branch for f in fs], ["other"])
        fs, notices, s = wa.branch_scan(ci, wa.parse_branch_selector("protected"), wa.ALL_CHECKS, offline=True, api=api)
        self.assertEqual(s["scanned"], [])
        self.assertTrue(any("needs the GitHub API" in n for n in notices))

    def test_recent_selector_looks_up_api_branch_dates(self):
        fresh = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        api = FakeApi(self.routes(dates={"release/1.x": fresh, "feature/x": "2020-01-01T00:00:00Z"}))
        _, _, s = wa.branch_scan(None, wa.parse_branch_selector("recent:30"), wa.ALL_CHECKS, repo=self.SLUG, api=api)
        self.assertEqual(s["scanned"], ["release/1.x"])

    def test_max_branches_keeps_the_most_recent(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "i", "2020-01-01T12:00:00+0000")
        for i, d in enumerate(("2021-01-01", "2023-01-01", "2022-01-01")):
            git(work, "checkout", "-q", "-b", f"release/{i}", "main")
            commit(work, {wf("ci.yml"): CI + f"# {i}\n"}, "b", d + "T12:00:00+0000")
        git(work, "checkout", "-q", "main")
        self.push_all(work)
        _, notices, s = wa.branch_scan(self.ci_clone(), wa.parse_branch_selector("release"), wa.ALL_CHECKS, max_branches=2)
        self.assertEqual(s["scanned"], ["release/1", "release/2"])
        self.assertTrue(any("2 most recently updated" in n for n in notices))


# --------------------------------------------------------------------------- history scan: secrets


class SecretDetection(unittest.TestCase):
    def types(self, line, following=None):
        return [h.type for h in wa.find_secrets(line, following)]

    def test_each_high_signal_type_is_found_and_redacted(self):
        for kind, value in secrets_by_type().items():
            with self.subTest(kind=kind):
                hits = wa.find_secrets(f"        SOME_VAR: {value}")
                self.assertEqual([h.type for h in hits], [kind], value[:4])
                h = hits[0]
                self.assertEqual(h.last4, value[-4:])
                self.assertRegex(h.fingerprint, r"^sha256:[0-9a-f]{8}\.\.\." + re.escape(value[-4:]) + "$")
                self.assertNotIn(value, repr(h))
                self.assertNotIn(value[:-4], repr(h))
                self.assertEqual(h.digest, hashlib.sha256(value.encode()).hexdigest())

    def test_aws_secret_access_key_needs_its_name_and_entropy(self):
        v = rnd(40, "awssecret", B62 + "+/")
        self.assertEqual(self.types(f"AWS_SECRET_ACCESS_KEY: {v}"), ["aws-secret-access-key"])
        self.assertEqual(self.types(f'aws_secret_access_key = "{v}"'), ["aws-secret-access-key"])
        self.assertEqual(self.types(f"SOMETHING: {v}"), [])
        self.assertEqual(self.types("AWS_SECRET_ACCESS_KEY: " + "A" * 40), [])

    def test_generic_secret_is_medium_confidence_and_entropy_gated(self):
        v = rnd(32, "generic")
        hits = wa.find_secrets(f"  DEPLOY_API_KEY: {v}")
        self.assertEqual([(h.type, h.confidence) for h in hits], [("generic-secret", "medium")])
        self.assertEqual(self.types("  api_key: my-super-secret-token-value-goes-here"), [])  # no digit, low entropy
        self.assertEqual(self.types("  token: " + "0123456789abcdef" * 3), [])  # hex digest, not a secret

    def test_url_credentials(self):
        v = rnd(24, "urlpw")
        self.assertEqual(self.types(f"git clone https://deploy:{v}@example.com/x.git"), ["url-credentials"])
        self.assertEqual(self.types("git clone https://deploy:${TOKEN}@example.com/x.git"), [])
        self.assertEqual(self.types("git clone https://github.com/x/y.git"), [])

    def test_false_positives_are_not_reported(self):
        quiet = [
            "      - uses: actions/checkout@" + "0123456789abcdef0123456789abcdef01234567 # v4",
            "          ref: 0123456789abcdef0123456789abcdef01234567",
            "          token: ${{ secrets.GITHUB_TOKEN }}",
            "          GH_TOKEN: ${{ secrets.MY_PAT }}",
            "          GH_TOKEN: gh" + "p_" + "x" * 36,
            "          GH_TOKEN: gh" + "p_" + "a" * 36,
            "          GH_TOKEN: gh" + "p_" + "1234567890" * 3 + "123456",
            "          key: AK" + "IAIOSFODNN7EXAMPLE",
            "          password: changeme-changeme-changeme-1",
            "          api_key: <your-api-key-here-123456789>",
            "          SLACK: xo" + "xb-EXAMPLE-EXAMPLE-EXAMPLE",
            "          NPM_TOKEN: npm" + "_" + "x" * 36,
            "          run: echo '-----BEGIN " + "PRIVATE KEY-----'",
            "          # see https://example.com/docs/api-key-rotation-howto-2024",
        ]
        for line in quiet:
            with self.subTest(line=line):
                self.assertEqual(self.types(line), [])

    def test_multiline_private_key_is_one_finding_without_the_body(self):
        lines, body = fake_private_key()
        indented = ["          " + x for x in lines]
        hits = wa.find_secrets(indented[0].strip(), [x.strip() for x in indented[1:]])
        self.assertEqual([h.type for h in hits], ["private-key"])
        self.assertIsNone(hits[0].last4)
        self.assertRegex(hits[0].fingerprint, r"^sha256:[0-9a-f]{8}$")
        for b in body:
            self.assertNotIn(b[:12], repr(hits))

    def test_private_key_in_one_quoted_line(self):
        _, body = fake_private_key("one")
        line = 'KEY: "-----BEGIN ' + 'EC PRIVATE KEY-----\\n' + "\\n".join(body) + '\\n-----END ' + 'EC PRIVATE KEY-----"'
        self.assertEqual(self.types(line), ["private-key"])

    def test_private_key_headers_without_a_body_are_ignored(self):
        h = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertEqual(self.types(h, ["echo \"${{ secrets.KEY }}\" >> key", "-----END " + "RSA PRIVATE KEY-----"]), [])
        self.assertEqual(self.types(h, ["${{ secrets.KEY }}"]), [])
        self.assertEqual(self.types(h, []), [])
        self.assertEqual(self.types(h, ["short"]), [])

    def test_very_long_lines_do_not_hang(self):
        t0 = time.time()
        wa.find_secrets("token" + "a" * 200000)
        self.assertLess(time.time() - t0, 5)

    def test_shannon(self):
        self.assertEqual(wa.shannon(""), 0.0)
        self.assertEqual(wa.shannon("aaaa"), 0.0)
        self.assertAlmostEqual(wa.shannon("abcd"), 2.0)


class HistorySecrets(Fixture):
    def build(self):
        self.vals = secrets_by_type()
        self.key_lines, self.key_body = fake_private_key("hist")
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "init", "2023-01-01T12:00:00+0000")
        leaky = "name: deploy\non: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n        env:\n"
        leaky += f"          GH_TOKEN: {self.vals['github-token']}\n          AWS_KEY: {self.vals['aws-access-key-id']}\n"
        leaky += "      - run: |\n" + "".join(f"          {ln}\n" for ln in self.key_lines)
        commit(work, {wf("deploy.yml"): leaky}, "add deploy", "2023-02-01T12:00:00+0000")
        # the github token is removed later; the AWS key and the private key stay
        kept = leaky.replace(f"          GH_TOKEN: {self.vals['github-token']}\n", "          GH_TOKEN: ${{ secrets.GH }}\n")
        commit(work, {wf("deploy.yml"): kept}, "remove the token", "2023-03-01T12:00:00+0000")
        commit(work, {wf("other.yml"): kept.replace("deploy", "other")}, "copy", "2023-04-01T12:00:00+0000")
        self.push_all(work)
        return work

    def blob_of(self, *objs):
        return json.dumps(objs, default=str) + "".join(str(o) for o in objs)

    def test_secrets_found_once_with_commit_date_and_status(self):
        work = self.build()
        fs, notices, summary = wa.history_scan(work, wa.ALL_CHECKS)
        sec = {f.code: f for f in fs if f.check == "history-secret"}
        self.assertEqual(set(sec), {"github-token", "aws-access-key-id", "private-key"})
        gh, aws, pk = sec["github-token"], sec["aws-access-key-id"], sec["private-key"]
        self.assertEqual(gh.info["date"][:10], "2023-02-01")
        self.assertEqual(len(gh.info["commit"]), 40)
        self.assertFalse(gh.info["still_in_tree"])
        self.assertIn("removed from the tree but is still in the git history", gh.message)
        self.assertTrue(aws.info["still_in_tree"])
        self.assertIn("still in the current tree", aws.message)
        self.assertEqual(aws.info["later_commits"], 1)  # copied into other.yml later
        self.assertEqual(pk.info["secret_type"], "private-key")
        for f in sec.values():
            self.assertTrue(f.history)
            self.assertEqual(f.fixable, False)
            self.assertIn("rotate", f.message.lower())
            self.assertTrue(f.info["rotate"])
        self.assertEqual(summary["secrets"], 3)

    def test_nothing_secret_is_ever_printed(self):
        work = self.build()
        fs, notices, _ = wa.history_scan(work, wa.ALL_CHECKS, all_refs=True)
        outputs = [json.dumps([f.as_dict() for f in fs]), "\n".join(f"{f.location()} {f.message}" for f in fs), "\n".join(notices)]
        for args in (["check", "--history"], ["check", "--history", "--json"], ["check", "--history", "--github"],
                     ["diff", "--history", "--offline"], ["check", "--history", "--branches", "--json"]):
            r = self.run_cli(*args, cwd=work)
            outputs += [r.stdout, r.stderr]
        blob = "\n".join(outputs)
        for name, v in self.vals.items():
            self.assertNotIn(v, blob, name)
            self.assertNotIn(v[:-4], blob, name)
        for b in self.key_body:
            self.assertNotIn(b[:16], blob)
        # the redacted fingerprint (hash prefix + last 4) is what appears
        self.assertIn("sha256:", blob)
        self.assertIn(self.vals["github-token"][-4:], blob)

    def test_since_and_max_commits_limit_the_walk(self):
        work = self.build()
        fs, notices, s = wa.history_scan(work, wa.ALL_CHECKS, since="2023-03-15")
        self.assertEqual(sorted(f.code for f in fs if f.check == "history-secret"), ["aws-access-key-id", "private-key"])
        self.assertEqual(s["commits"], 1)  # only the 'copy' commit
        fs, notices, s = wa.history_scan(work, wa.ALL_CHECKS, max_commits=2)
        self.assertEqual(s["commits"], 2)
        self.assertTrue(any("stopped at 2 commits" in n for n in notices))
        self.assertNotIn("github-token", [f.code for f in fs])  # added before the 2 newest commits

    def test_all_refs_finds_secrets_on_other_branches(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "init", "2023-01-01T12:00:00+0000")
        git(work, "checkout", "-q", "-b", "wip")
        v = secrets_by_type()["npm-token"]
        commit(work, {wf("pub.yml"): f"name: pub\non: push\njobs: {{}}\n# NPM_TOKEN: {v}\n"}, "oops", "2023-02-01T12:00:00+0000")
        git(work, "checkout", "-q", "main")
        self.push_all(work)
        ci = self.ci_clone()
        self.assertEqual([f for f in wa.history_scan(ci, wa.ALL_CHECKS)[0] if f.check == "history-secret"], [])
        fs, _, _ = wa.history_scan(ci, wa.ALL_CHECKS, all_refs=True)
        self.assertEqual([f.code for f in fs if f.check == "history-secret"], ["npm-token"])

    def test_secret_only_in_non_workflow_paths_is_out_of_scope(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI, "scripts/x.sh": "TOKEN=" + secrets_by_type()["github-token"] + "\n"})
        self.assertEqual(wa.history_scan(work, wa.ALL_CHECKS)[0], [])

    def test_cli_history_never_fails_by_default(self):
        work = self.build()
        r = self.run_cli("check", "--history", cwd=work)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("[history-secret/github-token]", r.stdout)
        self.assertIn("history finding(s) (report only; they do not fail the check)", r.stdout)
        self.assertIn("no findings.", r.stdout)  # the normal scan of the current tree is clean
        r = self.run_cli("check", "--history", "--fail-on-history", cwd=work)
        self.assertEqual(r.returncode, 1)
        r = self.run_cli("check", "--history", "--fail-on-history", "--warn-only", cwd=work)
        self.assertEqual(r.returncode, 0)
        r = self.run_cli("check", "--history", "--github", cwd=work)
        self.assertEqual(r.returncode, 0)
        ann = [ln for ln in r.stdout.splitlines() if ln.startswith(("::error", "::warning"))]
        self.assertTrue(ann and all(ln.startswith("::warning ") for ln in ann))  # never an error annotation
        data = json.loads(self.run_cli("check", "--history", "--json", cwd=work).stdout)
        self.assertTrue(all(d["history"] and d["fixable"] is False for d in data))

    def test_history_flags_need_history(self):
        d = self.make_origin()
        for flag in (["--since", "2020-01-01"], ["--max-commits", "5"], ["--fail-on-history"], ["--history-all-refs"]):
            r = self.run_cli("check", *flag, d)
            self.assertEqual(r.returncode, 2, flag)
            self.assertIn("need --history", r.stderr)
        self.assertEqual(self.run_cli("check", "--history", "--max-commits", "0", d).returncode, 2)

    def test_shallow_clone_gets_a_notice(self):
        work = self.build()
        shallow = self.ci_clone("shallow", depth=1)
        _, notices, _ = wa.history_scan(shallow, wa.ALL_CHECKS)
        self.assertTrue(any("shallow clone" in n and "fetch-depth: 0" in n for n in notices))

    def test_default_commit_cap_applies_without_since(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI})
        with mock.patch.object(wa, "DEFAULT_MAX_COMMITS", 2):
            for i in range(3):
                commit(work, {wf("ci.yml"): CI + f"# {i}\n"})
            _, notices, s = wa.history_scan(work, wa.ALL_CHECKS)
        self.assertEqual(s["commits"], 2)
        self.assertTrue(any("stopped at 2" in n for n in notices))


# --------------------------------------------------------------------------- history scan: windows


class HistoryWindows(Fixture):
    def build(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "init", "2024-01-05T12:00:00+0000")
        commit(work, {wf("pr.yml"): VULN_PRT}, "add pr build", "2024-01-10T12:00:00+0000")
        commit(work, {wf("pr.yml"): VULN_PRT.replace("PR build", "PR build 2")}, "rename", "2024-03-01T12:00:00+0000")
        commit(work, {wf("pr.yml"): FIXED_PRT}, "fix", "2024-04-15T12:00:00+0000")
        commit(work, {wf("pr.yml"): VULN_PRT}, "regress", "2025-02-01T12:00:00+0000")
        commit(work, {wf("tri.yml"): INJECTION}, "add triage", "2025-03-01T12:00:00+0000")
        commit(work, {wf("tri.yml"): None}, "drop triage", "2025-03-11T12:00:00+0000")
        return work

    def windows(self, work, **kw):
        fs, notices, _ = wa.history_scan(work, wa.ALL_CHECKS, **kw)
        return [f for f in fs if f.check == "history-pattern"], notices

    def test_closed_and_open_windows_with_commit_and_date_ranges(self):
        work = self.build()
        ws, _ = self.windows(work)
        prt = [w for w in ws if w.file == wf("pr.yml")]
        self.assertEqual([w.info["status"] for w in prt], ["closed", "open"])
        closed, still = prt
        self.assertEqual(closed.code, "untrusted-checkout")
        self.assertEqual(closed.info["pattern"], "pwn-request")
        self.assertEqual(closed.info["opened_date"][:10], "2024-01-10")
        self.assertEqual(closed.info["closed_date"][:10], "2024-04-15")
        self.assertEqual(len(closed.info["opened_commit"]), 40)
        self.assertEqual(len(closed.info["closed_commit"]), 40)
        self.assertNotEqual(closed.info["opened_commit"], closed.info["closed_commit"])
        self.assertIn("(96 day(s))", closed.message)
        self.assertEqual(still.info["opened_date"][:10], "2025-02-01")
        self.assertIsNone(still.info["closed_commit"])
        self.assertIn("still present at HEAD", still.message)
        self.assertEqual(still.location().split(" @ ")[0], wf("pr.yml"))
        self.assertFalse(closed.info["opened_before_range"])

    def test_deleted_workflow_closes_an_injection_window(self):
        ws, _ = self.windows(self.build())
        inj = [w for w in ws if w.file == wf("tri.yml")]
        self.assertEqual(len(inj), 1)
        self.assertEqual(inj[0].info["pattern"], "injection")
        self.assertEqual(inj[0].info["status"], "closed")
        self.assertIn("the workflow was deleted", inj[0].message)
        self.assertIn("(10 day(s))", inj[0].message)

    def test_range_starting_mid_history_marks_the_window_as_opened_before_the_range(self):
        work = self.build()
        ws, notices = self.windows(work, max_commits=4)  # newest four: regress, fix, rename, add triage...
        prt = [w for w in ws if w.file == wf("pr.yml")]
        before = [w for w in prt if w.info["opened_before_range"]]
        self.assertEqual(len(before), 1)
        self.assertIn("before the scanned range", before[0].message)
        self.assertEqual(before[0].info["status"], "closed")

    def test_since_limits_windows(self):
        ws, _ = self.windows(self.build(), since="2025-01-01")
        self.assertEqual([w.info["status"] for w in ws if w.file == wf("pr.yml")], ["open"])

    def test_renamed_workflow_continues_its_timeline(self):
        work = self.make_origin()
        commit(work, {wf("pr.yml"): VULN_PRT}, "add", "2024-01-01T12:00:00+0000")
        git(work, "mv", wf("pr.yml"), wf("build.yml"))
        git(work, "commit", "-q", "-m", "rename", date="2024-02-01T12:00:00+0000")
        commit(work, {wf("build.yml"): FIXED_PRT}, "fix", "2024-03-01T12:00:00+0000")
        ws, _ = self.windows(work)
        self.assertEqual(len(ws), 1)
        self.assertEqual(ws[0].file, wf("build.yml"))
        self.assertEqual(ws[0].info["opened_date"][:10], "2024-01-01")
        self.assertEqual(ws[0].info["closed_date"][:10], "2024-03-01")

    def test_checks_selection_controls_windows(self):
        work = self.build()
        fs, _, _ = wa.history_scan(work, ("pin",))
        self.assertEqual([f for f in fs if f.check == "history-pattern"], [])
        fs, _, _ = wa.history_scan(work, ("injection",))
        self.assertEqual({f.info["pattern"] for f in fs if f.check == "history-pattern"}, {"injection"})

    def test_merges_are_followed_on_the_first_parent_line(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI}, "init", "2024-01-01T12:00:00+0000")
        git(work, "checkout", "-q", "-b", "feature")
        commit(work, {wf("pr.yml"): VULN_PRT}, "feature work", "2024-01-05T12:00:00+0000")
        git(work, "checkout", "-q", "main")
        commit(work, {"x.txt": "x"}, "main work", "2024-01-06T12:00:00+0000")
        git(work, "merge", "-q", "--no-ff", "feature", "-m", "merge feature", date="2024-01-10T12:00:00+0000")
        commit(work, {wf("pr.yml"): FIXED_PRT}, "fix", "2024-02-01T12:00:00+0000")
        ws, _ = self.windows(work)
        self.assertEqual(len(ws), 1)
        self.assertEqual(ws[0].info["opened_date"][:10], "2024-01-10")  # appears on main with the merge
        self.assertEqual(ws[0].info["closed_date"][:10], "2024-02-01")


class CombinedScans(Fixture):
    build = HistorySecrets.build

    def test_branches_and_history_together(self):
        work = self.build()
        git(work, "checkout", "-q", "-b", "release/1.x", "main~3")
        commit(work, {wf("pr.yml"): VULN_PRT}, "old", "2023-05-01T12:00:00+0000")
        git(work, "checkout", "-q", "main")
        git(work, "push", "-q", "origin", "release/1.x")
        ci = self.ci_clone()
        data = json.loads(self.run_cli("check", "--branches", "--history", "--json", cwd=ci).stdout)
        kinds = {(bool(d.get("history")), bool(d.get("branch"))) for d in data}
        self.assertEqual(kinds, {(True, False), (False, True)})


# --------------------------------------------------------------------------- multi-repo scan (mocked API)


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class RepoListing(unittest.TestCase):
    def test_parse_repos_file(self):
        text = "# comment\nacme/one\n  https://github.com/acme/two.git  # trailing\ngit@github.com:acme/three.git\n\nacme/one\nhttps://github.com/acme/four/\n"
        slugs, bad = wa.parse_repos_file(text)
        self.assertEqual(slugs, ["acme/one", "acme/two", "acme/three", "acme/four"])
        self.assertEqual(bad, [])
        self.assertEqual(wa.parse_repos_file("nonsense\nacme/ok")[1], ["nonsense"])
        self.assertEqual(wa.parse_repos_file("https://example.com/a/b")[1], ["https://example.com/a/b"])

    def test_org_listing_paginates_and_falls_back_to_user(self):
        page1 = [{"full_name": f"acme/r{i}", "default_branch": "main"} for i in range(100)]
        page2 = [{"full_name": "acme/last", "default_branch": "main"}, {"nonsense": 1}]
        api = FakeApi({"orgs/acme/repos?per_page=100&sort=pushed&page=1": page1,
                       "orgs/acme/repos?per_page=100&sort=pushed&page=2": page2,
                       "users/joe/repos?per_page=100&sort=pushed&page=1": [{"full_name": "joe/x", "default_branch": "dev"}]})
        notices = []
        self.assertEqual(len(wa.list_owner_repos(api, "acme", notices)), 101)
        r = wa.list_owner_repos(api, "joe", notices)
        self.assertEqual([(i.slug, i.default_branch) for i in r], [("joe/x", "dev")])
        self.assertIn("orgs/joe/repos?per_page=100&sort=pushed&page=1", api.calls)  # tried the org first
        self.assertEqual(notices, [])
        self.assertEqual(wa.list_owner_repos(api, "ghost", notices), [])
        self.assertIn("no organization or user", notices[-1])

    def test_listing_error_is_reported(self):
        notices = []
        api = FakeApi({"orgs/acme/repos?per_page=100&sort=pushed&page=1": (403, None)})
        self.assertEqual(wa.list_owner_repos(api, "acme", notices), [])
        self.assertIn("rate limit or no access", notices[0])


class MultiRepo(Fixture):
    def repos(self):
        r = {}
        listing = []
        spec = {
            "acme/active": ({"main": {"pr.yml": VULN_PRT}}, dict(pushed=ago(10))),
            "acme/clean": ({"main": {"ci.yml": CI}}, dict(pushed=ago(20))),
            "acme/stale": ({"main": {"pr.yml": VULN_PRT}}, dict(pushed=ago(900))),
            "acme/archived": ({"main": {"pr.yml": VULN_PRT}}, dict(pushed=ago(5), archived=True)),
            "acme/forked": ({"main": {"pr.yml": VULN_PRT}}, dict(pushed=ago(5), fork=True)),
            "acme/empty": ({"main": {}}, dict(pushed=ago(5), size=0)),
        }
        for slug, (branches, meta) in spec.items():
            r.update(api_repo_routes(slug, branches, **meta))
            listing.append(r[f"repos/{slug}"])
        r["orgs/acme/repos?per_page=100&sort=pushed&page=1"] = listing
        return r

    def scan(self, api, **kw):
        kw.setdefault("sel", None)
        sel = kw.pop("sel")
        return wa.multi_repo_scan(kw.pop("owners", ["acme"]), kw.pop("slugs", []), wa.ALL_CHECKS, sel, api=api, **kw)

    def test_default_skips_archived_forks_empty_and_inactive(self):
        fs, notices, notes, s = self.scan(FakeApi(self.repos()))
        self.assertEqual({f.repo for f in fs}, {"acme/active"})
        self.assertEqual(s["scanned"], 2)
        self.assertEqual(s["skipped"], {"archived": 1, "fork": 1, "inactive": 1, "empty": 1})
        self.assertIn("skipped 1 archived/disabled (acme/archived)", notes[0])
        self.assertIn("no push in 365 days (acme/stale)", notes[0])
        f = fs[0]
        self.assertEqual((f.file, f.check, f.fixable), (wf("pr.yml"), "pwn-request", False))
        self.assertFalse(f.info["repo_inactive"])
        self.assertEqual(f.as_dict()["repo"], "acme/active")
        self.assertEqual(f.location(), f"[acme/active] {wf('pr.yml')}:{f.line} (job build)")

    def test_include_inactive_marks_stale_repos(self):
        fs, notices, notes, s = self.scan(FakeApi(self.repos()), include_inactive=True)
        by = {f.repo: f for f in fs}
        self.assertEqual(set(by), {"acme/active", "acme/stale"})
        self.assertTrue(by["acme/stale"].info["repo_inactive"])
        self.assertIn("[inactive repo: last push ", by["acme/stale"].message)
        self.assertNotIn("inactive", by["acme/active"].message)
        self.assertEqual(s["skipped"]["inactive"], 0)
        self.assertIn("(1 inactive)", notes[0])
        self.assertTrue(all(f.fixable is False for f in fs))

    def test_min_pushed_days_sets_the_threshold(self):
        fs, *_ = self.scan(FakeApi(self.repos()), min_pushed_days=5)  # active (10 days) now counts as inactive
        self.assertEqual(fs, [])
        fs, *_ = self.scan(FakeApi(self.repos()), min_pushed_days=2000)
        self.assertEqual({f.repo for f in fs}, {"acme/active", "acme/stale"})
        self.assertFalse(any(f.info["repo_inactive"] for f in fs))

    def test_forks_opt_in_and_archived_never(self):
        fs, *_ = self.scan(FakeApi(self.repos()), include_forks=True, include_inactive=True)
        self.assertEqual({f.repo for f in fs}, {"acme/active", "acme/stale", "acme/forked"})
        self.assertNotIn("acme/archived", {f.repo for f in fs})

    def test_archived_repos_are_never_even_read(self):
        api = FakeApi(self.repos())
        self.scan(api, include_inactive=True, include_forks=True)
        self.assertFalse(any("acme/archived/contents" in c or "acme/archived/branches" in c for c in api.calls))

    def test_repos_file_slugs_and_dedup_with_org(self):
        api = FakeApi(self.repos())
        fs, notices, notes, s = self.scan(api, owners=[], slugs=["acme/active", "acme/stale", "acme/missing"])
        self.assertEqual({f.repo for f in fs}, {"acme/active"})
        self.assertTrue(any("acme/missing: could not read this repository (HTTP 404)" in n for n in notices))
        fs2, *_ = self.scan(FakeApi(self.repos()), slugs=["acme/active"])
        self.assertEqual(len([f for f in fs2 if f.repo == "acme/active"]), 1)

    def test_max_repos_keeps_the_most_recently_pushed(self):
        fs, notices, notes, s = self.scan(FakeApi(self.repos()), max_repos=1)
        self.assertEqual(s["scanned"], 1)
        self.assertEqual({f.repo for f in fs}, {"acme/active"})  # pushed 10 days ago, newer than acme/clean
        self.assertTrue(any("scanning the 1 most recently pushed" in n for n in notices))

    def test_rate_limit_stops_the_scan_and_says_so(self):
        routes = self.repos()
        routes["repos/acme/active/contents/.github/workflows?ref=main"] = (403, None)
        fs, notices, notes, s = self.scan(FakeApi(routes))
        self.assertEqual(fs, [])
        self.assertTrue(any("HTTP 403/429" in n and "GH_TOKEN" in n for n in notices))
        self.assertEqual(s["scanned"], 1)  # stopped before acme/clean

    def test_combines_with_the_branch_scan(self):
        routes = api_repo_routes("acme/svc", {"main": {"pr.yml": FIXED_PRT}, "release/1.x": {"pr.yml": VULN_PRT},
                                              "topic": {"pr.yml": VULN_PRT}}, pushed=ago(3))
        routes["orgs/acme/repos?per_page=100&sort=pushed&page=1"] = [routes["repos/acme/svc"]]
        api = FakeApi(routes)
        fs, notices, notes, s = self.scan(api, sel=wa.parse_branch_selector("release"))
        self.assertEqual([(f.repo, f.branch) for f in fs], [("acme/svc", "release/1.x")])
        self.assertTrue(fs[0].info["fixed_on_default"])
        self.assertIn("fixed on main but still live on release/1.x", fs[0].message)
        self.assertEqual(fs[0].location(), f"[acme/svc@release/1.x] {wf('pr.yml')}:{fs[0].line} (job build)")
        self.assertTrue(any("repos/acme/svc/branches" in c for c in api.calls))

    def test_inactive_marker_applies_to_branch_findings_too(self):
        routes = api_repo_routes("acme/old", {"main": {"pr.yml": FIXED_PRT}, "release/1": {"pr.yml": VULN_PRT}}, pushed=ago(800))
        routes["orgs/acme/repos?per_page=100&sort=pushed&page=1"] = [routes["repos/acme/old"]]
        fs, *_ = self.scan(FakeApi(routes), sel=wa.parse_branch_selector("release"), include_inactive=True)
        self.assertEqual(len(fs), 1)
        self.assertIn("[inactive repo:", fs[0].message)
        self.assertTrue(fs[0].info["repo_inactive"])


class MultiRepoHistory(Fixture):
    SLUG = "acme/hist"

    def routes(self):
        secret = secrets_by_type()["github-token"]
        self.secret = secret
        leaky = "name: d\non: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n        env:\n          T: " + secret + "\n"
        clean = leaky.replace(secret, "${{ secrets.T }}")
        c1, c2, c3, c4 = ("1" * 40, "2" * 40, "3" * 40, "4" * 40)

        def patch(text):
            return "@@ -0,0 +1,%d @@\n" % len(text.splitlines()) + "".join("+" + ln + "\n" for ln in text.splitlines())

        r = api_repo_routes(self.SLUG, {"main": {"pr.yml": FIXED_PRT, "d.yml": clean}}, pushed=ago(2))
        r[f"repos/{self.SLUG}/commits?path=.github/workflows&per_page=30"] = [{"sha": c4}, {"sha": c3}, {"sha": c2}, {"sha": c1}]
        r[f"repos/{self.SLUG}/commits?path=.github/workflows&per_page=2"] = [{"sha": c4}, {"sha": c3}]
        r[f"repos/{self.SLUG}/commits?path=.github/workflows&per_page=30&since=2024-01-01T00:00:00Z"] = [{"sha": c4}, {"sha": c3}]

        def com(sha, date, parent, files):
            r[f"repos/{self.SLUG}/commits/{sha}"] = {"commit": {"committer": {"date": date}}, "parents": [{"sha": parent}] if parent else [],
                                                     "files": files}

        com(c1, "2023-01-01T00:00:00Z", None, [{"filename": wf("pr.yml"), "status": "added", "patch": patch(VULN_PRT)}])
        com(c2, "2023-02-01T00:00:00Z", c1, [{"filename": wf("d.yml"), "status": "added", "patch": patch(leaky)}])
        com(c3, "2024-02-01T00:00:00Z", c2, [{"filename": wf("d.yml"), "status": "modified", "patch": "@@ -9 +9 @@\n-          T: " + secret + "\n+          T: ${{ secrets.T }}"}])
        com(c4, "2024-03-01T00:00:00Z", c3, [{"filename": wf("pr.yml"), "status": "modified", "patch": "@@ -1 +1 @@\n-x\n+y"}])
        for sha, path, text in ((c1, wf("pr.yml"), VULN_PRT), (c2, wf("d.yml"), leaky), (c3, wf("d.yml"), clean), (c4, wf("pr.yml"), FIXED_PRT)):
            r[f"repos/{self.SLUG}/contents/{quote(path)}?ref={sha}"] = {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        r["orgs/acme/repos?per_page=100&sort=pushed&page=1"] = [r[f"repos/{self.SLUG}"]]
        return r

    def test_history_through_the_api_finds_redacted_secrets_and_open_windows(self):
        api = FakeApi(self.routes())
        fs, notices, notes, s = wa.multi_repo_scan(["acme"], [], wa.ALL_CHECKS, None, history=True, api=api)
        sec = [f for f in fs if f.check == "history-secret"]
        self.assertEqual([f.code for f in sec], ["github-token"])
        self.assertEqual(sec[0].repo, self.SLUG)
        self.assertEqual(sec[0].info["date"], "2023-02-01T00:00:00Z")
        self.assertFalse(sec[0].info["still_in_tree"])
        self.assertNotIn(self.secret, json.dumps([f.as_dict() for f in fs]) + "\n".join(f.message for f in fs))
        pat = [f for f in fs if f.check == "history-pattern"]
        closed = [f for f in pat if f.file == wf("pr.yml")]
        self.assertEqual([f.info["status"] for f in closed], ["closed"])
        self.assertEqual((closed[0].info["opened_date"], closed[0].info["closed_date"]), ("2023-01-01T00:00:00Z", "2024-03-01T00:00:00Z"))
        self.assertIn("(425 day(s))", closed[0].message)
        self.assertTrue(all(f.history for f in fs if f.check.startswith("history-")))

    def test_since_is_passed_to_the_api_as_iso(self):
        api = FakeApi(self.routes())
        wa.multi_repo_scan(["acme"], [], wa.ALL_CHECKS, None, history=True, since="2024-01-01", api=api)
        self.assertIn(f"repos/{self.SLUG}/commits?path=.github/workflows&per_page=30&since=2024-01-01T00:00:00Z", api.calls)
        fs, notices, _ = wa.history_scan_api(FakeApi(self.routes()), self.SLUG, wa.ALL_CHECKS, since="last tuesday")
        self.assertTrue(any("not an ISO date" in n for n in notices))

    def test_api_history_is_capped(self):
        fs, notices, s = wa.history_scan_api(FakeApi(self.routes()), self.SLUG, wa.ALL_CHECKS, max_commits=2)
        self.assertTrue(any("stopped at 2 commits" in n for n in notices))
        self.assertEqual(s["commits"], 2)
        self.assertEqual([f for f in fs if f.check == "history-secret"], [])  # the secret was added before the newest two


class MultiRepoCli(Fixture):
    def run_main(self, argv, routes):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wa, "github_api", FakeApi(routes)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = wa.main(argv)
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def routes(self):
        r = api_repo_routes("acme/active", {"main": {"pr.yml": FIXED_PRT}, "release/1.x": {"pr.yml": VULN_PRT}}, pushed=ago(4))
        r.update(api_repo_routes("acme/stale", {"main": {"pr.yml": VULN_PRT}}, pushed=ago(700)))
        r["orgs/acme/repos?per_page=100&sort=pushed&page=1"] = [r["repos/acme/active"], r["repos/acme/stale"]]
        return r

    def test_org_scan_text_json_and_exit_codes(self):
        rc, out, err = self.run_main(["check", "--org", "acme", "--include-inactive"], self.routes())
        self.assertEqual(rc, 1)
        self.assertIn("[acme/stale] .github/workflows/pr.yml:", out)
        self.assertIn("[inactive repo: last push", out)
        self.assertIn("multi-repo scan: scanned 2 of 2 repositories (1 inactive)", out)
        rc, out, err = self.run_main(["check", "--org", "acme", "--json"], self.routes())
        data = json.loads(out)
        self.assertEqual(data, [])
        self.assertEqual(rc, 0)  # acme/active is clean on main; stale is skipped
        rc, out, err = self.run_main(["check", "--org", "acme", "--branches", "--json", "--min-pushed-days", "3"], self.routes())
        self.assertEqual(rc, 0)  # everything is inactive after 3 days
        rc, out, err = self.run_main(["check", "--org", "acme", "--branches", "--json"], self.routes())
        data = json.loads(out)
        self.assertEqual([(d["repo"], d["branch"], d["fixed_on_default"]) for d in data], [("acme/active", "release/1.x", True)])
        self.assertEqual(rc, 1)

    def test_repos_file_and_annotations(self):
        f = self.path("repos.txt")
        with open(f, "w") as fh:
            fh.write("# repos\nhttps://github.com/acme/stale\n")
        rc, out, err = self.run_main(["check", "--repos-file", f, "--include-inactive", "--github"], self.routes())
        self.assertEqual(rc, 1)
        ann = [ln for ln in out.splitlines() if ln.startswith("::error")]
        self.assertTrue(ann and "file=" not in ann[0] and "[acme/stale]" in ann[0])
        rc, out, err = self.run_main(["check", "--repos-file", f, "--include-inactive", "--warn-only"], self.routes())
        self.assertEqual(rc, 0)

    def test_org_with_history_and_branches_runs_all_three(self):
        mh = MultiRepoHistory("test_since_is_passed_to_the_api_as_iso")
        routes = mh.routes()
        rc, out, err = self.run_main(["check", "--org", "acme", "--history", "--branches"], routes)
        self.assertEqual(rc, 0, out + err)  # only history findings: report-only
        self.assertIn("[history-secret/github-token]", out)
        self.assertIn("history finding(s)", out)
        rc, out, err = self.run_main(["check", "--org", "acme", "--history", "--fail-on-history"], routes)
        self.assertEqual(rc, 1)
        self.assertNotIn(mh.secret, out + err)

    def test_flag_validation(self):
        r = self.routes()
        for argv in (["diff", "--org", "acme"], ["fix", "--org", "acme"], ["check", "--org", "acme", "--offline"],
                     ["check", "--include-inactive"], ["check", "--min-pushed-days", "30"], ["check", "--include-forks"],
                     ["check", "--org", "acme", "--min-pushed-days", "0"], ["check", "--repos-file", self.path("nope.txt")]):
            rc, out, err = self.run_main(argv, r)
            self.assertEqual(rc, 2, argv)
        bad = self.path("bad.txt")
        with open(bad, "w") as fh:
            fh.write("not a repo\n")
        self.assertEqual(self.run_main(["check", "--repos-file", bad], r)[0], 2)

    def test_org_scan_does_not_scan_the_cwd_unless_a_path_is_given(self):
        with mock.patch.object(wa, "workflow_files", wraps=wa.workflow_files) as wfiles:
            self.run_main(["check", "--org", "acme"], self.routes())
            wfiles.assert_not_called()
            self.run_main(["check", "--org", "acme", self.path("nowhere")], self.routes())
            wfiles.assert_called()


# --------------------------------------------------------------------------- the action


class ActionScans(Fixture):
    def run_action(self, cwd, extra=None, mode="check"):
        env = clean_env(WA_MODE=mode, WA_PATH=".github/workflows", WA_FAIL_ON="findings")
        env.update(extra or {})
        return subprocess.run(["bash", os.path.join(ROOT, "action-run.sh")], capture_output=True, text=True, cwd=cwd, env=env)

    def test_scan_branches_input(self):
        work = BranchScanLocal.build(self)
        ci = self.ci_clone()
        summary = self.path("summary.md")
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "release,v*.x", "GITHUB_STEP_SUMMARY": summary,
                                 "GITHUB_OUTPUT": self.path("out.txt")})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("release/1.x", r.stdout)
        s = open(summary).read()
        self.assertIn("| pwn-request | release/1.x:.github/workflows/pr.yml |", s)
        self.assertIn("fixed on main but still live on release/1.x", s)
        out = open(self.path("out.txt")).read()
        self.assertRegex(out, r"findings=[1-9]")
        self.assertIn("history-findings=0", out)
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "false"})
        self.assertEqual(r.returncode, 0)
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": ""})
        self.assertEqual(r.returncode, 0)
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "true"})  # true = the release preset
        self.assertEqual(r.returncode, 1)
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "feature/*"})  # feature/x still has the unfixed pr.yml
        self.assertEqual(r.returncode, 1)
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "nothing/*"})
        self.assertEqual(r.returncode, 0)

    def test_scan_history_is_report_only_unless_fail_on_history(self):
        work = HistorySecrets.build(self)
        summary = self.path("s.md")
        r = self.run_action(work, {"WA_SCAN_HISTORY": "true", "GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": self.path("o.txt")})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        s = open(summary).read()
        self.assertIn("### History (report only", s)
        self.assertIn("history-secret/github-token", s)
        self.assertIn("No findings.", s)  # the current tree is clean
        out = open(self.path("o.txt")).read()
        self.assertIn("findings=0", out)
        self.assertRegex(out, r"history-findings=[1-9]")
        self.assertIn("result=pass", out)
        for v in secrets_by_type().values():
            self.assertNotIn(v, r.stdout + r.stderr + s)
        r = self.run_action(work, {"WA_SCAN_HISTORY": "true", "WA_FAIL_ON_HISTORY": "true"})
        self.assertEqual(r.returncode, 1)
        r = self.run_action(work, {"WA_SCAN_HISTORY": "true", "WA_FAIL_ON_HISTORY": "true", "WA_FAIL_ON": "never"})
        self.assertEqual(r.returncode, 0)
        r = self.run_action(work, {"WA_SCAN_HISTORY": "false"})
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("history", r.stdout)
        r = self.run_action(work, {"WA_SCAN_HISTORY": "true", "WA_HISTORY_MAX_COMMITS": "1", "WA_HISTORY_SINCE": "2023-01-01"})
        self.assertEqual(r.returncode, 0)
        r = self.run_action(work, {"WA_SCAN_HISTORY": "true", "WA_HISTORY_MAX_COMMITS": "x"})
        self.assertEqual(r.returncode, 2)

    def test_diff_mode_keeps_working_with_scans_and_skips_the_org_scan(self):
        work = BranchScanLocal.build(self)
        ci = self.ci_clone()
        r = self.run_action(ci, {"WA_SCAN_BRANCHES": "release", "WA_SCAN_ORG": "acme"}, mode="diff")
        self.assertEqual(r.returncode, 1)
        self.assertIn("only report: the multi-repo scan is skipped in mode diff", r.stdout)
        self.assertIn("release/1.x", r.stdout)

    def test_org_inputs_are_validated(self):
        work = self.make_origin()
        commit(work, {wf("ci.yml"): CI})
        r = self.run_action(work, {"WA_SCAN_ORG": "a", "WA_MIN_PUSHED_DAYS": "soon"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("min-pushed-days must be a number", r.stdout)

    def test_action_yml_declares_the_new_inputs_and_output(self):
        text = open(os.path.join(ROOT, "action.yml")).read()
        for name in ("scan-branches", "scan-history", "history-since", "history-max-commits", "fail-on-history", "scan-org",
                     "scan-repos-file", "include-inactive", "min-pushed-days", "token"):
            self.assertRegex(text, rf"(?m)^  {name}:", name)
        self.assertRegex(text, r"(?m)^  history-findings:")
        for env in ("WA_SCAN_BRANCHES", "WA_SCAN_HISTORY", "WA_SCAN_ORG", "WA_MIN_PUSHED_DAYS"):
            self.assertIn(env, text)
            self.assertIn(env, open(os.path.join(ROOT, "action-run.sh")).read())


class Versioning(unittest.TestCase):
    def test_version_is_consistent_and_a_minor_bump(self):
        self.assertEqual(wa.__version__, "0.3.0")
        self.assertIn('version = "0.3.0"', open(os.path.join(ROOT, "pyproject.toml")).read())
        r = subprocess.run([sys.executable, TOOL, "--version"], capture_output=True, text=True)
        self.assertIn("0.3.0", r.stdout)


if __name__ == "__main__":
    unittest.main()
