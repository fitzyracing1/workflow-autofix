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
            if check in wa.REPORT_ONLY_CHECKS:
                continue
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


class Lockfile(unittest.TestCase):
    """`.github/workflows/actions.lock` (gh actions-lock): lockfile-pinned refs are pinned."""

    D = os.path.join(FX, "lockfile")
    FLAGGED = {"octo-org/unlocked@v1", "octo-org/bad-sha@v1", "octo-org/missing-dep@v2"}

    def lock(self):
        lk = wa.parse_actions_lock(read(os.path.join(self.D, "actions.lock")))
        self.assertIsNotNone(lk)
        return lk

    def refs(self, name, lock):
        fs = wa.findings_for(read(os.path.join(self.D, name)), name, ("pin",), None, None, lock)
        return {f.message.split("`")[1] for f in fs}

    def test_parses_the_real_gh_actions_lock_format(self):
        lk = self.lock()
        self.assertEqual(lk.version, "v0.0.3")
        self.assertEqual(set(lk.workflows), {"ci.yml", "empty.yml"})
        self.assertEqual(lk.workflows["empty.yml"], ())  # inline `[]`
        self.assertIn("octo-org/missing-dep@v2", lk.workflows["ci.yml"])  # listed, but no dependency entry
        self.assertEqual(lk.deps["actions/checkout@v7.0.1"], "3d3c42e5aac5ba805825da76410c181273ba90b1")
        # the `sha1-` prefix is stripped, SHA-keyed transitive entries parse too
        self.assertEqual(lk.deps["actions/upload-artifact@bbbca2ddaa5d8feaa63e36b76fdaad77386f024f"],
                         "bbbca2ddaa5d8feaa63e36b76fdaad77386f024f")
        self.assertNotIn("octo-org/bad-sha@v1", lk.deps)  # invalid commit -> not a valid pin

    def test_pinned_sha_lookup(self):
        lk = self.lock()
        self.assertTrue(lk.covers(".github/workflows/ci.yml") and lk.covers("ci.yml"))
        self.assertFalse(lk.covers("uncovered.yml"))
        # owner/repo casing is normalised; the subpath of a reusable action is dropped
        self.assertEqual(lk.pinned_sha("ci.yml", "Swatinem", "rust-cache", "v2.9.3"),
                         "d1527c8f67ef9af357290475d4af4b0fab8f12e0")
        self.assertEqual(lk.pinned_sha("ci.yml", "github", "codeql-action", "v4.39.5"),
                         "915412ff23e8b7659517e607487dbeae018f2934")
        self.assertIsNone(lk.pinned_sha("uncovered.yml", "actions", "checkout", "v7.0.1"))  # workflow not covered
        self.assertIsNone(lk.pinned_sha("ci.yml", "actions", "cache", "v6.1.0"))            # ref not locked here
        self.assertIsNone(lk.pinned_sha("ci.yml", "octo-org", "bad-sha", "v1"))             # invalid lock entry
        self.assertIsNone(lk.pinned_sha("ci.yml", "octo-org", "missing-dep", "v2"))         # no dependency entry
        self.assertIsNone(lk.pinned_sha("ci.yml", "actions", "checkout", "v6.0.0"))         # other ref of a locked action

    def test_lockfile_pinned_refs_are_not_findings(self):
        lk = self.lock()
        self.assertEqual(self.refs("ci.yml", lk), self.FLAGGED)
        self.assertEqual(self.refs("uncovered.yml", lk), {"actions/checkout@v7.0.1"})
        # without the lockfile every tag is flagged
        self.assertIn("actions/checkout@v7.0.1", self.refs("ci.yml", None))

    def test_malformed_empty_and_unknown_lockfiles_change_nothing(self):
        for text in ("", "random text\n", "version: 'v9.9.9'\nworkflows:\n", "workflows:\n    'ci.yml': []\n",
                     "version: []\n", "\x00\x01"):
            with self.subTest(text=text[:20]):
                self.assertIsNone(wa.parse_actions_lock(text))
        lk = wa.parse_actions_lock("version: 'v0.0.3'\n")  # valid but empty: covers nothing
        self.assertEqual((lk.workflows, lk.deps), ({}, {}))
        self.assertEqual(self.refs("ci.yml", lk), self.refs("ci.yml", None))

    def test_diff_and_fix_leave_locked_tags_untouched(self):
        lk = self.lock()
        text = read(os.path.join(self.D, "ci.yml"))
        res = wa.Resolver({"octo-org/unlocked@v1": "1" * 40, "actions/checkout@v7.0.1": "2" * 40,
                           "Swatinem/rust-cache@v2.9.3": "3" * 40, "github/codeql-action@v4.39.5": "4" * 40},
                          offline=True)
        fs, new = wa.analyze(text, "ci.yml", ("pin",), res, lock=lk)
        self.assertIn("uses: actions/checkout@v7.0.1\n", new)                  # locked: untouched
        self.assertIn("uses: Swatinem/rust-cache@v2.9.3\n", new)
        self.assertIn("uses: github/codeql-action/upload-sarif@v4.39.5\n", new)
        self.assertIn(f"uses: octo-org/unlocked@{'1' * 40} # v1\n", new)       # not locked: rewritten
        self.assertEqual({f.message.split("`")[1] for f in fs}, self.FLAGGED)
        self.assertEqual(wa.analyze(new, "ci.yml", ("pin",), res, lock=lk)[1], new)  # idempotent

    def test_cli_check_json_diff_and_note_on_malformed(self):
        cli = lambda *a, **kw: subprocess.run(  # noqa: E731
            [sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"), *a],
            capture_output=True, text=True, **kw)
        r = cli("check", self.D, "--json")
        self.assertEqual(r.returncode, 1)
        flagged = {d["message"].split("`")[1] for d in json.loads(r.stdout)}
        self.assertEqual(flagged, self.FLAGGED | {"actions/checkout@v7.0.1"})  # uncovered.yml is still flagged
        with tempfile.TemporaryDirectory() as t:
            w = os.path.join(t, ".github", "workflows")
            shutil.copytree(self.D, w)
            m = os.path.join(t, "map.json")
            with open(m, "w") as fh:
                json.dump({"octo-org/unlocked@v1": "1" * 40, "octo-org/bad-sha@v1": "2" * 40,
                           "octo-org/missing-dep@v2": "3" * 40, "actions/checkout@v7.0.1": "4" * 40}, fh)
            r = cli("diff", t, "--offline", "--sha-map", m)
            for locked in ("-      - uses: actions/checkout@v7.0.1\n        with",  # uncovered.yml's is rewritten
                           "-      - uses: Swatinem/rust-cache@v2.9.3",
                           "-        uses: github/codeql-action/upload-sarif@v4.39.5"):
                self.assertNotIn(locked, r.stdout)
            self.assertEqual(cli("fix", t, "--offline", "--sha-map", m).returncode, 0)
            self.assertIn("uses: actions/checkout@v7.0.1\n", read(os.path.join(w, "ci.yml")))
            self.assertIn(f"uses: octo-org/unlocked@{'1' * 40} # v1\n", read(os.path.join(w, "ci.yml")))
            self.assertIn(f"uses: actions/checkout@{'4' * 40} # v7.0.1\n", read(os.path.join(w, "uncovered.yml")))
            # a lockfile-pinned repo is clean; breaking the lockfile brings the findings back, with a note
            with open(os.path.join(w, "ci.yml"), "w") as fh:
                fh.write(read(os.path.join(self.D, "ci.yml")).replace("octo-org/unlocked@v1", "octo-org/unlocked@" + "1" * 40)
                         .replace("octo-org/bad-sha@v1", "octo-org/bad-sha@" + "2" * 40)
                         .replace("octo-org/missing-dep@v2", "octo-org/missing-dep@" + "3" * 40))
            os.remove(os.path.join(w, "uncovered.yml"))
            r = cli("check", t)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("no findings", r.stdout)
            with open(os.path.join(w, "actions.lock"), "w") as fh:
                fh.write("not a lockfile\n")
            r = cli("check", t)
            self.assertEqual(r.returncode, 1)
            self.assertIn("is not a `gh actions-lock` lockfile this version understands", r.stderr)

    def test_action_respects_the_lockfile(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(self.D, os.path.join(t, "w"))
            for f in ("ci.yml", "uncovered.yml"):
                os.remove(os.path.join(t, "w", f))
            with open(os.path.join(t, "w", "locked.yml"), "w") as fh:
                fh.write(read(os.path.join(self.D, "uncovered.yml")))
            with open(os.path.join(t, "w", "actions.lock"), "a") as fh:
                fh.write("    '.github/workflows/locked.yml':\n        - 'actions/checkout@v7.0.1'\n")
            # appended under `dependencies:`: move the workflow entry into place instead
            lines = read(os.path.join(t, "w", "actions.lock")).splitlines(keepends=True)
            entry, rest = lines[-2:], lines[:-2]
            at = rest.index("dependencies:\n")
            with open(os.path.join(t, "w", "actions.lock"), "w") as fh:
                fh.writelines(rest[:at] + entry + rest[at:])
            env = dict(os.environ, WA_MODE="check", WA_PATH=os.path.join(t, "w"), WA_FAIL_ON="findings")
            env.pop("GITHUB_STEP_SUMMARY", None)
            env.pop("GITHUB_OUTPUT", None)
            r = subprocess.run(["bash", os.path.join(ROOT, "action-run.sh")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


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

    def test_single_quotes_are_closed_and_reopened(self):
        _, new = fix(self.wf("echo '${{ github.event.issue.title }}'"), ("injection",))
        self.assertIn('run: echo "${ISSUE_TITLE}"\n', new)
        _, new = fix(self.wf("echo 'T: ${{ github.event.issue.title }} (x)'"), ("injection",))
        self.assertIn("""run: echo 'T: '"${ISSUE_TITLE}"' (x)'""", new)
        _, new = fix(self.wf("echo 'a${{ github.event.issue.title }}'"), ("injection",))
        self.assertIn('run: echo \'a\'"${ISSUE_TITLE}"\n', new)

    def test_unquoted_heredoc_uses_plain_reference(self):
        text = self.wf("|\n          cat <<EOF\n          t: ${{ github.event.issue.title }}\n          EOF\n")
        _, new = fix(text, ("injection",))
        self.assertIn("          t: ${ISSUE_TITLE}\n          EOF\n", new)
        self.assertIn("ISSUE_TITLE: ${{ github.event.issue.title }}", new)

    def test_quoted_heredoc_is_reported_not_rewritten(self):
        for delim in ("'EOF'", '"EOF"', "\\EOF"):
            text = self.wf("|\n          cat <<%s\n          ${{ github.event.issue.title }}\n          EOF\n" % delim)
            fs, new = fix(text, ("injection",))
            self.assertEqual(new, text, delim)
            self.assertFalse(fs[0].fixable)
            self.assertIn("quoted heredoc", fs[0].message)

    def test_unsure_constructs_are_reported_not_rewritten(self):
        for script in ("echo `echo ${{ github.event.issue.title }}`",
                       "echo $(( ${{ github.event.issue.title }} + 1 ))",
                       "echo $'x\\n${{ github.event.issue.title }}'",
                       "echo \\${{ github.event.issue.title }}",
                       "${{ github.event.issue.title }}",
                       "echo \"${{ github.event.issue.title || 'none' }}\""):
            with self.subTest(script=script):
                text = self.wf(script)
                fs, new = fix(text, ("injection",))
                self.assertEqual(new, text)
                self.assertTrue(fs and not any(f.fixable for f in fs))
        # a heredoc with no terminator can't be lexed: everything after it is left alone
        text = self.wf("|\n          cat <<EOF\n          ${{ github.event.issue.title }}\n")
        fs, new = fix(text, ("injection",))
        self.assertEqual(new, text)
        # expression inside a command substitution inside a heredoc
        text = self.wf("|\n          cat <<EOF\n          $(echo ${{ github.event.issue.title }})\n          EOF\n")
        fs, new = fix(text, ("injection",))
        self.assertEqual(new, text)

    def test_fallback_chain_moves_whole_expression(self):
        _, new = fix(self.wf('echo "${{ github.head_ref || github.ref_name }}"'), ("injection",))
        self.assertIn('run: echo "${HEAD_REF}"', new)
        self.assertIn("HEAD_REF: ${{ github.head_ref || github.ref_name }}", new)
        self.assertNotIn("GITHUB_", new.split("jobs:")[1].replace("github.", ""))

    def test_text_outside_the_expression_is_untouched(self):
        text = self.wf("|\n          echo 'a' 'b'   # keep\n          echo \"${{ github.sha }}\" '${HOME}'\n")
        self.assertEqual(fix(text, ("injection",))[1], text)

    def test_second_pass_is_a_no_op(self):
        text = read(os.path.join(FX, "injection", "before", "quoted.yml"))
        once = fix(text, ("injection",))[1]
        self.assertEqual(fix(once, ("injection",))[1], once)
        self.assertEqual(wa.findings_for(once, "x", ("injection",), None), [])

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
    def test_push_jobs_left_alone(self):
        text = read(os.path.join(FX, "push-jobs-ok", "credentials-push.yml"))
        fs, new = fix(text, ("credentials",))
        self.assertEqual(new, text)
        self.assertEqual(fs, [])

    CO = "      - uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v5\n"

    def job(self, *steps):
        return "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + self.CO + "".join(steps)

    PUSH_STEPS = {
        "git push": "      - run: |\n          git add -A\n          git commit -m x\n          git push origin HEAD\n",
        "git push with flags": "      - run: git -c user.name=a push --force-with-lease\n",
        "git subtree push": "      - run: git subtree push --prefix dist origin gh-pages\n",
        "semantic-release": "      - run: npx semantic-release\n",
        "semantic-release step name": "      - name: Semantic Release\n        run: node ../action_repo/scripts/release/index.js\n",
        "release script": "      - run: node scripts/release.js\n",
        "npm run release": "      - run: npm run release\n",
        "gh-pages package": "      - run: npx gh-pages -d dist\n",
        "mike deploy": "      - run: mike deploy --push --update-aliases 1.0 latest\n",
        "mkdocs gh-deploy": "      - run: mkdocs gh-deploy --force\n",
        "chart-releaser": "      - uses: helm/chart-releaser-action@a917fd15b20e8b64b94d9158ad54cd6345335584 # v1.6.0\n",
        "git-auto-commit": "      - uses: stefanzweifel/git-auto-commit-action@778341af668090896ca464160c2def5d1d1a3eb0 # v6\n",
        "add-and-commit": "      - uses: EndBug/add-and-commit@a94899bca583c204427a224a7af87c02f9b325d5 # v9\n",
        "actions-gh-pages": "      - uses: peaceiris/actions-gh-pages@4f9cc6602d3f66b9c108549d475ec49e8ef4d45e # v4\n",
        "github-pages-deploy": "      - uses: JamesIves/github-pages-deploy-action@6c2d9db40f9296374acc17b90404b6e8864128c8 # v4\n",
        "semantic-release-action": "      - uses: cycjimmy/semantic-release-action@0a51e81a6baff2acad3ee88f4121c589c73d0f0e # v4\n",
        "github-push-action": "      - uses: ad-m/github-push-action@77c5b412c50b723d2a4fbc6d71fb5723bcd439aa # v0.8.0\n",
        "changesets": "      - uses: changesets/action@e9cc34b540dd3ad1b030c57fd97269e8f6ad905a # v1\n",
        "create-pull-request": "      - uses: peter-evans/create-pull-request@271a8d0340265f705b14b6d32b9829c1cb33d45e # v7\n",
    }

    def test_each_push_pattern_keeps_checkout_credentials(self):
        for name, step in self.PUSH_STEPS.items():
            with self.subTest(name):
                text = self.job("      - run: npm ci\n", step)
                fs, new = fix(text, ("credentials",))
                self.assertEqual(fs, [], name)
                self.assertEqual(new, text, name)

    def test_job_that_does_not_push_is_still_fixed(self):
        for step in ("      - run: npm test\n", "      - run: git log -1 && git diff --stat\n",
                     "      - run: echo \"release notes\" > notes.txt\n  # git push\n",
                     "      - uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4\n"):
            with self.subTest(step):
                text = self.job(step)
                fs, new = fix(text, ("credentials",))
                self.assertEqual(len(fs), 1)
                self.assertTrue(fs[0].fixable)
                self.assertIn("persist-credentials: false", new)

    def test_push_in_other_job_does_not_protect_this_one(self):
        text = (self.job("      - run: npm test\n") +
                "  rel:\n    runs-on: ubuntu-latest\n    steps:\n      - run: git push\n")
        fs, new = fix(text, ("credentials",))
        self.assertEqual([f.job for f in fs], ["a"])
        self.assertIn("persist-credentials: false", new)

    def test_push_before_checkout_does_not_count(self):
        text = ("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: git push\n" + self.CO)
        fs, _ = fix(text, ("credentials",))
        self.assertEqual(len(fs), 1)

    def test_soft_git_use_still_reported_not_fixed(self):
        text = self.job("      - run: git submodule update --init\n")
        fs, new = fix(text, ("credentials",))
        self.assertEqual(new, text)
        self.assertEqual(len(fs), 1)
        self.assertIn("not fixed", fs[0].message)

    def test_explicit_true_is_respected(self):
        text = read(os.path.join(FX, "credentials", "before", "build.yml"))
        jobs = {f.job for f in wa.findings_for(text, "b", ("credentials",), None)}
        self.assertEqual(jobs, {"test"})

    def test_comment_kept_and_key_added(self):
        new = read(os.path.join(FX, "credentials", "after", "build.yml"))
        self.assertIn("          path: tools   # keep this comment\n          persist-credentials: false\n", new)


class Equivalence(unittest.TestCase):
    """The rewritten script must behave exactly like the original for benign values."""

    EXPRS = {"github.event.issue.title": "TITLE", "github.head_ref": "REF"}
    # (script, values to try). Quoted contexts keep spaces and globs literal, so they get a nasty-but-benign value.
    CASES = [
        ("echo '${{ github.event.issue.title }}'", ["hello", "a  b *"]),
        ("echo 'a ${{ github.event.issue.title }} b'", ["hello", "a  b *"]),
        ("echo '${{ github.event.issue.title }}${{ github.head_ref }}'", ["x  y", "[a-z]*"]),
        ("echo '${{ github.event.issue.title }}'\\''tail'", ["hello", "a  b *"]),
        ("printf '[%s]\\\\n' 'x' '${{ github.event.issue.title }}' \"q\"", ["a  b *"]),
        ('echo "pre ${{ github.event.issue.title }} post"', ["hello", "a  b *"]),
        ('x=$(echo "${{ github.event.issue.title }}" | tr a-z A-Z); echo "$x"', ["a  b *"]),
        ("echo pre-${{ github.event.issue.title }}-post", ["hello"]),
        ("cat <<EOF\\nhead ${{ github.event.issue.title }} tail\\nEOF\\necho after", ["hello", "a  b *"]),
        ("cat <<EOF | tr a-z A-Z\\n${{ github.event.issue.title }}\\n${{ github.head_ref }}\\nEOF", ["a  b *"]),
        ("cat <<'EOF'\\nliteral $HOME\\nEOF\\necho '${{ github.event.issue.title }}'", ["a  b *"]),
    ]

    def run_bash(self, script, env=None):
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=dict(env or {}, PATH=os.environ["PATH"]))
        return p.returncode, p.stdout, p.stderr

    @unittest.skipIf(yaml is None or shutil.which("bash") is None, "needs PyYAML and bash")
    def test_rewrites_behave_the_same(self):
        for script, values in self.CASES:
            script = script.replace("\\n", "\n")
            body = "".join("          " + ln + "\n" for ln in script.split("\n"))
            text = f"on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n{body}"
            fs, new = fix(text, ("injection",))
            self.assertTrue(fs and all(f.fixable for f in fs), (script, [f.message for f in fs]))
            step = yaml.safe_load(new)["jobs"]["a"]["steps"][0]
            self.assertNotIn("${{", step["run"], script)
            for value in values:
                with self.subTest(script=script, value=value):
                    env = {name: value for name, e in step["env"].items()
                           for expr in self.EXPRS if e == "${{ " + expr + " }}"}
                    original = yaml.safe_load(text)["jobs"]["a"]["steps"][0]["run"]
                    for expr in self.EXPRS:
                        original = original.replace("${{ " + expr + " }}", value)
                    self.assertEqual(self.run_bash(step["run"], env), self.run_bash(original))

    @unittest.skipIf(yaml is None or shutil.which("bash") is None, "needs PyYAML and bash")
    def test_hostile_values_are_inert_after_the_fix(self):
        text = "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo '${{ github.event.issue.title }}'\n"
        step = yaml.safe_load(fix(text, ("injection",))[1])["jobs"]["a"]["steps"][0]
        evil = "'; echo PWNED; echo '"
        rc, out, _ = self.run_bash(step["run"], {"ISSUE_TITLE": evil})
        self.assertEqual((rc, out), (0, evil + "\n"))

    def test_fixture_after_files_are_valid_bash(self):
        if shutil.which("bash") is None or yaml is None:
            self.skipTest("needs PyYAML and bash")
        wfs = yaml.safe_load(read(os.path.join(FX, "injection", "after", "quoted.yml")))
        for step in wfs["jobs"]["quoted"]["steps"]:
            with self.subTest(step=step["name"]):
                p = subprocess.run(["bash", "-n", "-c", step["run"]], capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)


class PwnRequest(unittest.TestCase):
    def wf(self, on, steps, perms="", extra_job=""):
        return f"name: t\non: {on}\n{perms}jobs:\n  a:\n    runs-on: ubuntu-latest\n{extra_job}    steps:\n{steps}"

    def pwn(self, text):
        return wa.findings_for(text, "w.yml", ("pwn-request",), None)

    def test_real_world_fixtures_are_flagged(self):
        d = os.path.join(FX, "report-only")
        expect = {"pwn-request-chitu.yml": [("sync", 15)], "pwn-request-syknapse.yml": [("format", 22)],
                  "pwn-request-babalae.yml": [("validate-json", 24), ("validate-js", 38)]}
        for name, want in expect.items():
            with self.subTest(name=name):
                fs = self.pwn(read(os.path.join(d, name)))
                self.assertEqual([(f.job, f.line) for f in fs], want)
                self.assertTrue(all(f.check == "pwn-request" and f.fixable is False for f in fs))

    def test_messages_say_why(self):
        fs = self.pwn(read(os.path.join(FX, "report-only", "pwn-request-syknapse.yml")))
        m = fs[0].message
        for part in ("pull_request_target", "github.event.pull_request.head.sha", "FORMAT_BOT_PAT",
                     "write permissions (contents, pull-requests)", "then runs it"):
            self.assertIn(part, m)

    def test_benign_fixtures_are_clean(self):
        d = os.path.join(FX, "pwn-request-ok")
        for name in sorted(os.listdir(d)):
            with self.subTest(name=name):
                self.assertEqual(self.pwn(read(os.path.join(d, name))), [])
                self.assertEqual(wa.findings_for(read(os.path.join(d, name)), name, wa.ALL_CHECKS, None), [])

    def test_never_rewritten(self):
        for name in os.listdir(os.path.join(FX, "report-only")):
            if name.startswith("pwn-request"):
                text = read(os.path.join(FX, "report-only", name))
                self.assertEqual(wa.analyze(text, name, ("pwn-request",), resolver())[1], text)

    CHECKOUT = ("      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4\n"
                "        with:\n          ref: %s\n          persist-credentials: false\n")
    RUN = "      - run: make test\n"

    def test_ref_spellings(self):
        for ref in ("${{ github.event.pull_request.head.sha }}", "${{ github.event.pull_request.head.ref }}",
                    "${{ github.head_ref }}", "refs/pull/${{ github.event.pull_request.number }}/merge",
                    "${{ github.event.pull_request.merge_commit_sha }}", "refs/pull/1/head"):
            with self.subTest(ref=ref):
                fs = self.pwn(self.wf("pull_request_target", self.CHECKOUT % ref + self.RUN))
                self.assertEqual(len(fs), 1, ref)
        for ref in ("${{ github.event.pull_request.base.sha }}", "${{ github.sha }}", "main", "${{ github.base_ref }}"):
            with self.subTest(ref=ref):
                self.assertEqual(self.pwn(self.wf("pull_request_target", self.CHECKOUT % ref + self.RUN)), [])

    def test_trigger_spellings(self):
        steps = self.CHECKOUT % "${{ github.event.pull_request.head.sha }}" + self.RUN
        for on in ("pull_request_target", "[push, pull_request_target]", "\n  pull_request_target:\n    types: [opened]",
                   "\n  - pull_request_target", "\n  push:\n  pull_request_target:", "'pull_request_target'"):
            with self.subTest(on=on):
                self.assertEqual(len(self.pwn(self.wf(on, steps))), 1)
        for on in ("pull_request", "push", "[push, pull_request]", "\n  workflow_dispatch:\n  schedule:\n    - cron: '0 0 * * *'"):
            with self.subTest(on=on):
                self.assertEqual(self.pwn(self.wf(on, steps)), [])

    def test_workflow_run_and_comment_triggers(self):
        wr = self.CHECKOUT % "${{ github.event.workflow_run.head_sha }}" + self.RUN
        self.assertEqual(len(self.pwn(self.wf("\n  workflow_run:\n    workflows: [CI]\n    types: [completed]", wr))), 1)
        merge = self.CHECKOUT % "refs/pull/${{ github.event.issue.number }}/merge" + self.RUN
        self.assertEqual(len(self.pwn(self.wf("issue_comment", merge))), 1)
        # a same-repo or push-only filter on the job means no fork code gets here
        gated = self.wf("\n  workflow_run:\n    workflows: [CI]", wr, extra_job="    if: github.event.workflow_run.event == 'push'\n")
        self.assertEqual(self.pwn(gated), [])
        # ... but a filter that can be bypassed with || is not trusted
        weak = self.wf("\n  workflow_run:\n    workflows: [CI]", wr,
                       extra_job="    if: github.event.workflow_run.event == 'push' || always()\n")
        self.assertEqual(len(self.pwn(weak)), 1)

    def test_checkout_inside_run_script(self):
        steps = "      - run: |\n          gh pr checkout ${{ github.event.pull_request.number }}\n          npm test\n"
        fs = self.pwn(self.wf("pull_request_target", steps, perms="permissions:\n  contents: write\n"))
        self.assertEqual(len(fs), 1)
        steps = "      - run: |\n          git fetch origin pull/${{ github.event.number }}/head\n"
        self.assertEqual(self.pwn(self.wf("pull_request_target", steps)), [])  # fetched, nothing runs, nothing privileged

    def test_requires_something_to_lose(self):
        co = self.CHECKOUT % "${{ github.event.pull_request.head.sha }}"
        # untrusted checkout, nothing runs, read-only token, no secrets: only reading files
        self.assertEqual(self.pwn(self.wf("pull_request_target", co, perms="permissions:\n  contents: read\n")), [])
        # secrets alone are enough
        fs = self.pwn(self.wf("pull_request_target", co + "      - uses: some/action@v1\n        with:\n          t: ${{ secrets.TOKEN }}\n"))
        self.assertEqual(len(fs), 1)
        self.assertIn("TOKEN", fs[0].message)
        # a write token alone is enough
        fs = self.pwn(self.wf("pull_request_target", co, perms="permissions: write-all\n"))
        self.assertEqual(len(fs), 1)
        # code running before the checkout doesn't see fork code
        before = self.RUN + co
        self.assertEqual(self.pwn(self.wf("pull_request_target", before, perms="permissions:\n  contents: read\n")), [])

    def test_notes_for_gates(self):
        steps = self.CHECKOUT % "${{ github.event.pull_request.head.sha }}" + self.RUN
        fs = self.pwn(self.wf("pull_request_target", steps, extra_job="    environment: pr-review\n"))
        self.assertIn("environment", fs[0].message)

    def test_workflow_run_only_follows_pr_workflows_when_siblings_say_so(self):
        steps = self.CHECKOUT % "${{ github.event.workflow_run.head_sha }}" + self.RUN
        text = self.wf("\n  workflow_run:\n    workflows: [Release]\n    types: [completed]", steps)
        # no sibling info (single file): stay conservative and report
        self.assertEqual(len(wa.findings_for(text, "w.yml", ("pwn-request",), None)), 1)
        push_only = {"Release": ["push"]}
        self.assertEqual(wa.findings_for(text, "w.yml", ("pwn-request",), None, push_only), [])
        from_prs = {"Release": ["push", "pull_request"]}
        self.assertEqual(len(wa.findings_for(text, "w.yml", ("pwn-request",), None, from_prs)), 1)
        unknown = {"Other": ["push"]}
        self.assertEqual(len(wa.findings_for(text, "w.yml", ("pwn-request",), None, unknown)), 1)
        block = self.wf("\n  workflow_run:\n    workflows:\n      - Release\n      - 'Build'\n", steps)
        self.assertEqual(wa.findings_for(block, "w.yml", ("pwn-request",), None, {"Release": ["push"], "Build": ["schedule"]}), [])
        self.assertEqual(len(wa.findings_for(block, "w.yml", ("pwn-request",), None, {"Release": ["push"], "Build": ["pull_request"]})), 1)

    def test_cli_reads_sibling_workflows_for_workflow_run(self):
        steps = self.CHECKOUT % "${{ github.event.workflow_run.head_sha }}" + self.RUN
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, ".github", "workflows")
            os.makedirs(d)
            with open(os.path.join(d, "release.yml"), "w") as fh:
                fh.write("name: Release\non:\n  push:\n    tags: ['v*']\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
            with open(os.path.join(d, "after.yml"), "w") as fh:
                fh.write(self.wf("\n  workflow_run:\n    workflows: [Release]", steps))
            cli = [sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"), "check", "--checks", "pwn-request"]
            self.assertEqual(subprocess.run(cli + [t], capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run(cli + [os.path.join(d, "after.yml")], capture_output=True, text=True).returncode, 0)
            with open(os.path.join(d, "release.yml"), "w") as fh:
                fh.write("name: Release\non: [push, pull_request]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
            self.assertEqual(subprocess.run(cli + [t], capture_output=True, text=True).returncode, 1)

    def test_mitigations_are_noted_but_still_reported(self):
        co = self.CHECKOUT % "${{ github.event.pull_request.head.sha }}" + self.RUN
        gated = self.wf("pull_request_target", co, extra_job="    if: contains(fromJSON('[\"OWNER\", \"MEMBER\"]'), github.event.pull_request.author_association)\n")
        fs = self.pwn(gated)
        self.assertEqual(len(fs), 1)
        self.assertIn("gated on who triggered it", fs[0].message)
        label = self.wf("pull_request_target", co, extra_job="    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n")
        self.assertIn("gated on a label", self.pwn(label)[0].message)
        ack = self.wf("pull_request_target", (self.CHECKOUT % "${{ github.event.pull_request.head.sha }}").replace(
            "persist-credentials: false", "persist-credentials: false\n          allow-unsafe-pr-checkout: true") + self.RUN)
        self.assertIn("allow-unsafe-pr-checkout", self.pwn(ack)[0].message)
        only_labeled = self.wf("\n  pull_request_target:\n    types: [labeled]", co)
        self.assertIn("gated on a label", self.pwn(only_labeled)[0].message)

    def test_opt_out_and_default(self):
        d = os.path.join(FX, "report-only")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"),
                            "check", os.path.join(d, "pwn-request-chitu.yml"), "--checks", "pin,injection,credentials"],
                           capture_output=True, text=True)
        self.assertNotIn("pwn-request", r.stdout)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"),
                            "check", os.path.join(d, "pwn-request-chitu.yml")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[pwn-request/untrusted-checkout]", r.stdout)
        self.assertEqual(wa.parse_checks(""), wa.ALL_CHECKS)
        self.assertEqual(wa.parse_checks("pin, pwn-request"), ("pin", "pwn-request"))
        self.assertIn("pwn-request", wa.ALL_CHECKS)


class FloatingRef(unittest.TestCase):
    """Code checked out / referenced at a branch, then run with secrets in scope."""

    D = os.path.join(FX, "floating-ref")

    def flo(self, text, name="w.yml"):
        return wa.findings_for(text, name, ("floating-ref",), None)

    def codes(self, name):
        return [(f.code, f.line) for f in self.flo(read(os.path.join(self.D, "vulnerable", name)), name)]

    def test_registered_report_only_and_in_default(self):
        self.assertIn("floating-ref", wa.ALL_CHECKS)
        self.assertIn("floating-ref", wa.REPORT_ONLY_CHECKS)
        self.assertEqual(wa.parse_checks("all"), wa.ALL_CHECKS)
        self.assertEqual(wa.parse_checks("floating-ref"), ("floating-ref",))

    def test_reusable_release_workflow_with_floating_action_ref(self):
        # the cnpm/github-actions npm-release.yml shape: SHA-pinned callers still run `master`
        fs = self.flo(read(os.path.join(self.D, "vulnerable", "reusable-release.yml")))
        self.assertEqual([(f.code, f.line) for f in fs],
                         [("floating-input-default", 15), ("floating-checkout-exec", 32)])
        self.assertTrue(all(f.check == "floating-ref" and f.fixable is False for f in fs))
        m = fs[1].message
        for part in ("high:", "node-modules/github-actions", "inputs.action_ref", "`master`", "line 41",
                     "secrets (GIT_TOKEN)", "id-token: write", "does not pin this code"):
            self.assertIn(part, m)
        self.assertTrue(fs[0].message.startswith("high:"))
        self.assertIn("selects the code another repository is checked out at", fs[0].message)

    def test_literal_branch_and_default_branch_checkouts(self):
        self.assertEqual(self.codes("literal-branch.yml"), [("floating-checkout-exec", 17)])
        self.assertEqual(self.codes("default-branch-no-ref.yml"), [("floating-checkout-exec", 13)])
        m = self.flo(read(os.path.join(self.D, "vulnerable", "default-branch-no-ref.yml")))[0].message
        self.assertIn("default branch", m)

    def test_uses_at_a_branch(self):
        fs = self.flo(read(os.path.join(self.D, "vulnerable", "uses-branch.yml")))
        self.assertEqual([(f.code, f.line, f.message.split(":")[0]) for f in fs],
                         [("floating-uses", 8, "high"), ("floating-uses", 14, "low")])
        self.assertIn("reusable workflow", fs[0].message)
        self.assertIn("action `example-org/lint-action@main`", fs[1].message)

    def test_safe_fixtures_are_clean_under_every_check_for_this_one(self):
        d = os.path.join(self.D, "safe")
        for name in sorted(os.listdir(d)):
            with self.subTest(name=name):
                self.assertEqual(self.flo(read(os.path.join(d, name)), name), [])

    def test_pinning_the_ref_clears_the_finding(self):
        bad = read(os.path.join(self.D, "vulnerable", "reusable-release.yml"))
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(self.flo(bad.replace("default: master", f"default: {sha}")), [])

    def test_never_rewritten(self):
        for name in os.listdir(os.path.join(self.D, "vulnerable")):
            text = read(os.path.join(self.D, "vulnerable", name))
            self.assertEqual(wa.analyze(text, name, ("floating-ref",), resolver())[1], text)

    WF = ("name: t\non: push\n%sjobs:\n  a:\n    runs-on: ubuntu-latest\n%s    steps:\n"
          "      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v5\n"
          "        with:\n          repository: o/tools\n          ref: %s\n          path: tools\n"
          "%s")

    def wf(self, ref, tail="      - run: echo hi\n", perms="", job_extra="    permissions:\n      contents: write\n"):
        return self.WF % (perms, job_extra, ref, tail)

    def test_checkout_without_exec_is_medium(self):
        fs = self.flo(self.wf("main"))
        self.assertEqual([(f.code, f.message.split(":")[0]) for f in fs], [("floating-checkout", "medium")])
        self.assertNotIn("runs code", fs[0].message)

    def test_exec_detection(self):
        for tail in ("      - run: ./tools/build.sh\n", "      - run: node tools/x.js\n",
                     "      - run: npm ci\n        working-directory: tools\n",
                     "      - uses: ./tools/action\n",
                     "      - run: |\n          cd tools\n          make\n"):
            with self.subTest(tail=tail):
                self.assertEqual([f.code for f in self.flo(self.wf("main", tail))], ["floating-checkout-exec"])
        for tail in ("      - run: wc -l tools/README.md\n", "      - run: echo done\n"):
            with self.subTest(tail=tail):
                self.assertEqual([f.code for f in self.flo(self.wf("main", tail))], ["floating-checkout"])

    def test_requires_privilege(self):
        # nothing privileged in reach: not reported
        self.assertEqual(self.flo(self.wf("main", "      - run: ./tools/x.sh\n", job_extra="")), [])
        self.assertEqual(self.flo(self.wf("main", "      - run: ./tools/x.sh\n",
                                         job_extra="    permissions:\n      contents: read\n")), [])
        for extra in ("    permissions:\n      id-token: write\n", "    permissions: write-all\n",
                      "    env:\n      T: ${{ secrets.NPM_TOKEN }}\n"):
            with self.subTest(extra=extra):
                self.assertEqual([f.code for f in self.flo(self.wf("main", "      - run: ./tools/x.sh\n", job_extra=extra))],
                                 ["floating-checkout-exec"])
        # GITHUB_TOKEN alone is not a "secret" and a workflow-level write permission counts
        self.assertEqual(self.flo(self.wf("main", "      - run: ./tools/x.sh\n",
                                         job_extra="    env:\n      T: ${{ secrets.GITHUB_TOKEN }}\n")), [])
        self.assertEqual(len(self.flo(self.wf("main", "      - run: ./tools/x.sh\n", perms="permissions:\n  contents: write\n",
                                             job_extra=""))), 1)

    def test_ref_spellings(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        for ref in ("main", "master", "develop", "release/1.x", "refs/heads/main", "latest", "1.x", "'main'",
                    "${{ inputs.r || 'master' }}"):
            with self.subTest(ref=ref):
                self.assertEqual(len(self.flo(self.wf(ref))), 1)
        for ref in (sha, "v1.2.3", "v4", "refs/tags/v1.2.3", "1.2.3", "${{ inputs.r }}", "${{ github.sha }}",
                    f"${{{{ inputs.r || '{sha}' }}}}", "${{ github.event.pull_request.head.sha }}", "refs/pull/1/merge"):
            with self.subTest(ref=ref):
                self.assertEqual(self.flo(self.wf(ref)), [])

    def test_own_repository_is_not_a_second_trust_root(self):
        own = self.wf("main").replace("repository: o/tools", "repository: ${{ github.repository }}")
        self.assertEqual(self.flo(own), [])
        no_repo = self.wf("main").replace("          repository: o/tools\n", "")
        self.assertEqual(self.flo(no_repo), [])
        old = os.environ.get("GITHUB_REPOSITORY")
        os.environ["GITHUB_REPOSITORY"] = "O/Tools"
        try:
            self.assertEqual(self.flo(self.wf("main")), [])
        finally:
            if old is None:
                del os.environ["GITHUB_REPOSITORY"]
            else:
                os.environ["GITHUB_REPOSITORY"] = old

    def test_uses_refs(self):
        def uses(ref, extra=""):
            return f"name: t\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n{extra}    steps:\n      - uses: o/r@{ref}\n"
        for ref in ("master", "main", "develop", "release/x", "latest", "1.x"):
            with self.subTest(ref=ref):
                self.assertEqual([f.code for f in self.flo(uses(ref))], ["floating-uses"])
        for ref in ("v4", "v1.2.3", "1.2.3", "0123456789abcdef0123456789abcdef01234567"):
            with self.subTest(ref=ref):
                self.assertEqual(self.flo(uses(ref)), [])
        priv = self.flo(uses("main", "    permissions:\n      contents: write\n"))
        self.assertTrue(priv[0].message.startswith("high:"))
        self.assertIn("contents: write", priv[0].message)
        local = "name: t\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./local\n      - uses: docker://alpine:edge\n"
        self.assertEqual(self.flo(local), [])

    def test_input_defaults(self):
        def wf(name, default, use=True):
            body = f"      - run: echo ${{{{ inputs.{name} }}}}\n" if use else "      - run: echo hi\n"
            return (f"name: t\non:\n  workflow_call:\n    inputs:\n      {name}:\n        type: string\n"
                    f"        default: {default}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n{body}")
        for name in ("ref", "action_ref", "branch", "tools-ref", "actionRef", "toolsBranch", "sha"):
            with self.subTest(name=name):
                fs = self.flo(wf(name, "main"))
                self.assertEqual([(f.code, f.line) for f in fs], [("floating-input-default", 7)])
                self.assertTrue(fs[0].message.startswith("medium:"))
        self.assertEqual(self.flo(wf("ref", "''")), [])
        self.assertEqual(self.flo(wf("ref", "v1.2.3")), [])
        self.assertEqual(self.flo(wf("ref", "main", use=False)), [])  # never used
        self.assertEqual(self.flo(wf("node_version", "lts/*")), [])  # not a ref-style name
        self.assertEqual(self.flo(wf("preference", "main")), [])

    def test_cli_and_action_default(self):
        bad = os.path.join(self.D, "vulnerable", "reusable-release.yml")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"), "check", bad,
                            "--json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual({f["check"] for f in json.loads(r.stdout)}, {"floating-ref"})
        r = subprocess.run([sys.executable, os.path.join(ROOT, "src", "workflow_autofix", "__init__.py"), "check", bad,
                            "--checks", "pin,injection,credentials,pwn-request"], capture_output=True, text=True)
        self.assertNotIn("floating-ref", r.stdout)
        self.assertIn("floating-ref", read(os.path.join(ROOT, "action.yml")))
        self.assertIn("floating-ref", read(os.path.join(ROOT, "action-run.sh")))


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

    def test_pwn_request_default_on_report_only_and_nothing_written(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(os.path.join(FX, "report-only"), os.path.join(t, "w"))
            snapshot = {n: read(os.path.join(t, "w", n)) for n in os.listdir(os.path.join(t, "w"))}
            summary = os.path.join(t, "summary.md")
            for mode in ("check", "diff"):
                r = self.run_action(mode, os.path.join(t, "w", "pwn-request-chitu.yml"), {"GITHUB_STEP_SUMMARY": summary})
                self.assertEqual(r.returncode, 1)
                self.assertIn("pwn-request", r.stdout)
            self.assertIn("| pwn-request |", read(summary))
            # an explicit checks list without it keeps the old behaviour
            r = self.run_action("check", os.path.join(t, "w", "pwn-request-chitu.yml"), {"WA_CHECKS": "pin,injection,credentials"})
            self.assertEqual(r.returncode, 0)
            r = self.run_action("diff", os.path.join(t, "w"))
            self.assertEqual({n: read(os.path.join(t, "w", n)) for n in os.listdir(os.path.join(t, "w"))}, snapshot)


if __name__ == "__main__":
    unittest.main()
