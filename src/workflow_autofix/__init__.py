#!/usr/bin/env python3
"""workflow-autofix: find and fix common GitHub Actions workflow problems.

Checks (select with --checks, default all):
  pin          actions referenced by a tag or branch instead of a full commit SHA.
               Fix: `uses: owner/repo@v4` -> `uses: owner/repo@<sha> # v4`, only when the
               tag resolves through the GitHub API (gh, then unauthenticated HTTPS).
               A `.github/workflows/actions.lock` (`gh actions-lock`) is honoured: a reference
               the lockfile pins to a commit SHA for its workflow is treated as pinned, so it
               is neither flagged nor rewritten. Anything the lockfile does not cover keeps
               the finding, and a malformed or unknown lockfile is ignored (with a note).
  injection    untrusted `${{ github.event.* }}` / `github.head_ref` expressions pasted
               into a `run:` script. Fix: move each into a step-level `env:` variable and
               reference it as a correctly quoted "${VAR}": unquoted -> "${VAR}", inside
               "..." -> ${VAR}, inside '...' -> '..'"${VAR}"'..', inside an unquoted heredoc
               -> ${VAR}. Backticks, $(( )), $'..' and quoted heredocs (<<'EOF') are reported only.
  credentials  `actions/checkout` without `persist-credentials: false`.
               Fix: add it. Jobs whose later steps publish through git (`git push`, semantic-release,
               gh-pages deploys, chart-releaser, auto-commit actions, ...) need the persisted token,
               so their checkout is not flagged; other git use (`git fetch`, submodules, local
               actions) is reported but not rewritten.
  pwn-request  `pull_request_target` / `workflow_run` / comment-triggered workflows that check
               out the PR author's code (`ref: ${{ github.event.pull_request.head.sha }}`,
               `refs/pull/N/merge`, `workflow_run.head_sha`, ...) and then run it or hold
               secrets / a write token. Report only: there is no safe automatic fix.
  floating-ref code that is NOT pinned even though the workflow calling it is: a job that checks
               out another repository (or any ref) at a branch such as `master`/`main`, or at an
               input whose default is one, and runs it with secrets / OIDC / write permissions in
               scope; `uses:` of an action or reusable workflow at a branch; `workflow_call`
               `ref`-style inputs defaulting to a branch. Report only: pin to a full commit SHA.

Modes
  check  report findings (exit 1 if any). Never touches the network or files.
  diff   print a unified diff of the fixes that are safe to apply. Writes nothing.
  fix    write those fixes to local files. Local only: never runs git, pushes or opens PRs.

Looking further back (all opt-in, read-only, report-only; never rewritten):
  --branches / --branch-glob SELECTOR
               also scan .github/workflows on other branches that can still run workflows (release/*,
               v*.x, maintenance, protected, recent, or your own globs), reporting each finding with its
               branch and flagging holes that are fixed on the default branch but still live elsewhere.
               Local git refs first, the GitHub API as a fallback (use fetch-depth: 0 in CI).
  --history [--since DATE] [--max-commits N]
               walk past commits that touched .github/workflows: secrets that were ever committed (type +
               redacted fingerprint only, never the value; rotate them) and past windows in which a
               pwn-request / injection pattern existed. Never fails the check unless --fail-on-history.
  --org OWNER / --repos-file FILE
               scan many repos through the GitHub API without cloning: archived repos are skipped, repos
               with no push for --min-pushed-days are skipped unless --include-inactive (then marked).
               Combines with --branches and --history.

Every fix is conservative: when the tool can't be sure a rewrite keeps the workflow's
behaviour, it reports the finding and leaves the text alone. Edits are text-based, so
comments, quoting and key order are preserved. Standard library only.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

__version__ = "0.3.0"

ALL_CHECKS = ("pin", "injection", "credentials", "pwn-request", "floating-ref")
REPORT_ONLY_CHECKS = ("pwn-request", "floating-ref")  # never rewritten

# --------------------------------------------------------------------------- findings


@dataclass
class Finding:
    file: str
    line: int
    check: str
    code: str
    message: str
    job: str | None = None
    fixable: bool | None = None  # None = not evaluated (check mode never resolves SHAs)
    repo: str | None = None      # multi-repo scan: the OWNER/REPO the file belongs to
    branch: str | None = None    # branch scan: the (non-default) branch the file was read from
    history: bool = False        # history scan: report-only, never fails the check by default
    info: dict | None = None     # extra machine-readable fields of repo / branch / history findings

    def as_dict(self) -> dict:
        d = {"file": self.file, "line": self.line, "check": self.check, "code": self.code,
             "message": self.message, "job": self.job, "fixable": self.fixable}
        if self.repo:
            d["repo"] = self.repo
        if self.branch:
            d["branch"] = self.branch
        if self.history:
            d["history"] = True
        if self.info:
            d.update({k: v for k, v in self.info.items() if k not in d})
        return d

    def location(self) -> str:
        if self.history:
            info = self.info or {}
            c = info.get("commit") or info.get("opened_commit") or info.get("closed_commit")
            loc = self.file + (f" @ {c[:7]}" if c else "") + (f" (job {self.job})" if self.job else "")
        else:
            loc = f"{self.file}:{self.line}" + (f" (job {self.job})" if self.job else "")
        if self.repo and self.branch:
            return f"[{self.repo}@{self.branch}] {loc}"
        if self.repo or self.branch:
            return f"[{self.repo or self.branch}] {loc}"
        return loc


# --------------------------------------------------------------------------- YAML-ish structure

BLOCK_SCALAR_RE = re.compile(r"^(\s*)(?:-\s+)?([^\s#'\"][^:#]*?|'[^']*'|\"[^\"]*\"):\s*([|>])([-+0-9]*)\s*(?:#.*)?$")
KEY_RE = re.compile(r"^(\s*)(-\s+)?([A-Za-z_][\w.-]*|'[^']*'|\"[^\"]*\"):(?:\s+(.*?))?\s*$")


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def is_blank_or_comment(line: str) -> bool:
    s = line.strip()
    return s == "" or s.startswith("#")


def strip_comment(value: str) -> str:
    """Drop a trailing ` # comment` from a plain/quoted scalar value."""
    out, q = [], None
    for i, ch in enumerate(value):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"" and (i == 0 or value[i - 1] in " \t"):
            q = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).strip()


def unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def scalar_mask(lines: list[str]) -> list[bool]:
    """True for lines that are content of a block scalar (`key: |` / `key: >`)."""
    mask = [False] * len(lines)
    i = 0
    while i < len(lines):
        m = BLOCK_SCALAR_RE.match(lines[i].rstrip("\n"))
        if m and not mask[i]:
            # the key's own indent: after a "- " the key sits 2 further in
            raw = lines[i]
            key_indent = indent_of(raw)
            if raw.lstrip(" ").startswith("-"):
                key_indent += len(raw.lstrip(" ")) - len(raw.lstrip(" ")[1:].lstrip(" "))
            j = i + 1
            while j < len(lines):
                ln = lines[j]
                if ln.strip() == "" or indent_of(ln) > key_indent:
                    mask[j] = True
                    j += 1
                else:
                    break
            # trailing blank lines are not content we care about
            k = j - 1
            while k > i and lines[k].strip() == "":
                mask[k] = False
                k -= 1
            i = j
            continue
        i += 1
    return mask


@dataclass
class Key:
    name: str
    line: int          # line index of the key
    indent: int        # column of the key
    value: str         # inline value (comment stripped), '' if block
    raw_value: str     # inline value as written
    end: int           # exclusive end line of the key's value (block children / scalar)
    scalar_style: str = ""  # '|' or '>' (with indicators) for block scalars


def mapping_keys(lines: list[str], mask: list[bool], start: int, end: int, indent: int,
                 first_line_offset: int | None = None) -> dict[str, Key]:
    """Keys of the mapping whose keys sit at column `indent` within [start, end).

    `first_line_offset`: the mapping starts on a `- ` line (a list item); its first
    key sits at that column of `lines[start]`.
    """
    keys: dict[str, Key] = {}
    order: list[Key] = []
    for i in range(start, end):
        if mask[i] or is_blank_or_comment(lines[i]):
            continue
        ln = lines[i].rstrip("\n")
        if i == start and first_line_offset is not None:
            body = ln[first_line_offset:]
            col = first_line_offset
        else:
            if indent_of(ln) != indent:
                continue
            body = ln[indent:]
            col = indent
        m = re.match(r"([A-Za-z_][\w.-]*|'[^']*'|\"[^\"]*\"):(?:\s+(.*?))?\s*$", body)
        if not m:
            continue
        name = unquote(m.group(1))
        raw = m.group(2) or ""
        val = strip_comment(raw)
        style = ""
        sm = re.match(r"^([|>][-+0-9]*)$", val)
        if sm:
            style = sm.group(1)
        k = Key(name, i, col, val if not style else "", raw, end, style)
        keys[name] = k
        order.append(k)
    for a, b in zip(order, order[1:]):
        a.end = b.line
    # trim trailing blank/comment lines from each key's extent
    for k in order:
        e = k.end
        while e - 1 > k.line and is_blank_or_comment(lines[e - 1]) and not mask[e - 1]:
            e -= 1
        k.end = e
    return keys


def child_indent(lines: list[str], mask: list[bool], start: int, end: int) -> int | None:
    for i in range(start, end):
        if not is_blank_or_comment(lines[i]):
            return indent_of(lines[i])
    return None


@dataclass
class Step:
    start: int
    end: int
    dash_indent: int
    key_indent: int
    keys: dict[str, Key] = field(default_factory=dict)
    index: int = 0

    @property
    def uses(self) -> str:
        k = self.keys.get("uses")
        return unquote(k.value) if k else ""


@dataclass
class Job:
    name: str
    line: int
    start: int
    end: int
    keys: dict[str, Key]
    steps: list[Step]


@dataclass
class Workflow:
    lines: list[str]
    mask: list[bool]
    top: dict[str, Key]
    jobs: list[Job]


def parse_steps(lines, mask, steps_key: Key) -> list[Step]:
    s, e = steps_key.line + 1, steps_key.end
    d = None
    for i in range(s, e):
        if mask[i] or is_blank_or_comment(lines[i]):
            continue
        if lines[i].lstrip(" ").startswith("-"):
            d = indent_of(lines[i])
        break
    if d is None:
        return []
    starts = [i for i in range(s, e) if not mask[i] and indent_of(lines[i]) == d
              and re.match(r"^\s*-(\s|$)", lines[i])]
    steps = []
    for n, st in enumerate(starts):
        en = starts[n + 1] if n + 1 < len(starts) else e
        # end at a dedent below the dash (not counting comments/scalars)
        for i in range(st + 1, en):
            if not mask[i] and not is_blank_or_comment(lines[i]) and indent_of(lines[i]) <= d:
                en = i
                break
        while en - 1 > st and is_blank_or_comment(lines[en - 1]) and not mask[en - 1]:
            en -= 1
        first = lines[st]
        after_dash = len(first) - len(first[d + 1:].lstrip(" "))
        if first[d + 1:].strip() == "" or first[d + 1:].lstrip().startswith("#"):
            ki = child_indent(lines, mask, st + 1, en) or d + 2
            keys = mapping_keys(lines, mask, st + 1, en, ki)
        elif first[d + 1:].lstrip().startswith("{"):
            ki = after_dash
            keys = {}  # flow-style step: not analysed
        else:
            ki = after_dash
            keys = mapping_keys(lines, mask, st, en, ki, first_line_offset=ki)
        steps.append(Step(st, en, d, ki, keys, n))
    return steps


def parse(text: str) -> Workflow:
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    mask = scalar_mask(lines)
    top = mapping_keys(lines, mask, 0, len(lines), 0)
    jobs: list[Job] = []
    jk = top.get("jobs")
    if jk:
        ji = child_indent(lines, mask, jk.line + 1, jk.end)
        if ji is not None and ji > 0:
            jmap = mapping_keys(lines, mask, jk.line + 1, jk.end, ji)
            for name, k in jmap.items():
                ci = child_indent(lines, mask, k.line + 1, k.end)
                keys = mapping_keys(lines, mask, k.line + 1, k.end, ci) if ci else {}
                steps = parse_steps(lines, mask, keys["steps"]) if "steps" in keys else []
                jobs.append(Job(name, k.line, k.line, k.end, keys, steps))
    return Workflow(lines, mask, top, jobs)


def sub_keys(wf: Workflow, k: Key) -> dict[str, Key]:
    ci = child_indent(wf.lines, wf.mask, k.line + 1, k.end)
    if ci is None or ci <= k.indent:
        return {}
    return mapping_keys(wf.lines, wf.mask, k.line + 1, k.end, ci)


def key_block_text(wf: Workflow, k: Key) -> str:
    return k.raw_value + "\n" + "".join(wf.lines[k.line + 1:k.end])


# --------------------------------------------------------------------------- pin

USES_LINE_RE = re.compile(
    r"^(?P<pre>\s*(?:-\s+)?uses:\s*)(?P<q>['\"]?)(?P<ref>[^'\"\s#]+)(?P=q)(?P<post>\s*(?:#(?P<comment>.*))?)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def split_action_ref(ref: str):
    """'owner/repo/sub/path@v4' -> ('owner', 'repo', 'v4'), or None if not pinnable."""
    if ref.startswith("./") or ref.startswith("docker://") or "${{" in ref or "@" not in ref:
        return None
    path, _, version = ref.rpartition("@")
    parts = path.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return None
    return parts[0], parts[1], version


class Resolver:
    """Resolve a tag to the commit SHA it points at. Branches are never pinned."""

    def __init__(self, sha_map: dict[str, str] | None = None, offline: bool = False):
        self.sha_map = sha_map or {}
        self.offline = offline
        self.cache: dict[str, tuple[str | None, str]] = {}

    def resolve(self, owner: str, repo: str, ref: str) -> tuple[str | None, str]:
        """Return (sha, why). sha is None when it can't (or shouldn't) be pinned."""
        key = f"{owner}/{repo}@{ref}"
        if key in self.cache:
            return self.cache[key]
        if key in self.sha_map:
            v = self.sha_map[key]
            res = (v, "sha map") if v and SHA_RE.match(v) else (None, "not a tag (branch or unknown ref); pin it by hand")
        elif self.offline:
            res = (None, "offline: SHA not resolved")
        else:
            res = self._resolve_api(owner, repo, ref)
        self.cache[key] = res
        return res

    def _api(self, path: str):
        """GET https://api.github.com/<path> -> (status, json). gh first, then anonymous HTTPS."""
        return github_api(path)

    def _resolve_api(self, owner, repo, ref):
        from urllib.parse import quote
        st, data = self._api(f"repos/{owner}/{repo}/git/ref/tags/{quote(ref, safe='')}")
        if st == 404:
            return None, "not a tag (branch or unknown ref); pin it by hand"
        if st != 200 or not isinstance(data, dict):
            return None, "could not reach the GitHub API to resolve the tag"
        obj = data.get("object") or {}
        sha, typ = obj.get("sha"), obj.get("type")
        for _ in range(5):  # annotated tags (possibly nested) -> commit
            if typ != "tag":
                break
            st, tag = self._api(f"repos/{owner}/{repo}/git/tags/{sha}")
            if st != 200 or not isinstance(tag, dict):
                return None, "could not dereference the annotated tag"
            obj = tag.get("object") or {}
            sha, typ = obj.get("sha"), obj.get("type")
        if typ != "commit" or not sha or not SHA_RE.match(sha):
            return None, "tag does not point at a commit"
        return sha, "GitHub API"


# ---- .github/workflows/actions.lock (`gh actions-lock`)
#
# When the lockfile is present, GitHub Actions resolves every `uses:` of a covered workflow
# through it and runs the exact commit SHA it records, so a version-tagged reference that the
# lockfile validly pins is as pinned as an inline SHA: it is not flagged and never rewritten.
# Anything the lockfile does not cover (a workflow missing from it, a reference missing from
# that workflow's entry, an entry without a valid 40-hex commit) keeps the usual pin finding.

LOCKFILE_NAME = "actions.lock"
LOCK_VERSION_RE = re.compile(r"^v0\.0\.\d+$")
LOCK_COMMIT_RE = re.compile(r"^(?:sha1-)?([0-9a-fA-F]{40})$")
LOCK_KEY_RE = re.compile(r"^(\s*)('[^']*'|\"[^\"]*\"|[^\s#-][^:]*):\s*(.*)$")
LOCK_ITEM_RE = re.compile(r"^(\s*)-\s+(.+?)\s*$")


def _lock_dep_key(raw: str) -> str | None:
    """Normalise 'Owner/Repo[/sub/path]@ref' the way the lockfile keys its dependencies:
    owner/repo lowercased, any subpath dropped, the ref kept as written."""
    raw = unquote(raw)
    if "@" not in raw:
        return None
    path, _, ref = raw.rpartition("@")
    parts = path.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1] or not ref:
        return None
    return f"{parts[0].lower()}/{parts[1].lower()}@{ref}"


@dataclass
class ActionsLock:
    """A parsed `.github/workflows/actions.lock` (`gh actions-lock`, format v0.0.x)."""
    version: str
    workflows: dict[str, tuple[str, ...]] = field(default_factory=dict)  # workflow basename -> dep keys
    deps: dict[str, str] = field(default_factory=dict)                   # dep key -> 40-hex commit SHA

    def covers(self, workflow_path: str) -> bool:
        return os.path.basename(workflow_path) in self.workflows

    def pinned_sha(self, workflow_path: str, owner: str, repo: str, ref: str) -> str | None:
        """The commit SHA `owner/repo[/sub]@ref` is locked to for this workflow, or None
        (workflow not covered, reference not locked, or no valid SHA in the lock entry)."""
        entries = self.workflows.get(os.path.basename(workflow_path))
        if entries is None:
            return None
        key = f"{owner.lower()}/{repo.lower()}@{ref}"
        if key not in entries:
            return None
        return self.deps.get(key)


def parse_actions_lock(text: str) -> ActionsLock | None:
    """Parse an actions.lock. None when it is not a lockfile this version understands
    (missing or unknown `version`, unreadable structure): pin findings are then reported
    as if the lockfile were absent, which is the safe direction."""
    version: str | None = None
    workflows: dict[str, tuple[str, ...]] = {}
    deps: dict[str, str] = {}
    section: str | None = None       # the top-level key the cursor is under
    entry_indent: int | None = None  # the indent of that section's entry keys
    entry_name: str | None = None    # the entry the cursor is under
    wf_items: list[str] = []
    dep_commit: str | None = None

    def flush(sec: str | None) -> None:
        nonlocal entry_name, wf_items, dep_commit
        if entry_name is not None:
            if sec == "workflows":
                workflows[os.path.basename(entry_name)] = tuple(wf_items)
            elif sec == "dependencies":
                key, m = _lock_dep_key(entry_name), LOCK_COMMIT_RE.match(dep_commit or "")
                if key and m:
                    deps[key] = m.group(1).lower()
        entry_name, wf_items, dep_commit = None, [], None

    for raw in text.splitlines():
        if is_blank_or_comment(raw):
            continue
        item = LOCK_ITEM_RE.match(raw.rstrip())
        if item:  # list items under dependencies (transitive `uses:`) are not ours
            if section == "workflows" and entry_name is not None and len(item.group(1)) > (entry_indent or 0):
                key = _lock_dep_key(strip_comment(item.group(2)))
                if key:
                    wf_items.append(key)
            continue
        m = LOCK_KEY_RE.match(raw.rstrip())
        if not m:
            continue
        indent, key, value = len(m.group(1)), unquote(m.group(2)), strip_comment(m.group(3))
        if indent == 0:
            flush(section)
            section, entry_indent = None, None
            if key == "version":
                version = unquote(value)
            elif key in ("workflows", "dependencies") and not value:
                section = key
            continue
        if section is None:
            continue
        if entry_indent is None:
            entry_indent = indent
        if indent <= entry_indent:  # a new entry of the current section
            flush(section)
            entry_name = key
            v = unquote(value)
            if section == "workflows" and v.startswith("[") and v.endswith("]"):
                for part in v[1:-1].split(","):  # inline list: usually the empty `[]`
                    k = _lock_dep_key(part.strip())
                    if k:
                        wf_items.append(k)
        elif section == "dependencies" and key == "commit":
            dep_commit = unquote(value)
    flush(section)
    if version is None or not LOCK_VERSION_RE.match(version):
        return None
    return ActionsLock(version, workflows, deps)


def load_actions_lock(path: str) -> tuple[ActionsLock | None, str | None]:
    """(lock, problem) for the actions.lock at `path`; (None, None) when there is none."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return None, None
    except (OSError, UnicodeDecodeError):
        return None, f"{rel(path)} could not be read; pin findings are reported as if it were absent"
    lock = parse_actions_lock(text)
    if lock is None:
        return None, (f"{rel(path)} is not a `gh actions-lock` lockfile this version understands; "
                      "pin findings are reported as if it were absent")
    return lock, None


def check_pin(wf: Workflow, path: str, resolver: Resolver | None, lock: ActionsLock | None = None):
    findings, edits = [], {}
    job_at = _job_lookup(wf)
    for i, ln in enumerate(wf.lines):
        if wf.mask[i]:
            continue
        m = USES_LINE_RE.match(ln.rstrip("\n"))
        if not m:
            continue
        ref = m.group("ref")
        parts = split_action_ref(ref)
        if not parts:
            continue
        owner, repo, version = parts
        if SHA_RE.match(version):
            continue
        if lock is not None and lock.pinned_sha(path, owner, repo, version):
            continue  # GitHub enforces the lockfile's commit SHA for this reference at runtime
        f = Finding(path, i + 1, "pin", "unpinned",
                    f"`{ref}` is pinned to a mutable ref; pin it to a full commit SHA", job_at(i))
        if resolver is not None:
            sha, why = resolver.resolve(owner, repo, version)
            if sha:
                f.fixable = True
                comment = m.group("comment")
                tail = f" # {version}" + (f" #{comment}" if comment and comment.strip() != version else "")
                q = m.group("q")
                new_ref = ref[: -len(version)] + sha
                edits[i] = f"{m.group('pre')}{q}{new_ref}{q}{tail}\n"
            else:
                f.fixable = False
                f.message += f" (not fixed: {why})"
        findings.append(f)
    return findings, edits


# --------------------------------------------------------------------------- injection

UNTRUSTED = [
    r"github\.head_ref",
    r"github\.event\.(issue|pull_request|discussion)\.(title|body)",
    r"github\.event\.(comment|review|review_comment)\.body",
    r"github\.event\.pull_request\.head\.(ref|label|repo\.default_branch)",
    r"github\.event\.pages\b.*\.page_name",
    r"github\.event\.(head_commit|commits\b.*?)\.(message|author\.(email|name))",
    r"github\.event\.workflow_run\.(head_branch|display_title|head_commit\.(message|author\.(email|name))"
    r"|head_repository\.description|pull_requests\b.*\.head\.ref)",
    r"github\.event\.(check_suite|check_run\.check_suite)\.head_branch",
]
UNTRUSTED_RE = re.compile(r"(?<![\w.])(" + "|".join(UNTRUSTED) + r")(?![\w])")
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
SIMPLE_PATH_RE = re.compile(r"^[A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)+$")
# a context path, or a fallback chain of them (`github.head_ref || github.ref_name`): moving the
# whole expression into env: yields the same string as pasting it into the script did.
SIMPLE_EXPR_RE = re.compile(r"^[A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)+(?: \|\| [A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)+)*$")


def env_name_for(expr: str) -> str:
    e = expr.strip().split("||")[0].strip()  # fallback chain: name the variable after the first operand
    if e == "github.head_ref":
        return "HEAD_REF"  # not GITHUB_HEAD_REF: GITHUB_* names are reserved
    e = re.sub(r"^github\.event\.", "", e)
    e = e.replace("pull_request", "pr")
    return re.sub(r"[^A-Za-z0-9]+", "_", e).strip("_").upper()


@dataclass
class Hit:
    """One `${{ }}` expression found in a shell script, with the quoting it sits in."""
    start: int | None
    end: int | None
    expr: str
    kind: str          # plain | dq | sq | heredoc | heredoc-q | unsafe
    why: str = ""      # for unsafe / heredoc-q: why it is not rewritten
    sq_open: int = -1  # kind == "sq": offset of the quote that opened the string


_HEREDOC_STOP = set(" \t\n;&|()<>")
_EXPR_IN_BODY_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)


def _heredoc_nested_offsets(body: str) -> set[int]:
    """Offsets of `${{` in an unquoted heredoc body that sit inside $( ), $(( )) or backticks
    (where quoting rules differ). Once a quote shows up inside a substitution everything after
    it is treated as nested: the scan is deliberately pessimistic."""
    out: set[int] = set()
    depth, in_bt, pessimistic = 0, False, False
    i, n = 0, len(body)
    while i < n:
        if body.startswith("${{", i):
            if depth > 0 or in_bt or pessimistic:
                out.add(i)
            j = body.find("}}", i + 3)
            i = n if j < 0 else j + 2
            continue
        ch = body[i]
        if ch == "\\":
            i += 2
            continue
        if body.startswith("$(", i):
            depth += 1
            i += 2
            continue
        if ch == "`":
            in_bt = not in_bt
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch in "'\"" and (depth > 0 or in_bt):
            pessimistic = True
        i += 1
    return out


def shell_contexts(script: str) -> list[Hit]:
    """Find each ${{ }} in a bash/sh script and say what quoting it sits in.

    kind: 'plain' (unquoted), 'dq' (inside "..."), 'sq' (inside '...'), 'heredoc' (body of an
    unquoted-delimiter heredoc), 'heredoc-q' (body of <<'EOF'), or 'unsafe' (backticks,
    $(( )), $'...', backslash-escaped, or anything this small lexer can't be sure about).
    The lexer errs on the side of 'unsafe': an unsafe hit is reported, never rewritten.
    """
    out: list[Hit] = []
    n = len(script)
    stack = ["plain"]   # quoting stack: plain | dq | sq | bt | arith | ansic ("$(" and "(" push plain)
    arith: list[int] = []  # open-paren depth of each $(( ))
    pending: list[tuple[str, bool, bool]] = []  # heredocs waiting for their body: (delim, strip_tabs, quoted)
    bail = ""
    sq_open = -1
    at_word_start = True
    i = 0

    def add(s: int, e: int, kind: str, why: str = "") -> None:
        if bail:
            kind, why = "unsafe", bail
        if s > 0 and script[s - 1] == "\\":
            kind, why = "unsafe", "preceded by a backslash"
        out.append(Hit(s, e, script[s + 3:e - 2], kind, why, sq_open if kind == "sq" else -1))

    while i < n:
        if script.startswith("${{", i):
            j = script.find("}}", i + 3)
            if j < 0:
                break
            st = stack[-1]
            if st == "bt":
                add(i, j + 2, "unsafe", "inside backticks")
            elif st == "arith":
                add(i, j + 2, "unsafe", "inside an arithmetic expression $(( ))")
            elif st == "ansic":
                add(i, j + 2, "unsafe", "inside a $'...' string")
            else:
                add(i, j + 2, st)
            i = j + 2
            at_word_start = False
            continue
        ch = script[i]
        st = stack[-1]
        if ch == "\n" and pending and st != "plain":
            bail = "a heredoc starts on a line with an open quote or nested command"
            pending.clear()
        if st == "sq":
            if ch == "'":
                stack[-1] = "plain"
            i += 1
            continue
        if st == "ansic":
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                stack[-1] = "plain"
            i += 1
            continue
        if st == "bt":
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                stack.pop()
            i += 1
            continue
        if st == "arith":
            if ch == "(":
                arith[-1] += 1
            elif ch == ")":
                if arith[-1] > 0:
                    arith[-1] -= 1
                else:
                    stack.pop()
                    arith.pop()
                    if script.startswith("))", i):
                        i += 1
            i += 1
            continue
        # plain or dq from here on
        if ch == "\\":
            i += 1 if script.startswith("${{", i + 1) else 2
            at_word_start = False
            continue
        if ch == "`":
            stack.append("bt")
            i += 1
            continue
        if script.startswith("$((", i):
            stack.append("arith")
            arith.append(0)
            i += 3
            continue
        if script.startswith("$(", i):
            stack.append("plain")
            i += 2
            at_word_start = True
            continue
        if st == "dq":
            if ch == '"':
                stack[-1] = "plain"
            i += 1
            continue
        # plain
        if ch == "#" and at_word_start:
            j = script.find("\n", i)
            seg_end = n if j < 0 else j
            # Actions expands ${{ }} in comments too (a newline in the value ends the comment)
            for m in _EXPR_IN_BODY_RE.finditer(script[i:seg_end]):
                add(i + m.start(), i + m.end(), "plain")
            i = seg_end
            continue
        if ch == "\n" and pending:
            if len(stack) != 1:
                bail = "a heredoc starts inside a nested command"
                pending.clear()
            else:
                pos = i + 1
                for delim, strip, quoted in pending:
                    start, found = pos, False
                    while pos < n:
                        eol = script.find("\n", pos)
                        line_end = n if eol < 0 else eol
                        line = script[pos:line_end]
                        if (line.lstrip("\t") if strip else line) == delim:
                            found = True
                            break
                        pos = n if eol < 0 else eol + 1
                    body = script[start:pos]
                    if not found:
                        bail = "heredoc terminator not found"
                    nested = _heredoc_nested_offsets(body) if not quoted else set()
                    for m in _EXPR_IN_BODY_RE.finditer(body):
                        s, e = start + m.start(), start + m.end()
                        if quoted:
                            add(s, e, "heredoc-q", "inside a quoted heredoc (<<'EOF'), where $VAR would not expand")
                        elif m.start() in nested:
                            add(s, e, "unsafe", "inside a command substitution in a heredoc")
                        else:
                            add(s, e, "heredoc")
                    if not found:
                        pos = n
                        break
                    eol = script.find("\n", pos)
                    pos = n if eol < 0 else eol + 1
                pending.clear()
                i = pos
                at_word_start = True
                continue
        if script.startswith("<<<", i):
            i += 3
            at_word_start = False
            continue
        if script.startswith("<<", i) and not (i > 0 and script[i - 1] == "<"):
            if len(stack) != 1:
                bail = "a heredoc starts inside a nested command"
                i += 2
                continue
            j = i + 2
            strip = j < n and script[j] == "-"
            if strip:
                j += 1
            while j < n and script[j] in " \t":
                j += 1
            delim, quoted, ok = "", False, True
            while j < n and script[j] not in _HEREDOC_STOP:
                c = script[j]
                if script.startswith("${{", j) or c in "$`":
                    ok = False
                    break
                if c in "'\"":
                    k = script.find(c, j + 1)
                    if k < 0:
                        ok = False
                        break
                    delim += script[j + 1:k]
                    quoted = True
                    j = k + 1
                elif c == "\\":
                    quoted = True
                    delim += script[j + 1:j + 2]
                    j += 2
                else:
                    delim += c
                    j += 1
            if not ok or not delim:
                bail = "unparseable heredoc"
            else:
                pending.append((delim, strip, quoted))
            i = j
            at_word_start = False
            continue
        if ch == "'":
            stack[-1] = "sq"
            sq_open = i
        elif ch == '"':
            stack[-1] = "dq"
        elif ch == "$" and script.startswith("$'", i):
            stack[-1] = "ansic"
            i += 2
            continue
        elif ch == "$" and script.startswith('$"', i):
            stack[-1] = "dq"
            i += 2
            continue
        elif ch == "(":
            stack.append("plain")
            at_word_start = True
            i += 1
            continue
        elif ch == ")" and len(stack) > 1:
            stack.pop()
        at_word_start = ch in " \t\n;&|("
        i += 1
    return out


def step_shell(wf: Workflow, job: Job, step: Step) -> tuple[str | None, str | None]:
    """(shell, reason-if-unknown). Returns ('bash', None) when the script runs in bash/sh."""
    def shell_from_defaults(keys):
        d = keys.get("defaults")
        if not d:
            return None
        r = sub_keys(wf, d).get("run")
        if not r:
            return None
        s = sub_keys(wf, r).get("shell")
        return unquote(s.value) if s else None

    sh = None
    if "shell" in step.keys:
        sh = unquote(step.keys["shell"].value)
    else:
        sh = shell_from_defaults(job.keys) or shell_from_defaults(wf.top)
    if sh:
        if re.match(r"^(bash|sh)(\s|$)", sh):
            return "bash", None
        return None, f"runs in `{sh}`, not bash/sh"
    ro = job.keys.get("runs-on")
    if not ro:
        return None, "no runs-on (default shell unknown)"
    text = key_block_text(wf, ro).lower()
    if "${{" in text:
        return None, "runs-on is an expression, so the default shell could be pwsh on Windows"
    if "windows" in text:
        return None, "Windows runner (default shell is pwsh)"
    if "self-hosted" in text and not re.search(r"linux|macos|ubuntu", text):
        return None, "self-hosted runner of unknown OS"
    return "bash", None


def check_injection(wf: Workflow, path: str):
    findings, edits, inserts = [], {}, []
    file_text = "".join(wf.lines)
    for job in wf.jobs:
        for step in job.steps:
            rk = step.keys.get("run")
            if not rk:
                continue
            # gather script lines
            if rk.scalar_style:
                body_lines = list(range(rk.line + 1, rk.end))
                inline = False
            else:
                body_lines = [rk.line]
                inline = True
            hits = []
            for li in body_lines:
                for m in EXPR_RE.finditer(wf.lines[li]):
                    if UNTRUSTED_RE.search(m.group(1)):
                        hits.append((li, m))
            if not hits:
                continue
            shell, why = step_shell(wf, job, step)
            reason = why
            if not reason and inline:
                v = rk.raw_value.strip()
                if v.startswith(("'", '"')):
                    reason = "run: is a quoted YAML string"
            if not reason and rk.scalar_style.endswith("+"):
                reason = "run: uses a keep (`|+`) block scalar"
            env_k = step.keys.get("env")
            env_map: dict[str, str] = {}
            if not reason and env_k:
                if env_k.value:
                    reason = "step env: is written inline"
                else:
                    for n, k in sub_keys(wf, env_k).items():
                        env_map[n] = k.value
            # lex the script as one string, mapping offsets back to lines
            offsets, script = [], ""
            for li in body_lines:
                ln = wf.lines[li]
                if inline:
                    col = ln.index("run:") + 4
                    offsets.append((len(script), li, col))
                    script += ln[col:]
                else:
                    # a block scalar's content is dedented by its first line's indent
                    first = next((wf.lines[x] for x in body_lines if wf.lines[x].strip()), "")
                    bi = indent_of(first)
                    cut = bi if indent_of(ln) >= bi else indent_of(ln)
                    offsets.append((len(script), li, cut))
                    script += ln[cut:]
            ctxs = shell_contexts(script) if not reason else []

            def locate(pos):
                for s, li, col in reversed(offsets):
                    if pos >= s:
                        return li, col + pos - s
                return offsets[0][1], 0

            new_env: dict[str, str] = {}  # name -> expr
            step_edits: list[tuple[int, int, int, str]] = []
            step_findings = []
            for h in (ctxs if ctxs else [Hit(None, None, m.group(1), "unsafe") for _, m in hits]):
                if not UNTRUSTED_RE.search(h.expr):
                    continue
                e_clean = re.sub(r"\s+", " ", h.expr.strip())
                if h.start is not None:
                    li, col = locate(h.start)
                else:
                    li = next(li for li, m in hits if m.group(1) == h.expr)
                f = Finding(path, li + 1, "injection", "untrusted-expression",
                            f"`${{{{ {e_clean} }}}}` is untrusted input pasted into a run: script (script injection)",
                            job.name)
                why2 = reason
                if not why2 and h.kind == "unsafe":
                    why2 = h.why or "in a shell construct the tool can't rewrite safely"
                if not why2 and h.kind == "heredoc-q":
                    why2 = h.why + "; rewrite it by hand"
                if not why2 and h.kind in ("sq", "heredoc") and rk.scalar_style.startswith(">"):
                    why2 = "run: is a folded (`>`) block scalar, which rewrites line breaks"
                if not why2 and inline and not script[:h.start].strip():
                    why2 = "the expression is the whole run: value"
                if not why2 and not SIMPLE_EXPR_RE.match(e_clean):
                    why2 = "expression is not a plain context value (uses functions, operators or wildcards)"
                if why2:
                    f.fixable = False
                    f.message += f" (not fixed: {why2})"
                    step_findings.append(f)
                    continue
                name = next((n for n, v in env_map.items() if v.replace(" ", "") == "${{" + e_clean.replace(" ", "") + "}}"), None)
                if not name:
                    name = next((n for n, x in new_env.items() if x == e_clean), None)
                if not name:
                    base = env_name_for(e_clean)
                    name, k = base, 1
                    while re.search(r"(?<![\w])" + re.escape(name) + r"(?![\w])", file_text) or name in new_env or name in env_map:
                        k += 1
                        name = f"{base}_{k}"
                    new_env[name] = e_clean
                f.fixable = True
                var = "${" + name + "}"
                a_off, b_off = 0, 0  # how far the replaced span grows to the left / right of the expression
                if h.kind in ("dq", "heredoc"):
                    rep = var                       # already inside "..." or an unquoted heredoc
                elif h.kind == "sq":
                    # '...${{ x }}...' -> '...'"${X}"'...': close the single quotes, insert a
                    # double-quoted reference, reopen. A quote that would end up empty is dropped.
                    opens = h.sq_open == h.start - 1
                    closes = h.end < len(script) and script[h.end] == "'"
                    a_off, b_off = (1 if opens else 0), (1 if closes else 0)
                    rep = ("" if opens else "'") + '"' + var + '"' + ("" if closes else "'")
                else:
                    rep = '"' + var + '"'
                step_edits.append((li, col - a_off, col + (h.end - h.start) + b_off, rep))
                step_findings.append(f)
            findings.extend(step_findings)
            if not step_edits:
                continue
            for li, a, b, rep in step_edits:
                edits.setdefault(li, []).append((a, b, rep))
            # env insertion
            if env_k:
                ks = sub_keys(wf, env_k)
                if ks:
                    last = max(k.end for k in ks.values())
                    ci = next(iter(ks.values())).indent
                else:
                    last, ci = env_k.line + 1, step.key_indent + 2
                block = [f"{' ' * ci}{n}: ${{{{ {x} }}}}\n" for n, x in new_env.items()]
                inserts.append((last, block))
            else:
                ki = step.key_indent
                block = [f"{' ' * ki}env:\n"] + [f"{' ' * (ki + 2)}{n}: ${{{{ {x} }}}}\n" for n, x in new_env.items()]
                inserts.append((step.end, block))
    return findings, edits, inserts


# --------------------------------------------------------------------------- credentials

# Steps that publish through git using the credentials `actions/checkout` persists. Turning
# persist-credentials off in such a job breaks the release, so the checkout is neither flagged
# nor fixed.
GIT_PUSH_RE = re.compile(
    r"\bgit\s+(?:-c\s+\S+\s+|-\S+\s+)*(?:push|subtree\s+push)\b"
    r"|\bsemantic-release\b|\brelease-it\b|\bstandard-version\b|\blerna\s+(?:publish|version)\b"
    r"|\bmike\s+deploy\b[^\n]*--push\b|\bmkdocs\s+gh-deploy\b"
    r"|(?:\bnpx|\byarn|\bpnpm|\bbunx)\s+(?:--\S+\s+)*gh-pages\b|\bgh-pages\s+-"
    r"|\bcr\s+(?:upload|index)\b[^\n]*--push\b"
    r"|\bmvn\b[^\n]*\brelease:(?:prepare|perform)\b|\bcargo[- ]release\b", re.I)
GIT_PUSH_ACTIONS = (
    "helm/chart-releaser-action", "stefanzweifel/git-auto-commit-action", "EndBug/add-and-commit",
    "peaceiris/actions-gh-pages", "JamesIves/github-pages-deploy-action", "cycjimmy/semantic-release-action",
    "ad-m/github-push-action", "changesets/action", "peter-evans/create-pull-request",
    "planetscale/ghcommit-action", "actions-js/push", "github-actions-x/commit", "dmnemec/copy_file_to_another_repo_action")
GIT_PUSH_USES_RE = re.compile(r"^(?:" + "|".join(re.escape(a) for a in GIT_PUSH_ACTIONS) + r")(?:/[^@\s]*)?@", re.I)
# a script whose name says it releases: `node scripts/release.js`, `npm run release`, `yarn publish:git`
RELEASE_SCRIPT_RE = re.compile(
    r"^\s*(?:(?:node|bash|sh|python3?|ts-node|tsx)\s+|\./|(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?)"
    r"\S*\b(?:semantic-release|release|publish)\b\S*", re.I | re.M)
# softer signals: the job reads or writes through git, but may not need the token; reported, never rewritten
PUSHES_RE = re.compile(
    r"\bgit\s+(commit|tag\b[^\n]*&&[^\n]*push|fetch|pull|remote|submodule|ls-remote)\b"
    r"|git-auto-commit|npm\s+version|uses:\s*['\"]?\./", re.I)


def _step_text(wf: Workflow, step: Step) -> str:
    return "".join(l for l in wf.lines[step.start:step.end] if not l.lstrip().startswith("#"))


def pushes_with_git(wf: Workflow, steps: list[Step]) -> str | None:
    """What in `steps` publishes through git (using the persisted checkout token), if anything."""
    for s in steps:
        if GIT_PUSH_USES_RE.match(s.uses):
            return s.uses.split("@")[0]
        run = s.keys.get("run")
        if run:
            text = key_block_text(wf, run)
            m = GIT_PUSH_RE.search(text) or RELEASE_SCRIPT_RE.search(text)
            if m:
                return m.group(0).strip()
        name = s.keys.get("name")
        if name and re.search(r"semantic[- ]release", unquote(name.value), re.I):
            return "semantic-release"
    return None


def check_credentials(wf: Workflow, path: str):
    findings, inserts = [], []
    for job in wf.jobs:
        for step in job.steps:
            u = step.uses
            if not re.match(r"^actions/checkout@", u, re.I):
                continue
            w = step.keys.get("with")
            wkeys = sub_keys(wf, w) if w and not w.value else {}
            pc = wkeys.get("persist-credentials")
            if pc is not None:
                continue  # explicit choice (false is the fix; true is an acknowledged need)
            if w and w.value:
                if "persist-credentials" in w.value:
                    continue
            if pushes_with_git(wf, job.steps[step.index + 1:]):
                continue  # the job publishes through git: it needs the persisted credentials
            f = Finding(path, step.keys["uses"].line + 1, "credentials", "persisted-credentials",
                        "actions/checkout leaves the token in .git/config; add `persist-credentials: false`",
                        job.name)
            later = "".join("".join(wf.lines[s.start:s.end]) for s in job.steps[step.index + 1:])
            m = PUSHES_RE.search(later)
            if m:
                f.fixable = False
                f.message += (f" (not fixed: a later step uses git credentials (`{m.group(0).strip()}`); "
                              "set `persist-credentials: true` explicitly if that's intended, or pass a token to that step)")
            elif w and w.value:
                f.fixable = False
                f.message += " (not fixed: with: is written inline)"
            else:
                f.fixable = True
                if w:
                    if wkeys:
                        last = max(k.end for k in wkeys.values())
                        ci = next(iter(wkeys.values())).indent
                    else:
                        last, ci = w.line + 1, step.key_indent + 2
                    inserts.append((last, [f"{' ' * ci}persist-credentials: false\n"]))
                else:
                    ki = step.key_indent
                    inserts.append((step.end, [f"{' ' * ki}with:\n", f"{' ' * (ki + 2)}persist-credentials: false\n"]))
            findings.append(f)
    return findings, inserts


# --------------------------------------------------------------------------- pwn-request

# Triggers that run with the base repository's secrets / a write token even when the event comes
# from a fork (or from a comment on a fork's PR).
PWN_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment", "pull_request_review",
                "pull_request_review_comment")
# `ref:` / `repository:` values that select code the PR author controls.
UNTRUSTED_REF_RE = re.compile(
    r"github\.event\.pull_request\.(head\.(sha|ref|label|repo\b[\w.]*)|merge_commit_sha)"
    r"|github\.head_ref"
    r"|github\.event\.workflow_run\.(head_sha|head_branch|head_repository\b[\w.]*|head_commit\.id|pull_requests\b[^}]*)"
    r"|refs/(?:remotes/)?pull/|github\.event\.pull_request\.number\s*\}\}/(?:merge|head)")
CHECKOUT_INPUT_RE = re.compile(r"(?:^|[\s{,])(ref|repository)\s*:\s*(.*)$")
# a run: script that fetches or checks out the PR's code itself
RUN_CHECKOUT_RE = re.compile(
    r"\bgh\s+pr\s+checkout\b"
    r"|\bgit\s+(?:fetch|checkout|switch|merge|pull|cherry-pick)\b[^\n]*"
    r"(?:refs/pull/|\bpull/[^\s/]*/(?:head|merge)|github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref"
    r"|github\.event\.workflow_run\.head_)")
BUILD_RE = re.compile(r"\b(npm|npx|yarn|pnpm|pip3?|python3?|make|cmake|cargo|go|mvn|gradle|\./gradlew|bundle|rake|"
                      r"bash|sh|dotnet|pytest|tox|poetry|uv|bun|deno|node)\b|\./\S+")
# a job restricted to same-repo PRs (or push-triggered workflow_run) is not exposed to fork code
SAME_REPO_RE = re.compile(
    r"head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name"
    r"|head\.repo\.fork\s*==\s*false|head\.repo\.fork\s*!=\s*true"
    r"|head_repository\.full_name\s*==\s*github\.repository|head_repository\.fork\s*==\s*false"
    r"|workflow_run\.event\s*==\s*'(?:push|schedule|workflow_dispatch)'")
EXEC_ACTIONS_RE = re.compile(r"^(\./|docker://|gradle/|pre-commit/action|golangci/golangci-lint-action|"
                             r"github/super-linter|super-linter/|docker/build-push-action)", re.I)


def workflow_triggers(wf: Workflow) -> list[str]:
    k = wf.top.get("on")
    if not k:
        return []
    if k.value:
        v = k.value.strip()
        if v.startswith("[") and v.endswith("]"):
            v = v[1:-1]
        return [unquote(x).lower() for x in (c.strip() for c in v.split(",")) if x]
    out = []
    ci = child_indent(wf.lines, wf.mask, k.line + 1, k.end)
    for i in range(k.line + 1, k.end):
        ln = wf.lines[i]
        if wf.mask[i] or is_blank_or_comment(ln) or indent_of(ln) != ci:
            continue
        body = ln.strip()
        if body.startswith("- "):
            out.append(unquote(strip_comment(body[2:])).lower())
        else:
            m = re.match(r"([A-Za-z_][\w-]*|'[^']*'|\"[^\"]*\")\s*:", body)
            if m:
                out.append(unquote(m.group(1)).lower())
    return out


def _perms(wf: Workflow, job: Job) -> tuple[str, list[str]]:
    """('declared'|'default', [scopes with write access])."""
    k = job.keys.get("permissions") or wf.top.get("permissions")
    if not k:
        return "default", []
    text = key_block_text(wf, k)
    if re.search(r"\bwrite-all\b", text):
        return "declared", ["write-all"]
    return "declared", sorted(set(re.findall(r"([\w-]+)\s*:\s*write\b", text)))


PR_TRIGGERS = ("pull_request", "pull_request_target", "issue_comment", "pull_request_review",
               "pull_request_review_comment")


def workflow_name(wf: Workflow, path: str) -> list[str]:
    """Names a workflow_run `workflows:` entry can use to refer to this file."""
    names = [path.replace("\\", "/").lstrip("./")]
    k = wf.top.get("name")
    if k and k.value:
        names.insert(0, unquote(k.value))
    return names


def sibling_triggers(files: dict[str, str]) -> dict[str, list[str]]:
    """{workflow name or path: its triggers} for a set of {path: text} workflow files."""
    out: dict[str, list[str]] = {}
    for path, text in files.items():
        wf = parse(text)
        trig = workflow_triggers(wf)
        for n in workflow_name(wf, path):
            out[n] = trig
        out[os.path.basename(path)] = trig
    return out


def upstream_workflows(wf: Workflow) -> list[str]:
    """Names listed under `on: workflow_run: workflows:`."""
    k = wf.top.get("on")
    if not k or k.value:
        return []
    wr = sub_keys(wf, k).get("workflow_run")
    if not wr:
        return []
    w = sub_keys(wf, wr).get("workflows")
    if not w:
        return []
    if w.value:
        v = w.value.strip()
        v = v[1:-1] if v.startswith("[") and v.endswith("]") else v
        return [unquote(x.strip()) for x in v.split(",") if x.strip()]
    out = []
    for i in range(w.line + 1, w.end):
        ln = wf.lines[i].strip()
        if ln.startswith("- "):
            out.append(unquote(strip_comment(ln[2:])))
    return out


def _only_labeled(wf: Workflow) -> bool:
    """`pull_request_target` is declared with `types: [labeled]` only."""
    k = wf.top.get("on")
    if not k or k.value:
        return False
    prt = sub_keys(wf, k).get("pull_request_target")
    if not prt:
        return False
    t = sub_keys(wf, prt).get("types")
    return bool(t and re.sub(r"[\s\[\]'\"-]", "", t.value or "".join(wf.lines[t.line + 1:t.end])) == "labeled")


def check_pwn_request(wf: Workflow, path: str, siblings: dict[str, list[str]] | None = None) -> list[Finding]:
    """pull_request_target / workflow_run (and comment-driven) workflows that check out the PR's code.

    Running fork-controlled code in a job that has secrets or a write token lets any outside
    contributor take them ("pwn request"). Report only: the right fix is a design change.
    """
    triggers = [t for t in workflow_triggers(wf) if t in PWN_TRIGGERS]
    if "workflow_run" in triggers and siblings:
        # a workflow_run only sees fork code if the workflow it follows can be started by a PR
        up = upstream_workflows(wf)
        known = [siblings.get(u) for u in up]
        if up and all(k is not None for k in known) and not any(
                set(k) & set(PR_TRIGGERS + ("workflow_run",)) for k in known):
            triggers.remove("workflow_run")
    if not triggers:
        return []
    findings: list[Finding] = []
    top_env = wf.top.get("env")
    top_env_text = key_block_text(wf, top_env) if top_env else ""
    for job in wf.jobs:
        jif = job.keys.get("if")
        job_if = key_block_text(wf, jif) if jif else ""
        if SAME_REPO_RE.search(job_if) and "||" not in job_if:
            continue
        job_text = "".join(wf.lines[job.start:job.end]) + top_env_text
        for step in job.steps:
            sif = step.keys.get("if")
            step_if = key_block_text(wf, sif) if sif else ""
            if SAME_REPO_RE.search(step_if) and "||" not in step_if:
                continue
            hit_line, what = None, ""
            if re.match(r"^actions/checkout(@|$)", step.uses, re.I):
                for i in range(step.start, step.end):
                    if wf.mask[i] or is_blank_or_comment(wf.lines[i]):
                        continue
                    m = CHECKOUT_INPUT_RE.search(wf.lines[i].rstrip("\n"))
                    if m and UNTRUSTED_REF_RE.search(strip_comment(m.group(2))):
                        hit_line, what = i, f"`{m.group(1)}: {strip_comment(m.group(2))}`"
                        break
            else:
                rk = step.keys.get("run")
                if rk:
                    rm = RUN_CHECKOUT_RE.search("".join(wf.lines[rk.line:rk.end]))
                    if rm:
                        hit_line, what = rk.line, "`" + " ".join(rm.group(0).replace("`", "").replace('"', "").split())[:60] + "`"
            if hit_line is None:
                continue
            later = job.steps[step.index + 1:]
            runs = [s for s in later if "run" in s.keys or EXEC_ACTIONS_RE.match(s.uses)]
            if not runs and "run" in step.keys and BUILD_RE.search("".join(wf.lines[step.keys["run"].line:step.keys["run"].end])):
                runs = [step]
            secrets = sorted(set(re.findall(r"secrets\.(?!GITHUB_TOKEN\b)(\w+)", job_text)))
            inherit = bool(re.search(r"secrets:\s*inherit", job_text))
            pstate, writes = _perms(wf, job)
            if not (runs or secrets or inherit or writes):
                continue  # fork files are only read: nothing executes and nothing privileged is exposed
            why = []
            if runs:
                r0 = runs[0]
                why.append(f"then runs it (step at line {r0.start + 1})")
            if secrets or inherit:
                why.append("the job has secrets (" + (", ".join(secrets[:3]) + (", ..." if len(secrets) > 3 else "") if secrets else "secrets: inherit") + ")")
            if writes:
                why.append("write permissions (" + ", ".join(writes[:4]) + ")")
            elif pstate == "default":
                why.append("the job's token permissions are not restricted")
            notes = []
            gate_text = job_if + step_if
            if job.keys.get("environment"):
                notes.append("job uses an environment (check it requires approval)")
            if re.search(r"author_association|\bgithub\.actor\b|\bgithub\.triggering_actor\b|event\.sender|permission", gate_text, re.I):
                notes.append("gated on who triggered it (check the allowlist can't be bypassed)")
            if re.search(r"labels|label\.name|\blabeled\b", gate_text) or (
                    "pull_request_target" in triggers and _only_labeled(wf)):
                notes.append("gated on a label (check only trusted users can add it)")
            if re.search(r"allow-unsafe-pr-checkout\s*:\s*(true|\$\{\{)", "".join(wf.lines[step.start:step.end])):
                notes.append("allow-unsafe-pr-checkout is set: the risk was acknowledged")
            msg = (f"`{'`/`'.join(triggers)}` workflow checks out untrusted PR code ({what}) and " + "; ".join(why) +
                   ". Anything in that code can read the secrets/token (pwn request). "
                   "Check out only the base, or split into an unprivileged `pull_request` workflow plus a "
                   "`workflow_run` workflow that uses artifacts as data only" +
                   (" [notes: " + "; ".join(notes) + "]" if notes else ""))
            f = Finding(path, hit_line + 1, "pwn-request", "untrusted-checkout", msg, job.name)
            f.fixable = False  # report only
            findings.append(f)
    return findings


# --------------------------------------------------------------------------- floating-ref
#
# Pinning a workflow (or action) to a commit SHA only pins its YAML. If that workflow then checks
# out *other* code at a branch (`ref: master`, or `ref: ${{ inputs.action_ref }}` whose default is
# `master`) and runs it with publish secrets in scope, whoever controls that branch controls the
# release. This check reports those mutable-code trust edges. Report only.

VERSION_REF_RE = re.compile(r"^(?:refs/tags/)?v?\d[\w.+-]*$")
WILDCARD_REF_RE = re.compile(r"(?:^|[.\-_/])x$|\*", re.I)
REF_INPUT_RE = re.compile(r"(?:^|[_-])(?:ref|branch|rev|revision|commit|sha)(?:$|[_-])|[a-z](?:Ref|Branch|Revision)$", re.I)
CHECKOUT_USES_RE = re.compile(r"^[\w.-]+/[\w.-]*checkout[\w.-]*(?:/[^@\s]*)?@", re.I)
STRING_LITERAL_RE = re.compile(r"'([^']*)'")
INPUT_REF_RE = re.compile(r"(?<![\w.])inputs\.([A-Za-z_][\w-]*)")


def is_mutable_ref(ref: str) -> bool:
    """True for a branch-like ref: not a full commit SHA and not a version tag."""
    ref = ref.strip()
    if not ref or "${{" in ref or SHA_RE.match(ref) or re.match(r"^[0-9a-f]{40,64}$", ref):
        return False
    if ref.startswith("refs/pull/"):
        return False  # untrusted PR refs belong to the pwn-request check
    if VERSION_REF_RE.match(ref) and not WILDCARD_REF_RE.search(ref):
        return False
    return True


def workflow_call_inputs(wf: Workflow) -> dict[str, Key]:
    """{input name: its key} for `on: workflow_call: inputs:`."""
    on = wf.top.get("on")
    if not on or on.value:
        return {}
    wc = sub_keys(wf, on).get("workflow_call")
    if not wc:
        return {}
    inp = sub_keys(wf, wc).get("inputs")
    return sub_keys(wf, inp) if inp else {}


def input_default(wf: Workflow, k: Key) -> tuple[str | None, int | None]:
    d = sub_keys(wf, k).get("default")
    if not d or not d.value:
        return None, None
    return unquote(d.value), d.line


def resolve_ref(wf: Workflow, value: str, inputs: dict[str, Key]) -> tuple[str, str | None] | None:
    """(mutable branch the ref can resolve to, workflow_call input it came from) or None."""
    v = unquote(strip_comment(value).strip())
    if "${{" not in v:
        return (v, None) if is_mutable_ref(v) else None
    m = re.fullmatch(r"\$\{\{(.*?)\}\}", v, re.S)
    if not m:
        return None
    expr = m.group(1)
    for lit in STRING_LITERAL_RE.findall(expr):  # `inputs.x || 'master'`
        if is_mutable_ref(lit):
            return lit, None
    for name in INPUT_REF_RE.findall(expr):
        if name in inputs:
            default, _ = input_default(wf, inputs[name])
            if default is not None and is_mutable_ref(default):
                return default, name
    return None


def job_privileges(wf: Workflow, job: Job, top_env_text: str) -> list[str]:
    """What an attacker running code in this job could take."""
    text = "".join(wf.lines[job.start:job.end]) + top_env_text
    out = []
    secrets = sorted(set(re.findall(r"secrets\.(?!GITHUB_TOKEN\b)(\w+)", text)))
    if secrets:
        out.append("secrets (" + ", ".join(secrets[:3]) + (", ..." if len(secrets) > 3 else "") + ")")
    elif re.search(r"secrets:\s*inherit", text):
        out.append("secrets (inherit)")
    _, writes = _perms(wf, job)
    if writes:
        out.append("permissions (" + ", ".join(w + ": write" for w in writes[:4]) + (", ..." if len(writes) > 4 else "") + ")")
    return out


INTERPRETER_RE = re.compile(
    r"\b(?:node|nodejs|bash|sh|zsh|python3?|ruby|perl|php|npm|npx|pnpm|yarn|bun|deno|make|cmake|cargo|go|mvn|"
    r"gradle|java|dotnet|source|cd|pushd|pip3?|uv|poetry|pytest|tox)\b")


def runs_path(script: str, base: str) -> bool:
    """A run: script that executes something under the directory `base` (not one that only reads a file there)."""
    here = re.compile(r"(?<![\w.-])" + re.escape(base) + r"(?![\w-])")
    for line in script.splitlines():
        m = here.search(line)
        if not m:
            continue
        if INTERPRETER_RE.search(line) or re.match(r"^\s*(?:[\w.-]+=\S*\s+)*(?:\./|\.\./|/)?[\w./-]*" + re.escape(base) + r"/", line):
            return True
    return False


def executes_checkout(wf: Workflow, job: Job, step: Step, path: str | None) -> Step | None:
    """First later step that runs something from the checked-out code."""
    base = os.path.basename(os.path.normpath(path)) if path and path not in (".", "./") else None
    for s in job.steps[step.index + 1:]:
        run = s.keys.get("run")
        script = "".join(wf.lines[run.line:run.end]) if run else ""
        if base:
            wd = s.keys.get("working-directory")
            if (run and runs_path(script, base)) or (run and wd and base in wd.value.split("/")) \
                    or (s.uses.startswith("./") and base in s.uses.split("/")):
                return s
        elif (run and BUILD_RE.search(script)) or s.uses.startswith("./"):
            return s
    return None


def check_floating_ref(wf: Workflow, path: str) -> list[Finding]:
    findings: list[Finding] = []
    inputs = workflow_call_inputs(wf)
    top_env = wf.top.get("env")
    top_env_text = key_block_text(wf, top_env) if top_env else ""
    used_by_cross_repo: set[str] = set()

    for job in wf.jobs:
        priv = job_privileges(wf, job, top_env_text)
        for step in job.steps:
            if not CHECKOUT_USES_RE.match(step.uses):
                continue
            wk = step.keys.get("with")
            w = sub_keys(wf, wk) if wk else {}
            repo = unquote(strip_comment(w["repository"].value)) if "repository" in w else ""
            if (not repo or "github.repository" in repo or "github.event" in repo
                    or repo.lower() == os.environ.get("GITHUB_REPOSITORY", "").lower()):
                continue  # the workflow's own repo (or PR code: pwn-request); not a second trust root
            ref_k = w.get("ref")
            if ref_k:
                got = resolve_ref(wf, ref_k.value, inputs)
            else:
                got = ("the default branch", None)  # no ref: the other repo's default branch
            if not got:
                continue
            branch, inp = got
            ref_text = unquote(strip_comment(ref_k.value)) if ref_k else ""
            ck_path = unquote(strip_comment(w["path"].value)) if "path" in w else None
            ran = executes_checkout(wf, job, step, ck_path)
            if not priv:
                continue  # nothing privileged in reach (a plain unprivileged job): not this check's concern
            if inp:
                used_by_cross_repo.add(inp)
                src = f"`{ref_text}`, whose default is `{branch}`, a branch that can move"
            elif ref_k:
                src = f"`ref: {ref_text}`, a branch that can move"
            else:
                src = "no `ref:`, so its default branch, which can move"
            sev = "high" if ran else "medium"
            what = []
            if ran:
                what.append(f"then runs code from it (step at line {ran.start + 1})")
            what.append("the job has " + " and ".join(priv))
            msg = (f"{sev}: checks out another repository (`{repo}`) at {src}; " + " and ".join(what) +
                   ". Pinning the workflow that does this to a commit SHA does not pin this code: "
                   "whoever controls that branch controls what runs. Check it out at a full commit SHA "
                   "(and bump it deliberately, e.g. with Renovate/Dependabot)")
            f = Finding(path, (ref_k.line if ref_k else step.start) + 1, "floating-ref",
                        "floating-checkout-exec" if ran else "floating-checkout", msg, job.name)
            f.fixable = False
            findings.append(f)

    # `uses:` of an action / reusable workflow at a branch
    for job in wf.jobs:
        priv = job_privileges(wf, job, top_env_text)
        items = [(job.keys["uses"], "reusable workflow")] if "uses" in job.keys else []
        items += [(s.keys["uses"], "action") for s in job.steps if "uses" in s.keys]
        for k, kind in items:
            ref = unquote(k.value)
            parts = split_action_ref(ref)
            if not parts or not is_mutable_ref(parts[2]):
                continue
            sev = "high" if priv else "low"
            where = ("; it runs with " + " and ".join(priv)) if priv else ""
            msg = (f"{sev}: {kind} `{ref}` is referenced at the branch `{parts[2]}`, which changes without "
                   f"any change to this file{where}. Reference it at a full commit SHA")
            f = Finding(path, k.line + 1, "floating-ref", "floating-uses", msg, job.name)
            f.fixable = False
            findings.append(f)

    # workflow_call inputs that default to a branch
    body = "".join(wf.lines[min((j.start for j in wf.jobs), default=len(wf.lines)):])
    for name, k in inputs.items():
        default, dline = input_default(wf, k)
        if default is None or not REF_INPUT_RE.search(name) or not is_mutable_ref(default):
            continue
        if not re.search(r"inputs\." + re.escape(name) + r"(?![\w-])", body):
            continue  # declared but never used
        sev = "high" if name in used_by_cross_repo else "medium"
        use = "it selects the code another repository is checked out at, " if name in used_by_cross_repo else ""
        msg = (f"{sev}: workflow_call input `{name}` defaults to the branch `{default}`; {use}"
               "callers that pin this workflow to a SHA still get whatever that branch holds. "
               "Default it to a full commit SHA (or make it required)")
        f = Finding(path, (dline or k.line) + 1, "floating-ref", "floating-input-default", msg, None)
        f.fixable = False
        findings.append(f)
    return sorted(findings, key=lambda f: f.line)


# --------------------------------------------------------------------------- git + GitHub access
#
# The branch and history scans are strictly read-only: they only run git commands that read
# (ls-tree, cat-file, for-each-ref, rev-parse, log) and, as a fallback for branch contents, GET
# requests to the GitHub API. They never fetch, check out, write refs or files, or open anything.

WORKFLOWS_DIR = ".github/workflows"
DEFAULT_MAX_BRANCHES = 50
DEFAULT_MAX_COMMITS = 1000


def _git_env() -> dict:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"  # read-only: never take index.lock
    return env


def run_git(root: str, *args: str, input_bytes: bytes | None = None, timeout: int = 600) -> tuple[int, bytes]:
    try:
        p = subprocess.run(["git", "-c", "core.quotepath=off", "-C", root, *args], input=input_bytes,
                           capture_output=True, timeout=timeout, env=_git_env())
    except (OSError, subprocess.SubprocessError):
        return 127, b""
    return p.returncode, p.stdout


def git_out(root: str, *args: str) -> str | None:
    rc, out = run_git(root, *args)
    return out.decode("utf-8", "replace").strip() if rc == 0 else None


def git_toplevel(path: str) -> str | None:
    d = path if os.path.isdir(path) else (os.path.dirname(os.path.abspath(path)) or ".")
    if not os.path.isdir(d):
        return None
    return git_out(d, "rev-parse", "--show-toplevel")


def git_cat_blobs(root: str, specs: list[str]) -> list[bytes | None]:
    """Contents of many objects (<oid> or <rev>:<path>) in one 'git cat-file --batch'. None if missing."""
    if not specs:
        return []
    rc, out = run_git(root, "cat-file", "--batch", input_bytes=("\n".join(specs) + "\n").encode("utf-8"))
    res: list[bytes | None] = []
    pos = 0
    for _ in specs:
        nl = out.find(b"\n", pos)
        if nl < 0:
            res.append(None)
            continue
        header = out[pos:nl].decode("utf-8", "replace")
        pos = nl + 1
        parts = header.rsplit(" ", 2)
        if header.endswith(" missing") or len(parts) != 3 or not parts[2].isdigit():
            res.append(None)
            continue
        size = int(parts[2])
        body = out[pos:pos + size]
        pos += size + 1
        res.append(body if parts[1] == "blob" else None)
    return res


def _text(b: bytes | None) -> str:
    return (b or b"").decode("utf-8", "replace")


def is_shallow(root: str) -> bool:
    return git_out(root, "rev-parse", "--is-shallow-repository") == "true"


def github_api(path: str):
    """GET https://api.github.com/<path> -> (status, json). gh first (uses GH_TOKEN), then plain HTTPS."""
    if shutil.which("gh"):
        try:
            p = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", path],
                               capture_output=True, text=True, timeout=30)
            if p.returncode == 0:
                return 200, json.loads(p.stdout or "null")
            if "Not Found" in (p.stderr or "") or "HTTP 404" in (p.stderr or ""):
                return 404, None
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "workflow-autofix"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request("https://api.github.com/" + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, OSError, ValueError):
        return 0, None


SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def remote_slug(root: str) -> str | None:
    url = git_out(root, "remote", "get-url", "origin") or ""
    m = re.search(r"github\.com[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", url)
    return f"{m.group(1)}/{m.group(2)}" if m else None


# --------------------------------------------------------------------------- branch scan
#
# A workflow can be fixed on the default branch and still be live on a release / maintenance branch.
# Which copy runs depends on the trigger:
#   * push, pull_request, pull_request_target (and the review events) use the workflow file of the
#     branch they run on / that the PR targets, so an old release branch is still exposed when
#     people push to it or open PRs against it.
#   * schedule, workflow_run, issue_comment, issues, repository_dispatch, ... only ever run the
#     default branch's copy; a copy on another branch is dormant until it is merged or backported.

RELEASE_GLOBS = (
    "release", "release/*", "releases/*", "release-*", "release_*", "rel/*",
    "v[0-9]", "v[0-9][0-9]", "v[0-9]*.x", "v[0-9]*.[0-9]*", "[0-9]*.x", "[0-9]*.[0-9]*",
    "maint/*", "maintenance/*", "maintenance-*", "lts", "lts/*", "lts-*",
    "stable", "stable/*", "stable-*", "hotfix/*", "support/*",
)
DEFAULT_BRANCH_ONLY_TRIGGERS = frozenset({
    "schedule", "workflow_run", "issue_comment", "issues", "discussion", "discussion_comment",
    "repository_dispatch", "label", "milestone", "watch", "fork", "public", "page_build", "status"})


@dataclass
class BranchSelector:
    release: bool = False
    protected: bool = False
    all: bool = False
    recent_days: int | None = None
    globs: list = field(default_factory=list)
    excludes: list = field(default_factory=list)

    def matches(self, name: str, protected: bool | None, date: int | None, now: float) -> bool:
        from fnmatch import fnmatchcase
        if any(fnmatchcase(name, g) for g in self.excludes):
            return False
        if self.all:
            return True
        if self.release and any(fnmatchcase(name, g) for g in RELEASE_GLOBS):
            return True
        if any(fnmatchcase(name, g) for g in self.globs):
            return True
        if self.protected and protected:
            return True
        if self.recent_days is not None and date and now - date <= self.recent_days * 86400:
            return True
        return False


def parse_branch_selector(value: str) -> BranchSelector:
    """'release,protected,recent:30,hotfix/*,!release/old-*' -> BranchSelector.

    release     the usual release / maintenance / LTS names (see RELEASE_GLOBS)
    protected   branches with branch protection (needs the GitHub API)
    recent[:N]  branches whose last commit is at most N days old (default 90)
    all         every branch except the default branch
    <glob>      a shell-style pattern on the branch name (release/*, v*.x, ...); '!glob' excludes
    """
    sel = BranchSelector()
    tokens = [t for t in re.split(r"[,\s]+", (value or "").strip()) if t]
    if not tokens:
        tokens = ["release"]
    for t in tokens:
        low = t.lower()
        if t.startswith("!"):
            if len(t) == 1:
                raise ValueError("empty exclusion '!'")
            sel.excludes.append(t[1:])
        elif low == "release":
            sel.release = True
        elif low == "protected":
            sel.protected = True
        elif low == "all":
            sel.all = True
        elif low == "recent" or low.startswith("recent:"):
            days = low.partition(":")[2] or "90"
            if not days.isdigit() or int(days) < 1:
                raise ValueError(f"bad recent window '{t}' (use recent or recent:<days>)")
            sel.recent_days = int(days)
        else:
            sel.globs.append(t)
    return sel


@dataclass
class BranchRef:
    name: str
    sha: str | None
    ref: str | None          # a local git ref that can be read, or None (API only)
    date: int | None = None  # tip commit time, unix seconds
    protected: bool | None = None
    source: str = "git"


def local_branches(root: str) -> list[BranchRef]:
    """Branches as git knows them: remote-tracking refs first (origin before other remotes), then local ones."""
    rc, out = run_git(root, "for-each-ref", "--format=%(refname)%09%(objectname)%09%(committerdate:raw)",
                      "refs/remotes", "refs/heads")
    if rc != 0:
        return []
    remotes: dict[str, list[BranchRef]] = {}
    local: list[BranchRef] = []
    for ln in out.decode("utf-8", "replace").splitlines():
        parts = ln.split("\t")
        if len(parts) != 3:
            continue
        refname, sha, raw = parts
        try:
            date = int(raw.split()[0])
        except (ValueError, IndexError):
            date = None
        if refname.startswith("refs/heads/"):
            local.append(BranchRef(refname[len("refs/heads/"):], sha, refname, date))
        elif refname.startswith("refs/remotes/"):
            remote, _, name = refname[len("refs/remotes/"):].partition("/")
            if name and name != "HEAD":
                remotes.setdefault(remote, []).append(BranchRef(name, sha, refname, date))
    ordered: list[BranchRef] = []
    for r in sorted(remotes, key=lambda r: (r != "origin", r)):
        ordered += remotes[r]
    seen: dict[str, BranchRef] = {}
    for b in ordered + local:
        seen.setdefault(b.name, b)
    return list(seen.values())


def current_branch(root: str) -> str | None:
    return git_out(root, "symbolic-ref", "-q", "--short", "HEAD")


def detect_default_branch(root: str | None, explicit: str | None, names: set) -> str | None:
    if explicit:
        return explicit
    ev = os.environ.get("GITHUB_EVENT_PATH")
    if ev and os.path.isfile(ev):
        try:
            with open(ev, encoding="utf-8") as fh:
                d = (json.load(fh).get("repository") or {}).get("default_branch")
            if d:
                return d
        except (OSError, ValueError, AttributeError):
            pass
    if not root:
        return None
    head = git_out(root, "symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD")
    if head and head.startswith("origin/"):
        return head[len("origin/"):]
    for cand in ("main", "master"):
        if cand in names:
            return cand
    cfg = git_out(root, "config", "--get", "init.defaultBranch")
    if cfg and cfg in names:
        return cfg
    return current_branch(root)


class WorkflowSource:
    """Reads the workflow files of a branch, from local git when it has the ref, else from the GitHub API."""

    def __init__(self, root: str | None, slug: str | None, api, notices: list[str]):
        self.root, self.slug, self.api, self.notices = root, slug, api, notices
        self._trees: dict[str, dict] = {}
        self._blobs: dict[str, str] = {}

    def read(self, b: BranchRef):
        """-> (tree_id, {path: text}) or None when unreadable."""
        if b.ref and self.root:
            return self._from_git(b)
        if self.slug and self.api:
            return self._from_api(b)
        return None

    def _from_git(self, b: BranchRef):
        tree = git_out(self.root, "rev-parse", "--verify", "-q", f"{b.ref}:{WORKFLOWS_DIR}")
        if not tree:
            return "none", {}  # the branch has no workflows directory
        if tree in self._trees:
            return tree, self._trees[tree]
        rc, out = run_git(self.root, "ls-tree", "-r", "-z", b.ref, "--", WORKFLOWS_DIR)
        ents = []
        for rec in out.split(b"\0"):
            if not rec:
                continue
            meta, _, path = rec.partition(b"\t")
            fields = meta.decode("utf-8", "replace").split()
            p = path.decode("utf-8", "replace")
            if len(fields) == 3 and fields[1] == "blob" and p.count("/") == 2 \
                    and (p.endswith((".yml", ".yaml")) or os.path.basename(p) == LOCKFILE_NAME):
                ents.append((p, fields[2]))
        blobs = git_cat_blobs(self.root, [oid for _, oid in ents])
        files = {p: _text(c) for (p, _), c in zip(ents, blobs) if c is not None}
        self._trees[tree] = files
        return tree, files

    def _from_api(self, b: BranchRef):
        import base64
        from urllib.parse import quote
        st, listing = self.api(f"repos/{self.slug}/contents/{WORKFLOWS_DIR}?ref={quote(b.name, safe='')}")
        if st == 404:
            return "none", {}
        if st != 200 or not isinstance(listing, list):
            self.notices.append(f"could not list the workflows of branch '{b.name}' through the GitHub API (HTTP {st})")
            return None
        ents = sorted((e["path"], e.get("sha", "")) for e in listing
                      if isinstance(e, dict) and e.get("type") == "file"
                      and (str(e.get("path", "")).endswith((".yml", ".yaml"))
                           or os.path.basename(str(e.get("path", ""))) == LOCKFILE_NAME))
        tree = "api:" + ",".join(f"{p}={s}" for p, s in ents)
        if tree in self._trees:
            return tree, self._trees[tree]
        files = {}
        for p, sha in ents:
            if sha not in self._blobs:
                st, blob = self.api(f"repos/{self.slug}/git/blobs/{sha}")
                if st != 200 or not isinstance(blob, dict) or blob.get("encoding") != "base64":
                    self.notices.append(f"could not read {p} on branch '{b.name}' through the GitHub API (HTTP {st})")
                    continue
                self._blobs[sha] = base64.b64decode(blob.get("content", "")).decode("utf-8", "replace")
            files[p] = self._blobs[sha]
        self._trees[tree] = files
        return tree, files


def api_branches(api, slug: str, notices: list[str], only_protected: bool = False, limit: int = 500) -> list[BranchRef]:
    out: list[BranchRef] = []
    for page in range(1, 1 + (limit + 99) // 100):
        st, data = api(f"repos/{slug}/branches?per_page=100&page={page}" + ("&protected=true" if only_protected else ""))
        if st != 200 or not isinstance(data, list):
            notices.append(f"could not list branches through the GitHub API (HTTP {st})")
            break
        for e in data:
            if isinstance(e, dict) and e.get("name"):
                out.append(BranchRef(e["name"], (e.get("commit") or {}).get("sha"), None, None,
                                     True if only_protected else e.get("protected"), "api"))
        if len(data) < 100:
            break
    return out


def _norm_msg(msg: str) -> str:
    return re.sub(r"\blines? \d+", "line N", msg)


def _finding_key(f: Finding) -> tuple:
    return (f.file, f.check, f.code, f.job)


def stale_note(default: str, branch: str, triggers: list[str], file_gone: bool) -> str:
    live = [t for t in triggers if t not in DEFAULT_BRANCH_ONLY_TRIGGERS]
    dormant = [t for t in triggers if t in DEFAULT_BRANCH_ONLY_TRIGGERS]
    s = (f"fixed on {default} but still live on {branch}" if not file_gone else
         f"this workflow no longer exists on {default} but is still present on {branch}")
    if live:
        pr = [t for t in live if t.startswith("pull_request")]
        s += "; it runs from this branch for " + ", ".join(live)
        if pr:
            s += " (" + ", ".join(pr) + " use the workflow file of the branch the PR targets)"
    elif dormant:
        s += ("; its triggers (" + ", ".join(dormant) + ") only run the default branch's copy, so this one is dormant "
              f"until it is merged or backported into {default}")
    return s


def analyse_workflows(files: dict, checks, only_path: str | None = None) -> list[Finding]:
    """Findings for a {path: text} set of workflow files (siblings give workflow_run its context).

    An actions.lock in the set judges the pin findings; it is never analysed as a workflow."""
    lock = None
    wfs = {}
    for p, t in files.items():
        if os.path.basename(p) == LOCKFILE_NAME:
            lock = parse_actions_lock(t)
        else:
            wfs[p] = t
    sib = sibling_triggers(wfs)
    out: list[Finding] = []
    for p in sorted(wfs):
        if only_path and p != only_path:
            continue
        out += findings_for(wfs[p], p, checks, None, sib, lock)
    return out


def branch_scan(root: str | None, sel: BranchSelector, checks, *, default_branch: str | None = None,
                repo: str | None = None, offline: bool = False, api=None, max_branches: int = DEFAULT_MAX_BRANCHES,
                only_path: str | None = None, now: float | None = None):
    """Scan the workflow files of non-default branches. -> (findings, notices, summary).

    summary['available'] is False when there was no way to read any branch (not a git repo and no
    GitHub repo to ask)."""
    notices: list[str] = []
    now = now if now is not None else time.time()
    api = api if api is not None else github_api
    slug = repo or os.environ.get("GITHUB_REPOSITORY") or (remote_slug(root) if root else None)
    if slug and not SLUG_RE.match(slug):
        slug = None
    can_api = bool(slug) and not offline
    summary = {"available": True, "default": None, "scanned": [], "stale": 0}

    cands: dict[str, BranchRef] = {}
    current = None
    if root:
        for b in local_branches(root):
            cands[b.name] = b
        current = current_branch(root)
        if is_shallow(root):
            notices.append("this is a shallow clone, so other branches may be missing: use fetch-depth: 0 on "
                           "actions/checkout (or git fetch --unshallow --all)")
    api_listed = False
    default = detect_default_branch(root, default_branch, set(cands))
    others = [n for n in cands if n != default and n != current]
    if can_api and (not others or sel.protected):
        if not default_branch:
            st, info = api(f"repos/{slug}")
            if st == 200 and isinstance(info, dict) and info.get("default_branch"):
                default = info["default_branch"]
        listed = api_branches(api, slug, notices, only_protected=sel.protected)
        api_listed = bool(listed)
        for b in listed:
            if b.name in cands:
                if b.protected:
                    cands[b.name].protected = True
            elif b.name != default:
                cands[b.name] = b
        if sel.recent_days is not None:  # API branches carry no date: look up the tip commits (bounded)
            looked = 0
            for b in cands.values():
                if b.date is None and b.sha and b.source == "api" and looked < 60:
                    looked += 1
                    st, c = api(f"repos/{slug}/commits/{b.sha}")
                    try:
                        iso = c["commit"]["committer"]["date"]
                        b.date = int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
                    except (TypeError, KeyError, ValueError):
                        pass
    elif sel.protected:
        notices.append("the 'protected' selector needs the GitHub API (no GitHub repo known, or --offline); it was ignored")
    summary["default"] = default
    if not cands and not api_listed and not (root and git_out(root, "rev-parse", "--git-dir")):
        summary["available"] = False
        notices.append("branch scan: not a git repository and no GitHub repository to ask (use --repo OWNER/REPO)")
        return [], notices, summary
    if root and not [n for n in cands if n != default and n != current]:
        notices.append("branch scan: no other branches are visible in this checkout; use fetch-depth: 0 on "
                       "actions/checkout (or git fetch --all) so they can be scanned")

    chosen = [b for b in cands.values() if b.name != default and b.name != current
              and sel.matches(b.name, b.protected, b.date, now)]
    chosen.sort(key=lambda b: (-(b.date or 0), b.name))
    if len(chosen) > max_branches:
        notices.append(f"branch scan: {len(chosen)} branches matched; scanning the {max_branches} most recently "
                       "updated (raise --max-branches)")
        chosen = chosen[:max_branches]

    src = WorkflowSource(root, slug if can_api else None, api if can_api else None, notices)

    def analyse(files: dict) -> list[Finding]:
        return analyse_workflows(files, checks, only_path)

    base_keys: set | None = None
    base_files: dict = {}
    if default:
        bref = cands.get(default)
        if bref is None and can_api:
            bref = BranchRef(default, None, None, None, None, "api")
        got = src.read(bref) if bref else None
        if got:
            base_files = got[1]
            base_keys = {_finding_key(f) for f in analyse(base_files)}
        else:
            notices.append(f"branch scan: could not read the default branch '{default}', so 'fixed on default' cannot be judged")
    else:
        notices.append("branch scan: the default branch is unknown (use --default-branch), so 'fixed on default' cannot be judged")

    findings: list[Finding] = []
    cache: dict[str, list[Finding]] = {}
    texts: dict[str, dict] = {}
    for b in chosen:
        got = src.read(b)
        if got is None:
            notices.append(f"branch scan: could not read branch '{b.name}'")
            continue
        tree, files = got
        summary["scanned"].append(b.name)
        if tree not in cache:
            cache[tree] = analyse(files)
            texts[tree] = files
        for base in cache[tree]:
            f = Finding(base.file, base.line, base.check, base.code, base.message, base.job, False)
            f.branch = b.name
            f.info = {"branch": b.name}
            if base_keys is not None and _finding_key(base) not in base_keys:
                trig = workflow_triggers(parse(texts[tree][base.file]))
                gone = base.file not in base_files
                f.message = f"{base.message} [{stale_note(default, b.name, trig, gone)}]"
                f.info.update({"fixed_on_default": True, "default_branch": default, "triggers": trig,
                               "workflow_missing_on_default": gone})
                summary["stale"] += 1
            elif base_keys is not None:
                f.info.update({"fixed_on_default": False, "default_branch": default})
            findings.append(f)
    return findings, notices, summary


# --------------------------------------------------------------------------- history scan
#
# Report-only. (a) secrets that were ever committed under .github/workflows (high-signal formats, with
# entropy and placeholder checks); (b) past windows in which a pwn-request or injection pattern existed.
# Secret values are never stored in a finding or printed: only the type, a short SHA-256 fingerprint
# and the last 4 characters.

PLACEHOLDER_RE = re.compile(r"example|xxxxxx|your[_-]|dummy|placeholder|changeme|redacted|sample|<[^>]*>|\$\{|\*{4}", re.I)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_placeholder(v: str) -> bool:
    return bool(PLACEHOLDER_RE.search(v)) or len(set(v)) < 6


# (type, regex with the secret in group 1, minimum entropy of the secret, confidence)
SECRET_RULES = (
    ("github-token", re.compile(r"(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{36,255})(?![A-Za-z0-9])"), 3.5, "high"),
    ("github-fine-grained-token", re.compile(r"(?<![A-Za-z0-9_])(github_pat_[A-Za-z0-9_]{40,255})(?![A-Za-z0-9_])"), 3.5, "high"),
    ("aws-access-key-id", re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])"), 2.5, "high"),
    ("aws-secret-access-key", re.compile(r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), 4.0, "high"),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])(xox[abposr]-[A-Za-z0-9-]{10,72})"), 3.0, "high"),
    ("slack-webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Za-z0-9]{6,}/B[A-Za-z0-9]{6,}/[A-Za-z0-9]{20,})"), 3.0, "high"),
    ("stripe-live-key", re.compile(r"(?<![A-Za-z0-9_])((?:sk|rk)_live_[A-Za-z0-9]{20,99})"), 3.5, "high"),
    ("npm-token", re.compile(r"(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"), 3.5, "high"),
    ("pypi-token", re.compile(r"(?<![A-Za-z0-9_])(pypi-AgE[A-Za-z0-9_-]{50,})"), 3.5, "high"),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])"), 3.5, "high"),
    ("sendgrid-key", re.compile(r"(?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"), 3.5, "high"),
    ("dockerhub-token", re.compile(r"(?<![A-Za-z0-9_])(dckr_pat_[A-Za-z0-9_-]{27,})"), 3.5, "high"),
    ("url-credentials", re.compile(r"https?://[^/\s:@'\"]+:([^/\s@'\"]{8,})@"), 3.0, "medium"),
    ("generic-secret", re.compile(
        r"(?i)\b[A-Za-z0-9_.-]{0,40}(?:secret|token|passw(?:or)?d|api[_-]?key|apikey|private[_-]?key|auth[_-]?key|credential)[A-Za-z0-9_.-]{0,40}"
        r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+_=.-]{24,128})(?![A-Za-z0-9/+_=.-])"), 4.0, "medium"),
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----")
B64_BODY_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,}$")


@dataclass
class SecretHit:
    type: str
    digest: str         # full SHA-256 of the value (the value itself is never kept)
    last4: str | None   # None for private keys
    confidence: str

    @property
    def fingerprint(self) -> str:
        return f"sha256:{self.digest[:8]}" + (f"...{self.last4}" if self.last4 else "")


def _hit(kind: str, value: str, conf: str, tail: bool = True) -> SecretHit:
    return SecretHit(kind, hashlib.sha256(value.encode("utf-8", "replace")).hexdigest(),
                     value[-4:] if tail else None, conf)


def find_secrets(line: str, following: list[str] | None = None) -> list[SecretHit]:
    """Secrets in one added line, as redacted hits. 'following' = the next added lines (multi-line private keys)."""
    line = line[:4000]
    hits: list[SecretHit] = []
    taken: list[tuple[int, int]] = []
    for kind, rx, min_entropy, conf in SECRET_RULES:
        for m in rx.finditer(line):
            v = m.group(1)
            s, e = m.span(1)
            if any(s < b and a < e for a, b in taken):
                continue
            if looks_placeholder(v):
                continue
            body = v.split("_", 1)[1] if kind.startswith("github") and "_" in v else v
            if shannon(body) < min_entropy:
                continue
            if kind == "generic-secret":
                if (HEX_ONLY_RE.match(v) or v.startswith(("$", "/")) or not re.search(r"\d", v)
                        or not re.search(r"[A-Za-z]", v) or v.lower().startswith(("secrets.", "env.", "vars."))
                        or "uses:" in line):
                    continue
            taken.append((s, e))
            hits.append(_hit(kind, v, conf))
    pk = PRIVATE_KEY_RE.search(line)
    if pk:
        inline = re.split(r"-----END", line[pk.end():], maxsplit=1)[0]
        inline = re.sub(r"(\\n|\\r|\s|\")+", "\n", inline).strip()
        body_lines = [x for x in inline.split("\n") if x]
        if not body_lines or not all(B64_BODY_RE.match(x) for x in body_lines):
            body_lines = []
            for nxt in (following or [])[:120]:
                t = nxt.strip().strip("\"'")
                if t.startswith("-----END"):
                    break
                if B64_BODY_RE.match(t):
                    body_lines.append(t)
                elif body_lines or "${{" in t or t.startswith(("echo", "cat", "printf")):
                    break
        joined = "".join(body_lines)
        if len(joined) >= 40 and not looks_placeholder(joined) and shannon(joined) >= 3.8:
            hits.append(_hit("private-key", pk.group(1) + ":" + joined, "high", tail=False))
    return hits


def _log_stream(root: str, args: list[str]):
    """Yield the lines (bytes) of a git log run; never raises on bad output."""
    try:
        p = subprocess.Popen(["git", "-c", "core.quotepath=off", "-C", root, *args], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=_git_env())
    except OSError:
        return
    try:
        for ln in p.stdout:
            yield ln.rstrip(b"\n")
    finally:
        p.stdout.close()
        p.wait()


def _log_limits(since: str | None, max_commits: int | None) -> list[str]:
    a = []
    if since:
        a.append("--since=" + since)
    if max_commits:
        a.append(f"-n{int(max_commits)}")
    return a


def _record_secrets(found: dict, added: list, path: str, sha: str, date: str) -> None:
    """Scan the added lines of one file in one commit; remember the first commit of every distinct secret."""
    for i, ln in enumerate(added):
        for h in find_secrets(ln, added[i + 1:i + 121]):
            key = (h.type, h.digest)
            if key in found:
                found[key]["commits"].add(sha)
            else:
                found[key] = {"hit": h, "file": path, "commit": sha, "date": date, "commits": {sha}}


def history_secrets(root: str, since: str | None, max_commits: int | None, all_refs: bool):
    """Walk past commits (oldest first). -> ({(type, digest): first occurrence}, commits examined)."""
    args = ["log", "--no-merges", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--reverse", "-M",
            "--format=%x1e%H%x1f%cI"] + _log_limits(since, max_commits) + (["--all"] if all_refs else []) + ["--", WORKFLOWS_DIR]
    found: dict[tuple, dict] = {}
    n = 0
    cur: tuple[str, str] | None = None
    path: str | None = None
    in_header = True
    added: list[str] = []

    def flush():
        if cur and path and added:
            _record_secrets(found, added, path, cur[0], cur[1])

    for raw in _log_stream(root, args):
        line = raw.decode("utf-8", "replace")
        if line.startswith("\x1e"):
            flush()
            added = []
            sha, _, date = line[1:].partition("\x1f")
            cur, path, in_header = (sha, date), None, True
            n += 1
            continue
        if line.startswith("diff --git "):
            flush()
            added, path, in_header = [], None, True
            continue
        if in_header:
            if line.startswith("+++ "):
                p = line[4:].split("\t")[0]
                path = p[2:] if p.startswith("b/") else None
            elif line.startswith("@@"):
                in_header = False
            continue
        if line.startswith("+") and path:
            added.append(line[1:])
    flush()
    return found, n


def head_secret_digests(root: str) -> set:
    rc, out = run_git(root, "ls-tree", "-r", "-z", "HEAD", "--", WORKFLOWS_DIR)
    oids = []
    for rec in out.split(b"\0"):
        meta, _, _p = rec.partition(b"\t")
        f = meta.decode("utf-8", "replace").split()
        if len(f) == 3 and f[1] == "blob":
            oids.append(f[2])
    digests = set()
    for c in git_cat_blobs(root, oids):
        lines = _text(c).splitlines()
        for i, ln in enumerate(lines):
            for h in find_secrets(ln, lines[i + 1:i + 121]):
                digests.add((h.type, h.digest))
    return digests


def _timeline_windows(versions: list, last_path: str, wanted: tuple) -> list:
    """versions = [(label, date, text|None)] oldest first -> windows in which a finding signature was present."""
    windows: list = []
    open_w: dict = {}
    for label, date, text in versions:
        sigs: dict = {}
        if text:
            for f in findings_for(text, last_path, wanted, None, None):
                sigs.setdefault((f.check, f.code, f.job, _norm_msg(f.message)), f.message)
        for sg in list(open_w):
            if sg not in sigs:
                w = open_w.pop(sg)
                w["closed"] = {"commit": label, "date": date, "deleted": text is None}
                windows.append(w)
        for sg, msg in sigs.items():
            if sg not in open_w:
                open_w[sg] = {"file": last_path, "check": sg[0], "code": sg[1], "job": sg[2], "message": msg,
                              "opened": {"commit": None if label == "before-range" else label, "date": date,
                                         "before_range": label == "before-range"}, "closed": None}
    return windows + list(open_w.values())


def history_windows(root: str, checks, since: str | None, max_commits: int | None):
    """Periods in which a pwn-request / injection pattern existed in a workflow on HEAD's first-parent history.

    -> (windows, commits examined). A window's 'closed' is None while the pattern is still present at HEAD."""
    wanted = tuple(c for c in ("pwn-request", "injection") if c in checks)
    if not wanted:
        return [], 0
    args = ["log", "--first-parent", "-m", "--reverse", "--name-status", "-M", "--no-color",
            "--format=%x1e%H%x1f%cI"] + _log_limits(since, max_commits) + ["--", WORKFLOWS_DIR]
    events: list[tuple] = []  # (sha, date, status, path, old_path)
    commit = None
    n = 0
    for raw in _log_stream(root, args):
        line = raw.decode("utf-8", "replace")
        if line.startswith("\x1e"):
            sha, _, date = line[1:].partition("\x1f")
            commit = (sha, date)
            n += 1
            continue
        parts = line.split("\t")
        if commit and len(parts) >= 2 and parts[0][:1] in "AMDRCT":
            st = parts[0][:1]
            if st in "RC" and len(parts) >= 3:
                events.append((commit[0], commit[1], st, parts[2], parts[1]))
            else:
                events.append((commit[0], commit[1], st, parts[1], None))
    lineage: dict[str, str] = {}  # renames continue a file's timeline
    timelines: dict[str, list] = {}
    for sha, date, st, path, old in events:
        key = lineage.get(old, old) if old and st == "R" else lineage.get(path, path)
        lineage[path] = key
        timelines.setdefault(key, []).append((sha, date, st, path, old))
    windows = []
    for key, tl in timelines.items():
        last_path = tl[-1][3]
        if not last_path.endswith((".yml", ".yaml")):
            continue
        # version 0 = the file just before the first examined commit (the range may start mid-history)
        first_sha, _, first_st, first_path, first_old = tl[0]
        specs: list[str | None] = [None if first_st == "A" else f"{first_sha}^:{first_old or first_path}"]
        specs += [None if st == "D" else f"{sha}:{p}" for sha, _, st, p, _ in tl]
        got = iter(git_cat_blobs(root, [s for s in specs if s]))
        texts = [_text(next(got)) if s else None for s in specs]
        versions = [("before-range", None, texts[0])] + [(sha, date, t) for (sha, date, _, _, _), t in zip(tl, texts[1:])]
        windows += _timeline_windows(versions, last_path, wanted)
    return windows, n


def _short(sha: str | None) -> str:
    return (sha or "")[:7]


def _days(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    try:
        end = datetime.fromisoformat(b.replace("Z", "+00:00"))
        return max(0, (end - datetime.fromisoformat(a.replace("Z", "+00:00"))).days)
    except (TypeError, ValueError):
        return None


def history_scan(root: str, checks, *, since: str | None = None, max_commits: int | None = None,
                 all_refs: bool = False):
    """Report-only history findings. -> (findings, notices, summary)."""
    notices: list[str] = []
    cap = max_commits or (None if since else DEFAULT_MAX_COMMITS)
    if is_shallow(root):
        notices.append("this is a shallow clone, so the history is incomplete: use fetch-depth: 0 on "
                       "actions/checkout (or git fetch --unshallow)")
    found, n_commits = history_secrets(root, since, cap, all_refs)
    present = head_secret_digests(root) if found else set()
    windows, n_win = history_windows(root, checks, since, cap)
    findings = history_findings(found, present, windows)
    if cap and (n_commits >= cap or n_win >= cap):
        notices.append(f"history scan: stopped at {cap} commits that touched {WORKFLOWS_DIR}; older commits were not "
                       "examined (use --since or a larger --max-commits)")
    return findings, notices, {"commits": n_commits, "secrets": sum(1 for f in findings if f.check == "history-secret"),
                               "windows": len(windows)}


def history_findings(found: dict, present: set, windows: list) -> list:
    """Redacted, report-only findings for the secrets and pattern windows a history scan collected."""
    findings: list[Finding] = []
    for (kind, digest), d in sorted(found.items(), key=lambda kv: (kv[1]["date"], kv[0])):
        h: SecretHit = d["hit"]
        still = (kind, digest) in present
        extra = len(d["commits"]) - 1
        msg = (f"a {kind} (fingerprint {h.fingerprint}) was committed to {d['file']} in {_short(d['commit'])} "
               f"on {d['date']}" + (f" and appears in {extra} later commit(s)" if extra else "")
               + ("; it is still in the current tree" if still
                  else "; it has since been removed from the tree but is still in the git history")
               + ". Treat it as exposed: revoke/rotate it. Deleting it from the file does not remove it from history")
        f = Finding(d["file"], 0, "history-secret", kind, msg, None, False)
        f.history = True
        f.info = {"secret_type": kind, "fingerprint": h.fingerprint, "confidence": h.confidence, "commit": d["commit"],
                  "date": d["date"], "later_commits": extra, "still_in_tree": still, "rotate": True}
        findings.append(f)
    for w in sorted(windows, key=lambda w: ((w["opened"]["date"] or ""), w["file"])):
        o, c = w["opened"], w["closed"]
        start = "before the scanned range" if o["before_range"] else f"{_short(o['commit'])} ({o['date']})"
        if c is None:
            span = f"since {start}; still present at HEAD (also reported by the normal check)"
        else:
            end = f"{_short(c['commit'])} ({c['date']})" + ("; the workflow was deleted" if c["deleted"] else "")
            d = _days(o["date"], c["date"])
            span = f"from {start} until it was removed in {end}" + (f" ({d} day(s))" if d is not None else "")
        f = Finding(w["file"], 0, "history-pattern", w["code"], f"a {w['check']} pattern existed {span}: {w['message']}",
                    w["job"], False)
        f.history = True
        f.info = {"pattern": w["check"], "opened_commit": o["commit"], "opened_date": o["date"],
                  "opened_before_range": o["before_range"], "closed_commit": c["commit"] if c else None,
                  "closed_date": c["date"] if c else None, "status": "open" if c is None else "closed"}
        findings.append(f)
    return findings

# --------------------------------------------------------------------------- history via the API
#
# For repos that are not cloned (multi-repo mode): the same two history questions, answered from the
# commit list, each commit's patch and the file contents at that commit. Read-only GET requests, and
# bounded: DEFAULT_API_MAX_COMMITS commits per repo unless --max-commits says otherwise.

DEFAULT_API_MAX_COMMITS = 30


def _iso_since(since: str | None) -> str | None:
    if not since:
        return None
    try:
        d = datetime.fromisoformat(since.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def history_scan_api(api, slug: str, checks, *, since: str | None = None, max_commits: int | None = None,
                     present_files: dict | None = None):
    """History findings for OWNER/REPO read through the GitHub API (report only). -> (findings, notices, summary)."""
    import base64
    notices: list[str] = []
    cap = max_commits or DEFAULT_API_MAX_COMMITS
    q = f"repos/{slug}/commits?path={WORKFLOWS_DIR}&per_page={min(cap, 100)}"
    iso = _iso_since(since)
    if since and not iso:
        notices.append(f"{slug}: --since '{since}' is not an ISO date (YYYY-MM-DD); it was ignored for the API history scan")
    if iso:
        q += "&since=" + iso
    st, listing = api(q)
    if st != 200 or not isinstance(listing, list):
        notices.append(f"{slug}: could not list the commits that touched {WORKFLOWS_DIR} (HTTP {st})")
        return [], notices, {"commits": 0, "secrets": 0, "windows": 0}
    if len(listing) >= cap:
        notices.append(f"{slug}: history scan stopped at {cap} commits that touched {WORKFLOWS_DIR} (use --since or --max-commits)")
    commits = [c for c in reversed(listing[:cap]) if isinstance(c, dict) and c.get("sha")]
    wanted = tuple(c for c in ("pwn-request", "injection") if c in checks)
    found: dict = {}
    events: list = []
    parent_of: dict = {}
    for c in commits:
        st, d = api(f"repos/{slug}/commits/{c['sha']}")
        if st != 200 or not isinstance(d, dict):
            notices.append(f"{slug}: could not read commit {c['sha'][:7]} (HTTP {st})")
            continue
        date = ((d.get("commit") or {}).get("committer") or {}).get("date") or ""
        parents = d.get("parents") or []
        parent_of[c["sha"]] = parents[0].get("sha") if parents else None
        for fl in d.get("files") or []:
            name = str(fl.get("filename", ""))
            if not name.startswith(WORKFLOWS_DIR + "/"):
                continue
            if len(parents) <= 1 and fl.get("patch"):
                added = [ln[1:] for ln in str(fl["patch"]).splitlines() if ln.startswith("+") and not ln.startswith("+++")]
                _record_secrets(found, added, name, c["sha"], date)
            if name.endswith((".yml", ".yaml")) and name.count("/") == 2:
                status = {"added": "A", "removed": "D", "renamed": "R", "copied": "C"}.get(fl.get("status"), "M")
                events.append((c["sha"], date, status, name, fl.get("previous_filename")))
    cache: dict = {}

    def content(ref: str, path: str):
        if (ref, path) not in cache:
            from urllib.parse import quote
            st, blob = api(f"repos/{slug}/contents/{quote(path)}?ref={ref}")
            ok = st == 200 and isinstance(blob, dict) and blob.get("encoding") == "base64"
            cache[(ref, path)] = base64.b64decode(blob.get("content", "")).decode("utf-8", "replace") if ok else None
        return cache[(ref, path)]

    windows: list = []
    if wanted:
        lineage: dict = {}
        timelines: dict = {}
        for sha, date, st, path, old in events:
            key = lineage.get(old, old) if old and st == "R" else lineage.get(path, path)
            lineage[path] = key
            timelines.setdefault(key, []).append((sha, date, st, path, old))
        for tl in timelines.values():
            first_sha, _, first_st, first_path, first_old = tl[0]
            before = None
            if first_st != "A" and parent_of.get(first_sha):
                before = content(parent_of[first_sha], first_old or first_path)
            versions = [("before-range", None, before)]
            for sha, date, st, p, _o in tl:
                versions.append((sha, date, None if st == "D" else content(sha, p)))
            windows += _timeline_windows(versions, tl[-1][3], wanted)
    present: set = set()
    if found:
        for text in (present_files or {}).values():
            lines = text.splitlines()
            for i, ln in enumerate(lines):
                for h in find_secrets(ln, lines[i + 1:i + 121]):
                    present.add((h.type, h.digest))
    findings = history_findings(found, present, windows)
    return findings, notices, {"commits": len(commits), "secrets": sum(1 for f in findings if f.check == "history-secret"),
                               "windows": len(windows)}


# --------------------------------------------------------------------------- multi-repo scan
#
# --org OWNER / --repos-file FILE: list the repos through the GitHub API and read each one's workflows
# without cloning anything. Report only: nothing is written to, forked from or opened against any repo.
#   * archived (and disabled) repos are skipped: they cannot take a fix
#   * forks are skipped unless --include-forks
#   * repos with no push for --min-pushed-days (default 365) are "inactive": skipped unless
#     --include-inactive, and then every finding carries an "[inactive repo ...]" marker
# It combines with --branches (each repo's other branches) and --history (each repo's recent history).

DEFAULT_MIN_PUSHED_DAYS = 365
DEFAULT_MAX_REPOS = 100


@dataclass
class RepoInfo:
    slug: str
    default_branch: str | None
    archived: bool = False
    fork: bool = False
    disabled: bool = False
    pushed_at: str | None = None
    size: int | None = None

    def pushed_ts(self) -> float | None:
        try:
            return datetime.strptime(self.pushed_at or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None


def repo_info(d) -> RepoInfo | None:
    if not isinstance(d, dict) or not SLUG_RE.match(str(d.get("full_name", ""))):
        return None
    return RepoInfo(d["full_name"], d.get("default_branch"), bool(d.get("archived")), bool(d.get("fork")),
                    bool(d.get("disabled")), d.get("pushed_at"), d.get("size"))


class ApiClient:
    """Wraps an API callable: counts requests and notices when GitHub refuses (rate limit / no access)."""

    def __init__(self, api):
        self.api, self.calls, self.refused = api, 0, 0

    def __call__(self, path: str):
        self.calls += 1
        st, data = self.api(path)
        if st in (403, 429):
            self.refused += 1
        return st, data


def parse_repos_file(text: str) -> tuple[list[str], list[str]]:
    """One repo per line: OWNER/REPO or a github.com URL; '#' starts a comment. -> (slugs, bad lines)."""
    slugs, bad = [], []
    for raw in text.splitlines():
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            continue
        m = re.match(r"^(?:https?://github\.com/|git@github\.com:)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$", ln)
        if m:
            slugs.append(f"{m.group(1)}/{m.group(2)}")
        else:
            bad.append(ln)
    return list(dict.fromkeys(slugs)), bad


def list_owner_repos(api, owner: str, notices: list[str], limit: int = 500) -> list[RepoInfo]:
    """An organization's repos, or (when it is a user) the user's repos. Newest push first."""
    for base in (f"orgs/{owner}/repos", f"users/{owner}/repos"):
        out: list[RepoInfo] = []
        not_found = False
        for page in range(1, 1 + (limit + 99) // 100):
            st, data = api(f"{base}?per_page=100&sort=pushed&page={page}")
            if st == 404 and page == 1:
                not_found = True
                break
            if st != 200 or not isinstance(data, list):
                notices.append(f"{owner}: could not list repositories through the GitHub API (HTTP {st})"
                               + (" - rate limit or no access; set GH_TOKEN" if st in (403, 429) else ""))
                return out
            out += [i for i in (repo_info(d) for d in data) if i]
            if len(data) < 100:
                break
        if not not_found:
            return out
    notices.append(f"{owner}: no organization or user with that name was found")
    return []


def _tag_repo(f: Finding, info: RepoInfo, inactive: bool) -> Finding:
    f.repo = info.slug
    extra = {"repo": info.slug, "repo_inactive": inactive, "repo_pushed_at": info.pushed_at}
    f.info = dict(f.info or {}, **extra)
    if inactive:
        f.message += f" [inactive repo: last push {(info.pushed_at or 'unknown')[:10]}]"
    return f


def multi_repo_scan(owners: list[str], slugs: list[str], checks, sel: BranchSelector | None, *,
                    include_inactive: bool = False, min_pushed_days: int = DEFAULT_MIN_PUSHED_DAYS,
                    include_forks: bool = False, max_repos: int = DEFAULT_MAX_REPOS,
                    max_branches: int = DEFAULT_MAX_BRANCHES, history: bool = False, since: str | None = None,
                    max_commits: int | None = None, api=None, now: float | None = None):
    """Scan many repos through the API. -> (findings, notices, notes, summary)."""
    notices: list[str] = []
    notes: list[str] = []
    now = now if now is not None else time.time()
    client = ApiClient(api if api is not None else github_api)
    infos: dict[str, RepoInfo] = {}
    for o in owners:
        for i in list_owner_repos(client, o, notices):
            infos.setdefault(i.slug, i)
    for s in slugs:
        if s in infos:
            continue
        st, d = client(f"repos/{s}")
        i = repo_info(d) if st == 200 else None
        if i:
            infos[s] = i
        else:
            notices.append(f"{s}: could not read this repository (HTTP {st})")
    skipped = {"archived": [], "fork": [], "inactive": [], "empty": []}
    todo: list[tuple[RepoInfo, bool]] = []
    for i in sorted(infos.values(), key=lambda i: (-(i.pushed_ts() or 0), i.slug)):
        if i.archived or i.disabled:
            skipped["archived"].append(i.slug)
            continue
        if i.fork and not include_forks:
            skipped["fork"].append(i.slug)
            continue
        if i.size == 0 or not i.default_branch:
            skipped["empty"].append(i.slug)
            continue
        ts = i.pushed_ts()
        inactive = ts is None or (now - ts) > min_pushed_days * 86400
        if inactive and not include_inactive:
            skipped["inactive"].append(i.slug)
            continue
        todo.append((i, inactive))
    if len(todo) > max_repos:
        notices.append(f"{len(todo)} repositories qualify; scanning the {max_repos} most recently pushed (raise --max-repos)")
        todo = todo[:max_repos]

    findings: list[Finding] = []
    scanned = 0
    for info, inactive in todo:
        if client.refused:
            notices.append("the GitHub API refused a request (HTTP 403/429: rate limit or no access); stopped early. "
                           "Set GH_TOKEN (or use gh auth login) for a higher limit, or lower --max-repos")
            break
        src = WorkflowSource(None, info.slug, client, notices)
        got = src.read(BranchRef(info.default_branch, None, None, None, None, "api"))
        files = got[1] if got else {}
        scanned += 1
        for base in analyse_workflows(files, checks):
            f = Finding(base.file, base.line, base.check, base.code, base.message, base.job, False)
            findings.append(_tag_repo(f, info, inactive))
        if sel is not None:
            bf, bn, _bs = branch_scan(None, sel, checks, default_branch=info.default_branch, repo=info.slug,
                                      api=client, max_branches=max_branches, now=now)
            notices += [f"{info.slug}: {n}" for n in bn]
            findings += [_tag_repo(f, info, inactive) for f in bf]
        if history:
            hf, hn, _hs = history_scan_api(client, info.slug, checks, since=since, max_commits=max_commits,
                                           present_files=files)
            notices += hn
            findings += [_tag_repo(f, info, inactive) for f in hf]
    parts = [f"scanned {scanned} of {len(infos)} repositories ({sum(1 for _, ia in todo[:scanned] if ia)} inactive)"]
    for k, label in (("archived", "archived/disabled"), ("fork", "forks"), ("inactive", f"no push in {min_pushed_days} days"),
                     ("empty", "empty")):
        if skipped[k]:
            parts.append(f"skipped {len(skipped[k])} {label} (" + ", ".join(skipped[k][:5]) + (", ..." if len(skipped[k]) > 5 else "") + ")")
    notes.append("multi-repo scan: " + "; ".join(parts) + f"; {client.calls} API request(s)")
    summary = {"listed": len(infos), "scanned": scanned, "skipped": {k: len(v) for k, v in skipped.items()},
               "requests": client.calls}
    return findings, notices, notes, summary


# --------------------------------------------------------------------------- driver


def _job_lookup(wf: Workflow):
    def f(i):
        for j in wf.jobs:
            if j.start <= i < j.end:
                return j.name
        return None
    return f


def analyze(text: str, path: str, checks=ALL_CHECKS, resolver: Resolver | None = None, siblings=None,
            lock: ActionsLock | None = None):
    """Return (findings, fixed_text). `resolver=None` means: don't resolve pins (check mode).
    `lock` is the directory's actions.lock, when there is one: references it pins are not findings."""
    findings: list[Finding] = []
    new = text
    if "injection" in checks:
        wf = parse(new)
        fs, edits, inserts = check_injection(wf, path)
        findings += fs
        new = _apply(wf.lines, {}, edits, inserts)
    if "credentials" in checks:
        wf = parse(new)
        fs, inserts = check_credentials(wf, path)
        findings += fs
        new = _apply(wf.lines, {}, {}, inserts)
    if "pin" in checks:
        wf = parse(new)
        fs, line_edits = check_pin(wf, path, resolver, lock)
        findings += fs
        new = _apply(wf.lines, line_edits, {}, [])
    if "pwn-request" in checks:
        findings += check_pwn_request(parse(text), path, siblings)  # report only: lines refer to the original text
    if "floating-ref" in checks:
        findings += check_floating_ref(parse(text), path)  # report only: lines refer to the original text
    if text and not text.endswith("\n") and new.endswith("\n"):
        new = new[:-1]  # parse() adds a final newline; keep the file's original ending
    return findings, new


def _apply(lines, line_repl: dict, span_edits: dict, inserts: list) -> str:
    out = list(lines)
    for li, spans in span_edits.items():
        s = out[li]
        for a, b, rep in sorted(spans, reverse=True):
            s = s[:a] + rep + s[b:]
        out[li] = s
    for li, rep in line_repl.items():
        out[li] = rep
    for at, block in sorted(inserts, key=lambda x: x[0], reverse=True):
        out[at:at] = block
    return "".join(out)


def findings_for(text: str, path: str, checks, resolver, siblings=None, lock: ActionsLock | None = None):
    """Findings with line numbers from the original text (each check run on the original)."""
    out = []
    for c in ALL_CHECKS:
        if c in checks:
            fs, _ = analyze(text, path, (c,), resolver, siblings, lock)
            out += fs
    return out


def workflow_files(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root] if root.endswith((".yml", ".yaml")) else []
    wf = os.path.join(root, ".github", "workflows")
    if os.path.isdir(root) and os.path.basename(os.path.normpath(root)) == "workflows":
        wf = root
    elif not os.path.isdir(wf):
        if os.path.isdir(root) and not os.path.isdir(os.path.join(root, ".github")):
            wf = root
        else:
            return []
    return [os.path.join(wf, n) for n in sorted(os.listdir(wf)) if n.endswith((".yml", ".yaml"))]


def rel(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:
        return path


def parse_checks(value: str) -> tuple[str, ...]:
    items = [c.strip().lower() for c in (value or "").split(",") if c.strip()]
    if not items or items == ["all"]:
        return ALL_CHECKS
    bad = [c for c in items if c not in ALL_CHECKS]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown check(s): {', '.join(bad)} (use {', '.join(ALL_CHECKS)})")
    return tuple(c for c in ALL_CHECKS if c in items)


def _git_roots(paths: list[str]) -> dict:
    """{repo toplevel: only_path or None} for the repos the given paths live in."""
    roots: dict = {}
    for p in paths:
        top = git_toplevel(p)
        if not top:
            continue
        only = os.path.relpath(os.path.abspath(p), top).replace(os.sep, "/") if os.path.isfile(p) else None
        roots[top] = None if (top in roots and roots[top] is None) or only is None else only
    return roots


def _annotation(x: Finding, warn_only: bool) -> str:
    if x.history:
        msg, level = f"{x.location()}: {x.message}", "warning"  # report-only: never an error
    elif x.branch or x.repo:
        msg, level = f"{x.location()}: {x.message}", "warning" if warn_only else "error"
    else:
        msg, level = x.message, "warning" if warn_only else "error"
    msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if x.history or x.branch or x.repo:  # not a file of this checkout: no file/line
        return f"::{level} title=workflow-autofix {x.check}::{msg}"
    return f"::{level} file={x.file},line={x.line},title=workflow-autofix {x.check}::{msg}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="workflow-autofix",
        description="Find and fix unpinned actions, script injection and persisted checkout credentials, "
                    "and report pwn requests and floating-ref code in GitHub Actions workflows. Optionally also scan other "
                    "branches (--branches), past commits (--history) and whole orgs (--org). Edits local files only "
                    "(fix mode); never pushes or opens PRs.")
    ap.add_argument("mode", choices=["check", "diff", "fix"],
                    help="check: report (exit 1 on findings, offline); diff: print the safe fixes; fix: write them locally")
    ap.add_argument("paths", nargs="*", default=None, help="repo root(s), workflows dir(s) or workflow file(s) (default: .)")
    ap.add_argument("--checks", type=parse_checks, default=ALL_CHECKS,
                    help="comma list of: pin, injection, credentials, pwn-request, floating-ref (default: all)")
    ap.add_argument("--json", action="store_true", help="machine-readable findings")
    ap.add_argument("--github", action="store_true", help="emit GitHub annotations (automatic when GITHUB_ACTIONS=true)")
    ap.add_argument("--warn-only", action="store_true", help="check mode: annotate as warnings and exit 0")
    ap.add_argument("--offline", action="store_true", help="diff/fix: don't resolve tags; branch scan: don't use the GitHub API")
    ap.add_argument("--sha-map", metavar="FILE",
                    help="JSON {\"owner/repo@tag\": \"<sha>\"} used before the GitHub API (air-gapped use and tests)")
    g = ap.add_argument_group("branch scan", "also scan .github/workflows on other branches (read-only; report each finding with its branch)")
    g.add_argument("--branches", action="store_true",
                   help="scan non-default branches that can still run workflows (default selector: release)")
    g.add_argument("--branch-glob", metavar="SELECTOR", action="append",
                   help="which branches (implies --branches): comma list of release, protected, recent[:DAYS], all, "
                        "or globs such as 'release/*,v*.x,hotfix/*'; '!glob' excludes. Default: release")
    g.add_argument("--max-branches", type=int, default=DEFAULT_MAX_BRANCHES, metavar="N",
                   help=f"scan at most N matching branches, newest first (default {DEFAULT_MAX_BRANCHES})")
    g.add_argument("--default-branch", metavar="NAME", help="the default branch (auto-detected otherwise)")
    g.add_argument("--repo", metavar="OWNER/REPO", help="GitHub repo to ask when other branches are not in the checkout (default: origin / GITHUB_REPOSITORY)")
    h = ap.add_argument_group("history scan", "walk past commits that touched .github/workflows (report only: no fix, never fails the check unless --fail-on-history)")
    h.add_argument("--history", action="store_true", help="report secrets that were ever committed and past pwn-request / injection windows")
    h.add_argument("--since", metavar="DATE", help="only commits since DATE (anything git accepts, e.g. 2025-01-01)")
    h.add_argument("--max-commits", type=int, metavar="N", help=f"examine at most N commits that touched the workflows (default {DEFAULT_MAX_COMMITS}, or {DEFAULT_API_MAX_COMMITS} per repo with --org)")
    h.add_argument("--history-all-refs", action="store_true", help="walk every ref (all branches and tags), not just HEAD, for secrets")
    h.add_argument("--fail-on-history", action="store_true", help="exit 1 on history findings too")
    m = ap.add_argument_group("multi-repo scan", "scan many repos through the GitHub API without cloning (report only)")
    m.add_argument("--org", metavar="OWNER", action="append", help="scan every repo of this organization or user (repeatable)")
    m.add_argument("--repos-file", metavar="FILE", action="append", help="scan the repos listed in FILE (OWNER/REPO or URL per line)")
    m.add_argument("--include-inactive", action="store_true", help="also scan repos with no push for --min-pushed-days (marked as inactive)")
    m.add_argument("--min-pushed-days", type=int, metavar="N", help=f"a repo is inactive after N days without a push (default {DEFAULT_MIN_PUSHED_DAYS})")
    m.add_argument("--include-forks", action="store_true", help="also scan forks")
    m.add_argument("--max-repos", type=int, default=DEFAULT_MAX_REPOS, metavar="N", help=f"scan at most N repos, most recently pushed first (default {DEFAULT_MAX_REPOS})")
    ap.add_argument("--version", action="version", version=f"workflow-autofix {__version__}")
    args = ap.parse_args(argv)

    sel = None
    if args.branches or args.branch_glob:
        try:
            sel = parse_branch_selector(",".join(args.branch_glob or ["release"]))
        except ValueError as e:
            ap.error(str(e))
    if not args.history and (args.since or args.max_commits is not None or args.history_all_refs or args.fail_on_history):
        ap.error("--since, --max-commits, --history-all-refs and --fail-on-history need --history")
    if args.max_commits is not None and args.max_commits < 1:
        ap.error("--max-commits must be at least 1")
    if args.max_branches < 1 or args.max_repos < 1 or (args.min_pushed_days is not None and args.min_pushed_days < 1):
        ap.error("--max-branches, --max-repos and --min-pushed-days must be at least 1")
    multi = bool(args.org or args.repos_file)
    if not multi and (args.include_inactive or args.include_forks or args.min_pushed_days is not None):
        ap.error("--include-inactive, --include-forks and --min-pushed-days need --org or --repos-file")
    if multi and args.mode != "check":
        ap.error("--org / --repos-file only report; use the check mode")
    if multi and args.offline:
        ap.error("--org / --repos-file need the GitHub API; remove --offline")
    repo_slugs: list[str] = []
    for rf in args.repos_file or []:
        try:
            with open(rf, encoding="utf-8") as fh:
                slugs, bad = parse_repos_file(fh.read())
        except OSError as e:
            ap.error(f"cannot read --repos-file {rf}: {e.strerror}")
        if bad:
            ap.error(f"{rf}: not a repository (use OWNER/REPO or a github.com URL): {bad[0]}")
        repo_slugs += slugs

    annotate = args.github or os.environ.get("GITHUB_ACTIONS") == "true"
    scan_local = not multi or bool(args.paths)
    files: list[str] = []
    if scan_local:
        for p in args.paths or ["."]:
            files.extend(workflow_files(p))
    files = list(dict.fromkeys(files))
    if not files and not (sel or args.history or multi):
        if args.json:
            print("[]")
        else:
            print("workflow-autofix: no workflow files found under .github/workflows/")
        return 0

    resolver = None
    if args.mode in ("diff", "fix"):
        sha_map = {}
        if args.sha_map:
            with open(args.sha_map, encoding="utf-8") as fh:
                sha_map = json.load(fh)
        resolver = Resolver(sha_map, offline=args.offline)

    siblings = None
    if "pwn-request" in args.checks and files:
        # let a workflow_run check see which triggers the workflow it follows has
        texts: dict[str, str] = {}
        for d in {os.path.dirname(f) or "." for f in files}:
            for n in sorted(os.listdir(d)):
                if n.endswith((".yml", ".yaml")):
                    try:
                        with open(os.path.join(d, n), encoding="utf-8") as fh:
                            texts[rel(os.path.join(d, n))] = fh.read()
                    except (OSError, UnicodeDecodeError):
                        pass
        siblings = sibling_triggers(texts)
    notices: list[str] = []
    locks: dict[str, ActionsLock | None] = {}

    def lock_for(path: str) -> ActionsLock | None:
        d = os.path.dirname(os.path.abspath(path))
        if d not in locks:
            locks[d], problem = load_actions_lock(os.path.join(d, LOCKFILE_NAME))
            if problem:
                notices.append(problem)
        return locks[d]

    all_findings: list[Finding] = []
    changed: list[str] = []
    for f in files:
        with open(f, encoding="utf-8") as fh:
            text = fh.read()
        lock = lock_for(f)
        all_findings += findings_for(text, rel(f), args.checks, resolver, siblings, lock)
        if args.mode in ("diff", "fix"):
            _, new = analyze(text, rel(f), args.checks, resolver, lock=lock)
            if new != text:
                changed.append(f)
                if args.mode == "diff":
                    if args.json:
                        continue
                    sys.stdout.writelines(difflib.unified_diff(
                        text.splitlines(keepends=True), new.splitlines(keepends=True),
                        fromfile=f"a/{rel(f)}", tofile=f"b/{rel(f)}"))
                else:
                    with open(f, "w", encoding="utf-8") as fh:
                        fh.write(new)

    # ---- look-further-back scans (all read-only; their findings are never rewritten)
    notes: list[str] = []
    if scan_local and (sel or args.history):
        roots = _git_roots(args.paths or ["."])
        if args.history and not roots:
            print("workflow-autofix: --history needs a git repository", file=sys.stderr)
            return 2
        if sel:
            for top, only in (list(roots.items()) or [(None, None)]):
                fs, ns, sm = branch_scan(top, sel, args.checks, default_branch=args.default_branch, repo=args.repo,
                                         offline=args.offline, max_branches=args.max_branches, only_path=only)
                notices += ns
                if not sm["available"]:
                    for n in notices:
                        print(f"workflow-autofix: {n}", file=sys.stderr)
                    return 2
                all_findings += fs
                notes.append(f"branch scan: {len(sm['scanned'])} branch(es) scanned"
                             + (f" ({', '.join(sm['scanned'][:8])}{', ...' if len(sm['scanned']) > 8 else ''})" if sm["scanned"] else "")
                             + (f"; default branch {sm['default']}" if sm["default"] else "")
                             + (f"; {sm['stale']} finding(s) fixed on the default branch but still live here" if sm["stale"] else ""))
        if args.history:
            for top in roots:
                fs, ns, sm = history_scan(top, args.checks, since=args.since, max_commits=args.max_commits,
                                          all_refs=args.history_all_refs)
                notices += ns
                all_findings += fs
                notes.append(f"history scan: {sm['commits']} commit(s) examined; {sm['secrets']} secret(s) found "
                             f"(redacted), {sm['windows']} pattern window(s)")
    if multi:
        fs, ns, nt, _sm = multi_repo_scan(
            args.org or [], repo_slugs, args.checks, sel,
            include_inactive=args.include_inactive,
            min_pushed_days=args.min_pushed_days or DEFAULT_MIN_PUSHED_DAYS, include_forks=args.include_forks,
            max_repos=args.max_repos, max_branches=args.max_branches, history=args.history, since=args.since,
            max_commits=args.max_commits)
        all_findings += fs
        notices += ns
        notes += nt
    for n in notices:
        print(f"workflow-autofix: note: {n}", file=sys.stderr)
        if annotate and not args.json:
            print(f"::notice title=workflow-autofix::{n}")

    blocking = [x for x in all_findings if not x.history]
    hist = [x for x in all_findings if x.history]
    failing = bool(blocking) or (args.fail_on_history and bool(hist))

    if args.json:
        print(json.dumps([x.as_dict() for x in all_findings], indent=2))
        if args.mode == "check":
            return 1 if failing and not args.warn_only else 0
        return 0

    out = sys.stdout if args.mode != "diff" else sys.stderr
    if args.mode == "check":
        for x in all_findings:
            print(f"{x.location()}: [{x.check}/{x.code}] {x.message}")
            if annotate:
                print(_annotation(x, args.warn_only))
        for n in notes:
            print(f"workflow-autofix: {n}")
        if not blocking:
            print(f"workflow-autofix: {len(files)} workflow file(s) checked ({', '.join(args.checks)}): no findings.")
        else:
            print(f"workflow-autofix: {len(blocking)} finding(s) in {len(files)} workflow file(s). "
                  "Run `workflow-autofix diff` to see the fixes it can make.")
        if hist:
            print(f"workflow-autofix: {len(hist)} history finding(s) (report only; they do not fail the check"
                  + (")" if not args.fail_on_history else "... except with --fail-on-history)"))
        return 1 if failing and not args.warn_only else 0

    manual = [x for x in all_findings if x.fixable is False]
    for x in manual:
        print(f"workflow-autofix: not fixed {x.location()}: [{x.check}] {x.message}", file=out)
    for n in notes:
        print(f"workflow-autofix: {n}", file=out)
    fixed = sum(1 for x in all_findings if x.fixable)
    if args.mode == "diff":
        print(f"workflow-autofix: {fixed} fix(es) proposed, {len(manual)} finding(s) left for manual review.", file=sys.stderr)
        return 0
    for f in changed:
        print(f"workflow-autofix: updated {rel(f)} (local file; review with git diff)")
    print(f"workflow-autofix: {fixed} fix(es) applied, {len(manual)} finding(s) left for manual review.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
