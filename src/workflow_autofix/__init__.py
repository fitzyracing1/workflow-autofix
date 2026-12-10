#!/usr/bin/env python3
"""workflow-autofix: find and fix common GitHub Actions workflow problems.

Checks (select with --checks, default all):
  pin          actions referenced by a tag or branch instead of a full commit SHA.
               Fix: `uses: owner/repo@v4` -> `uses: owner/repo@<sha> # v4`, only when the
               tag resolves through the GitHub API (gh, then unauthenticated HTTPS).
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

Every fix is conservative: when the tool can't be sure a rewrite keeps the workflow's
behaviour, it reports the finding and leaves the text alone. Edits are text-based, so
comments, quoting and key order are preserved. Standard library only.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

__version__ = "0.1.0"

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

    def as_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "check": self.check, "code": self.code,
                "message": self.message, "job": self.job, "fixable": self.fixable}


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
        """GET https://api.github.com/<path> -> (status, json). gh first, then anonymous."""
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
        req = urllib.request.Request("https://api.github.com/" + path, headers={
            "Accept": "application/vnd.github+json", "User-Agent": "workflow-autofix"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, None
        except (urllib.error.URLError, OSError, ValueError):
            return 0, None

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


def check_pin(wf: Workflow, path: str, resolver: Resolver | None):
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


# --------------------------------------------------------------------------- driver


def _job_lookup(wf: Workflow):
    def f(i):
        for j in wf.jobs:
            if j.start <= i < j.end:
                return j.name
        return None
    return f


def analyze(text: str, path: str, checks=ALL_CHECKS, resolver: Resolver | None = None, siblings=None):
    """Return (findings, fixed_text). `resolver=None` means: don't resolve pins (check mode)."""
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
        fs, line_edits = check_pin(wf, path, resolver)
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


def findings_for(text: str, path: str, checks, resolver, siblings=None):
    """Findings with line numbers from the original text (each check run on the original)."""
    out = []
    for c in ALL_CHECKS:
        if c in checks:
            fs, _ = analyze(text, path, (c,), resolver, siblings)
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="workflow-autofix",
        description="Find and fix unpinned actions, script injection and persisted checkout credentials, "
                    "and report pwn requests and floating-ref code in GitHub Actions workflows. Edits local files only (fix mode); never pushes or opens PRs.")
    ap.add_argument("mode", choices=["check", "diff", "fix"],
                    help="check: report (exit 1 on findings, offline); diff: print the safe fixes; fix: write them locally")
    ap.add_argument("paths", nargs="*", default=["."], help="repo root(s), workflows dir(s) or workflow file(s)")
    ap.add_argument("--checks", type=parse_checks, default=ALL_CHECKS,
                    help="comma list of: pin, injection, credentials, pwn-request, floating-ref (default: all)")
    ap.add_argument("--json", action="store_true", help="machine-readable findings")
    ap.add_argument("--github", action="store_true", help="emit GitHub annotations (automatic when GITHUB_ACTIONS=true)")
    ap.add_argument("--warn-only", action="store_true", help="check mode: annotate as warnings and exit 0")
    ap.add_argument("--offline", action="store_true", help="diff/fix: don't resolve tags; pin findings are reported only")
    ap.add_argument("--sha-map", metavar="FILE",
                    help="JSON {\"owner/repo@tag\": \"<sha>\"} used before the GitHub API (air-gapped use and tests)")
    ap.add_argument("--version", action="version", version=f"workflow-autofix {__version__}")
    args = ap.parse_args(argv)

    annotate = args.github or os.environ.get("GITHUB_ACTIONS") == "true"
    files: list[str] = []
    for p in args.paths or ["."]:
        files.extend(workflow_files(p))
    files = list(dict.fromkeys(files))
    if not files:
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
    if "pwn-request" in args.checks:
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
    all_findings: list[Finding] = []
    changed: list[str] = []
    for f in files:
        with open(f, encoding="utf-8") as fh:
            text = fh.read()
        all_findings += findings_for(text, rel(f), args.checks, resolver, siblings)
        if args.mode in ("diff", "fix"):
            _, new = analyze(text, rel(f), args.checks, resolver)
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

    if args.json:
        print(json.dumps([x.as_dict() for x in all_findings], indent=2))
        if args.mode == "check":
            return 1 if all_findings and not args.warn_only else 0
        return 0

    out = sys.stdout if args.mode != "diff" else sys.stderr
    if args.mode == "check":
        for x in all_findings:
            loc = f"{x.file}:{x.line}" + (f" (job {x.job})" if x.job else "")
            print(f"{loc}: [{x.check}/{x.code}] {x.message}")
            if annotate:
                level = "warning" if args.warn_only else "error"
                msg = x.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
                print(f"::{level} file={x.file},line={x.line},title=workflow-autofix {x.check}::{msg}")
        if not all_findings:
            print(f"workflow-autofix: {len(files)} workflow file(s) checked ({', '.join(args.checks)}): no findings.")
        else:
            print(f"workflow-autofix: {len(all_findings)} finding(s) in {len(files)} workflow file(s). "
                  "Run `workflow-autofix diff` to see the fixes it can make.")
        return 1 if all_findings and not args.warn_only else 0

    manual = [x for x in all_findings if x.fixable is False]
    for x in manual:
        print(f"workflow-autofix: not fixed {x.file}:{x.line}: [{x.check}] {x.message}", file=out)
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
