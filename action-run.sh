#!/usr/bin/env bash
# Runner for the workflow-autofix action. Uses the runner's python3; no installs.
# The action only reports: it never writes, commits, pushes or opens pull requests.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tool="$here/src/workflow_autofix/__init__.py"

mode="$(printf '%s' "${WA_MODE:-check}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
fail_on="$(printf '%s' "${WA_FAIL_ON:-findings}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
checks="$(printf '%s' "${WA_CHECKS:-pin,injection,credentials,pwn-request,floating-ref}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
path="${WA_PATH:-.github/workflows}"

case "$mode" in
  check|diff) ;;
  fix)
    echo "::error title=workflow-autofix::mode 'fix' is not available in the GitHub Action. The action never changes your CI: use mode check or diff here, and run 'workflow-autofix fix' locally (or the opt-in workflow-autofix-fix pre-commit hook) to apply fixes."
    exit 2;;
  *) echo "::error title=workflow-autofix::unknown mode '${WA_MODE:-}' (use check or diff)."; exit 2;;
esac
case "$fail_on" in findings|never) ;; *) echo "::error title=workflow-autofix::unknown fail-on '${WA_FAIL_ON:-}' (use findings or never)."; exit 2;; esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "::error title=workflow-autofix::python3 is required (preinstalled on GitHub-hosted runners)."
  exit 2
fi

# --- look-further-back scans (all opt-in, all read-only) -------------------------------------
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]'; }
is_on() { case "$(lower "${1:-}")" in ""|false|0|no|off|none) return 1;; *) return 0;; esac; }
is_num() { case "$1" in ""|*[!0-9]*) return 1;; *) return 0;; esac; }

scan_args=()          # branch + history scans: part of the normal check run
multi_args=()         # --org / --repos-file: check mode only
scan_branches="$(printf '%s' "${WA_SCAN_BRANCHES:-}" | tr '\n' ',' | sed -e 's/^[[:space:],]*//' -e 's/[[:space:],]*$//')"
if is_on "$scan_branches"; then
  case "$(lower "$scan_branches")" in true|yes|on|1) scan_branches=release;; esac
  scan_args+=(--branches --branch-glob "$scan_branches")
fi
fail_on_history=false
if is_on "${WA_SCAN_HISTORY:-}"; then
  scan_args+=(--history)
  if [ -n "${WA_HISTORY_SINCE:-}" ]; then scan_args+=(--since "$WA_HISTORY_SINCE"); fi
  if [ -n "${WA_HISTORY_MAX_COMMITS:-}" ]; then
    is_num "$WA_HISTORY_MAX_COMMITS" || { echo "::error title=workflow-autofix::history-max-commits must be a number."; exit 2; }
    scan_args+=(--max-commits "$WA_HISTORY_MAX_COMMITS")
  fi
  if is_on "${WA_FAIL_ON_HISTORY:-}"; then fail_on_history=true; scan_args+=(--fail-on-history); fi
fi
if [ -n "${WA_SCAN_ORG:-}" ]; then
  IFS=', ' read -r -a orgs <<< "$(printf '%s' "$WA_SCAN_ORG" | tr '\n' ',')"
  for o in "${orgs[@]}"; do [ -n "$o" ] && multi_args+=(--org "$o"); done
fi
if [ -n "${WA_SCAN_REPOS_FILE:-}" ]; then multi_args+=(--repos-file "$WA_SCAN_REPOS_FILE"); fi
if [ "${#multi_args[@]}" -gt 0 ]; then
  if is_on "${WA_INCLUDE_INACTIVE:-}"; then multi_args+=(--include-inactive); fi
  if [ -n "${WA_MIN_PUSHED_DAYS:-}" ]; then
    is_num "$WA_MIN_PUSHED_DAYS" || { echo "::error title=workflow-autofix::min-pushed-days must be a number."; exit 2; }
    multi_args+=(--min-pushed-days "$WA_MIN_PUSHED_DAYS")
  fi
  if [ "$mode" = diff ]; then
    echo "::warning title=workflow-autofix::scan-org / scan-repos-file only report: the multi-repo scan is skipped in mode diff. Use mode check."
    multi_args=()
  fi
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if ! python3 "$tool" check "$path" --checks "$checks" "${scan_args[@]}" "${multi_args[@]}" --json > "$tmp/findings.json" 2> "$tmp/check.err"; then
  if ! python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$tmp/findings.json" 2>/dev/null; then
    cat "$tmp/check.err" >&2
    echo "::error title=workflow-autofix::could not scan '$path'."
    exit 2
  fi
fi

warn_flag=()
[ "$fail_on" = never ] && warn_flag=(--warn-only)

diff_text=""
if [ "$mode" = diff ]; then
  # Read-only: prints the suggested patch; nothing is written. fix.json says which findings are auto-fixable.
  python3 "$tool" diff "$path" --checks "$checks" > "$tmp/fix.diff" 2> "$tmp/fix.notes" || true
  python3 "$tool" diff "$path" --checks "$checks" --json > "$tmp/fix.json" 2>/dev/null || true
  diff_text="$(cat "$tmp/fix.diff")"
fi

python3 "$tool" check "$path" --checks "$checks" "${scan_args[@]}" "${multi_args[@]}" --github "${warn_flag[@]}" 2>&1 || true

if [ -n "$diff_text" ]; then
  echo "::group::Suggested patch (not applied; run 'workflow-autofix fix' locally to apply)"
  printf '%s\n' "$diff_text"
  echo "::endgroup::"
fi
if [ -s "$tmp/fix.notes" ]; then grep 'not fixed' "$tmp/fix.notes" || true; fi

read -r count fixable hist < <(python3 - "$tmp/findings.json" "$tmp/fix.json" <<'PY'
import json, sys
def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return []
data, fix = load(sys.argv[1]), load(sys.argv[2])
print(sum(1 for f in data if not f.get("history")), sum(1 for f in fix if f.get("fixable")),
      sum(1 for f in data if f.get("history")))
PY
)

failing=0
[ "$count" -gt 0 ] && failing=1
[ "$hist" -gt 0 ] && [ "$fail_on_history" = true ] && failing=1
result=pass
[ "$failing" -gt 0 ] && result=findings

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "findings=$count"
    echo "fixable=$fixable"
    echo "history-findings=$hist"
    echo "result=$result"
  } >> "$GITHUB_OUTPUT"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## workflow-autofix"
    echo
    echo "Scanned: \`$path\` · checks: \`$checks\` · mode: \`$mode\` (report only; nothing in your repo was changed)"
    [ "${#scan_args[@]}" -gt 0 ] && echo "Also scanned: ${scan_args[*]}"
    [ "${#multi_args[@]}" -gt 0 ] && echo "Multi-repo: ${multi_args[*]}"
    echo
    if [ "$count" -eq 0 ]; then
      echo "✅ No findings."
    else
      echo "Found **$count** finding(s)."
      [ "$mode" = diff ] && echo "**$fixable** can be fixed automatically; the rest need a manual look."
      echo
      echo "| Check | File | Line | Job | Fix | Detail |"
      echo "|---|---|---|---|---|---|"
      python3 - "$tmp/findings.json" "$tmp/fix.json" <<'PY'
import json, sys
def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return []
fixmap = {(f["file"], f["line"], f["check"], f["code"]): f.get("fixable") for f in load(sys.argv[2])}
for f in load(sys.argv[1]):
    if f.get("history"):
        continue
    msg = f["message"].replace("|", "\\|")
    where = f["file"]
    if f.get("branch"):
        where = f"{f['branch']}:{where}"
    if f.get("repo"):
        where = f"{f['repo']}@{where}" if f.get("branch") else f"{f['repo']}:{where}"
    fx = {True: "auto", False: "manual", None: "run diff"}[fixmap.get((f["file"], f["line"], f["check"], f["code"]), f.get("fixable"))]
    print(f"| {f['check']} | {where} | {f['line']} | {f.get('job') or ''} | {fx} | {msg} |")
PY
      echo
      echo "To apply fixes, run \`workflow-autofix fix\` locally and review with \`git diff\`. The action never changes files."
    fi
    if [ "$hist" -gt 0 ]; then
      echo
      echo "### History (report only: these never fail the check unless fail-on-history is set)"
      echo
      echo "Secret values are never printed; rotate anything listed as a secret."
      echo
      echo "| Kind | File | Commit | Detail |"
      echo "|---|---|---|---|"
      python3 - "$tmp/findings.json" <<'PY'
import json, sys
for f in json.load(open(sys.argv[1])):
    if not f.get("history"):
        continue
    c = f.get("commit") or f.get("opened_commit") or f.get("closed_commit") or ""
    where = (f["repo"] + ":" if f.get("repo") else "") + f["file"]
    print(f"| {f['check']}/{f['code']} | {where} | {c[:7]} | {f['message'].replace('|', chr(92) + '|')} |")
PY
    fi
    if [ -n "$diff_text" ]; then
      echo
      echo "<details><summary>Suggested patch (not applied)</summary>"
      echo
      echo '```diff'
      printf '%s\n' "$diff_text"
      echo '```'
      echo
      echo "</details>"
    fi
    sponsor="$(printf '%s' "${WA_SPONSOR_NOTE:-true}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    if [ "$sponsor" != false ] && [ "$sponsor" != 0 ] && [ "$sponsor" != no ] && [ "$sponsor" != off ]; then
      echo
      echo "<sub>workflow-autofix is maintained by @fitzyracing1. Sponsor: https://github.com/sponsors/fitzyracing1</sub>"
    fi
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$failing" -gt 0 ] && [ "$fail_on" = findings ]; then
  exit 1
fi
exit 0
