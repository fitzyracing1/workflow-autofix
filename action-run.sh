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

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if ! python3 "$tool" check "$path" --checks "$checks" --json > "$tmp/findings.json" 2> "$tmp/check.err"; then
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
  # Read-only: prints the suggested patch; nothing is written.
  python3 "$tool" diff "$path" --checks "$checks" > "$tmp/fix.diff" 2> "$tmp/fix.notes" || true
  python3 "$tool" diff "$path" --checks "$checks" --json > "$tmp/findings.json" 2>/dev/null || true
  diff_text="$(cat "$tmp/fix.diff")"
fi

python3 "$tool" check "$path" --checks "$checks" --github "${warn_flag[@]}" 2>&1 || true

if [ -n "$diff_text" ]; then
  echo "::group::Suggested patch (not applied; run 'workflow-autofix fix' locally to apply)"
  printf '%s\n' "$diff_text"
  echo "::endgroup::"
fi
if [ -s "$tmp/fix.notes" ]; then grep 'not fixed' "$tmp/fix.notes" || true; fi

read -r count fixable < <(python3 - "$tmp/findings.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    data = []
print(len(data), sum(1 for f in data if f.get("fixable")))
PY
)

result=pass
[ "$count" -gt 0 ] && result=findings

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "findings=$count"
    echo "fixable=$fixable"
    echo "result=$result"
  } >> "$GITHUB_OUTPUT"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## workflow-autofix"
    echo
    echo "Scanned: \`$path\` · checks: \`$checks\` · mode: \`$mode\` (report only; nothing in your repo was changed)"
    echo
    if [ "$count" -eq 0 ]; then
      echo "✅ No findings."
    else
      echo "Found **$count** finding(s)."
      [ "$mode" = diff ] && echo "**$fixable** can be fixed automatically; the rest need a manual look."
      echo
      echo "| Check | File | Line | Job | Fix | Detail |"
      echo "|---|---|---|---|---|---|"
      python3 - "$tmp/findings.json" <<'PY'
import json, sys
for f in json.load(open(sys.argv[1])):
    msg = f["message"].replace("|", "\\|")
    fx = {True: "auto", False: "manual", None: "run diff"}[f.get("fixable")]
    print(f"| {f['check']} | {f['file']} | {f['line']} | {f.get('job') or ''} | {fx} | {msg} |")
PY
      echo
      echo "To apply fixes, run \`workflow-autofix fix\` locally and review with \`git diff\`. The action never changes files."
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

if [ "$count" -gt 0 ] && [ "$fail_on" = findings ]; then
  exit 1
fi
exit 0
