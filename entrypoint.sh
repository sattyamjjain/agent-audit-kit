#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# entrypoint.sh - Bridge GitHub Action inputs to the AgentAuditKit CLI
#
# Positional arguments (from action.yml):
#   $1  = path              (default: ".")
#   $2  = severity          (default: "low")
#   $3  = fail-on           (default: "high")
#   $4  = format            (default: "sarif")
#   $5  = upload-sarif      (default: "", deprecated name of write-sarif)
#   $6  = include-user-config (default: "false")
#   $7  = rules             (default: "")
#   $8  = exclude-rules     (default: "")
#   $9  = preset            (default: "")
#   $10 = ignore-paths      (default: "")
#   $11 = config            (default: "")
#   $12 = comment-on-pr     (default: "true")
#   $13 = fingerprint-strategy (default: "auto")
#   $14 = update-feeds      (default: "true")
#   $15 = write-sarif       (default: "true")
#   $16 = baseline          (default: "")
#   $17 = sarif-suppressed  (default: "omit")
#   $18 = badge-json        (default: "")
#   $19 = feed-bundle       (default: "")
#   $20 = extra-reports     (default: "")
#   $21 = org-policy        (default: "")
#   $22 = allow-policy-fetch (default: "false")
#   $23 = require-policy-sha256 (default: "")
#   $24 = no-suppressions   (default: "false")
#
# The slots are fixed. A new input takes the next number; a removed one keeps
# its slot in action.yml's args as '' and is ignored here, so no later input
# moves. tests/test_action_inputs.py holds this table to action.yml.
# ---------------------------------------------------------------------------

INPUT_PATH="${1:-.}"
INPUT_SEVERITY="${2:-low}"
INPUT_FAIL_ON="${3:-high}"
INPUT_FORMAT="${4:-sarif}"
INPUT_UPLOAD_SARIF="${5:-}"
INPUT_INCLUDE_USER_CONFIG="${6:-false}"
INPUT_RULES="${7:-}"
INPUT_EXCLUDE_RULES="${8:-}"
INPUT_PRESET="${9:-}"
INPUT_IGNORE_PATHS="${10:-}"
INPUT_CONFIG="${11:-}"
INPUT_COMMENT_ON_PR="${12:-true}"
INPUT_FINGERPRINT_STRATEGY="${13:-auto}"
INPUT_UPDATE_FEEDS="${14:-true}"
INPUT_WRITE_SARIF="${15:-true}"
INPUT_BASELINE="${16:-}"
INPUT_SARIF_SUPPRESSED="${17:-omit}"
INPUT_BADGE_JSON="${18:-}"
INPUT_FEED_BUNDLE="${19:-}"
INPUT_EXTRA_REPORTS="${20:-}"
INPUT_ORG_POLICY="${21:-}"
INPUT_ALLOW_POLICY_FETCH="${22:-false}"
INPUT_REQUIRE_POLICY_SHA256="${23:-}"
INPUT_NO_SUPPRESSIONS="${24:-false}"

# upload-sarif never uploaded: it only printed the pointer to the upload step.
# It is now the deprecated name of write-sarif, and a workflow that still sets
# it gets the same value through the new name until 0.9.0 removes it.
if [ -n "${INPUT_UPLOAD_SARIF}" ]; then
    echo "::warning title=AgentAuditKit::upload-sarif is deprecated and will be removed in 0.9.0; rename it to write-sarif. Its value '${INPUT_UPLOAD_SARIF}' is used for write-sarif. It never uploaded: upload the sarif-file output with github/codeql-action/upload-sarif."
    INPUT_WRITE_SARIF="${INPUT_UPLOAD_SARIF}"
fi

if [ "${INPUT_WRITE_SARIF}" = "true" ]; then
    SARIF_FILE="agent-audit-results.sarif"
else
    # The counts below still read the report, so it is written, but outside the
    # workspace, and the sarif-file output stays unset.
    SARIF_FILE="$(mktemp -d)/agent-audit-results.sarif"
fi
PR_SUMMARY_FILE="agent-audit-pr-summary.md"

# The checkout may hold a file or a link under either name, and a pull request
# chooses what it holds. Both go first, so a scan that writes neither leaves
# nothing here for the counts or the comment below to read as its own.
rm -f -- "${SARIF_FILE}" "${PR_SUMMARY_FILE}" || true

# ---------------------------------------------------------------------------
# Build CLI command
# ---------------------------------------------------------------------------
CMD=(agent-audit-kit scan "${INPUT_PATH}")
CMD+=(--format "${INPUT_FORMAT}")
CMD+=(--severity "${INPUT_SEVERITY}")
CMD+=(--fail-on "${INPUT_FAIL_ON}")
CMD+=(-o "${SARIF_FILE}")

if [ "${INPUT_INCLUDE_USER_CONFIG}" = "true" ]; then
    CMD+=(--include-user-config)
fi

if [ -n "${INPUT_RULES}" ]; then
    CMD+=(--rules "${INPUT_RULES}")
fi

if [ -n "${INPUT_EXCLUDE_RULES}" ]; then
    CMD+=(--exclude-rules "${INPUT_EXCLUDE_RULES}")
fi

if [ -n "${INPUT_PRESET}" ]; then
    CMD+=(--preset "${INPUT_PRESET}")
fi

if [ -n "${INPUT_IGNORE_PATHS}" ]; then
    CMD+=(--ignore-paths "${INPUT_IGNORE_PATHS}")
fi

if [ -n "${INPUT_CONFIG}" ]; then
    CMD+=(--config "${INPUT_CONFIG}")
fi

# v0.3.1: always write the PR-summary markdown so the comment step below can use it.
CMD+=(--pr-summary-out "${PR_SUMMARY_FILE}")

# v0.3.2: thread through the SARIF fingerprint strategy.
CMD+=(--fingerprint-strategy "${INPUT_FINGERPRINT_STRATEGY}")

# Suppressions. A baseline file, when given, suppresses the findings it records.
# Suppressed results are left out of the SARIF by default: GitHub code scanning
# ignores SARIF suppressions[] and would open an alert for each one.
# no-suppressions turns every suppression off, the repository's comments,
# waivers and baseline and this baseline input alike, so a pull request cannot
# accept its own findings through the repository's config.
if [ "${INPUT_NO_SUPPRESSIONS}" = "true" ]; then
    CMD+=(--no-suppressions)
    if [ -n "${INPUT_BASELINE}" ]; then
        echo "::warning title=AgentAuditKit suppressions::the baseline input (${INPUT_BASELINE}) is not used: no-suppressions is true, so nothing is suppressed."
    fi
elif [ -n "${INPUT_BASELINE}" ]; then
    CMD+=(--baseline "${INPUT_BASELINE}")
fi
CMD+=(--sarif-suppressed "${INPUT_SARIF_SUPPRESSED}")

# More reports of the same scan (extra-reports): one FORMAT=PATH per line, each
# passed as its own --extra-report. Blank lines and surrounding spaces are
# dropped; the scan checks each value and exits 2 on a bad one.
if [ -n "${INPUT_EXTRA_REPORTS}" ]; then
    while IFS= read -r EXTRA_LINE || [ -n "${EXTRA_LINE}" ]; do
        EXTRA_LINE="$(printf '%s' "${EXTRA_LINE}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        if [ -n "${EXTRA_LINE}" ]; then
            CMD+=(--extra-report "${EXTRA_LINE}")
        fi
    done <<< "${INPUT_EXTRA_REPORTS}"
fi

# The org policy: the workflow's own inputs, never the repository's config, so a
# repository cannot drop it. A URL is downloaded only with allow-policy-fetch.
if [ -n "${INPUT_ORG_POLICY}" ]; then
    CMD+=(--org-policy "${INPUT_ORG_POLICY}")
fi
if [ "${INPUT_ALLOW_POLICY_FETCH}" = "true" ]; then
    CMD+=(--allow-policy-fetch)
fi
if [ -n "${INPUT_REQUIRE_POLICY_SHA256}" ]; then
    CMD+=(--require-policy-sha256 "${INPUT_REQUIRE_POLICY_SHA256}")
fi

# ---------------------------------------------------------------------------
# Refresh the offline feeds before the scan (update-feeds).
#
# Without this the scan reads the malicious-release and advisory feeds bundled
# with the image, which are as old as the release: on 2026-11-18 that copy was
# six days old and passed agent-framework 1.26.2, published as malware that
# day. `--nvd-days 0` rebuilds both from OSV's exports (about 280 MB, 1.5
# minutes measured on 2026-11-18) and keeps the bundled NVD entries: reading 120
# days of NVD took 14 minutes, and NVD rate-limits by address, which hosted
# runners share. A failed update is a warning, not a failed job: the scan still
# runs, and names any feed older than its --max-feed-age.
#
# feed-bundle, when set, replaces the update: `update --import` installs the
# bundle the workflow put in the workspace (a release's aak-feeds-X.Y.Z.tar.gz,
# or one `update --export` wrote) and downloads nothing. It checks the bundle
# against the .sha256 beside it; the image has no sigstore, so a signature is
# checked in an earlier step. A refused import is a warning too, and leaves the
# feeds already in the image in place.
# ---------------------------------------------------------------------------
if [ -n "${INPUT_FEED_BUNDLE}" ]; then
    echo "::group::AgentAuditKit feed bundle"
    IMPORT_EXIT=0
    agent-audit-kit update --import "${INPUT_FEED_BUNDLE}" || IMPORT_EXIT=$?
    echo "::endgroup::"
    if [ "${IMPORT_EXIT}" -ne 0 ]; then
        echo "::warning title=AgentAuditKit feeds::agent-audit-kit update --import exited ${IMPORT_EXIT}; scanning with the feeds already on hand (the scan names any stale one)."
    fi
elif [ "${INPUT_UPDATE_FEEDS}" = "true" ]; then
    echo "::group::AgentAuditKit feed update"
    UPDATE_EXIT=0
    agent-audit-kit update --nvd-days 0 || UPDATE_EXIT=$?
    echo "::endgroup::"
    if [ "${UPDATE_EXIT}" -ne 0 ]; then
        echo "::warning title=AgentAuditKit feeds::agent-audit-kit update exited ${UPDATE_EXIT}; scanning with the feeds already on hand (the scan names any stale one)."
    fi
fi

# ---------------------------------------------------------------------------
# Run scan and capture exit code
# ---------------------------------------------------------------------------
echo "::group::AgentAuditKit Scan"
echo "Running: ${CMD[*]}"

SCAN_EXIT=0
"${CMD[@]}" || SCAN_EXIT=$?

echo "::endgroup::"

# ---------------------------------------------------------------------------
# The badge (badge-json): a shields.io endpoint document of the project's grade
# and its provenance file, from `score`, which scans again with every rule and
# the project's own suppressions, so no input that narrows the scan above can
# raise the grade. A badge that could not be written is a warning: the scan's
# exit code stays the step's. Any file already at a path in the workspace goes first, so a
# failed run leaves no badge behind and an attest step reading it fails rather
# than sign an old grade.
# ---------------------------------------------------------------------------
if [ -n "${INPUT_BADGE_JSON}" ]; then
    echo "::group::AgentAuditKit badge"
    # A directory the checkout links elsewhere is left alone: `score` refuses to write there.
    BADGE_DIR="$(cd -P -- "$(dirname -- "${INPUT_BADGE_JSON}")" 2>/dev/null && pwd -P || true)"
    case "${BADGE_DIR}/" in
        "$(pwd -P)"/*) rm -f -- "${INPUT_BADGE_JSON}" ;;
    esac
    BADGE_EXIT=0
    agent-audit-kit score "${INPUT_PATH}" --badge-json -o "${INPUT_BADGE_JSON}" || BADGE_EXIT=$?
    echo "::endgroup::"
    if [ "${BADGE_EXIT}" -ne 0 ]; then
        echo "::warning title=AgentAuditKit badge::agent-audit-kit score exited ${BADGE_EXIT}, so no badge was written to ${INPUT_BADGE_JSON} (exit 1: a scanner did not finish, so there is no grade to publish)."
    fi
fi

# ---------------------------------------------------------------------------
# Parse SARIF for counts
#
# A result carrying an accepted suppression (sarif-suppressed: include) is a
# finding someone accepted, so none of the counts below includes it.
# ---------------------------------------------------------------------------
FINDINGS_COUNT=0
CRITICAL_COUNT=0
HIGH_COUNT=0
INCOMPLETE_COUNT=0
NOT_GATING_COUNT=0

# Every python3 in this file runs isolated (-I): it imports only the image's own
# modules, whatever the working directory holds (tests/test_entrypoint_summary.py).
if [ -f "${SARIF_FILE}" ]; then
    FINDINGS_COUNT=$(python3 -I -c "
import json, sys
try:
    with open('${SARIF_FILE}') as f:
        sarif = json.load(f)
    results = sarif.get('runs', [{}])[0].get('results', [])
    print(sum(1 for r in results if not any(s.get('status', 'accepted') == 'accepted' for s in r.get('suppressions') or [])))
except Exception:
    print(0)
")

    CRITICAL_COUNT=$(python3 -I -c "
import json, sys
try:
    with open('${SARIF_FILE}') as f:
        sarif = json.load(f)
    results = sarif.get('runs', [{}])[0].get('results', [])
    rules = {r['id']: r for r in sarif.get('runs', [{}])[0].get('tool', {}).get('driver', {}).get('rules', [])}
    count = 0
    for r in results:
        if any(s.get('status', 'accepted') == 'accepted' for s in r.get('suppressions') or []):
            continue
        rule = rules.get(r.get('ruleId', ''), {})
        score = float(rule.get('properties', {}).get('security-severity', '0'))
        if score >= 9.0:
            count += 1
    print(count)
except Exception:
    print(0)
")

    HIGH_COUNT=$(python3 -I -c "
import json, sys
try:
    with open('${SARIF_FILE}') as f:
        sarif = json.load(f)
    results = sarif.get('runs', [{}])[0].get('results', [])
    rules = {r['id']: r for r in sarif.get('runs', [{}])[0].get('tool', {}).get('driver', {}).get('rules', [])}
    count = 0
    for r in results:
        if any(s.get('status', 'accepted') == 'accepted' for s in r.get('suppressions') or []):
            continue
        rule = rules.get(r.get('ruleId', ''), {})
        score = float(rule.get('properties', {}).get('security-severity', '0'))
        if 7.0 <= score < 9.0:
            count += 1
    print(count)
except Exception:
    print(0)
")

    # A scanner that crashed, or refused a file, also exits 1, so exit 1 alone
    # cannot tell "findings over the threshold" from "the scan did not finish"
    # (#743). Either is always in the SARIF as an AAK-INTERNAL-SCANNER-FAIL
    # result, which no --severity or --rules filter drops, so count it here.
    INCOMPLETE_COUNT=$(python3 -I -c "
import json
try:
    with open('${SARIF_FILE}') as f:
        sarif = json.load(f)
    results = sarif.get('runs', [{}])[0].get('results', [])
    print(sum(1 for r in results if r.get('ruleId') == 'AAK-INTERNAL-SCANNER-FAIL'))
except Exception:
    print(0)
")

    # Results from rules that report but do not fail a build yet
    # (agent_audit_kit/rules/gating.py). They are counted in Critical/High
    # above, so a PASSED run with a High count says why it passed.
    NOT_GATING_COUNT=$(python3 -I -c "
import json
try:
    from agent_audit_kit.rules.gating import gates_build
    with open('${SARIF_FILE}') as f:
        sarif = json.load(f)
    results = sarif.get('runs', [{}])[0].get('results', [])
    print(sum(1 for r in results if not gates_build(r.get('ruleId', ''))
              and not any(s.get('status', 'accepted') == 'accepted' for s in r.get('suppressions') or [])))
except Exception:
    print(0)
")
fi

# ---------------------------------------------------------------------------
# Set GitHub Action outputs
# ---------------------------------------------------------------------------
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
        echo "findings-count=${FINDINGS_COUNT}"
        echo "critical-count=${CRITICAL_COUNT}"
        echo "high-count=${HIGH_COUNT}"
        if [ "${INPUT_WRITE_SARIF}" = "true" ]; then
            echo "sarif-file=${SARIF_FILE}"
        fi
        echo "exit-code=${SCAN_EXIT}"
    } >> "${GITHUB_OUTPUT}"
fi

# ---------------------------------------------------------------------------
# Copy SARIF to GITHUB_WORKSPACE for the upload step (write-sarif).
#
# This action EMITS SARIF (the `sarif-file` output); it does not upload to Code
# Scanning itself. That needs the canonical github/codeql-action/upload-sarif
# step plus `security-events: write`, and an upload from inside this container
# would duplicate the alerts of every workflow that already runs that step. So
# the notice below names the step to add instead.
# ---------------------------------------------------------------------------
if [ "${INPUT_WRITE_SARIF}" = "true" ] && [ -f "${SARIF_FILE}" ] && [ -n "${GITHUB_WORKSPACE:-}" ] \
    && ! [ "${SARIF_FILE}" -ef "${GITHUB_WORKSPACE}/${SARIF_FILE}" ]; then
    rm -f -- "${GITHUB_WORKSPACE}/${SARIF_FILE}" || true
    cp "${SARIF_FILE}" "${GITHUB_WORKSPACE}/${SARIF_FILE}" 2>/dev/null || true
fi

if [ "${INPUT_WRITE_SARIF}" = "true" ] && [ "${INPUT_FORMAT}" = "sarif" ]; then
    echo "::notice title=AgentAuditKit SARIF::SARIF written to '${SARIF_FILE}' (output: sarif-file). This action does NOT upload to Code Scanning; add a 'github/codeql-action/upload-sarif' step with sarif_file: \${{ steps.<id>.outputs.sarif-file }} and 'permissions: security-events: write'. See https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cli.md#sarif-integration"
fi

# ---------------------------------------------------------------------------
# Print summary
# ---------------------------------------------------------------------------
echo ""
echo "========================================="
echo "  AgentAuditKit Scan Summary"
echo "========================================="
echo "  Findings:  ${FINDINGS_COUNT}"
echo "  Critical:  ${CRITICAL_COUNT}"
echo "  High:      ${HIGH_COUNT}"
if [ "${NOT_GATING_COUNT}" -gt 0 ]; then
    echo "  Not gating: ${NOT_GATING_COUNT} (instruction-file rules, precision not published yet)"
fi
if [ "${INPUT_WRITE_SARIF}" = "true" ]; then
    echo "  SARIF:     ${SARIF_FILE}"
else
    echo "  SARIF:     not in the workspace (write-sarif is not true)"
fi
echo "  Exit code: ${SCAN_EXIT}"
echo "========================================="

if [ "${SCAN_EXIT}" -eq 0 ]; then
    echo "  Result: PASSED"
elif [ "${SCAN_EXIT}" -eq 1 ] && [ "${INCOMPLETE_COUNT}" -gt 0 ]; then
    echo "  Result: INCOMPLETE (${INCOMPLETE_COUNT} scanner failure(s): a crash, a refused file or the time budget; see the scan log)"
elif [ "${SCAN_EXIT}" -eq 1 ]; then
    echo "  Result: FAILED (findings exceed --fail-on ${INPUT_FAIL_ON} threshold)"
else
    echo "  Result: ERROR (exit code ${SCAN_EXIT})"
fi
echo "========================================="
echo ""

# ---------------------------------------------------------------------------
# Write GitHub Actions job summary
# ---------------------------------------------------------------------------
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## AgentAuditKit Scan Results"
        echo ""
        echo "| Metric | Count |"
        echo "|--------|-------|"
        echo "| Total findings | ${FINDINGS_COUNT} |"
        echo "| Critical | ${CRITICAL_COUNT} |"
        echo "| High | ${HIGH_COUNT} |"
        echo ""
        if [ "${NOT_GATING_COUNT}" -gt 0 ]; then
            echo "${NOT_GATING_COUNT} finding(s) come from instruction-file rules that are reported but do not fail the build until their precision is published (see the scan log)."
            echo ""
        fi
        if [ "${SCAN_EXIT}" -eq 0 ]; then
            echo "**Result: PASSED**"
        elif [ "${SCAN_EXIT}" -eq 1 ] && [ "${INCOMPLETE_COUNT}" -gt 0 ]; then
            echo "**Result: INCOMPLETE** -- ${INCOMPLETE_COUNT} scanner failure(s), a crash, a refused file or the time budget, so the rules they own did not run on everything (see the scan log)"
        elif [ "${SCAN_EXIT}" -eq 1 ]; then
            echo "**Result: FAILED** -- findings exceed \`--fail-on ${INPUT_FAIL_ON}\` threshold"
        else
            echo "**Result: ERROR** (exit code ${SCAN_EXIT})"
        fi
    } >> "${GITHUB_STEP_SUMMARY}"
fi

# ---------------------------------------------------------------------------
# v0.3.1: Sticky PR comment.
#
# When comment-on-pr=true AND this is a pull_request event AND we have a
# token, post/update a single sticky comment using the hidden marker
# `<!-- agent-audit-kit:pr-summary -->` that the renderer embeds. Any
# failure here is logged but does NOT change the scan exit code — the
# scan is the source of truth.
# ---------------------------------------------------------------------------
if [ "${INPUT_COMMENT_ON_PR}" = "true" ] \
    && [ -f "${PR_SUMMARY_FILE}" ] \
    && [ "${GITHUB_EVENT_NAME:-}" = "pull_request" ] \
    && [ -n "${GITHUB_TOKEN:-}" ]; then
    REPO="${GITHUB_REPOSITORY:-}"
    PR_NUMBER=""
    if [ -f "${GITHUB_EVENT_PATH:-}" ]; then
        PR_NUMBER=$(python3 -I -c 'import json,sys,os; d=json.load(open(os.environ["GITHUB_EVENT_PATH"])); print(d.get("pull_request",{}).get("number",""))' || echo "")
    fi

    if [ -n "${REPO}" ] && [ -n "${PR_NUMBER}" ]; then
        MARKER="<!-- agent-audit-kit:pr-summary -->"
        API="https://api.github.com/repos/${REPO}/issues/${PR_NUMBER}/comments"
        # Find an existing sticky comment. The listing is read into a variable and
        # parsed as JSON from there: piped straight from curl into python3, it reads
        # to OpenSSF Scorecard as a download run as code (downloadThenRun).
        ROWS=$(curl -fsSL \
            -H "Authorization: Bearer ${GITHUB_TOKEN}" \
            -H "Accept: application/vnd.github+json" \
            "${API}?per_page=100" || true)
        EXISTING=$(printf '%s' "${ROWS}" | python3 -I -c \
            'import json,sys; rows=json.load(sys.stdin); m="<!-- agent-audit-kit:pr-summary -->"
for r in rows:
    if isinstance(r,dict) and m in (r.get("body") or ""):
        print(r["id"]); break' || true)
        BODY_JSON=$(python3 -I -c 'import json,sys; print(json.dumps({"body": open(sys.argv[1]).read()}))' "${PR_SUMMARY_FILE}")
        if [ -n "${EXISTING}" ]; then
            curl -fsSL -X PATCH \
                -H "Authorization: Bearer ${GITHUB_TOKEN}" \
                -H "Accept: application/vnd.github+json" \
                -d "${BODY_JSON}" \
                "https://api.github.com/repos/${REPO}/issues/comments/${EXISTING}" >/dev/null \
                || echo "comment-on-pr: PATCH failed (non-fatal)"
        else
            curl -fsSL -X POST \
                -H "Authorization: Bearer ${GITHUB_TOKEN}" \
                -H "Accept: application/vnd.github+json" \
                -d "${BODY_JSON}" \
                "${API}" >/dev/null \
                || echo "comment-on-pr: POST failed (non-fatal)"
        fi
        echo "comment-on-pr: sticky comment updated for PR #${PR_NUMBER}"
    fi
fi

exit "${SCAN_EXIT}"
