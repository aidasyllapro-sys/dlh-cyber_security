#!/bin/bash
# recovery_timer.sh — timed recovery-step logger for the LIS recovery test (6x01 Task 5)
#
# Usage:
#   ./recovery_timer.sh "<step name>" START
#   ./recovery_timer.sh "<step name>" PASS
#   ./recovery_timer.sh "<step name>" FAIL
#   ./recovery_timer.sh SUMMARY
#
# State is stored in /tmp/rtest_state. Completed steps are appended to
# recovery_test_log.txt in the current directory as they complete.
 
set -euo pipefail
 
STATE_FILE="/tmp/rtest_state"
LOG_FILE="recovery_test_log.txt"
RTO_MINUTES=30
 
usage() {
  echo "Usage: $0 \"<step name>\" <START|PASS|FAIL>" >&2
  echo "       $0 SUMMARY" >&2
  exit 1
}
 
if [ "$#" -eq 1 ] && [ "$1" = "SUMMARY" ]; then
  if [ ! -f "$STATE_FILE" ] || ! grep -q '^OVERALL_START|' "$STATE_FILE"; then
    echo "No test state found. Run at least one START/PASS or START/FAIL step before SUMMARY." >&2
    exit 1
  fi
 
  overall_start_epoch=$(grep '^OVERALL_START|' "$STATE_FILE" | head -1 | cut -d'|' -f2)
  overall_start_hms=$(grep '^OVERALL_START|' "$STATE_FILE" | head -1 | cut -d'|' -f3)
  now_epoch=$(date +%s)
  now_hms=$(date '+%H:%M:%S')
 
  total_seconds=$(( now_epoch - overall_start_epoch ))
  total_minutes=$(( total_seconds / 60 ))
  remainder_seconds=$(( total_seconds % 60 ))
  rto_seconds=$(( RTO_MINUTES * 60 ))
 
  if [ "$total_seconds" -le "$rto_seconds" ]; then
    result="PASS"
  else
    result="FAIL"
  fi
 
  echo "===================================================================="
  echo "RECOVERY TEST SUMMARY"
  echo "Overall start:        ${overall_start_hms}"
  echo "Summary called at:    ${now_hms}"
  echo "Total elapsed time:   ${total_minutes}m ${remainder_seconds}s"
  echo "Declared RTO:         ${RTO_MINUTES} minutes"
  echo "RTO result:           ${result}"
  echo "===================================================================="
  exit 0
fi
 
if [ "$#" -ne 2 ]; then
  usage
fi
 
STEP_NAME="$1"
STATUS="$2"
 
case "$STATUS" in
  START)
    now_epoch=$(date +%s)
    now_hms=$(date '+%H:%M:%S')
 
    # Record the overall test start time exactly once, on the very first START call.
    if [ ! -f "$STATE_FILE" ] || ! grep -q '^OVERALL_START|' "$STATE_FILE"; then
      echo "OVERALL_START|${now_epoch}|${now_hms}" >> "$STATE_FILE"
    fi
 
    echo "RUNNING|${STEP_NAME}|${now_epoch}|${now_hms}" >> "$STATE_FILE"
    echo "Started step \"${STEP_NAME}\" at ${now_hms}"
    ;;
 
  PASS|FAIL)
    if [ ! -f "$STATE_FILE" ]; then
      echo "No state file found; was START called for this step?" >&2
      exit 1
    fi
 
    running_line=$(grep "^RUNNING|${STEP_NAME}|" "$STATE_FILE" | tail -1 || true)
    if [ -z "$running_line" ]; then
      echo "No START record found for step \"${STEP_NAME}\"." >&2
      exit 1
    fi
 
    start_epoch=$(echo "$running_line" | cut -d'|' -f3)
    start_hms=$(echo "$running_line" | cut -d'|' -f4)
    end_epoch=$(date +%s)
    end_hms=$(date '+%H:%M:%S')
 
    elapsed_seconds=$(( end_epoch - start_epoch ))
    elapsed_minutes=$(( elapsed_seconds / 60 ))
    elapsed_remainder=$(( elapsed_seconds % 60 ))
 
    step_count=0
    if [ -f "$LOG_FILE" ]; then
      step_count=$(grep -c '^\[STEP ' "$LOG_FILE" || true)
    fi
    step_number=$(( step_count + 1 ))
    step_number_padded=$(printf "%02d" "$step_number")
 
    log_line=$(printf '[STEP %s] %-32s | Start: %s | End: %s | Duration: %sm %ss | %s' \
      "$step_number_padded" "$STEP_NAME" "$start_hms" "$end_hms" "$elapsed_minutes" "$elapsed_remainder" "$STATUS")
 
    echo "$log_line" >> "$LOG_FILE"
    echo "$log_line"
 
    # Remove this step's RUNNING record now that it has completed.
    grep -v -F "RUNNING|${STEP_NAME}|${start_epoch}|${start_hms}" "$STATE_FILE" > "${STATE_FILE}.tmp" || true
    mv "${STATE_FILE}.tmp" "$STATE_FILE"
    ;;
 
  *)
    usage
    ;;
esac
