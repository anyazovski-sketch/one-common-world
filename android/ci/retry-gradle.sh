#!/usr/bin/env bash
set -u

if [ "$#" -lt 1 ]; then
  echo "Usage: retry-gradle.sh <gradle-task> [gradle-args...]" >&2
  exit 2
fi

attempt=1
for delay in 0 15 30 60 90; do
  if [ "$delay" -gt 0 ]; then
    echo "Gradle attempt $attempt failed; retrying after ${delay}s."
    sleep "$delay"
  fi

  if gradle -p android "$@"; then
    echo "Gradle task succeeded on attempt $attempt."
    exit 0
  fi

  attempt=$((attempt + 1))
done

echo "Gradle task failed after 5 attempts." >&2
exit 1
