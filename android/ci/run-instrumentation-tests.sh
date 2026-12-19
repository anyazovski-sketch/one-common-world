#!/usr/bin/env bash
set -u

mkdir -p android/app/build/reports/ci

set +e
gradle -p android :app:connectedDebugAndroidTest --stacktrace --info
status=$?
set -e

if [ "$status" -ne 0 ]; then
  echo "Instrumentation failed (exit $status); collecting emulator diagnostics."
  adb logcat -d -v threadtime > android/app/build/reports/ci/emulator-logcat.txt 2>&1 || true
  adb shell dumpsys activity instrumentation > android/app/build/reports/ci/instrumentation.txt 2>&1 || true
  adb shell getprop > android/app/build/reports/ci/emulator-properties.txt 2>&1 || true
else
  echo "Android instrumentation tests completed successfully."
fi

exit "$status"
