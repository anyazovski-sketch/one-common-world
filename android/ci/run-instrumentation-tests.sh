#!/usr/bin/env bash
set -u

mkdir -p android/app/build/reports/ci

echo "Emulator preflight:"
adb devices -l || true
adb shell getprop ro.build.version.release || true
adb shell getprop ro.build.version.sdk || true

# OCW's current instrumentation tests do not exercise Bluetooth. Disable the
# emulator Bluetooth service to avoid an unrelated AOSP virtual-controller crash.
adb shell svc bluetooth disable || true
sleep 5
adb shell dumpsys bluetooth_manager > android/app/build/reports/ci/bluetooth-preflight.txt 2>&1 || true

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
