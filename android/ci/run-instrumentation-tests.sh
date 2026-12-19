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

status=1
for delay in 0 15 30 60 90; do
  if [ "$delay" -gt 0 ]; then
    echo "Instrumentation failed; retrying after ${delay}s (possible repository throttling)."
    sleep "$delay"
  fi
  if gradle -p android :app:connectedDebugAndroidTest --stacktrace --info; then
    status=0
    break
  fi
done

if [ "$status" -ne 0 ]; then
  echo "Instrumentation failed after 5 attempts; collecting emulator diagnostics."
  adb logcat -d -v threadtime > android/app/build/reports/ci/emulator-logcat.txt 2>&1 || true
  adb shell dumpsys activity instrumentation > android/app/build/reports/ci/instrumentation.txt 2>&1 || true
  adb shell getprop > android/app/build/reports/ci/emulator-properties.txt 2>&1 || true
else
  echo "Android instrumentation tests completed successfully."
fi

exit "$status"
