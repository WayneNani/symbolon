#!/usr/bin/env bash
# Instrumentation tests and a smoke test of the debug APK on a headless Android emulator (docs/android.md
# "Emulator-Tests", OI-87). Runs inside the image of tools/android/Containerfile.emulator with /dev/kvm, the sources
# at /src and the named volume symbolon-android-emu at /emu:
#   make android-emulator-test   (after make android-apk)
#
#   setup  download emulator, platform-tools and the system image into /emu/sdk (pinned, SHA-256), once
#   test   setup, create the AVD, boot it, install the APKs, run the instrumentation tests and the smoke test;
#          results in android/app/build/emulator/
#
# Downloads stay in the volume, not in the image. Remove everything with: podman volume rm symbolon-android-emu
set -euo pipefail

EMU=/emu
SDK=$EMU/sdk
OUT=/src/android/app/build/emulator
APK_DIR=/src/android/app/build/outputs/apk
PKG=space.symbolon.android
RUNNER=$PKG.test/androidx.test.runner.AndroidJUnitRunner
AVD=symbolon-37

# Pinned packages: archive, SHA-256, target directory below $SDK. The SHA-1 in brackets is the one of Google's
# repository manifests (repository2-3.xml, sys-img/android/sys-img2-3.xml), checked when the SHA-256 was pinned.
#   emulator 37.3.10 (stable)          [5f7314368fc6c05c937f6991bb4106214dc389e7]
#   platform-tools 37.0.3              [e1579b288a7ae4e9bc28dedec6a154d78b3c04ed]
#   system-images;android-37.0;default;x86_64 revision 6 (AOSP, no Google services)
#                                      [8842a57a6b146423debb46c1496a9c0986aa1b9e]
PACKAGES=(
  "emulator-linux_x64-16970787.zip a4405349d8a9c52136ab7861e5331dc40e85574bd91cb8889a298a2ff4c52e26 ."
  "platform-tools_r37.0.3-linux.zip 214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1 ."
  "sys-img/android/x86_64-37.0_r06.zip a80ad9f0f8b487df146df1c1412ee4744ba95dde471b601843b8039616be28d2 system-images/android-37.0/default"
)
REPO=https://dl.google.com/android/repository

export ANDROID_HOME=$SDK ANDROID_SDK_ROOT=$SDK ANDROID_AVD_HOME=$EMU/avd ANDROID_EMULATOR_HOME=$EMU/home \
  ANDROID_USER_HOME=$EMU/home HOME=$EMU/home
ADB=$SDK/platform-tools/adb

setup() {
  mkdir -p "$SDK" "$EMU/dl" "$ANDROID_AVD_HOME" "$HOME"
  local p file sum dir name
  for p in "${PACKAGES[@]}"; do
    read -r file sum dir <<<"$p"
    name=$(basename "$file")
    if [ -f "$SDK/.installed-$name" ]; then continue; fi
    if ! echo "$sum  $EMU/dl/$name" | sha256sum -c --quiet - 2>/dev/null; then
      curl -fsSLo "$EMU/dl/$name" "$REPO/$file"
      echo "$sum  $EMU/dl/$name" | sha256sum -c --quiet -
    fi
    mkdir -p "$SDK/$dir"
    unzip -q -o "$EMU/dl/$name" -d "$SDK/$dir"
    rm "$EMU/dl/$name"
    touch "$SDK/.installed-$name"
  done
  "$SDK/emulator/emulator" -version | sed -n 1p
}

create_avd() {
  local dir=$ANDROID_AVD_HOME/$AVD.avd
  rm -rf "$dir"
  mkdir -p "$dir"
  printf 'avd.ini.encoding=UTF-8\npath=%s\ntarget=android-37.0\n' "$dir" > "$ANDROID_AVD_HOME/$AVD.ini"
  cat > "$dir/config.ini" <<EOF
AvdId=$AVD
avd.ini.displayname=$AVD
abi.type=x86_64
hw.cpu.arch=x86_64
hw.cpu.ncore=2
hw.ramSize=4096
vm.heapSize=256
disk.dataPartition.size=4G
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
hw.keyboard=yes
hw.audioInput=no
hw.audioOutput=no
hw.camera.back=none
hw.camera.front=none
hw.gps=no
hw.sensors.proximity=no
image.sysdir.1=system-images/android-37.0/default/x86_64/
tag.id=default
PlayStore.enabled=false
fastboot.forceColdBoot=yes
EOF
}

# Two cores, 4 GiB guest RAM: the android-37 image raises anything less to 4096 MB by itself. Rendering in the guest
# (-gpu guest): with swiftshader_indirect, emulator 37.3.10 crashes headless (segfault after the display setup).
boot() {
  "$SDK/emulator/emulator" -avd "$AVD" -no-window -no-audio -no-boot-anim -no-snapshot -wipe-data \
    -cores 2 -memory 4096 -gpu "${SYMBOLON_EMU_GPU:-guest}" -accel on -no-metrics \
    > "$OUT/emulator.log" 2>&1 &
  trap 'stop' EXIT
  "$ADB" start-server > /dev/null
  local start=$SECONDS
  local deadline=$((SECONDS + ${SYMBOLON_EMU_BOOT_TIMEOUT:-900}))
  until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
    if [ $((SECONDS - start)) -gt 30 ] && ! running; then echo "emulator exited"; tail -30 "$OUT/emulator.log"; exit 1; fi
    if [ $SECONDS -ge $deadline ]; then echo "boot timed out"; tail -30 "$OUT/emulator.log"; exit 1; fi
    sleep 5
  done
  echo "booted after $((SECONDS - start))s: $("$ADB" shell getprop ro.build.fingerprint | tr -d '\r')"
  # No animations (Compose tests), screen stays on.
  for s in window_animation_scale transition_animation_scale animator_duration_scale; do
    "$ADB" shell settings put global "$s" 0
  done
  "$ADB" shell svc power stayon true
  "$ADB" shell input keyevent KEYCODE_WAKEUP
  "$ADB" shell wm dismiss-keyguard || true
}

# The emulator launcher starts QEMU as a separate process (and may exit before it); the image has no procps. The
# bracket in the pattern keeps grep from matching its own command line.
qemu_pids() {
  grep -ls 'qemu-system-x86_6[4]' /proc/[0-9]*/cmdline 2>/dev/null | cut -d/ -f3 || true
}

running() { [ -n "$(qemu_pids)" ]; }

stop() {
  "$ADB" emu kill > /dev/null 2>&1 || true
  for _ in $(seq 30); do running || break; sleep 1; done
  local p
  for p in $(qemu_pids); do kill "$p" 2>/dev/null || true; done
  "$ADB" kill-server > /dev/null 2>&1 || true
}

# Prints the share of non-black pixels of a raw screencap (header: width, height, format, colour space as 32-bit
# little-endian words, then RGBA) in thousandths, without the top and bottom $1 rows (status and navigation bar,
# which belong to the system and stay visible over a FLAG_SECURE window).
nonblack() {
  local skip=${1:-0} raw w h
  raw=$(mktemp)
  "$ADB" exec-out screencap > "$raw"
  read -r w h < <(od -An -tu4 -N8 "$raw")
  tail -c +17 "$raw" | od -An -v -tu1 -w4 | awk -v w="$w" -v h="$h" -v s="$skip" '
    { r = int((NR - 1) / w); if (r < s || r >= h - s) next; n++; if ($1 > 8 || $2 > 8 || $3 > 8) b++ }
    END { printf "%d\n", (n ? b * 1000 / n : 0) }'
  rm -f "$raw"
}

instrumentation() {
  local half=()
  [ -z "${HALF:-}" ] || half=(-e numShards 2 -e shardIndex $((HALF - 1)))
  "$ADB" install -r -t -g "$APK_DIR/debug/app-debug.apk" > /dev/null
  "$ADB" install -r -t "$APK_DIR/androidTest/debug/app-debug-androidTest.apk" > /dev/null
  "$ADB" logcat -c
  "$ADB" shell am instrument -w -r -e screenshots true "${half[@]}" "$RUNNER" | tr -d '\r' > "$OUT/instrumentation.txt" || true
  "$ADB" logcat -d > "$OUT/logcat-instrumentation.txt"
  mkdir -p "$OUT/screens"
  "$ADB" pull "/sdcard/Android/data/$PKG/files/screens/." "$OUT/screens" > /dev/null 2>&1 || true
  tail -5 "$OUT/instrumentation.txt"
  if ! grep -q '^OK (' "$OUT/instrumentation.txt"; then
    grep -E -A12 '^INSTRUMENTATION_STATUS: stack=' "$OUT/instrumentation.txt" | sed -n 1,60p
    return 1
  fi
}

# The real app as a user starts it: launch from the launcher intent, screenshots (black: FLAG_SECURE), the
# window content through the accessibility tree (uiautomator), the home screen as a control, crashes and StrictMode
# in the log (debug builds log every violation, SymbolonApp).
smoke() {
  local fail=0
  "$ADB" shell pm clear "$PKG" > /dev/null
  "$ADB" logcat -c
  "$ADB" shell am start -W -n "$PKG/.ui.MainActivity" | tr -d '\r' | grep -E 'Status|TotalTime|WaitTime' || true
  sleep 5
  "$ADB" exec-out screencap -p > "$OUT/smoke-app.png"
  local app home
  app=$(nonblack 96)
  "$ADB" shell uiautomator dump /sdcard/ui.xml > /dev/null
  "$ADB" exec-out cat /sdcard/ui.xml > "$OUT/smoke-app-ui.xml"
  "$ADB" shell input keyevent KEYCODE_HOME
  sleep 3
  "$ADB" exec-out screencap -p > "$OUT/smoke-home.png"
  home=$(nonblack 0)
  echo "non-black pixels: app ${app}/1000 (without the system bars), home screen ${home}/1000"
  if [ "$app" -ne 0 ]; then echo "FAIL: the app's window can be captured (FLAG_SECURE)"; fail=1; fi
  if [ "$home" -lt 50 ]; then echo "FAIL: the control capture of the home screen is black too"; fail=1; fi
  if grep -q 'Willkommen bei Symbolon' "$OUT/smoke-app-ui.xml"; then
    echo "setup screen shown (accessibility tree)"
  else
    echo "FAIL: setup screen not in the accessibility tree"; fail=1
  fi
  # Back into the running app (singleTask): it resumes without a crash.
  "$ADB" shell am start -n "$PKG/.ui.MainActivity" > /dev/null
  sleep 2
  "$ADB" shell am force-stop "$PKG"
  "$ADB" logcat -d > "$OUT/logcat-smoke.txt"
  local pid
  if grep -E "FATAL EXCEPTION|ANR in $PKG|Fatal signal" "$OUT/logcat-smoke.txt" "$OUT/logcat-instrumentation.txt"; then
    echo "FAIL: crash or ANR in the log"; fail=1
  fi
  # StrictMode counts in the smoke run only: during the instrumentation tests the test libraries (ATF) share the
  # app's process and read their resources on the main thread.
  local strict
  strict=$(grep -c 'StrictMode policy violation' "$OUT/logcat-smoke.txt" || true)
  echo "StrictMode violations: smoke test $strict, instrumentation run (with test code)" \
    "$(grep -c 'StrictMode policy violation' "$OUT/logcat-instrumentation.txt" || true)"
  if [ "$strict" -ne 0 ]; then
    grep -A12 'StrictMode policy violation' "$OUT/logcat-smoke.txt" | sed -n 1,40p
    echo "FAIL: StrictMode violations in the app"; fail=1
  fi
  pid=$(grep -c "Start proc [0-9]*:$PKG/" "$OUT/logcat-smoke.txt" || true)
  echo "app process starts during the smoke test: $pid"
  return $fail
}

run_test() {
  rm -rf "$OUT"
  mkdir -p "$OUT"
  setup
  test -f "$APK_DIR/debug/app-debug.apk" && test -f "$APK_DIR/androidTest/debug/app-debug-androidTest.apk" \
    || { echo "APKs missing: make android-apk first"; exit 1; }
  create_avd
  boot
  local rc=0
  echo "== instrumentation tests"
  instrumentation || rc=1
  if [ "${HALF:-1}" = 1 ]; then
    echo "== smoke test"
    smoke || rc=1
  fi
  echo "results in android/app/build/emulator/"
  return $rc
}

case "${1:-}" in
  setup) setup ;;
  test) run_test ;;
  *) echo "usage: $0 setup|test"; exit 2 ;;
esac
