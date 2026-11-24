#!/usr/bin/env bash
# Steps of the Android build inside the image of tools/android/Containerfile (docs/android.md). Run through make:
#   make android-aar    the core as an Android library (gomobile bind) -> android/app/libs/symbolon-core.aar
#   make android-app    debug and release APK, the instrumentation test APK, unit tests, Android Lint
#                       -> android/app/build/outputs
#   make android-verify regenerate gradle/verification-metadata.xml and app/gradle.lockfile (after a dependency
#                       change; review the diff)
# Gradle runs without a daemon, with two workers and 2 GiB heap (android/gradle.properties).
set -euo pipefail
cd /src

# Gradle 9.9.0: distribution and wrapper jar as published by Gradle (services.gradle.org/distributions/*.sha256).
GRADLE_VERSION=9.9.0
GRADLE_SHA256=0b00b0ffe07c4d4789c12d4935a44a7057d55774b7540bd4a3f76f336deb177a
WRAPPER_JAR_SHA256=621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8
GRADLE_ARGS=(--no-daemon --max-workers=2 --console=plain)

aar() {
  cd /src/android/gobind
  have="$(go list -m -f '{{.Version}}' golang.org/x/mobile)"
  if [ "$have" != "$SYMBOLON_GOMOBILE_VERSION" ]; then
    echo "android/gobind uses golang.org/x/mobile $have, the image has $SYMBOLON_GOMOBILE_VERSION"; exit 1
  fi
  # Every module compiled into the library must have the version the main module is tested with.
  want="$(cd /src && go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./mobile | sort -u)"
  got="$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' github.com/WayneNani/symbolon/mobile | grep -v '^github.com/WayneNani/symbolon@' | sort -u)"
  if [ "$want" != "$got" ]; then
    echo "android/gobind resolves other versions than the main module:"; diff <(echo "$want") <(echo "$got"); exit 1
  fi
  mkdir -p /src/android/app/libs
  nice -n 10 gomobile bind -target=android/arm,android/arm64,android/amd64 -androidapi 30 -javapkg tools.symbolon \
    -trimpath -ldflags "-s -w -buildid=" -o /src/android/app/libs/symbolon-core.aar \
    github.com/WayneNani/symbolon/mobile
  strip-nondeterminism --type zip /src/android/app/libs/symbolon-core.aar
  rm -f /src/android/app/libs/symbolon-core-sources.jar
  sha256sum /src/android/app/libs/symbolon-core.aar
}

check_wrapper() {
  echo "$WRAPPER_JAR_SHA256  /src/android/gradle/wrapper/gradle-wrapper.jar" | sha256sum -c --quiet - \
    || { echo "gradle-wrapper.jar is not the published jar of Gradle $GRADLE_VERSION"; exit 1; }
  grep -q "distributionSha256Sum=$GRADLE_SHA256" /src/android/gradle/wrapper/gradle-wrapper.properties \
    || { echo "gradle-wrapper.properties does not pin the distribution checksum"; exit 1; }
}

app() {
  check_wrapper
  test -f /src/android/app/libs/symbolon-core.aar || aar
  cd /src/android
  nice -n 10 ./gradlew "${GRADLE_ARGS[@]}" testDebugUnitTest lintDebug assembleDebug assembleRelease \
    assembleDebugAndroidTest
  sha256sum app/build/outputs/apk/debug/*.apk app/build/outputs/apk/release/*.apk \
    app/build/outputs/apk/androidTest/debug/*.apk
}

verify() {
  check_wrapper
  cd /src/android
  nice -n 10 ./gradlew "${GRADLE_ARGS[@]}" --write-verification-metadata sha256 --write-locks \
    testDebugUnitTest lintDebug assembleDebug assembleRelease assembleDebugAndroidTest
}

# Creates the Gradle wrapper from the pinned distribution (once; the wrapper files are committed).
wrapper() {
  curl -fsSLo /tmp/gradle.zip "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"
  echo "$GRADLE_SHA256  /tmp/gradle.zip" | sha256sum -c -
  unzip -q /tmp/gradle.zip -d /tmp
  cd /src/android
  "/tmp/gradle-${GRADLE_VERSION}/bin/gradle" --no-daemon wrapper --gradle-version "$GRADLE_VERSION" \
    --distribution-type bin --gradle-distribution-sha256-sum "$GRADLE_SHA256"
  check_wrapper
}

case "${1:-}" in
  aar) aar ;;
  app) app ;;
  verify) verify ;;
  wrapper) wrapper ;;
  *) echo "usage: $0 aar|app|verify|wrapper"; exit 2 ;;
esac
