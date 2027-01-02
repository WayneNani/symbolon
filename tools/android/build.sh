#!/usr/bin/env bash
# Steps of the Android build inside the image of tools/android/Containerfile (docs/android.md). Run through make:
#   make android-aar    the core as an Android library (gomobile bind) -> android/app/libs/symbolon-core.aar
#   make android-app    debug and release APK, the instrumentation test APK, unit tests, Android Lint
#                       -> android/app/build/outputs
#   make android-check  its first half: release APK, unit tests, Android Lint (CI job android)
#   make android-apk    its second half: debug APK and instrumentation test APK (CI job android-emulator)
#   make android-reproducible  the library and the release APK built twice and compared (step release, nightly.yml)
#   make android-verify regenerate gradle/verification-metadata.xml and app/gradle.lockfile (after a dependency
#                       change; review the diff)
# Gradle runs with two workers and 2 GiB heap (android/gradle.properties). Its daemon serves the calls of one container
# and ends with it.
set -euo pipefail
cd /src

# Gradle 9.9.0: distribution and wrapper jar as published by Gradle (services.gradle.org/distributions/*.sha256).
GRADLE_VERSION=9.9.0
GRADLE_SHA256=0b00b0ffe07c4d4789c12d4935a44a7057d55774b7540bd4a3f76f336deb177a
WRAPPER_JAR_SHA256=621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8
GRADLE_ARGS=(--daemon --max-workers=2 --console=plain)
CHECK=(testDebugUnitTest lintDebug assembleRelease)
APK=(assembleDebug assembleDebugAndroidTest)
ABIS=android/arm,android/arm64,android/amd64

aar() { # gomobile targets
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
  nice -n 10 gomobile bind -target="${1:-$ABIS}" -androidapi 34 -javapkg space.symbolon \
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

gradle_build() { # task...
  check_wrapper
  test -f /src/android/app/libs/symbolon-core.aar || aar
  cd /src/android
  # Fetches the plugins. Again after a pause: in CI a repository fails now and then, for a minute or longer.
  for pause in 20 60 120; do ./gradlew "${GRADLE_ARGS[@]}" -q help > /dev/null && break; sleep "$pause"; done
  nice -n 10 ./gradlew "${GRADLE_ARGS[@]}" "$@"
  find app/build/outputs/apk -name '*.apk' -exec sha256sum {} +
}

verify() {
  check_wrapper
  cd /src/android
  nice -n 10 ./gradlew "${GRADLE_ARGS[@]}" --write-verification-metadata sha256 --write-locks \
    "${CHECK[@]}" "${APK[@]}"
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
  aar) aar "${2:-}" ;;
  app) gradle_build "${CHECK[@]}" "${APK[@]}" ;;
  check) gradle_build "${CHECK[@]}" ;;
  apk) gradle_build "${APK[@]}" ;;
  release) aar; gradle_build assembleRelease ;;
  verify) verify ;;
  wrapper) wrapper ;;
  *) echo "usage: $0 aar|app|check|apk|release|verify|wrapper"; exit 2 ;;
esac
