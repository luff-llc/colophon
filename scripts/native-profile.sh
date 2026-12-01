# Shared by the native builders and release packager, sourced from the repository root.
case "${COLOPHON_SDK_PROFILE:-full}" in
  full)
    native_features=(--features native05,zero-on-free)
    swift_generated="swift/Sources/ColophonKit/Generated"
    kotlin_generated="sdk/kotlin/src/main/kotlin"
    apple_package="sdk/apple"
    android_build="sdk/android/build"
    android_jni="sdk/android/native/jni"
    android_artifact="colophon-android"
    ;;
  slim)
    native_features=(--no-default-features --features native05,zero-on-free)
    apple_package="sdk/apple/slim"
    swift_generated="$apple_package/Sources/ColophonIdentity"
    kotlin_generated="sdk/android/native/slim/kotlin"
    android_build="sdk/android/build/slim"
    android_jni="sdk/android/native/slim/jni"
    android_artifact="colophon-android-slim"
    ;;
  *) echo "Unknown COLOPHON_SDK_PROFILE (expected full or slim)" >&2; exit 2 ;;
esac
