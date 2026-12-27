# The gomobile bindings: Go calls the generated Java classes through JNI (FindClass, GetMethodID), which R8 cannot
# see. Keep them and the seq runtime unchanged.
-keep class go.** { *; }
-keep class space.symbolon.mobile.** { *; }
# The interfaces the app implements for Go (KeyStore, Clipboard, URLOpener, LockListener, SecurityKeys) are called from Go.
-keep class * implements space.symbolon.mobile.KeyStore { *; }
-keep class * implements space.symbolon.mobile.Clipboard { *; }
-keep class * implements space.symbolon.mobile.URLOpener { *; }
-keep class * implements space.symbolon.mobile.LockListener { *; }
-keep class * implements space.symbolon.mobile.SecurityKeys { *; }
-keep class * implements space.symbolon.mobile.SecurityKey { *; }
