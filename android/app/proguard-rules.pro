# The gomobile bindings: Go calls the generated Java classes through JNI (FindClass, GetMethodID), which R8 cannot
# see. Keep them and the seq runtime unchanged.
-keep class go.** { *; }
-keep class tools.symbolon.mobile.** { *; }
# The interfaces the app implements for Go (KeyStore, Clipboard, URLOpener, LockListener) are called from Go.
-keep class * implements tools.symbolon.mobile.KeyStore { *; }
-keep class * implements tools.symbolon.mobile.Clipboard { *; }
-keep class * implements tools.symbolon.mobile.URLOpener { *; }
-keep class * implements tools.symbolon.mobile.LockListener { *; }
