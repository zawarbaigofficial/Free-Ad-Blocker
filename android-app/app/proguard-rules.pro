# JNI entry points are looked up by name from native code; keep them.
-keep class com.baig.freeadblocker.NativeBlocker { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
