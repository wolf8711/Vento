# The test runner loads this shared AndroidX class during instrumentation onCreate.
# Applied only to CI's x86_64 target APK; the shipped ARM64 rules remain unchanged.
-keep class androidx.tracing.** { *; }
