# The test runner loads this shared AndroidX class during instrumentation onCreate.
# Applied only to CI's x86_64 target APK; the shipped ARM64 rules remain unchanged.
-keep class androidx.tracing.** { *; }

# AndroidJUnitRunner also uses shared Kotlin stdlib entry points outside app reachability.
-keep class kotlin.** { *; }
