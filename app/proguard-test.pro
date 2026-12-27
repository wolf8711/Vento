# Error Prone's legacy @IncompatibleModifiers annotation references a javac-only enum.
# Android instrumentation tests do not use the compiler metadata at runtime.
-dontwarn javax.lang.model.element.Modifier

# Also preserve tracing in the instrumentation APK if packaged there.
-keep class androidx.tracing.** { *; }

-keep class kotlin.** { *; }
