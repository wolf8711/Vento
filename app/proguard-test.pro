# Error Prone's legacy @IncompatibleModifiers annotation references a javac-only enum.
# Android instrumentation tests do not use the compiler metadata at runtime.
-dontwarn javax.lang.model.element.Modifier
