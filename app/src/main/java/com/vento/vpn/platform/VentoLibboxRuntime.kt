package com.vento.vpn.platform

import android.content.Context

/**
 * Process-wide libbox setup shared by the VPN engine and headless outbound probes.
 *
 * libbox.setup is process-global and must run exactly once. Keep the existing
 * Vento paths and optional metadata setters unchanged so extracting this
 * initializer does not alter the production VPN runtime.
 */
internal object VentoLibboxRuntime {
    private val lock = Any()
    @Volatile private var initialized = false

    fun ensure(context: Context) = synchronized(lock) {
        if (initialized) return@synchronized
        val app = context.applicationContext
        val libbox = Class.forName("io.nekohasekai.libbox.Libbox")
        val setupClass = Class.forName("io.nekohasekai.libbox.SetupOptions")
        val options = setupClass.getDeclaredConstructor().newInstance()
        val workDir = (app.getExternalFilesDir(null) ?: app.filesDir).apply { mkdirs() }
        setProperty(options, "setBasePath", app.filesDir.absolutePath)
        setProperty(options, "setWorkingPath", workDir.absolutePath)
        setProperty(options, "setTempPath", app.cacheDir.absolutePath)

        // These setters vary between libbox wrapper revisions; they are optional.
        setOptionalProperty(options, "setFixAndroidStack", true)
        setOptionalProperty(options, "setDebug", true)
        setOptionalProperty(options, "setCrashReportSource", "Vento")
        setOptionalProperty(options, "setAppVersion", "1")
        setOptionalProperty(options, "setAppMarketingVersion", "0.1.0")
        invokeStatic(libbox, "setup", options)
        initialized = true
    }

    private fun invoke(target: Any, name: String, value: Any) {
        val method = target.javaClass.methods.firstOrNull {
            it.name == name && it.parameterTypes.size == 1 &&
                boxed(it.parameterTypes[0]).isAssignableFrom(value.javaClass)
        } ?: throw NoSuchMethodException("${target.javaClass.name}.$name")
        method.invoke(target, value)
    }

    private fun setProperty(target: Any, name: String, value: Any) = invoke(target, name, value)

    private fun setOptionalProperty(target: Any, name: String, value: Any) {
        val exists = target.javaClass.methods.any {
            it.name == name && it.parameterTypes.size == 1 &&
                boxed(it.parameterTypes[0]).isAssignableFrom(value.javaClass)
        }
        if (exists) invoke(target, name, value)
    }

    private fun invokeStatic(type: Class<*>, name: String, value: Any) {
        val method = type.methods.firstOrNull {
            it.name == name && java.lang.reflect.Modifier.isStatic(it.modifiers) &&
                it.parameterTypes.size == 1 &&
                boxed(it.parameterTypes[0]).isAssignableFrom(value.javaClass)
        } ?: throw NoSuchMethodException("${type.name}.$name")
        method.invoke(null, value)
    }

    private fun boxed(type: Class<*>): Class<*> = when (type) {
        java.lang.Boolean.TYPE -> java.lang.Boolean::class.java
        java.lang.Byte.TYPE -> java.lang.Byte::class.java
        java.lang.Short.TYPE -> java.lang.Short::class.java
        java.lang.Integer.TYPE -> java.lang.Integer::class.java
        java.lang.Long.TYPE -> java.lang.Long::class.java
        java.lang.Float.TYPE -> java.lang.Float::class.java
        java.lang.Double.TYPE -> java.lang.Double::class.java
        java.lang.Character.TYPE -> java.lang.Character::class.java
        else -> type
    }
}
