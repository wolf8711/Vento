package com.vento.vpn.platform

/** Keep explicit user commands ahead of automatic reconnect after a native stop. */
internal enum class NativeStopNext { STOP, RESTART_MANUAL, PROTECTION_FAILED, PROBE_FAILED, RECONNECT }

internal fun nativeStopNext(userRequestedStop: Boolean, restartAfterStop: Boolean, wasProbe: Boolean,
                            protectionFailed: Boolean = false): NativeStopNext =
    when {
        userRequestedStop -> NativeStopNext.STOP
        restartAfterStop -> NativeStopNext.RESTART_MANUAL
        protectionFailed -> NativeStopNext.PROTECTION_FAILED
        wasProbe -> NativeStopNext.PROBE_FAILED
        else -> NativeStopNext.RECONNECT
    }
