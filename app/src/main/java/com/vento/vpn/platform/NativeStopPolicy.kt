package com.vento.vpn.platform

/** Keep explicit user commands ahead of automatic reconnect after a native stop. */
internal enum class NativeStopNext { STOP, RESTART_MANUAL, PROBE_FAILED, RECONNECT }

internal fun nativeStopNext(userRequestedStop: Boolean, restartAfterStop: Boolean, wasProbe: Boolean): NativeStopNext =
    when {
        userRequestedStop -> NativeStopNext.STOP
        restartAfterStop -> NativeStopNext.RESTART_MANUAL
        wasProbe -> NativeStopNext.PROBE_FAILED
        else -> NativeStopNext.RECONNECT
    }
