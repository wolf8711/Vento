    // Isolated fixture only. Injected into a disposable checkout, never shipped.
    @Synchronized
    internal fun startScopedBindingFixture(config: String, plan: String, policy: () -> Boolean) {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        check(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        check(!started && commandServer == null && VpnService.prepare(vpnService) == null)
        check(policy())
        stopping = false
        upstreamProtectFailed.set(false)
        setupLibbox()
        val platform = VentoPlatformInterface()
        check(config == Libbox.getVentoQAMobileAutoConfig())
        val ordinary = runCatching { Libbox.newVentoQACommandServer(VentoCommandServerHandler(), platform, plan) }
        ordinary.getOrNull()?.close()
        check(ordinary.isFailure) { "Ordinary mobile plan admitted AUTO VLESS fixture" }
        val server = Libbox.newVentoQAMobileAutoCommandServer(VentoCommandServerHandler(), platform)
        stagedGroupActive = true
        commandServer = server
        activeMonitorOwner = platform
        activeConfig = config
        try {
            server.start()
            server.startOrReloadService(config, null)
            started = true
            val deadline = SystemClock.elapsedRealtime() + 5000
            while (currentVpnProbeNetwork() == null || !stagedLockdownCurrent()) {
                check(policy() && SystemClock.elapsedRealtime() < deadline)
                assertUpstreamSocketsProtected()
                Thread.sleep(50)
            }
            check(policy())
            assertUpstreamSocketsProtected()
        } catch(t: Throwable) {
            stop()
            throw t
        }
    }

    @Synchronized
    internal fun retireScopedBindingFixture(config: String) {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        val server = checkNotNull(commandServer)
        server.closeService()
        check(runCatching { server.startOrReloadService(config, null) }.isFailure) {
            "Retired native scope accepted restart"
        }
        stop()
    }

    @Synchronized
    internal fun scopedAutoStatusFixture(): String {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        return checkNotNull(commandServer).ventoQAMobileAutoStatus()
    }

    @Synchronized
    internal fun scopedAutoRecheckFixture() {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        checkNotNull(commandServer).ventoQAMobileAutoRecheck()
    }


    @Synchronized
    internal fun scopedNativeTraceFixture(): String {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        return checkNotNull(commandServer).ventoQAScopedTrace()
    }
