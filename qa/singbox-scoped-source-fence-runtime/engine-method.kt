    // Disposable fixture only: exact provider source snapshot -> native QA gate.
    private var scopedFenceToken: NativeProviderFixtureMutationFence.Token? = null

    @Synchronized
    internal fun startScopedSourceFixture(guard: NativeProviderStartupGuard, sourceKey: String, policy: () -> Boolean): String {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        check(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        check(!started && commandServer == null && VpnService.prepare(vpnService) == null)
        check(policy())
        return guard.startProvisional(open = { plan ->
            val config = plan.config
            val root = org.json.JSONObject(config)
            val out = root.getJSONArray("outbounds")
            check(out.length() == 4 && plan.membersByTag.keys.toList() == listOf("vento-member-0", "vento-member-1"))
            val group = out.getJSONObject(0)
            check(group.getString("tag") == "proxy" && group.getString("type") == "urltest")
            check(group.getString("mode") == "failover" && group.getString("url") == "https://10.0.2.2:38090/health")
            val members = group.getJSONArray("outbounds")
            check(members.length() == 2 && (0..1).all { members.getString(it) == "vento-member-$it" })
            for (i in 0..1) {
                val leaf = out.getJSONObject(i+1)
                check(leaf.getString("tag") == "vento-member-$i" && leaf.getString("type") == "socks")
                check(leaf.getString("server") == "10.0.2.2" && leaf.getInt("server_port") == 38081+i)
                check(!leaf.has("detour") && !leaf.has("username") && !leaf.has("password"))
            }
            val direct = out.getJSONObject(3)
            check(direct.length()==2 && direct.getString("tag")=="direct" && direct.getString("type")=="direct")
            check(root.getJSONObject("route").getString("final")=="proxy")
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(config.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 255) }
            // Canonical Go descriptor format. No direct leaf or sibling grant.
            val nativePlan = """{"version":1,"sha256":"$digest","paths":[[{"tag":"proxy","type":"urltest","allowDirect":false},{"tag":"vento-member-0","type":"socks","allowDirect":false}],[{"tag":"proxy","type":"urltest","allowDirect":false},{"tag":"vento-member-1","type":"socks","allowDirect":false}]]}"""
            stopping = false
            upstreamProtectFailed.set(false)
            setupLibbox()
            val platform = VentoPlatformInterface()
            val server = Libbox.newVentoQACommandServer(VentoCommandServerHandler(), platform, nativePlan)
            stagedGroupActive = true
            commandServer = server
            // Register before the native service can start. The callback
            // captures the native server only, not this synchronized engine.
            scopedFenceToken = NativeProviderFixtureMutationFence.register(
                sourceKey, plan.membersByTag.values.toSet(), guard::isCurrent
            ) { server.ventoQARetireScope() }
            activeMonitorOwner = platform
            activeConfig = config
            server.start()
            server.startOrReloadService(config, null)
            started = true
            val deadline = SystemClock.elapsedRealtime() + 5000
            while (currentVpnProbeNetwork() == null || !stagedLockdownCurrent()) {
                check(policy() && guard.isCurrent() && SystemClock.elapsedRealtime() < deadline)
                assertUpstreamSocketsProtected()
                Thread.sleep(50)
            }
            check(policy() && guard.isCurrent())
            assertUpstreamSocketsProtected()
            config
        }, dispose = { stop() })
    }

    @Synchronized
    internal fun retireScopedSourceFixture(config: String) {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        val server = checkNotNull(commandServer)
        server.closeService()
        check(runCatching { server.startOrReloadService(config, null) }.isFailure) {
            "Retired native source accepted restart"
        }
        stop()
    }


    @Synchronized
    internal fun scopedNativeTraceFixture(): String {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
        return checkNotNull(commandServer).ventoQAScopedTrace()
    }

    internal fun releaseScopedSourceFenceFixture() {
        NativeProviderFixtureMutationFence.release(scopedFenceToken)
        scopedFenceToken = null
    }
