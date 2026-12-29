"""Only modify the ephemeral emulator test APK. A group status is diagnostics,
not flow proof, admission, or a production transport authority."""
from pathlib import Path
platform=Path("app/src/main/java/com/vento/vpn/platform")
p=platform/"NativeGroupDiagnostics.kt"
s=p.read_text()
needle="    override fun writeGroups(groups: OutboundGroupIterator?) {}"
assert s.count(needle)==1
# Exact test group and known two fixture members; do not broaden unknown routes.
s=s.replace(needle,'''    private val fixtureGroupTags = plan.membersByTag.keys.toSet()
    private var fixtureSelection: String? = null

    @Synchronized internal fun fixtureSelected(): String? =
        if (stopped || error != null || !initialSnapshot) null else fixtureSelection

    @Synchronized override fun writeGroups(groups: OutboundGroupIterator?) {
        fixtureSelection = null
        if (stopped || error != null || groups == null) return
        try {
            if (!groups.hasNext()) return
            val group = groups.next()
            if (groups.hasNext() || group.getTag() != "proxy" ||
                group.getType() != "urltest" || group.getSelectable()) return
            val selected = group.getSelected()
            val udp = group.getSelectedUDP()
            if (selected !in fixtureGroupTags || (udp.isNotEmpty() && udp != selected)) return
            val items = group.getItems()
            val seen = mutableSetOf<String>()
            var healthy = false
            while (items.hasNext()) {
                val item = items.next()
                val tag = item.getTag()
                if (tag !in fixtureGroupTags || !seen.add(tag) || item.getType() != "socks") return
                if (tag == selected) healthy = item.getURLTestTime() > 0 && item.getURLTestDelay() > 0
            }
            if (seen == fixtureGroupTags && healthy) fixtureSelection = selected
        } catch (_: Exception) { fixtureSelection = null }
    }''')
# The constructor plan was previously a value parameter, usable in initializer.
p.write_text(s)
p=platform/"SingBoxEngine.kt"
s=p.read_text()
needle="            addCommand(Libbox.CommandConnections)"
assert s.count(needle)==1
p.write_text(s.replace(needle,needle+"\n            addCommand(Libbox.CommandGroup)"))
p=platform/"NativeGroupTunService.kt"
s=p.read_text()
needle="    fun network(): Network?"
assert s.count(needle)==1
p.write_text(s.replace(needle,'''    internal fun fixtureSelected(): String? =
        if (::telemetry.isInitialized) telemetry.fixtureSelected() else null
'''+needle))
