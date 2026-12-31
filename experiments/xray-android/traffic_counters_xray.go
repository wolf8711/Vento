package xray

import "strconv"

// TunTrafficCounters reads only payload counters for the fixed Vento TUN.
// A blank result indicates unavailable; this must not be interpreted as zero.
// Never wait on core startup/shutdown or expose a stats listener.
func TunTrafficCounters() string {
	if !coreServerMu.TryLock() {
		return ""
	}
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsRunning() || coreServer.Stats == nil {
		return ""
	}
	up := coreServer.Stats.GetCounter("inbound>>>tun-in>>>traffic>>>uplink")
	down := coreServer.Stats.GetCounter("inbound>>>tun-in>>>traffic>>>downlink")
	if up == nil || down == nil {
		return ""
	}
	u, d := up.Value(), down.Value()
	if u < 0 || d < 0 {
		return ""
	}
	return strconv.FormatInt(u, 10) + ":" + strconv.FormatInt(d, 10)
}
