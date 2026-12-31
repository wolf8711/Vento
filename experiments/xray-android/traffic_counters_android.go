package libXray

import "github.com/xtls/libxray/xray"

// TunTrafficCounters returns fixed inbound payload bytes as uplink:downlink.
// Empty means unavailable. It never resets counts or performs network I/O.
func TunTrafficCounters() string { return xray.TunTrafficCounters() }
