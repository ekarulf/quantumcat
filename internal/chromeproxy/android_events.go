package chromeproxy

import "strconv"

// Android sends only a phase and, for a route start, its session-local
// sequence number. Never accept caller-provided labels or exception text.
// Codes are paired with Diagnostics.Event in the Android client.
var androidEvents = [...]string{
	1:  "Manual start",
	2:  "Android startup",
	3:  "Always-on start",
	4:  "Service restart",
	5:  "VPN established",
	6:  "VPN startup failed",
	7:  "VPN consent required",
	8:  "VPN permission revoked",
	9:  "Startup skipped",
	10: "VPN stopped",
	11: "Waiting for a network",
	12: "Wi-Fi selected",
	13: "Cellular selected",
	14: "Ethernet selected",
	15: "Physical network selected",
	16: "Network validated",
	17: "Network not validated",
	18: "Network sign-in required",
	19: "Process bound to selected network",
	20: "Network binding failed",
	21: "No process binding requested",
	22: "App sees its own proxy",
	23: "App sees another proxy",
	24: "No app proxy",
	25: "App default or binding is a VPN",
	26: "App network details unavailable",
	27: "Route started",
	28: "Route stopped",
	29: "Network interface changed",
	30: "Wi-Fi recognition enabled",
	31: "Wi-Fi approval changed",
	32: "Policy changed",
	33: "Retrying connection",
	34: "Server settings unavailable",
	35: "Device identity unavailable",
	36: "Proxy session ended unexpectedly",
	37: "Home direct route active",
	38: "Trusted Wi-Fi direct route active",
	39: "Remote proxy route active",
	40: "Home proxy route active",
	41: "Waiting for qcat servers",
	42: "Disconnect requested",
	43: "Automatic startup policy unavailable",
	44: "App has no default network",
	45: "App default is the selected network",
	46: "App default is another network",
	47: "Waiting for network changes to settle",
	48: "Network addresses changed",
	49: "Network routes changed",
}

func (t *Timeline) AndroidEvent(kind, route int) {
	if kind <= 0 || kind >= len(androidEvents) {
		return
	}
	label := androidEvents[kind]
	if kind == 27 || kind == 28 {
		if route < 1 {
			return
		}
		label += " · " + strconv.Itoa(route)
	}
	t.add(label)
}
