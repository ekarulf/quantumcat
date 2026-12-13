//go:build !ios && (!darwin || !qcat_macos)

package tailcat

// Keep process-wide interface binding off in the CLI and test harnesses.
const packetExtension = false
