//go:build ios || (darwin && qcat_macos)

package tailcat

// Only the dedicated Apple packet providers supply a physical route hint.
const packetExtension = true
