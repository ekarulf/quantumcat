package chromeproxy

// Android can deny net.Interfaces to apps. Register Tailscale's Android
// fallback for local endpoint discovery when no interface getter is available.
import _ "tailscale.com/feature/androidbin"
