package buildinfo

import "sync"

var (
	mu        sync.RWMutex
	version   = "dev"
	buildTime = "unknown"
)

// Set updates the reported agent version and build timestamp at startup.
func Set(v, bt string) {
	mu.Lock()
	defer mu.Unlock()
	if v != "" {
		version = v
	}
	if bt != "" {
		buildTime = bt
	}
}

// Version returns the current build version string.
func Version() string {
	mu.RLock()
	defer mu.RUnlock()
	return version
}

// BuildTime returns the current build timestamp string.
func BuildTime() string {
	mu.RLock()
	defer mu.RUnlock()
	return buildTime
}

// Capabilities lists the xboardplus agent protocol capabilities advertised to the panel.
func Capabilities() []string {
	return []string{"report_id", "sync_ack", "device_leases"}
}
