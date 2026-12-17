package config

import "testing"

func TestInheritFromPropagatesDeviceIdentity(t *testing.T) {
	parent := &Config{}
	parent.Node.DeviceIdentity = "opaque_relay"
	parent.Node.PushInterval = 60

	child := &Config{}
	child.inheritFrom(parent)
	if child.Node.DeviceIdentity != "opaque_relay" {
		t.Fatalf("expected inherited DeviceIdentity=opaque_relay, got %q", child.Node.DeviceIdentity)
	}

	override := &Config{}
	override.Node.DeviceIdentity = "source_ip"
	override.inheritFrom(parent)
	if override.Node.DeviceIdentity != "source_ip" {
		t.Fatalf("expected child override source_ip preserved, got %q", override.Node.DeviceIdentity)
	}
}
