package tunnel

import "testing"

func TestIsValidInterfaceName(t *testing.T) {
	valid := []string{"tun0", "wg-quick", "tailscale0", "a_b-c", "eth0", "123456789012345"}
	for _, in := range valid {
		if !isValidInterfaceName(in) {
			t.Errorf("isValidInterfaceName(%q) = false, want true", in)
		}
	}
	invalid := []string{"", "tun 0", "tun/0", "tun0;rm", "a.b", "eth0\n", "1234567890123456"}
	for _, in := range invalid {
		if isValidInterfaceName(in) {
			t.Errorf("isValidInterfaceName(%q) = true, want false", in)
		}
	}
}

func TestIsValidIPAddress(t *testing.T) {
	valid := []string{"10.8.0.1", "192.168.1.1", "2001:db8::1", "fe80::1"}
	for _, in := range valid {
		if !isValidIPAddress(in) {
			t.Errorf("isValidIPAddress(%q) = false, want true", in)
		}
	}
	invalid := []string{"", "10.8.0.1/", "10.8.0.1;id", "10.8.0.1\n", "10.8.0.1 "}
	for _, in := range invalid {
		if isValidIPAddress(in) {
			t.Errorf("isValidIPAddress(%q) = true, want false", in)
		}
	}
}

func TestIsValidCgroupPath(t *testing.T) {
	valid := []string{
		"/sys/fs/cgroup/vpn-tunnel",
		"/sys/fs/cgroup/system.slice/vpn",
	}
	for _, in := range valid {
		if !isValidCgroupPath(in) {
			t.Errorf("isValidCgroupPath(%q) = false, want true", in)
		}
	}
	invalid := []string{
		"",
		"/etc/cgroup",              // not under /sys/fs/cgroup
		"/sys/fs/cgroup/../../etc", // traversal
		"/sys/fs/cgroup/$(rm)",     // metachar
		"/sys/fs/cgroup/a;b",       // metachar
	}
	for _, in := range invalid {
		if isValidCgroupPath(in) {
			t.Errorf("isValidCgroupPath(%q) = true, want false", in)
		}
	}
}

func TestIsValidShellValue(t *testing.T) {
	valid := []string{"vpn-tunnel", "10.8.0.1", "abc123"}
	for _, in := range valid {
		if !isValidShellValue(in) {
			t.Errorf("isValidShellValue(%q) = false, want true", in)
		}
	}
	invalid := []string{"$(rm -rf)", "a;b", "c|d", "e&f", "g>h", "i<j", "k`l`", "m'n", "p\"q\"", "x\ny", "z\rw"}
	for _, in := range invalid {
		if isValidShellValue(in) {
			t.Errorf("isValidShellValue(%q) = true, want false", in)
		}
	}
}
