package agents

import "testing"

func TestVersionStatus(t *testing.T) {
	for _, c := range []struct{ agent, server, want string }{
		{"v0.2.0", "v0.2.0", VersionCurrent},
		{"v0.2.0-3-gabc1234", "v0.2.0", VersionCurrent},
		{"v0.2.0", "v0.2.0-3-gabc1234", VersionOutdated},
		{"v0.1.9", "v0.2.0", VersionOutdated},
		{"v0.10.0", "v0.9.5", VersionCurrent},
		{"0.0.0-dev.140", "0.0.0-dev.142", VersionOutdated},
		{"0.0.0-dev.142-dirty", "0.0.0-dev.142", VersionCurrent},
		{"v0.3.0", "v0.2.0", VersionCurrent},
		{"dev", "v0.2.0", VersionUnknown},
		{"v0.2.0", "dev", VersionUnknown},
		{"", "v0.2.0", VersionUnknown},
		{"v1.2", "v1.2.0", VersionUnknown},
	} {
		if got := VersionStatus(c.agent, c.server); got != c.want {
			t.Errorf("VersionStatus(%q, %q) = %q, quer %q", c.agent, c.server, got, c.want)
		}
	}
}
