package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestFromSettings(t *testing.T) {
	for _, c := range []struct {
		in   []debug.BuildSetting
		want string
	}{
		{nil, "unknown"},
		{[]debug.BuildSetting{{Key: "vcs.revision", Value: "1d8a47d0c2f9e1"}}, "1d8a47d"},
		{[]debug.BuildSetting{{Key: "vcs.revision", Value: "1d8a47d0c2f9e1"}, {Key: "vcs.modified", Value: "true"}}, "1d8a47d-dirty"},
	} {
		if got := fromSettings(c.in); got != c.want {
			t.Errorf("fromSettings(%v) = %q, quer %q", c.in, got, c.want)
		}
	}
}
