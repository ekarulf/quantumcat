package trust

import "testing"

func TestRootModifyCandidate(t *testing.T) {
	const au = "S-1-5-11"
	const modify = 0x1301bf
	for _, tc := range []struct {
		path, sid string
		mask      uint32
		want      bool
	}{
		{`C:\`, au, modify, true},
		{`d:\`, au, 0x301bf, true},
		{`C:\`, "S-1-1-0", modify, false},
		{`C:\`, "S-1-5-110", modify, false},
		{`C:\Users\example\AppData\Local`, "S-1-5-21-1-2-3-1002", modify, false},
		{`C:\Users`, au, modify, false},
		{`C:\Users\example\.config\qcat`, au, modify, false},
		{`C:\Users\example\.config\qcat\identity.json`, au, modify, false},
		{`C:`, au, modify, false},
		{`1:\`, au, modify, false},
		{`\\server\share\`, au, modify, false},
		{`\\?\C:\`, au, modify, false},
		{"", au, modify, false},
		{`C:\`, au, 0x40, false},       // FILE_DELETE_CHILD
		{`C:\`, au, 0x40000000, false}, // GENERIC_WRITE
		{`C:\`, au, 0x1f01ff, false},   // Full control
	} {
		if got := rootModifyCandidate(tc.path, tc.sid, tc.mask); got != tc.want {
			t.Errorf("candidate(%q, %s, %#x) = %t, want %t", tc.path, tc.sid, tc.mask, got, tc.want)
		}
	}
	// Adding even one right (including DELETE_CHILD, WRITE_DAC or
	// WRITE_OWNER) or dropping any Modify bit must disqualify the grant.
	for i := range 32 {
		m := uint32(modify) ^ (1 << i)
		if rootModifyCandidate(`C:\`, au, m) != (i == 20) {
			t.Errorf("unexpected result for changed mask %#x", m)
		}
	}
}

func TestVolumeRootName(t *testing.T) {
	const root = `\\?\Volume{26a21bda-a627-11d7-9931-806e6f6e6963}\`
	if !volumeRootName.MatchString(root) {
		t.Fatal("rejected a volume GUID root")
	}
	for _, path := range []string{
		"", `C:\`, `\\server\share\`, `\\?\Volume{bad}\`, root[:len(root)-1],
		root + "substituted", root + `Users\`, root + "..", root + "\n", "x" + root,
	} {
		if volumeRootName.MatchString(path) {
			t.Errorf("accepted %q as a volume root", path)
		}
	}
}
