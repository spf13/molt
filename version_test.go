package molt

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestParseVersionValid(t *testing.T) {
	tests := []struct {
		in         string
		wantStr    string
		major      uint64
		minor      uint64
		patch      uint64
		prerelease string
		build      string
	}{
		{"0.0.0", "v0.0.0", 0, 0, 0, "", ""},
		{"v1.2.3", "v1.2.3", 1, 2, 3, "", ""},
		{"1.2.3-alpha.1", "v1.2.3-alpha.1", 1, 2, 3, "alpha.1", ""},
		{"v2.0.0-rc.1+build.42", "v2.0.0-rc.1+build.42", 2, 0, 0, "rc.1", "build.42"},
		{"1.0.0-0.3.7", "v1.0.0-0.3.7", 1, 0, 0, "0.3.7", ""},
		{"1.0.0-x-y-z.--", "v1.0.0-x-y-z.--", 1, 0, 0, "x-y-z.--", ""},
		{"1.0.0+20130313144700", "v1.0.0+20130313144700", 1, 0, 0, "", "20130313144700"},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			v, err := ParseVersion(tc.in)
			if err != nil {
				t.Fatalf("ParseVersion(%q) error = %v", tc.in, err)
			}
			if v.String() != tc.wantStr {
				t.Errorf("String() = %q, want %q", v.String(), tc.wantStr)
			}
			if v.Major() != tc.major || v.Minor() != tc.minor || v.Patch() != tc.patch {
				t.Errorf("got %d.%d.%d, want %d.%d.%d", v.Major(), v.Minor(), v.Patch(), tc.major, tc.minor, tc.patch)
			}
			if v.Prerelease() != tc.prerelease {
				t.Errorf("Prerelease() = %q, want %q", v.Prerelease(), tc.prerelease)
			}
			if v.Build() != tc.build {
				t.Errorf("Build() = %q, want %q", v.Build(), tc.build)
			}
			if v.IsZero() {
				t.Errorf("IsZero() = true, want false")
			}
		})
	}
}

func TestParseVersionInvalid(t *testing.T) {
	invalid := []string{
		"",
		"v",
		"1",
		"1.2",
		"1.2.3.4",
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"1.2.3-",
		"1.2.3+",
		"1.2.3-01",
		"1.2.3-alpha..1",
		"1.2.3+build..1",
		"1.2.3-bad_char",
		"vv1.2.3",
		"dev",
	}
	for _, raw := range invalid {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseVersion(raw)
			if !errors.Is(err, ErrInvalidVersion) {
				t.Errorf("ParseVersion(%q) err = %v, want ErrInvalidVersion", raw, err)
			}
		})
	}
}

func TestVersionCompareSemVer2(t *testing.T) {
	// Official SemVer 2.0.0 section 11 precedence order.
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"1.0.1",
		"1.1.0",
		"2.0.0",
	}
	for i := 0; i < len(ordered)-1; i++ {
		a := MustParseVersion(ordered[i])
		b := MustParseVersion(ordered[i+1])
		if !a.Less(b) || a.Compare(b) != -1 || b.Compare(a) != 1 {
			t.Errorf("expected %s < %s (cmp=%d, rev=%d)", a, b, a.Compare(b), b.Compare(a))
		}
	}

	// Build metadata must be ignored in precedence.
	v1 := MustParseVersion("1.2.3+build.1")
	v2 := MustParseVersion("v1.2.3+build.999")
	if !v1.Equal(v2) || v1.Compare(v2) != 0 {
		t.Errorf("expected %s == %s ignoring build metadata", v1, v2)
	}

	// JSON round-trip.
	data, err := json.Marshal(v1)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var decoded Version
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if decoded.String() != v1.String() {
		t.Errorf("round-trip = %q, want %q", decoded.String(), v1.String())
	}
}
