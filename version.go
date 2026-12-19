package molt

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Version represents a strict Semantic Versioning 2.0.0 version.
// The zero value represents an unset/empty version.
type Version struct {
	major      uint64
	minor      uint64
	patch      uint64
	prerelease string
	build      string
	valid      bool
}

// ParseVersion parses a strict SemVer 2.0.0 string with an optional leading "v".
func ParseVersion(raw string) (Version, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Version{}, fmt.Errorf("%w: empty version", ErrInvalidVersion)
	}
	s = strings.TrimPrefix(s, "v")

	var build string
	if core, b, hasBuild := strings.Cut(s, "+"); hasBuild {
		if !validBuildMeta(b) {
			return Version{}, fmt.Errorf("%w: %q invalid build metadata", ErrInvalidVersion, raw)
		}
		build = b
		s = core
	}

	var prerelease string
	if core, pre, hasPre := strings.Cut(s, "-"); hasPre {
		if err := validatePrerelease(pre); err != nil {
			return Version{}, fmt.Errorf("%w: %q %v", ErrInvalidVersion, raw, err)
		}
		prerelease = pre
		s = core
	}

	p0, rest, ok := strings.Cut(s, ".")
	if !ok {
		return Version{}, fmt.Errorf("%w: %q must have major.minor.patch", ErrInvalidVersion, raw)
	}
	p1, p2, ok := strings.Cut(rest, ".")
	if !ok || strings.IndexByte(p2, '.') >= 0 {
		return Version{}, fmt.Errorf("%w: %q must have major.minor.patch", ErrInvalidVersion, raw)
	}

	maj, err := parseNumericIdent(p0)
	if err != nil {
		return Version{}, fmt.Errorf("%w: %q major: %v", ErrInvalidVersion, raw, err)
	}
	minV, err := parseNumericIdent(p1)
	if err != nil {
		return Version{}, fmt.Errorf("%w: %q minor: %v", ErrInvalidVersion, raw, err)
	}
	pat, err := parseNumericIdent(p2)
	if err != nil {
		return Version{}, fmt.Errorf("%w: %q patch: %v", ErrInvalidVersion, raw, err)
	}

	return Version{
		major:      maj,
		minor:      minV,
		patch:      pat,
		prerelease: prerelease,
		build:      build,
		valid:      true,
	}, nil
}

// MustParseVersion parses raw and panics if it is not a valid SemVer 2.0.0 string.
func MustParseVersion(raw string) Version {
	v, err := ParseVersion(raw)
	if err != nil {
		panic(err)
	}
	return v
}

// Major returns the major version number.
func (v Version) Major() uint64 { return v.major }

// Minor returns the minor version number.
func (v Version) Minor() uint64 { return v.minor }

// Patch returns the patch version number.
func (v Version) Patch() uint64 { return v.patch }

// Prerelease returns the dot-joined prerelease string, or "" if none.
func (v Version) Prerelease() string {
	return v.prerelease
}

// Build returns the build metadata string, or "" if none.
func (v Version) Build() string { return v.build }

// IsPrerelease reports whether v has prerelease identifiers.
func (v Version) IsPrerelease() bool { return v.prerelease != "" }

// IsZero reports whether v is the unset zero value.
func (v Version) IsZero() bool { return !v.valid }

// String formats v with a leading "v" (e.g. "v1.2.3-rc.1+build.4"), or "" if zero.
func (v Version) String() string {
	if !v.valid {
		return ""
	}
	var b strings.Builder
	b.WriteByte('v')
	b.WriteString(strconv.FormatUint(v.major, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.minor, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.patch, 10))
	if v.prerelease != "" {
		b.WriteByte('-')
		b.WriteString(v.prerelease)
	}
	if v.build != "" {
		b.WriteByte('+')
		b.WriteString(v.build)
	}
	return b.String()
}

// Compare compares v and other according to SemVer 2.0.0 precedence rules.
// Build metadata is ignored in precedence comparisons.
// Returns -1 if v < other, 0 if v == other, and +1 if v > other.
func (v Version) Compare(other Version) int {
	if c := cmp.Compare(v.major, other.major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.minor, other.minor); c != 0 {
		return c
	}
	if c := cmp.Compare(v.patch, other.patch); c != 0 {
		return c
	}

	vPre := v.prerelease != ""
	oPre := other.prerelease != ""
	if !vPre && !oPre {
		return 0
	}
	if !vPre {
		return 1 // release > prerelease
	}
	if !oPre {
		return -1 // prerelease < release
	}
	return comparePrerelease(v.prerelease, other.prerelease)
}

func comparePrerelease(a, b string) int {
	for a != "" && b != "" {
		aIdent, aRest, _ := strings.Cut(a, ".")
		bIdent, bRest, _ := strings.Cut(b, ".")
		if c := comparePrereleaseIdent(aIdent, bIdent); c != 0 {
			return c
		}
		a, b = aRest, bRest
	}
	if a == "" && b == "" {
		return 0
	}
	if a == "" {
		return -1
	}
	return 1
}

// Equal reports whether v and other have equal SemVer precedence.
func (v Version) Equal(other Version) bool { return v.Compare(other) == 0 }

// Less reports whether v has strictly lower SemVer precedence than other.
func (v Version) Less(other Version) bool { return v.Compare(other) < 0 }

// MarshalText encodes v as text.
func (v Version) MarshalText() ([]byte, error) {
	return []byte(v.String()), nil
}

// UnmarshalText decodes v from text. An empty string yields the zero Version.
func (v *Version) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*v = Version{}
		return nil
	}
	parsed, err := ParseVersion(string(text))
	if err != nil {
		return err
	}
	*v = parsed
	return nil
}

// MarshalJSON encodes v as a JSON string.
func (v Version) MarshalJSON() ([]byte, error) {
	return json.Marshal(v.String())
}

// UnmarshalJSON decodes v from a JSON string.
func (v *Version) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	return v.UnmarshalText([]byte(s))
}

func parseNumericIdent(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty numeric identifier")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zero in %q", s)
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in %q", s)
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func validatePrerelease(pre string) error {
	if pre == "" {
		return fmt.Errorf("empty prerelease")
	}
	rem := pre
	for {
		p, rest, more := strings.Cut(rem, ".")
		if p == "" {
			return fmt.Errorf("empty prerelease identifier")
		}
		allDigits := true
		for i := range len(p) {
			c := p[i]
			if !isIdentChar(c) {
				return fmt.Errorf("invalid char %q in prerelease", c)
			}
			if c < '0' || c > '9' {
				allDigits = false
			}
		}
		if allDigits && len(p) > 1 && p[0] == '0' {
			return fmt.Errorf("leading zero in numeric prerelease %q", p)
		}
		if !more {
			return nil
		}
		rem = rest
	}
}

func validBuildMeta(build string) bool {
	if build == "" {
		return false
	}
	rem := build
	for {
		p, rest, more := strings.Cut(rem, ".")
		if p == "" {
			return false
		}
		for i := range len(p) {
			if !isIdentChar(p[i]) {
				return false
			}
		}
		if !more {
			return true
		}
		rem = rest
	}
}

func isIdentChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-'
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func comparePrereleaseIdent(a, b string) int {
	aNum := isAllDigits(a)
	bNum := isAllDigits(b)
	switch {
	case aNum && bNum:
		if len(a) != len(b) {
			return cmp.Compare(len(a), len(b))
		}
		return cmp.Compare(a, b)
	case aNum && !bNum:
		return -1 // numeric identifiers always have lower precedence than non-numeric
	case !aNum && bNum:
		return 1
	default:
		return cmp.Compare(a, b)
	}
}
