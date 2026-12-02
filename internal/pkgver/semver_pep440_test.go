package pkgver

import "testing"

// inOrder checks that every listed version is strictly below the next one, in both directions.
func inOrder(t *testing.T, scheme string, vs ...string) {
	t.Helper()
	for i := 0; i+1 < len(vs); i++ {
		if c, _ := Compare(scheme, vs[i], vs[i+1]); c != -1 {
			t.Errorf("%s: %q should sort before %q (got %d)", scheme, vs[i], vs[i+1], c)
		}
		if c, _ := Compare(scheme, vs[i+1], vs[i]); c != 1 {
			t.Errorf("%s: %q should sort after %q (got %d)", scheme, vs[i+1], vs[i], c)
		}
	}
}

func equal(t *testing.T, scheme, a, b string) {
	t.Helper()
	if c, _ := Compare(scheme, a, b); c != 0 {
		t.Errorf("%s: %q should equal %q (got %d)", scheme, a, b, c)
	}
}

// The ordering example from the SemVer 2.0.0 specification.
func TestSemverSpecificationOrder(t *testing.T) {
	inOrder(t, "semver", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0")
	inOrder(t, "semver", "1.0.0", "2.0.0", "2.1.0", "2.1.1")
	inOrder(t, "semver", "1.9.0", "1.10.0") // numeric, not text
}

func TestSemverToleratesWhatNpmAndGoWrite(t *testing.T) {
	equal(t, "semver", "v1.2.3", "1.2.3")
	equal(t, "semver", "1.2.3+build.5", "1.2.3+other")
	equal(t, "semver", "=1.2.3", "1.2.3")
	equal(t, "semver", "1.2", "1.2.0")
	inOrder(t, "semver", "v0.0.0-20230101000000-abcdef123456", "v0.0.1") // a Go pseudo-version is a pre-release of the next patch
	// not a version: sorts after every version, deterministically
	inOrder(t, "semver", "99.0.0", "not-a-version")
	if c, _ := Compare("semver", "x", "y"); c != -1 {
		t.Error("two non-versions compare as text")
	}
}

// The ordering example from PEP 440 ("Summary of permitted suffixes and relative ordering").
func TestPEP440SpecificationOrder(t *testing.T) {
	inOrder(t, "pep440",
		"1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456",
		"1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7", "1.0+5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1")
}

func TestPEP440NormalisationAndEpochs(t *testing.T) {
	equal(t, "pep440", "1.0", "1.0.0")
	equal(t, "pep440", "1.0-1", "1.0.post1")
	equal(t, "pep440", "1.0alpha1", "1.0a1")
	equal(t, "pep440", "1.0RC1", "1.0rc1")
	equal(t, "pep440", "v1.0", "1.0")
	inOrder(t, "pep440", "2.0", "1!0.5") // an epoch outranks the release
	inOrder(t, "pep440", "2.4.9", "2.4.10")
	inOrder(t, "pep440", "3.0", "not a version")
	// realistic OSV boundary: Django 2.2.0 is before the fix in 2.2.28 and not before 2.2.28 itself
	inOrder(t, "pep440", "2.2.0", "2.2.28")
	equal(t, "pep440", "2.2.28", "2.2.28")
}
