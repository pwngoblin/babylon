package pkgver

import (
	"regexp"
	"strconv"
	"strings"
)

// ---------- Semantic Versioning 2.0.0 (npm, Go modules, crates, ...) ----------

type semverKey struct {
	nums [3]uint64
	pre  []string // empty = a release, which sorts after any pre-release of the same version
}

var semverRe = regexp.MustCompile(`^[v=]*\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseSemver(s string) (semverKey, bool) {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return semverKey{}, false
	}
	var k semverKey
	for i := 0; i < 3; i++ {
		if m[i+1] == "" {
			continue // npm ranges write 1.2 for 1.2.0
		}
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return semverKey{}, false
		}
		k.nums[i] = n
	}
	if m[4] != "" {
		k.pre = strings.Split(m[4], ".")
	}
	return k, true
}

// Semver compares versions by SemVer 2.0.0 precedence: numeric major.minor.patch, a pre-release sorts before its
// release, pre-release identifiers compare numerically when both are numeric (numeric before alphanumeric), and build
// metadata (+...) is ignored. A leading "v" or "=" is accepted. A string that is not a version sorts after every one that
// is, and two such strings compare as text, so the result is still a consistent comparison.
func Semver(a, b string) int {
	ka, oka := parseSemver(a)
	kb, okb := parseSemver(b)
	switch {
	case !oka && !okb:
		return sign(strings.Compare(a, b))
	case !oka:
		return 1
	case !okb:
		return -1
	}
	for i := 0; i < 3; i++ {
		if ka.nums[i] != kb.nums[i] {
			if ka.nums[i] < kb.nums[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ka.pre) == 0 && len(kb.pre) == 0:
		return 0
	case len(ka.pre) == 0:
		return 1
	case len(kb.pre) == 0:
		return -1
	}
	for i := 0; i < len(ka.pre) && i < len(kb.pre); i++ {
		x, y := ka.pre[i], kb.pre[i]
		nx, ex := strconv.ParseUint(x, 10, 64)
		ny, ey := strconv.ParseUint(y, 10, 64)
		switch {
		case ex == nil && ey == nil:
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		case ex == nil: // numeric identifiers sort before alphanumeric ones
			return -1
		case ey == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return sign(c)
			}
		}
	}
	return sign(len(ka.pre) - len(kb.pre))
}

// ---------- PEP 440 (PyPI) ----------

type pepKey struct {
	epoch   uint64
	release []uint64 // trailing zeros removed, so 1.0 == 1.0.0
	// ranks: pre/post/dev each as (present, letterRank, number); see cmpPEP for how absence sorts
	preSet, postSet, devSet bool
	preRank                 int // a=0, b=1, rc=2
	preNum, postNum, devNum uint64
	local                   []string
}

// the pattern of packaging.version, adapted to RE2
var pepRe = regexp.MustCompile(`(?i)^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$`)

func atou(s string) (uint64, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

func parsePEP(s string) (pepKey, bool) {
	m := pepRe.FindStringSubmatch(s)
	if m == nil {
		return pepKey{}, false
	}
	var k pepKey
	var ok bool
	if k.epoch, ok = atou(m[1]); !ok {
		return pepKey{}, false
	}
	for _, p := range strings.Split(m[2], ".") {
		n, ok := atou(p)
		if !ok {
			return pepKey{}, false
		}
		k.release = append(k.release, n)
	}
	for len(k.release) > 1 && k.release[len(k.release)-1] == 0 {
		k.release = k.release[:len(k.release)-1]
	}
	if m[3] != "" {
		k.preSet = true
		switch strings.ToLower(m[3]) {
		case "a", "alpha":
			k.preRank = 0
		case "b", "beta":
			k.preRank = 1
		default: // c, rc, pre, preview
			k.preRank = 2
		}
		if k.preNum, ok = atou(m[4]); !ok {
			return pepKey{}, false
		}
	}
	switch {
	case m[5] != "": // implicit post release: 1.0-1
		k.postSet = true
		if k.postNum, ok = atou(m[5]); !ok {
			return pepKey{}, false
		}
	case m[6] != "":
		k.postSet = true
		if k.postNum, ok = atou(m[7]); !ok {
			return pepKey{}, false
		}
	}
	if m[8] != "" {
		k.devSet = true
		if k.devNum, ok = atou(m[9]); !ok {
			return pepKey{}, false
		}
	}
	if m[10] != "" {
		k.local = strings.FieldsFunc(strings.ToLower(m[10]), func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	}
	return k, true
}

func cmpU(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// PEP440 compares PyPI versions by PEP 440: epoch, then release segments (1.0 equals 1.0.0), then
// dev < alpha < beta < rc < final < post, with local versions (+abc) sorting after the public version. A string that is
// not a PEP 440 version sorts after every one that is, and two such strings compare as text.
func PEP440(a, b string) int {
	ka, oka := parsePEP(a)
	kb, okb := parsePEP(b)
	switch {
	case !oka && !okb:
		return sign(strings.Compare(a, b))
	case !oka:
		return 1
	case !okb:
		return -1
	}
	if c := cmpU(ka.epoch, kb.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(ka.release) || i < len(kb.release); i++ {
		var x, y uint64
		if i < len(ka.release) {
			x = ka.release[i]
		}
		if i < len(kb.release) {
			y = kb.release[i]
		}
		if c := cmpU(x, y); c != 0 {
			return c
		}
	}
	// pre-release position: a bare dev release (1.0.dev1) sorts before every pre-release; no pre-release sorts after them
	pre := func(k pepKey) (int, uint64) {
		switch {
		case k.preSet:
			return k.preRank, k.preNum
		case k.devSet && !k.postSet:
			return -1, 0
		}
		return 3, 0
	}
	ra, na := pre(ka)
	rb, nb := pre(kb)
	if ra != rb {
		return sign(ra - rb)
	}
	if c := cmpU(na, nb); c != 0 {
		return c
	}
	if ka.postSet != kb.postSet {
		if !ka.postSet {
			return -1
		}
		return 1
	}
	if c := cmpU(ka.postNum, kb.postNum); c != 0 {
		return c
	}
	if ka.devSet != kb.devSet {
		if ka.devSet { // a dev release sorts before the same version without .dev
			return -1
		}
		return 1
	}
	if c := cmpU(ka.devNum, kb.devNum); c != 0 {
		return c
	}
	switch {
	case len(ka.local) == 0 && len(kb.local) == 0:
		return 0
	case len(ka.local) == 0:
		return -1
	case len(kb.local) == 0:
		return 1
	}
	for i := 0; i < len(ka.local) && i < len(kb.local); i++ {
		x, y := ka.local[i], kb.local[i]
		nx, ex := strconv.ParseUint(x, 10, 64)
		ny, ey := strconv.ParseUint(y, 10, 64)
		switch {
		case ex == nil && ey == nil:
			if c := cmpU(nx, ny); c != 0 {
				return c
			}
		case ex == nil: // numeric local segments sort after alphanumeric ones
			return 1
		case ey == nil:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return sign(c)
			}
		}
	}
	return sign(len(ka.local) - len(kb.local))
}
