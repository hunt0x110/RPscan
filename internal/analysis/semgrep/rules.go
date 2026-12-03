package semgrep

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

// embeddedRules is the pinned rule bundle shipped with the binary so audit-local
// works outside the repository. A test asserts it matches
// rules/semgrep/rpscan.yml byte for byte.
//
//go:embed assets/rpscan.yml
var embeddedRules []byte

func sha256sum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
