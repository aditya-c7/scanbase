package secrets

import (
	"hash/crc32"
	"strings"
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Checksum returns the 6 character base62 CRC32 suffix that GitHub and npm
// append to their tokens. It covers the random part only, not the prefix.
func Checksum(entropy string) string {
	n := crc32.ChecksumIEEE([]byte(entropy))
	var b [6]byte
	for i := 5; i >= 0; i-- {
		b[i] = base62[n%62]
		n /= 62
	}
	return string(b[:])
}

// ValidChecksum verifies a classic GitHub or npm token ("xxx_" + 30 + 6).
func ValidChecksum(token string) bool {
	_, body, ok := strings.Cut(token, "_")
	return ok && len(body) == 36 && Checksum(body[:30]) == body[30:]
}
