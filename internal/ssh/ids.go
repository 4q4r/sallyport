package ssh

// opaque reports whether a server-issued identifier has the contract shape:
// exactly 32 lowercase hexadecimal characters. Public calls validate shape
// before any lookup so malformed IDs cannot reach maps or file names.
func opaque(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
