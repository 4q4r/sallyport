package diagnostics

// Local built-in custody principals, kept as SID strings so the accounting is
// platform-neutral and executable on Linux.
const (
	localSystemSID    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	administratorsSID = "S-1-5-32-544" // BUILTIN\Administrators
)

// daclPrincipals records which required custody principals a DACL contains.
//
// The matches are independent on purpose. When the process token user is LOCAL
// SYSTEM (S-1-5-18), a single ACE for that SID satisfies both the current-user
// and SYSTEM requirements. An else-if or switch chain would mark only the user
// and leave system unset, rejecting the DACL the adapter itself just applied.
type daclPrincipals struct {
	user, system, administrators bool
}

// note records the required principals matched by one ACE SID.
func (p *daclPrincipals) note(sid, userSID string) {
	if sid == userSID {
		p.user = true
	}
	if sid == localSystemSID {
		p.system = true
	}
	if sid == administratorsSID {
		p.administrators = true
	}
}

// complete reports whether every required principal was observed.
func (p daclPrincipals) complete() bool {
	return p.user && p.system && p.administrators
}
