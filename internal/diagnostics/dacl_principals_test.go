package diagnostics

import "testing"

// TestDACLPrincipalAccounting runs on every platform, including Linux. It
// pins the SYSTEM-token edge: one S-1-5-18 ACE must satisfy both the
// current-user and SYSTEM requirements while Administrators stays mandatory.
func TestDACLPrincipalAccounting(t *testing.T) {
	t.Parallel()
	const standardUser = "S-1-5-21-1004336348-1177238915-682003330-1001"
	tests := []struct {
		name       string
		userSID    string
		aces       []string
		wantUser   bool
		wantSystem bool
		wantAdmins bool
		wantOK     bool
	}{
		{
			name:       "standard user sees all principals",
			userSID:    standardUser,
			aces:       []string{standardUser, localSystemSID, administratorsSID},
			wantUser:   true,
			wantSystem: true,
			wantAdmins: true,
			wantOK:     true,
		},
		{
			name:       "SYSTEM token user sets user and system from one ACE",
			userSID:    localSystemSID,
			aces:       []string{localSystemSID, administratorsSID},
			wantUser:   true,
			wantSystem: true,
			wantAdmins: true,
			wantOK:     true,
		},
		{
			name:       "SYSTEM token user with duplicated SYSTEM ACE",
			userSID:    localSystemSID,
			aces:       []string{localSystemSID, localSystemSID, administratorsSID},
			wantUser:   true,
			wantSystem: true,
			wantAdmins: true,
			wantOK:     true,
		},
		{
			name:       "SYSTEM token user still requires administrators",
			userSID:    localSystemSID,
			aces:       []string{localSystemSID},
			wantUser:   true,
			wantSystem: true,
			wantAdmins: false,
			wantOK:     false,
		},
		{
			name:       "standard user missing SYSTEM",
			userSID:    standardUser,
			aces:       []string{standardUser, administratorsSID},
			wantUser:   true,
			wantSystem: false,
			wantAdmins: true,
			wantOK:     false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got daclPrincipals
			for _, sid := range tc.aces {
				got.note(sid, tc.userSID)
			}
			if got.user != tc.wantUser || got.system != tc.wantSystem || got.administrators != tc.wantAdmins {
				t.Fatalf("principals = %+v, want user=%v system=%v administrators=%v",
					got, tc.wantUser, tc.wantSystem, tc.wantAdmins)
			}
			if got.complete() != tc.wantOK {
				t.Fatalf("complete() = %v, want %v", got.complete(), tc.wantOK)
			}
		})
	}
}
