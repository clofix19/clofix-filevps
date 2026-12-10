package server

import "testing"

func TestConnectXLoginFailsCapAndClear(t *testing.T) {
	var f connectXLoginFails
	for i := connectXMaxGuestLogins - 1; i >= 1; i-- {
		if left := f.fail("s1"); left != i {
			t.Fatalf("attempts left = %d, want %d", left, i)
		}
	}
	if left := f.fail("s1"); left != 0 {
		t.Fatalf("limit must close the session, left=%d", left)
	}
	if left := f.fail("s2"); left != connectXMaxGuestLogins-1 {
		t.Fatalf("sessions must be counted separately, left=%d", left)
	}
	f.clear("s2")
	if left := f.fail("s2"); left != connectXMaxGuestLogins-1 {
		t.Fatalf("clear must reset the count, left=%d", left)
	}
}
