/*
Copyright 2020,2021 Avi Zimmerman

This file is part of kvdi.

kvdi is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

kvdi is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with kvdi.  If not, see <https://www.gnu.org/licenses/>.
*/

package mfa

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kvdi/kvdi/pkg/util/errors"
)

func TestGetUserStatusExactMatch(t *testing.T) {
	mgr := &Manager{}
	store := "admin:ADMINSECRET:true\nalice:ALICESECRET:false\n"

	// Prefix usernames must not match longer usernames.
	for _, prefix := range []string{"a", "adm", "admi", "al", ""} {
		secret, _, err := mgr.getUserStatusFromReader(prefix, strings.NewReader(store))
		if !errors.IsUserNotFoundError(err) {
			t.Fatalf("expected UserNotFoundError for prefix %q, got secret=%q err=%v", prefix, secret, err)
		}
	}

	// Exact matches must succeed.
	secret, verified, err := mgr.getUserStatusFromReader("admin", strings.NewReader(store))
	if err != nil {
		t.Fatalf("unexpected error for admin: %v", err)
	}
	if secret != "ADMINSECRET" || !verified {
		t.Fatalf("unexpected admin status: secret=%q verified=%v", secret, verified)
	}
}

func TestUpdateUserStatusDoesNotOverwritePrefixedUser(t *testing.T) {
	mgr := &Manager{}
	initial := "admin:ADMINSECRET:true\n"

	updated, err := mgr.updateUserStatusInReader("adm", "ADMSECRET", false, strings.NewReader(initial))
	if err != nil {
		t.Fatalf("unexpected error updating adm: %v", err)
	}

	// Both admin and adm must exist independently.
	adminSecret, adminVerified, err := mgr.getUserStatusFromReader("admin", bytes.NewReader(updated))
	if err != nil {
		t.Fatalf("admin entry was lost after updating adm: %v", err)
	}
	if adminSecret != "ADMINSECRET" || !adminVerified {
		t.Fatalf("admin entry was modified: secret=%q verified=%v", adminSecret, adminVerified)
	}

	admSecret, admVerified, err := mgr.getUserStatusFromReader("adm", bytes.NewReader(updated))
	if err != nil {
		t.Fatalf("adm entry missing after update: %v", err)
	}
	if admSecret != "ADMSECRET" || admVerified {
		t.Fatalf("unexpected adm entry: secret=%q verified=%v", admSecret, admVerified)
	}
}

func TestDeleteUserDoesNotDeletePrefixedUser(t *testing.T) {
	mgr := &Manager{}
	initial := "admin:ADMINSECRET:true\nadm:ADMSECRET:true\n"

	remaining, err := mgr.deleteUserFromReader("adm", strings.NewReader(initial))
	if err != nil {
		t.Fatalf("unexpected error deleting adm: %v", err)
	}

	adminSecret, adminVerified, err := mgr.getUserStatusFromReader("admin", bytes.NewReader(remaining))
	if err != nil {
		t.Fatalf("admin entry was deleted when deleting adm: %v", err)
	}
	if adminSecret != "ADMINSECRET" || !adminVerified {
		t.Fatalf("unexpected admin entry after deleting adm: secret=%q verified=%v", adminSecret, adminVerified)
	}

	if _, _, err := mgr.getUserStatusFromReader("adm", bytes.NewReader(remaining)); !errors.IsUserNotFoundError(err) {
		t.Fatalf("expected adm to be deleted, got err=%v", err)
	}
}

func TestRejectInvalidMFAFields(t *testing.T) {
	mgr := &Manager{}
	initial := "admin:ADMINSECRET:true\n"

	for _, bad := range []string{"", "a:b", "a\nb", "a\rb"} {
		if _, err := mgr.updateUserStatusInReader(bad, "SECRET", true, strings.NewReader(initial)); err == nil {
			t.Fatalf("expected error for invalid username %q in update", bad)
		}
		if _, err := mgr.deleteUserFromReader(bad, strings.NewReader(initial)); err == nil {
			t.Fatalf("expected error for invalid username %q in delete", bad)
		}
	}
	if _, err := mgr.updateUserStatusInReader("user", "BAD:SECRET", true, strings.NewReader(initial)); err == nil {
		t.Fatal("expected error for secret containing colon")
	}
}
