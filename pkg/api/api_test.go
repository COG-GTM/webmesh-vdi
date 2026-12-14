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

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	appv1 "github.com/kvdi/kvdi/apis/app/v1"
	rbacv1 "github.com/kvdi/kvdi/apis/rbac/v1"
	"github.com/kvdi/kvdi/pkg/api/client"
	authcommon "github.com/kvdi/kvdi/pkg/auth/common"
	"github.com/kvdi/kvdi/pkg/types"
)

// mustNewTestAPI creates and starts a new HTTP server connected to the
// API routes. It is initialized with a fake client loaded with core resources
// required for runtime.
func mustNewTestAPI(t *testing.T) (*http.Server, *client.Opts) {
	t.Helper()
	srvr, addr, passw, err := NewTestAPI()
	if err != nil {
		t.Fatal(err)
	}
	return srvr, &client.Opts{
		URL:      addr,
		Username: "admin",
		Password: passw,
	}
}

// mustNewClientWithClose creates a test server, connects a client to it,
// and defines a close function to stop both cleanly.
// The client and the function are returned,
func mustNewClientWithClose(t *testing.T) (*client.Client, func()) {
	t.Helper()
	srvr, opts := mustNewTestAPI(t)
	cl, err := client.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return cl, func() {
		cl.Close()
		srvr.Close()
	}
}

// TestUsers tests user related operations.
func TestUsers(t *testing.T) {
	cl, close := mustNewClientWithClose(t)
	defer close()

	// check that users just returns an admin user
	users, err := cl.GetVDIUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].GetName() != "admin" {
		t.Error("Expected one admin user, got", users)
	}

	// check that we can query the admin user separately
	if _, err := cl.GetVDIUser("admin"); err != nil {
		t.Error("Expected to be able to get admin user, got:", err)
	}

	// Check that we can't create a user without a password
	if err := cl.CreateVDIUser(&types.CreateUserRequest{
		Username: "test-user",
		Roles:    []string{"test-cluster-admin"},
	}); err == nil {
		t.Error("Expected to not be able to create user with no password, got nil error")
	} else if !strings.Contains(err.Error(), "'password' must be provided") {
		t.Error("Expected error related to unassigned roles, got:", err)
	}

	// Check that we can't create a user without roles
	if err := cl.CreateVDIUser(&types.CreateUserRequest{
		Username: "test-user",
		Password: "test-password",
	}); err == nil {
		t.Error("Expected to not be able to create user with no roles, got nil error")
	} else if !strings.Contains(err.Error(), "assign at least one role") {
		t.Error("Expected error related to unassigned roles, got:", err)
	}

	// Check that we can create a user
	if err := cl.CreateVDIUser(&types.CreateUserRequest{
		Username: "test-user",
		Password: "test-password",
		Roles:    []string{"test-cluster-admin"},
	}); err != nil {
		t.Fatal("Unable to create test user:", err)
	}

	// Check that we now have two users
	users, err = cl.GetVDIUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 {
		t.Error("Expected two users, got", users)
	}

	// Retrieve the user to do some updates to it
	newUser, err := cl.GetVDIUser("test-user")
	if err != nil {
		t.Fatal(err)
	}

	// do some validations on the created user
	if len(newUser.Roles) != 1 {
		t.Error("Expected new user to have one role, got:", newUser.Roles)
	} else if newUser.Roles[0].GetName() != "test-cluster-admin" {
		t.Error("Expected new user to have cluster admin role, got:", newUser.Roles[0].GetName())
	}

	// change the users password, authentication tests will verify efficacy of this
	if err := cl.UpdateVDIUser("test-user", &types.UpdateUserRequest{
		Password: "new-password",
	}); err != nil {
		t.Fatal(err)
	}

	// change the users role
	if err := cl.UpdateVDIUser("test-user", &types.UpdateUserRequest{
		Roles: []string{"test-cluster-launch-templates"},
	}); err != nil {
		t.Fatal(err)
	}

	// Retrieve the user and see if the role changed
	newUser, err = cl.GetVDIUser("test-user")
	if err != nil {
		t.Fatal(err)
	}
	if len(newUser.Roles) != 1 {
		t.Error("Expected new user to have one role, got:", newUser.Roles)
	} else if newUser.Roles[0].GetName() != "test-cluster-launch-templates" {
		t.Error("Expected new user to have cluster launch-templates role, got:", newUser.Roles[0].GetName())
	}

	// Delete the user
	if err := cl.DeleteVDIUser("test-user"); err != nil {
		t.Fatal(err)
	}

	// check that users just returns an admin user
	users, err = cl.GetVDIUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].GetName() != "admin" {
		t.Error("Expected one admin user, got", users)
	}

	// user shouldn't be found
	if _, err = cl.GetVDIUser("test-user"); err == nil {
		t.Error("Expected error for retrieving deleted user, got nil")
	} else if !strings.Contains(err.Error(), "not found") {
		t.Error("Expected user not found error, got:", err)
	}

	// same for update
	if err = cl.UpdateVDIUser("test-user", &types.UpdateUserRequest{Password: "blah"}); err == nil {
		t.Error("Expected error for retrieving deleted user, got nil")
	} else if !strings.Contains(err.Error(), "not found") {
		t.Error("Expected user not found error, got:", err)
	}

}

func TestUserUpdatePrivilegeEscalation(t *testing.T) {
	srvr, adminOpts := mustNewTestAPI(t)
	defer srvr.Close()

	adminCl, err := client.New(adminOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer adminCl.Close()

	// Create a delegated user-manager role that can update users, plus a low-priv role.
	if err := adminCl.CreateVDIRole(&types.CreateRoleRequest{
		Name: "user-manager",
		Rules: []rbacv1.Rule{
			{
				Verbs:            []rbacv1.Verb{rbacv1.VerbRead, rbacv1.VerbUpdate},
				Resources:        []rbacv1.Resource{rbacv1.ResourceUsers},
				ResourcePatterns: []string{".*"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := adminCl.CreateVDIRole(&types.CreateRoleRequest{
		Name: "basic-user",
		Rules: []rbacv1.Rule{
			{
				Verbs:            []rbacv1.Verb{rbacv1.VerbRead},
				Resources:        []rbacv1.Resource{rbacv1.ResourceUsers},
				ResourcePatterns: []string{"basic"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if err := adminCl.CreateVDIUser(&types.CreateUserRequest{
		Username: "helpdesk",
		Password: "helpdesk-password",
		Roles:    []string{"user-manager"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := adminCl.CreateVDIUser(&types.CreateUserRequest{
		Username: "basic",
		Password: "basic-password",
		Roles:    []string{"basic-user"},
	}); err != nil {
		t.Fatal(err)
	}

	helpdeskCl, err := client.New(&client.Opts{
		URL:      adminOpts.URL,
		Username: "helpdesk",
		Password: "helpdesk-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer helpdeskCl.Close()

	// Helpdesk must NOT be able to reset admin's password (even with empty roles).
	if err := helpdeskCl.UpdateVDIUser("admin", &types.UpdateUserRequest{
		Password: "hijacked-password",
	}); err == nil {
		t.Fatal("Expected helpdesk password reset of admin to be denied, got nil error")
	} else if !strings.Contains(err.Error(), elevateDenyReason) {
		t.Errorf("Expected privilege escalation denial, got: %v", err)
	}

	// Verify admin cannot log in with the hijacked password.
	if _, err := client.New(&client.Opts{
		URL:      adminOpts.URL,
		Username: "admin",
		Password: "hijacked-password",
	}); err == nil {
		t.Fatal("Expected login as admin with hijacked password to fail")
	}

	// Obtain a raw session token for helpdesk to test PUT /api/users/{user}/mfa.
	loginBody, _ := json.Marshal(types.LoginRequest{
		Username: "helpdesk",
		Password: "helpdesk-password",
	})
	loginResp, err := http.Post(adminOpts.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	defer loginResp.Body.Close()
	var sessionResp types.SessionResponse
	if err := json.NewDecoder(loginResp.Body).Decode(&sessionResp); err != nil {
		t.Fatal(err)
	}

	putMFA := func(target string, enabled bool) int {
		body, _ := json.Marshal(types.UpdateMFARequest{Enabled: enabled})
		req, err := http.NewRequest(http.MethodPut, adminOpts.URL+"/api/users/"+target+"/mfa", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Session-Token", sessionResp.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Helpdesk must NOT be able to modify admin's MFA.
	if status := putMFA("admin", false); status != http.StatusForbidden {
		t.Errorf("Expected 403 when helpdesk modifies admin MFA, got %d", status)
	}

	// Helpdesk CAN still modify their own MFA and password.
	if status := putMFA("helpdesk", false); status != http.StatusOK {
		t.Errorf("Expected 200 when helpdesk modifies own MFA, got %d", status)
	}
	if err := helpdeskCl.UpdateVDIUser("helpdesk", &types.UpdateUserRequest{
		Password: "helpdesk-password-2",
	}); err != nil {
		t.Errorf("Expected helpdesk to be able to update own password, got: %v", err)
	}

	// Helpdesk CAN still modify a lower-privileged user's password and MFA.
	if err := helpdeskCl.UpdateVDIUser("basic", &types.UpdateUserRequest{
		Password: "basic-password-2",
	}); err != nil {
		t.Errorf("Expected helpdesk to be able to update lower-privileged user password, got: %v", err)
	}
	if status := putMFA("basic", false); status != http.StatusOK {
		t.Errorf("Expected 200 when helpdesk modifies lower-privileged user MFA, got %d", status)
	}
}

type unsupportedGetUserAuthProvider struct {
	authcommon.AuthProvider
}

func (u *unsupportedGetUserAuthProvider) GetUser(string) (*types.VDIUser, error) {
	return nil, errors.New("Retrieving user information is not supported when using OIDC authentication")
}

func TestUserIncludesTargetUserPermsOIDCAdmin(t *testing.T) {
	cluster := &appv1.VDICluster{}
	cluster.Name = "test-cluster"
	d := &desktopAPI{
		vdiCluster: cluster,
		auth:       &unsupportedGetUserAuthProvider{},
	}

	adminUser := &types.VDIUser{
		Name: "oidc-admin",
		Roles: []*types.VDIUserRole{
			{
				Name:  cluster.GetAdminRole().GetName(),
				Rules: cluster.GetAdminRole().GetRules(),
			},
		},
	}
	allowed, _, err := userIncludesTargetUserPerms(d, adminUser, "locked-out-user")
	if err != nil || !allowed {
		t.Fatalf("Expected OIDC admin to be allowed without GetUser, got allowed=%v err=%v", allowed, err)
	}

	delegatedUser := &types.VDIUser{
		Name: "oidc-helpdesk",
		Roles: []*types.VDIUserRole{
			{
				Name: "user-manager",
				Rules: []rbacv1.Rule{
					{
						Verbs:            []rbacv1.Verb{rbacv1.VerbUpdate},
						Resources:        []rbacv1.Resource{rbacv1.ResourceUsers},
						ResourcePatterns: []string{".*"},
					},
				},
			},
		},
	}
	allowed, _, err = userIncludesTargetUserPerms(d, delegatedUser, "other-user")
	if err == nil || allowed {
		t.Fatalf("Expected non-admin OIDC user to fail closed when GetUser is unsupported, got allowed=%v err=%v", allowed, err)
	}

	scopedWildcardUser := &types.VDIUser{
		Name: "oidc-scoped",
		Roles: []*types.VDIUserRole{
			{
				Name: "scoped-wildcard",
				Rules: []rbacv1.Rule{
					{
						Verbs:            []rbacv1.Verb{rbacv1.VerbAll},
						Resources:        []rbacv1.Resource{rbacv1.ResourceAll},
						ResourcePatterns: []string{"locked-out-user"},
						Namespaces:       []string{rbacv1.NamespaceAll},
					},
				},
			},
		},
	}
	allowed, _, err = userIncludesTargetUserPerms(d, scopedWildcardUser, "locked-out-user")
	if err == nil || allowed {
		t.Fatalf("Expected scoped wildcard OIDC user to fail closed without admin exemption, got allowed=%v err=%v", allowed, err)
	}
}
