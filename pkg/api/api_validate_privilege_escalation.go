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
	"net/http"

	rbacv1 "github.com/kvdi/kvdi/apis/rbac/v1"
	"github.com/kvdi/kvdi/pkg/types"
	"github.com/kvdi/kvdi/pkg/util/apiutil"
	"github.com/kvdi/kvdi/pkg/util/errors"
	"github.com/kvdi/kvdi/pkg/util/rbac"
)

var elevateDenyReason = "The requested operation grants more privileges than the user has."

func userIncludesAllAdminRules(reqUser *types.VDIUser) bool {
	for _, role := range reqUser.Roles {
		for _, rule := range role.Rules {
			if !rule.HasVerb(rbacv1.VerbAll) ||
				!rule.HasResourceType(rbacv1.ResourceAll) ||
				!rule.HasNamespace(rbacv1.NamespaceAll) {
				continue
			}
			for _, pattern := range rule.ResourcePatterns {
				if pattern == ".*" {
					return true
				}
			}
		}
	}
	return false
}

func userIncludesTargetUserPerms(d *desktopAPI, reqUser *types.VDIUser, targetUsername string) (bool, string, error) {
	if targetUsername == "" || targetUsername == reqUser.Name {
		return true, "", nil
	}
	if userIncludesAllAdminRules(reqUser) {
		return true, "", nil
	}
	targetUser, err := d.auth.GetUser(targetUsername)
	if err != nil {
		if errors.IsUserNotFoundError(err) {
			return true, "", nil
		}
		return false, "", err
	}
	for _, role := range targetUser.Roles {
		for _, rule := range role.Rules {
			if !rbac.UserIncludesRule(reqUser, rule, NewResourceGetter(d)) {
				return false, elevateDenyReason, nil
			}
		}
	}
	return true, "", nil
}

func denyUserElevatePerms(d *desktopAPI, reqUser *types.VDIUser, r *http.Request) (allowed bool, reason string, err error) {

	// Allow self-service MFA configuration, but prevent modifying MFA on users
	// with higher privileges than the caller.
	if apiutil.GetGorillaPath(r) == "/api/users/{user}/mfa" {
		return userIncludesTargetUserPerms(d, reqUser, apiutil.GetUserFromRequest(r))
	}

	// Check that a POST /users will not grant permissions the user does not have.
	if reqObj, ok := apiutil.GetRequestObject(r).(*types.CreateUserRequest); ok {
		vdiRoles, err := d.vdiCluster.GetRoles(d.client)
		if err != nil {
			return false, "", err
		}
		for _, role := range reqObj.Roles {
			roleObj := getRoleByName(vdiRoles, role)
			if roleObj == nil {
				continue
			}
			for _, rule := range roleObj.GetRules() {
				if !rbac.UserIncludesRule(reqUser, rule, NewResourceGetter(d)) {
					return false, elevateDenyReason, nil
				}
			}
		}
		return true, "", nil
	}

	// Check that a PUT /users/{user} will not grant permissions the user does not have
	// or modify a user who already holds higher privileges than the caller.
	if reqObj, ok := apiutil.GetRequestObject(r).(*types.UpdateUserRequest); ok {
		if allowed, reason, err := userIncludesTargetUserPerms(d, reqUser, apiutil.GetUserFromRequest(r)); err != nil || !allowed {
			return allowed, reason, err
		}
		vdiRoles, err := d.vdiCluster.GetRoles(d.client)
		if err != nil {
			return false, "", err
		}
		for _, role := range reqObj.Roles {
			roleObj := getRoleByName(vdiRoles, role)
			if roleObj == nil {
				continue
			}
			for _, rule := range roleObj.GetRules() {
				if !rbac.UserIncludesRule(reqUser, rule, NewResourceGetter(d)) {
					return false, elevateDenyReason, nil
				}
			}
		}
		return true, "", nil
	}

	// Check that a POST /roles will not grant permissions the user does not have.
	if reqObj, ok := apiutil.GetRequestObject(r).(*types.CreateRoleRequest); ok {
		for _, rule := range reqObj.GetRules() {
			if !rbac.UserIncludesRule(reqUser, rule, NewResourceGetter(d)) {
				return false, elevateDenyReason, nil
			}
		}
		return true, "", nil
	}

	// Check that a PUT /roles/{role} will not grant permissions the user does not have.
	if reqObj, ok := apiutil.GetRequestObject(r).(*types.UpdateRoleRequest); ok {
		for _, rule := range reqObj.GetRules() {
			if !rbac.UserIncludesRule(reqUser, rule, NewResourceGetter(d)) {
				return false, elevateDenyReason, nil
			}
		}
		return true, "", nil
	}

	apiLogger.Info("Method used privilege validator without adding request logic")
	return false, elevateDenyReason, nil
}

func getRoleByName(roles []*rbacv1.VDIRole, name string) *rbacv1.VDIRole {
	for _, role := range roles {
		if role.GetName() == name {
			return role
		}
	}
	return nil
}
