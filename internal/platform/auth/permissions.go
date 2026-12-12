// Package auth holds the cross-cutting identity primitives: roles,
// permissions, the authenticated Principal, password hashing and session
// tokens. It has no HTTP or database dependencies.
package auth

import "slices"

// Role names match rows seeded in db/migrations/0001_foundation.up.sql.
type Role string

const (
	RoleOwner            Role = "Owner"
	RoleOutletManager    Role = "OutletManager"
	RoleOutletAttendant  Role = "OutletAttendant"
	RoleFactoryManager   Role = "FactoryManager"
	RoleFactoryAttendant Role = "FactoryAttendant"
)

var AllRoles = []Role{RoleOwner, RoleOutletManager, RoleOutletAttendant, RoleFactoryManager, RoleFactoryAttendant}

func (r Role) Valid() bool { return slices.Contains(AllRoles, r) }

// Permission is an action a principal may perform. Location scope is checked
// separately: holding a permission never grants access to other locations.
type Permission string

const (
	PermStaffRead       Permission = "staff.read"
	PermStaffManage     Permission = "staff.manage"      // create/update/deactivate staff, reset passwords
	PermStaffAssignRole Permission = "staff.assign_role" // change role and location assignments
	PermLocationsRead   Permission = "locations.read"
	PermLocationsManage Permission = "locations.manage"
	PermAuditRead       Permission = "audit.read"
	// PermAllLocations grants visibility of every location without a
	// location_users assignment (Owner / Administrator).
	PermAllLocations Permission = "locations.all"
)

// rolePermissions is the Milestone 1 matrix. Later milestones extend it with
// orders, transfers, processing, payments and collections permissions.
var rolePermissions = map[Role][]Permission{
	RoleOwner: {
		PermStaffRead, PermStaffManage, PermStaffAssignRole,
		PermLocationsRead, PermLocationsManage, PermAuditRead, PermAllLocations,
	},
	RoleOutletManager:    {PermStaffRead, PermLocationsRead},
	RoleFactoryManager:   {PermStaffRead, PermLocationsRead},
	RoleOutletAttendant:  {PermLocationsRead},
	RoleFactoryAttendant: {PermLocationsRead},
}

// PermissionsFor returns the sorted, de-duplicated union of permissions for roles.
func PermissionsFor(roles []Role) []Permission {
	seen := map[Permission]bool{}
	var out []Permission
	for _, r := range roles {
		for _, p := range rolePermissions[r] {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}
