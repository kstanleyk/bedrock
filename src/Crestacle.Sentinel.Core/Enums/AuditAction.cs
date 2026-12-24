namespace Crestacle.Sentinel.Core.Enums;

public enum AuditAction
{
    RoleAssigned            = 1,
    RoleRemoved             = 2,
    PermissionAssigned      = 3,
    PermissionRemoved       = 4,
    RoleAssignmentRequested = 5,
    RoleAssignmentRejected  = 6,
    RoleAssignmentExpired   = 7,
    RoleExpired             = 8,
    PermissionConflictAdded   = 9,
    PermissionConflictRemoved = 10,
    UserCreated               = 11,
}
