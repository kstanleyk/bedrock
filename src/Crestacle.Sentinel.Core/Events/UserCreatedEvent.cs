namespace Crestacle.Sentinel.Core.Events;

/// <summary>Published after a new <see cref="Entities.User"/> row is provisioned.</summary>
public sealed record UserCreatedEvent(
    Guid     UserId,
    string   IdentityId,
    string?  TenantId,
    DateTime CreatedAt);
