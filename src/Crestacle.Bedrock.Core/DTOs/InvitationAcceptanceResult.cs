namespace Crestacle.Bedrock.Core.DTOs;

/// <summary>What <see cref="Interfaces.Services.IInvitationService.AcceptInvitationAsync"/>
/// returns — the issued <see cref="TokenPair"/> plus the invitation's own captured intent
/// (<see cref="RoleHint"/>, <see cref="TenantId"/>) and the newly created user's id/email, so a
/// consuming application can finish its own authorization setup (e.g. granting a role) right
/// after acceptance without re-deriving Bedrock's internal token hash to look the invitation back
/// up. Bedrock itself has no role/authorization concept to act on this with — it only carries it
/// through.</summary>
public sealed record InvitationAcceptanceResult(
    TokenPair Tokens, Guid UserId, string TargetEmail, string? RoleHint, string? TenantId);
