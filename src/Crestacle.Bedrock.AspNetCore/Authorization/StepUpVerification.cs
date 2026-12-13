using System.Security.Claims;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace Crestacle.Bedrock.AspNetCore.Authorization;

/// <summary>
/// Shared "validate the <c>X-Step-Up-Token</c> header, mark the challenge used" logic behind
/// both <see cref="RequiresStepUpAttribute"/> (always required) and
/// <see cref="RequiresStepUpIfMfaEnabledAttribute"/> (required only when the caller has MFA
/// enabled). Extracted so both attributes enforce the exact same token-validation/single-use
/// semantics rather than maintaining two copies that could drift.
/// </summary>
internal static class StepUpVerification
{
    public static Guid? GetUserId(AuthorizationFilterContext context)
    {
        var raw = context.HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
        return Guid.TryParse(raw, out var id) ? id : null;
    }

    public static async Task VerifyAsync(AuthorizationFilterContext context, Guid userId)
    {
        var stepUpToken = context.HttpContext.Request.Headers["X-Step-Up-Token"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(stepUpToken))
        {
            context.Result = new ObjectResult(new { error = "Step-up authentication required." })
                { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        var tokenService = context.HttpContext.RequestServices.GetRequiredService<ITokenService>();
        var (isValid, challengeId) = tokenService.ValidateAndExtractStepUp(stepUpToken, userId);

        if (!isValid || challengeId is null)
        {
            context.Result = new ObjectResult(new { error = "Invalid or expired step-up token." })
                { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        var challengeRepo = context.HttpContext.RequestServices.GetRequiredService<IStepUpChallengeRepository>();
        var unitOfWork = context.HttpContext.RequestServices.GetRequiredService<IBedrockUnitOfWork>();

        var challenge = await challengeRepo.GetByIdAsync(challengeId.Value);
        if (challenge is null || challenge.UsedAt is not null)
        {
            context.Result = new ObjectResult(new { error = "Step-up token has already been used." })
                { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        challenge.MarkUsed();
        await challengeRepo.UpdateAsync(challenge);

        try
        {
            await unitOfWork.SaveChangesAsync();
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same step-up JWT can both load the
            // challenge (separate per-request DbContexts) before either save commits, both
            // pass the UsedAt-is-null check above, and both call MarkUsed(). RowVersion makes
            // the loser's save fail here instead of silently marking the challenge used twice --
            // surfaced identically to an already-used token, since that is exactly what this is
            // from the caller's perspective.
            context.Result = new ObjectResult(new { error = "Step-up token has already been used." })
                { StatusCode = StatusCodes.Status403Forbidden };
        }
    }
}
