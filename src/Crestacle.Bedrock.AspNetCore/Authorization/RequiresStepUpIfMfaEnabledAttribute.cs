using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace Crestacle.Bedrock.AspNetCore.Authorization;

/// <summary>
/// Like <see cref="RequiresStepUpAttribute"/>, but only enforced when the caller has MFA enabled.
/// </summary>
/// <remarks>
/// <see cref="Services.StepUpService.InitiateAsync"/> itself throws
/// <c>"Step-up requires MFA to be enabled."</c> for any account without MFA — so an unconditional
/// <see cref="RequiresStepUpAttribute"/> on an endpoint reachable by every account (change
/// password, delete account) would make that endpoint permanently unreachable for every
/// non-MFA account, since they can never obtain a step-up token in the first place. This
/// attribute closes the gap only where it's actually closable: MFA-enabled accounts gain the
/// extra step-up requirement; non-MFA accounts fall back to whatever base-level check (current
/// password, a valid session) the action already performs, unchanged from before.
/// </remarks>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false)]
public sealed class RequiresStepUpIfMfaEnabledAttribute : Attribute, IAsyncAuthorizationFilter
{
    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var userId = StepUpVerification.GetUserId(context);
        if (userId is null)
        {
            context.Result = new UnauthorizedResult();
            return;
        }

        var credentialRepo = context.HttpContext.RequestServices.GetRequiredService<ICredentialRepository>();
        var credential = await credentialRepo.GetByUserIdAsync(userId.Value, context.HttpContext.RequestAborted);
        if (credential is not { MfaEnabled: true })
            return; // No MFA enrolled -- nothing to step up from; the action's own base check still applies.

        await StepUpVerification.VerifyAsync(context, userId.Value);
    }
}
