using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Crestacle.Bedrock.AspNetCore.Authorization;

/// <summary>
/// Requires a valid, single-use step-up JWT in the <c>X-Step-Up-Token</c> header.
/// On the first use of the JWT on a protected endpoint the challenge is marked used;
/// subsequent calls with the same JWT receive 403.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false)]
public sealed class RequiresStepUpAttribute : Attribute, IAsyncAuthorizationFilter
{
    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var userId = StepUpVerification.GetUserId(context);
        if (userId is null)
        {
            context.Result = new UnauthorizedResult();
            return;
        }

        await StepUpVerification.VerifyAsync(context, userId.Value);
    }
}
