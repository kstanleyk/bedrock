using Crestacle.Bedrock.AspNetCore.Middleware;
using Microsoft.AspNetCore.Builder;

namespace Crestacle.Bedrock.AspNetCore.Extensions;

public static class BedrockApplicationBuilderExtensions
{
    /// <summary>
    /// Adds Bedrock's authentication-side middleware: ExceptionMiddleware → UseRouting →
    /// UseAuthentication → ApiKeyAuthenticationMiddleware. After this call, <c>context.User</c> is
    /// the real authenticated (JWT or API-key) identity, but no authorization policy has run yet.
    /// Call <see cref="UseBedrockAuthorization"/> afterward to complete the pipeline — split from
    /// it (1.7.0) specifically so a consumer can insert its own tenant/claims-dependent middleware
    /// in between, running after identity is known but before any <c>[Authorize]</c>/
    /// <c>[MustHavePermission]</c> policy evaluates. A consumer with no such need can keep calling
    /// <see cref="UseBedrock"/> instead, unchanged.
    /// </summary>
    public static IApplicationBuilder UseBedrockAuthentication(this IApplicationBuilder app)
    {
        app.UseMiddleware<BedrockExceptionMiddleware>();
        app.UseRouting();
        app.UseAuthentication();
        app.UseMiddleware<ApiKeyAuthenticationMiddleware>();
        return app;
    }

    /// <summary>
    /// Adds Bedrock's authorization-side middleware: UseAuthorization → ScopeMiddleware. Must run
    /// after <see cref="UseBedrockAuthentication"/> (directly, or with the consumer's own
    /// middleware in between) — never before it, since authorization policies need
    /// <c>context.User</c> already populated.
    /// </summary>
    public static IApplicationBuilder UseBedrockAuthorization(this IApplicationBuilder app)
    {
        app.UseAuthorization();
        app.UseMiddleware<BedrockScopeMiddleware>();
        return app;
    }

    /// <summary>
    /// Adds Bedrock middleware to the pipeline in the required order:
    /// ExceptionMiddleware → UseRouting → UseAuthentication → UseAuthorization → ScopeMiddleware.
    /// Equivalent to calling <see cref="UseBedrockAuthentication"/> then
    /// <see cref="UseBedrockAuthorization"/> back to back with nothing in between — use the split
    /// pair directly instead when a consumer's own middleware (e.g. tenant resolution from claims)
    /// needs to run after authentication but before any authorization policy evaluates; running it
    /// only after this single call means every <c>[Authorize]</c>/<c>[MustHavePermission]</c> check
    /// sees whatever ambient state existed before authentication, not whatever that middleware sets.
    /// </summary>
    public static IApplicationBuilder UseBedrock(this IApplicationBuilder app)
    {
        app.UseBedrockAuthentication();
        app.UseBedrockAuthorization();
        return app;
    }
}
