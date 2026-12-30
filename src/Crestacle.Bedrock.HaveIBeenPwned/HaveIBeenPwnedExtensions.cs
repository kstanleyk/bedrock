using Crestacle.Bedrock.AspNetCore;
using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Crestacle.Bedrock.HaveIBeenPwned;

/// <summary>Fluent extensions for wiring the Have I Been Pwned password validator into a Bedrock builder.</summary>
public static class HaveIBeenPwnedExtensions
{
    // A private key, not a public DI service type, so this inner registration can never be
    // seen or resolved by anything outside this method.
    private const string InnerValidatorKey = "Crestacle.Bedrock.HaveIBeenPwned.InnerValidator";

    /// <summary>
    /// The name of the <see cref="HttpClient"/> this package's validator calls HIBP through, for
    /// callers who need to look it up directly (e.g. to attach test instrumentation, or to
    /// configure a shared <c>HttpClientHandler</c>/resilience policy via
    /// <c>AddHttpClient(HaveIBeenPwnedExtensions.HttpClientName, ...)</c> before this method runs).
    /// </summary>
    /// <remarks>
    /// Namespaced rather than a short, generic literal like <c>"hibp"</c> --
    /// <c>AddHttpClient(name, configure)</c> is ADDITIVE, not replacing: every <c>configure</c>
    /// callback registered under the same name is merged, in registration order, whenever that
    /// name's client is actually built. Confirmed live that an unrelated caller registering
    /// their own <c>AddHttpClient("hibp", ...)</c> under that short name -- for a completely
    /// unconnected purpose that happens to pick the same name -- silently merged with (if
    /// registered before this method) or silently overrode (if registered after) this
    /// validator's own <c>BaseAddress</c>/<c>Timeout</c>/<c>User-Agent</c> configuration, in the
    /// worse case sending real HIBP breach-check traffic to an unrelated host with no error
    /// anywhere (this validator still "fails open" against that wrong host, by design, so the
    /// breach check was effectively disabled with nothing to indicate why). A fully-qualified
    /// name makes an accidental collision astronomically unlikely, the same defense already used
    /// for <see cref="InnerValidatorKey"/>.
    /// </remarks>
    public const string HttpClientName = "Crestacle.Bedrock.HaveIBeenPwned.Hibp";

    /// <summary>
    /// Wraps whatever <see cref="IPasswordValidator"/> is currently registered (the Bedrock
    /// default, or a caller's own custom complexity rules registered before this call) with
    /// <see cref="HaveIBeenPwnedPasswordValidator"/>, which additionally rejects passwords found
    /// in known data breaches. The wrapped validator's own rules still run -- this does not
    /// replace them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The HIBP API is called with k-anonymity (only the first 5 SHA-1 hex characters are sent).
    /// The validator is fail-open: if the API is unreachable, the password is accepted.
    /// </para>
    /// <para>
    /// <b>Idempotent, and self-healing.</b> Calling this again when it is already the active,
    /// winning <see cref="IPasswordValidator"/> registration is a genuine no-op -- it does not
    /// re-wrap itself, re-register the <see cref="HttpClientName"/> <see cref="HttpClient"/>
    /// (which would otherwise append a duplicate <c>User-Agent</c> header --
    /// <c>HttpHeaders.Add</c> appends rather than replaces), or double the number of outbound
    /// HIBP calls per password check.
    /// But if something ELSE has registered its own, later, unkeyed <see cref="IPasswordValidator"/>
    /// since this method last ran -- shadowing this method's own wrapper via .NET DI's
    /// "last registration wins" rule, silently disabling the breach check with no error anywhere
    /// -- calling this method again re-wraps THAT new registration instead of staying a no-op.
    /// Confirmed live that an earlier version of this idempotency check could not tell these two
    /// cases apart (it only checked "have I run before", not "and is my wrapper still the one
    /// actually in effect"), so a defensive re-call could never repair a shadowed wrapper. The
    /// "am I still active" check is a <c>ReferenceEquals</c> comparison
    /// against a <see cref="WrapperFingerprint"/> singleton recording this method's own outer
    /// wrapper <see cref="ServiceDescriptor"/> -- that record is registered under its OWN private
    /// type, never under <see cref="IPasswordValidator"/> itself. An earlier version stored that
    /// same <c>ServiceDescriptor</c> reference as the *instance* of a keyed
    /// <see cref="IPasswordValidator"/> registration instead -- confirmed live that ASP.NET
    /// Core's generic host enables <c>ServiceProviderOptions.ValidateOnBuild</c> automatically in
    /// the Development environment (the default for `dotnet run`/F5 via the template
    /// `launchSettings.json`), and that validation pass throws
    /// <c>ArgumentException: Constant value of type 'ServiceDescriptor' can't be converted to
    /// service type 'IPasswordValidator'</c> at startup for exactly that reason -- a
    /// <c>ServiceDescriptor</c> does not implement <see cref="IPasswordValidator"/>, so a
    /// constant-instance registration claiming it does fails that check, crashing every
    /// application using this package's own documented "quick start" the moment it runs in
    /// Development.
    /// </para>
    /// <para>
    /// <b>Capturing the active inner validator.</b> If more than one <see cref="IPasswordValidator"/>
    /// registration exists when this method runs (e.g. the framework default from
    /// <c>AddBedrockAspNetCore</c>, followed by a caller's own override -- exactly the
    /// recommended composition order), .NET DI's own "last registration wins" resolution means
    /// the LAST one is the one actually active today, not necessarily the first. This method
    /// captures that last one as the inner validator and removes every existing, unkeyed
    /// <see cref="IPasswordValidator"/> registration (not just the one captured), so the new
    /// wrapper registered below is left as the sole, unambiguous <see cref="IPasswordValidator"/>
    /// registration. Confirmed live that capturing the first registration instead silently
    /// discarded an active, later-registered custom validator in favor of the framework default.
    /// A caller's own UNRELATED keyed registration (<c>d.ServiceKey is null</c> filters these
    /// out) is never touched -- confirmed live that matching on <c>ServiceType</c> alone instead
    /// silently removed such a registration from the container entirely, and could even be
    /// mistaken for "active" (a keyed descriptor's <c>Implementation*</c>/<c>Factory</c> members
    /// are all null), silently falling through to the <c>DefaultPasswordValidator</c> safety net.
    /// </para>
    /// <para>
    /// <b>Preserving the inner validator's lifetime.</b> The captured registration is re-added
    /// under the private <see cref="InnerValidatorKey"/> slot with its ORIGINAL
    /// <see cref="ServiceLifetime"/> preserved exactly, and resolved through that keyed slot
    /// (which the container caches/scopes normally) rather than by invoking a captured factory
    /// delegate directly. Invoking a captured <c>ImplementationFactory</c> delegate directly
    /// bypasses the container's own caching entirely -- confirmed live that a custom validator
    /// registered as a factory-based Singleton was rebuilt once per scope instead of once overall
    /// once wrapped, with the direct-invocation approach this method used previously.
    /// </para>
    /// </remarks>
    public static IBedrockBuilder WithHaveIBeenPwnedPasswordValidator(this IBedrockBuilder builder)
    {
        var lastUnkeyed = builder.Services
            .LastOrDefault(d => d.ServiceType == typeof(IPasswordValidator) && d.ServiceKey is null);
        var fingerprintDescriptor = builder.Services
            .LastOrDefault(d => d.ServiceType == typeof(WrapperFingerprint));

        if (lastUnkeyed is not null
            && fingerprintDescriptor?.ImplementationInstance is WrapperFingerprint fingerprint
            && ReferenceEquals(fingerprint.WrapperDescriptor, lastUnkeyed))
        {
            return builder; // our wrapper is still the one actually winning -- genuine no-op
        }

        // The HIBP HttpClient only needs configuring once ever, independent of how many times
        // the IPasswordValidator chain itself gets re-wired above (e.g. on a self-heal) -- a
        // dedicated marker, not the fingerprint above, since the two questions are independent.
        if (!builder.Services.Any(d => d.ServiceType == typeof(HibpHttpClientConfiguredMarker)))
        {
            builder.Services.AddSingleton<HibpHttpClientConfiguredMarker>();
            builder.Services.AddHttpClient(HttpClientName, client =>
            {
                client.BaseAddress = new Uri("https://api.pwnedpasswords.com");
                client.Timeout = TimeSpan.FromSeconds(3);
                client.DefaultRequestHeaders.Add("User-Agent", "Crestacle.Bedrock");
            });
        }

        // Capture whichever IPasswordValidator registration is CURRENTLY ACTIVE (the last one --
        // see remarks above), then remove every existing unkeyed registration -- including this
        // method's own previous wrapper, if this is a self-heal re-wire -- so the fresh wrapper
        // added below is the sole one left.
        var existingDescriptors = builder.Services
            .Where(d => d.ServiceType == typeof(IPasswordValidator) && d.ServiceKey is null)
            .ToList();
        var active = existingDescriptors.LastOrDefault();
        foreach (var descriptor in existingDescriptors)
            builder.Services.Remove(descriptor);

        // Drop any stale InnerValidatorKey entry / WrapperFingerprint registration from a
        // previous self-heal re-wire before adding the fresh ones below -- otherwise each
        // self-heal would leave one more orphaned entry behind.
        foreach (var stale in builder.Services
            .Where(d => (d.ServiceType == typeof(IPasswordValidator) && Equals(d.ServiceKey, InnerValidatorKey))
                || d.ServiceType == typeof(WrapperFingerprint))
            .ToList())
        {
            builder.Services.Remove(stale);
        }

        builder.Services.Add(active switch
        {
            { ImplementationFactory: not null } d =>
                new ServiceDescriptor(typeof(IPasswordValidator), InnerValidatorKey, (sp, _) => d.ImplementationFactory(sp), d.Lifetime),
            { ImplementationInstance: not null } d =>
                new ServiceDescriptor(typeof(IPasswordValidator), InnerValidatorKey, d.ImplementationInstance),
            { ImplementationType: not null } d =>
                new ServiceDescriptor(typeof(IPasswordValidator), InnerValidatorKey, (sp, _) => ActivatorUtilities.CreateInstance(sp, d.ImplementationType), d.Lifetime),
            // Safety net for "no prior IPasswordValidator registration at all", which shouldn't
            // happen given AddBedrockAspNetCore's own TryAdd default, but this extension
            // shouldn't assume call order. Only this branch ever needs DefaultPasswordValidator
            // registered at all, so it's registered here rather than unconditionally on every
            // call -- one fewer descriptor for ValidateOnBuild to validate when it's never used.
            _ => CreateDefaultValidatorInnerDescriptor(builder),
        });

        var wrapperDescriptor = new ServiceDescriptor(
            typeof(IPasswordValidator),
            sp => new HaveIBeenPwnedPasswordValidator(
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredKeyedService<IPasswordValidator>(InnerValidatorKey)),
            ServiceLifetime.Scoped);
        builder.Services.Add(wrapperDescriptor);
        builder.Services.AddSingleton(new WrapperFingerprint(wrapperDescriptor));

        return builder;
    }

    private static ServiceDescriptor CreateDefaultValidatorInnerDescriptor(IBedrockBuilder builder)
    {
        builder.Services.TryAddScoped<DefaultPasswordValidator>();
        return new ServiceDescriptor(typeof(IPasswordValidator), InnerValidatorKey, (sp, _) => sp.GetRequiredService<DefaultPasswordValidator>(), ServiceLifetime.Scoped);
    }

    private sealed class HibpHttpClientConfiguredMarker;

    // Bookkeeping record of this method's own outer wrapper ServiceDescriptor, registered as a
    // plain singleton under its OWN type -- deliberately never under IPasswordValidator, since a
    // ServiceDescriptor instance does not implement IPasswordValidator. Earlier storing it as a
    // keyed IPasswordValidator registration's constant instance satisfied every runtime code path
    // (nothing ever resolves that key) but failed ASP.NET Core's ValidateOnBuild check, which
    // type-checks every constant-instance registration against its declared service type
    // regardless of whether anything ever resolves it. See the method's own remarks for the full
    // story.
    private sealed class WrapperFingerprint(ServiceDescriptor wrapperDescriptor)
    {
        public ServiceDescriptor WrapperDescriptor { get; } = wrapperDescriptor;
    }
}
