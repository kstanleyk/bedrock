using System.Reflection;
using Crestacle.Bedrock.AspNetCore;
using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.HaveIBeenPwned;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Extensions;

public sealed class HaveIBeenPwnedExtensionsTests
{
    // -------------------------------------------------------------------------
    // WithHaveIBeenPwnedPasswordValidator must wrap whatever IPasswordValidator
    // is already registered rather than silently discarding it in favor of a
    // hardcoded DefaultPasswordValidator.
    // -------------------------------------------------------------------------

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_InstanceRegistration_PreservesCustomValidatorAsInner()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPasswordValidator>();

        resolved.Should().BeOfType<HaveIBeenPwnedPasswordValidator>();

        var (valid, errors) = await resolved.IsValidAsync("irrelevant");

        valid.Should().BeFalse("the custom validator's own rule must still run");
        errors.Should().ContainSingle().Which.Should().Be(SentinelPasswordValidator.SentinelError);
    }

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_FactoryRegistration_PreservesCustomValidatorAsInner()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPasswordValidator>(_ => new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var resolved = scope.ServiceProvider.GetRequiredService<IPasswordValidator>();

        var (valid, errors) = await resolved.IsValidAsync("irrelevant");

        valid.Should().BeFalse("a factory-registered custom validator must still run, not be replaced");
        errors.Should().ContainSingle().Which.Should().Be(SentinelPasswordValidator.SentinelError);
    }

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_CustomValidator_IsPreviouslyUsedStillDelegatesToIt()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPasswordValidator>();

        (await resolved.IsPreviouslyUsedAsync("irrelevant", [])).Should().BeTrue(
            "IsPreviouslyUsed must still be answered by the caller's own custom validator");
    }

    // -------------------------------------------------------------------------
    // Regression (round 1): when a caller registers their own IPasswordValidator AFTER
    // AddBedrockAspNetCore has already registered the framework default -- the recommended,
    // documented composition order -- .NET DI's "last registration wins" rule means the
    // caller's validator is the one actually active. The previous implementation captured the
    // FIRST matching descriptor (the framework default) instead of the last, so it silently
    // discarded the caller's real, active validator and wrapped the framework default instead.
    // -------------------------------------------------------------------------

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_DefaultRegisteredThenOverridden_WrapsTheActiveOverrideNotTheDefault()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPasswordValidator, DefaultPasswordValidator>(); // simulates AddBedrockAspNetCore's own default
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator()); // caller's override, registered after
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPasswordValidator>();

        var (valid, errors) = await resolved.IsValidAsync("irrelevant");

        valid.Should().BeFalse(
            "the caller's override is the one actually active via DI's last-registration-wins " +
            "rule, so it must be the one wrapped -- not the earlier-registered framework default");
        errors.Should().ContainSingle().Which.Should().Be(SentinelPasswordValidator.SentinelError);
    }

    // -------------------------------------------------------------------------
    // Regression (round 1): calling the extension twice (e.g. an accidental duplicate call in a
    // larger composition root) previously double-wrapped the validator (doubling HIBP HTTP calls
    // per password check) and appended a duplicate User-Agent header to the "hibp" HttpClient
    // (HttpHeaders.Add appends rather than replaces).
    // -------------------------------------------------------------------------

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_CalledTwice_DoesNotDoubleWrapTheValidator()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();
        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPasswordValidator>();

        resolved.Should().BeOfType<HaveIBeenPwnedPasswordValidator>();
        var innerField = typeof(HaveIBeenPwnedPasswordValidator)
            .GetField("_inner", BindingFlags.NonPublic | BindingFlags.Instance)!;
        innerField.GetValue(resolved).Should().NotBeOfType<HaveIBeenPwnedPasswordValidator>(
            "a second call must be a no-op, not a second wrapping layer around the first call's own wrapper");
    }

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_CalledTwice_DoesNotDuplicateTheUserAgentHeader()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();
        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(HaveIBeenPwnedExtensions.HttpClientName);

        client.DefaultRequestHeaders.GetValues("User-Agent").Should().ContainSingle(
            "a second call must not re-register the \"hibp\" HttpClient and append a duplicate " +
            "User-Agent header");
    }

    // -------------------------------------------------------------------------
    // Regression (round 7): this method used to register its HttpClient under the short,
    // generic literal "hibp". AddHttpClient(name, configure) is ADDITIVE, not replacing -- every
    // configure callback registered under the same name is merged, in registration order,
    // whenever that name's client is actually built. Confirmed live that an unrelated caller
    // independently registering their own AddHttpClient("hibp", ...) for a completely
    // unconnected purpose silently merged with (registered before) or silently overrode
    // (registered after) this validator's own BaseAddress/Timeout/User-Agent -- in the worse
    // case sending real HIBP breach-check traffic to an unrelated host with no error anywhere.
    // -------------------------------------------------------------------------

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_DoesNotUseTheShortGenericHibpClientName()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        // Resolving the short literal must NOT return a client configured for HIBP -- it's an
        // ordinary, unconfigured default client, proving this library no longer claims that
        // short, collision-prone name for itself.
        var shortNameClient = factory.CreateClient("hibp");
        shortNameClient.BaseAddress.Should().NotBe(new Uri("https://api.pwnedpasswords.com"),
            "this library must not register under the short, generic \"hibp\" name, which an " +
            "unrelated caller could easily collide with by accident");

        // The actual, namespaced name must be the one correctly configured for HIBP.
        var hibpClient = factory.CreateClient(HaveIBeenPwnedExtensions.HttpClientName);
        hibpClient.BaseAddress.Should().Be(new Uri("https://api.pwnedpasswords.com"));
        hibpClient.DefaultRequestHeaders.GetValues("User-Agent").Should().ContainSingle()
            .Which.Should().Be("Crestacle.Bedrock");
    }

    // -------------------------------------------------------------------------
    // Regression (round 3): the idempotency guard only checked "have I already wired HIBP
    // once", not "and is my wrapper STILL the one actually winning" -- if something else
    // registers its own, later, unkeyed IPasswordValidator in between (shadowing the HIBP
    // wrapper via DI's last-registration-wins rule, silently disabling the breach check with no
    // error anywhere), a defensive re-call of this method used to stay a no-op instead of
    // repairing it.
    // -------------------------------------------------------------------------

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_ShadowedByALaterUnkeyedRegistration_SelfHealsOnReCall()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        // Some other code registers its OWN, unrelated, unkeyed IPasswordValidator afterward,
        // shadowing the HIBP wrapper via ordinary "last registration wins" DI resolution --
        // without going through this extension at all.
        services.AddSingleton<IPasswordValidator>(new ShadowingPasswordValidator());

        // A defensive re-call must notice its wrapper is no longer the active registration and
        // re-wrap the new active one, rather than staying a no-op because it "already ran once".
        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPasswordValidator>();

        resolved.Should().BeOfType<HaveIBeenPwnedPasswordValidator>(
            "the re-call must repair the shadowed wrapper, not leave the shadowing registration " +
            "in place");

        // Prove it specifically re-wrapped the NEW active validator (the shadower), not a stale
        // reference back to the original Sentinel. ShadowingPasswordValidator itself returns
        // IsValid=false (like SentinelPasswordValidator) so this never reaches HIBP's real
        // breach-check network call -- only its distinctive error message is checked.
        var innerField = typeof(HaveIBeenPwnedPasswordValidator)
            .GetField("_inner", BindingFlags.NonPublic | BindingFlags.Instance)!;
        innerField.GetValue(resolved).Should().BeOfType<ShadowingPasswordValidator>();

        var (valid, errors) = await resolved.IsValidAsync("irrelevant");
        valid.Should().BeFalse();
        errors.Should().ContainSingle().Which.Should().Be(ShadowingPasswordValidator.ShadowError,
            "the inner validator must be the one that shadowed HIBP, not the original Sentinel");
    }

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_ShadowedThenReCalled_StillDoesNotDuplicateTheUserAgentHeader()
    {
        // The self-heal path above must not resurrect the round-1 duplicate-header bug by
        // re-registering the "hibp" HttpClient every time it re-wires the validator chain.
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();
        services.AddSingleton<IPasswordValidator>(new ShadowingPasswordValidator());
        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(HaveIBeenPwnedExtensions.HttpClientName);

        client.DefaultRequestHeaders.GetValues("User-Agent").Should().ContainSingle(
            "re-wiring on a self-heal must not re-register the \"hibp\" HttpClient a second time");
    }

    // -------------------------------------------------------------------------
    // Regression (round 1): the previous implementation captured a factory-registered inner
    // validator's ImplementationFactory delegate and invoked it directly inside the wrapper's
    // own factory, bypassing the container's own lifetime management entirely -- a Singleton
    // custom validator registered via a factory was rebuilt once per scope instead of once
    // overall.
    // -------------------------------------------------------------------------

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_SingletonFactoryRegisteredValidator_IsBuiltOnlyOnce()
    {
        var constructionCount = 0;
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(_ =>
        {
            constructionCount++;
            return new SentinelPasswordValidator();
        });
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();
        using (var scope1 = provider.CreateScope())
            scope1.ServiceProvider.GetRequiredService<IPasswordValidator>();
        using (var scope2 = provider.CreateScope())
            scope2.ServiceProvider.GetRequiredService<IPasswordValidator>();

        constructionCount.Should().Be(1,
            "a Singleton-registered custom validator must still be built exactly once overall, " +
            "not once per scope, even after being wrapped");
    }

    // -------------------------------------------------------------------------
    // Regression (round 2): the existing-descriptor capture/removal logic matched on
    // ServiceType alone, which also matches a caller's own UNRELATED keyed IPasswordValidator
    // registration (e.g. a per-tenant validator resolved via GetKeyedService). The previous
    // implementation silently removed such a registration from the container entirely, even
    // though this method only manages the single, unkeyed composition root.
    // -------------------------------------------------------------------------

    [Fact]
    public async Task WithHaveIBeenPwnedPasswordValidator_UnrelatedKeyedRegistration_SurvivesUntouched()
    {
        var services = new ServiceCollection();
        services.AddKeyedSingleton<IPasswordValidator>("tenantA", new KeyedTenantValidator());
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        using var provider = services.BuildServiceProvider();

        provider.GetKeyedService<IPasswordValidator>("tenantA").Should().BeOfType<KeyedTenantValidator>(
            "an unrelated keyed IPasswordValidator registration must never be touched -- let " +
            "alone removed -- by a method that only manages the single, unkeyed composition root");

        var resolved = provider.GetRequiredService<IPasswordValidator>();
        var (valid, errors) = await resolved.IsValidAsync("irrelevant");

        valid.Should().BeFalse("the real unkeyed validator must still be the one wrapped");
        errors.Should().ContainSingle().Which.Should().Be(SentinelPasswordValidator.SentinelError);
    }

    // -------------------------------------------------------------------------
    // Regression (round 2): AddBedrockAspNetCore previously registered its own IPasswordValidator
    // default via a plain AddScoped (not TryAdd), so calling WithHaveIBeenPwnedPasswordValidator()
    // before it (reversing the documented "call this last" order) got silently discarded once
    // AddBedrockAspNetCore ran afterward, with no error anywhere. Fixed by making that default a
    // TryAdd registration instead.
    // -------------------------------------------------------------------------

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_CalledBeforeAddBedrockAspNetCore_StillWins()
    {
        // Calls the REAL AddBedrockAspNetCore() (not a simulated stand-in) to prove the actual
        // production registration is TryAdd-based -- only inspects the resulting descriptor
        // (as the sibling Crestacle.Bedrock.Redis test suite's own NewBuilder()-based tests do),
        // rather than building a provider, so this doesn't need AddBedrockAspNetCore's full
        // dependency graph (JWT signing, controllers, etc.) to actually resolve.
        var services = new ServiceCollection();
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator(); // out of documented order: called first

        services.AddLogging().AddBedrockAspNetCore(opts => opts.Jwt.SigningKey = "Bedrock-HIBP-Test-Signing-Key-32B!");

        var descriptor = services.LastOrDefault(d => d.ServiceType == typeof(IPasswordValidator) && d.ServiceKey is null);
        descriptor.Should().NotBeNull();
        descriptor!.ImplementationType.Should().BeNull(
            "the HIBP wrapper (factory-registered, so ImplementationType is null) registered " +
            "first must survive AddBedrockAspNetCore's own IPasswordValidator default running " +
            "afterward -- if it didn't, this descriptor would be the type-registered " +
            "DefaultPasswordValidator instead, even though this call order reverses the " +
            "documented \"call last\" guidance");
    }

    // -------------------------------------------------------------------------
    // Regression (round 5): the round-3 self-heal "fingerprint" used to store a reference to
    // this method's own outer wrapper ServiceDescriptor as the INSTANCE of a keyed
    // IPasswordValidator registration -- a ServiceDescriptor doesn't implement IPasswordValidator,
    // so that registration was invalid even though nothing in production code ever actually
    // resolved it. ASP.NET Core's generic host enables ServiceProviderOptions.ValidateOnBuild
    // automatically in the Development environment (the default for `dotnet run`/F5), and that
    // validation pass type-checks every constant-instance registration regardless of whether
    // anything ever resolves it -- crashing every application using this package's own
    // documented "quick start" the moment it ran in Development.
    // -------------------------------------------------------------------------

    [Fact]
    public void WithHaveIBeenPwnedPasswordValidator_BuiltWithValidateOnBuild_DoesNotThrow()
    {
        // Isolated to this method's OWN registrations (not the full AddBedrockAspNetCore()
        // dependency graph, which has plenty of its own, unrelated services that need
        // repositories/routing/etc. registered before IT validates -- irrelevant to this
        // library's own concern) so this test targets exactly the registrations
        // WithHaveIBeenPwnedPasswordValidator adds.
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordValidator>(new SentinelPasswordValidator());
        var builder = new BedrockBuilder(services);

        builder.WithHaveIBeenPwnedPasswordValidator();

        var act = () => services.BuildServiceProvider(new ServiceProviderOptions
        {
            ValidateOnBuild = true,
            ValidateScopes = true,
        });

        act.Should().NotThrow(
            "every registration this method adds must be independently valid under " +
            "ValidateOnBuild, since ASP.NET Core's generic host enables it automatically in " +
            "the Development environment -- regardless of whether anything in this library's " +
            "own code path ever actually resolves that particular registration");
    }

    // -------------------------------------------------------------------------
    // A distinctive always-false validator used to prove the real registered
    // instance -- not Bedrock's DefaultPasswordValidator -- is the one actually
    // consulted.
    // -------------------------------------------------------------------------

    private sealed class KeyedTenantValidator : IPasswordValidator
    {
        public Task<(bool IsValid, IReadOnlyList<string> Errors)> IsValidAsync(string password, CancellationToken ct = default)
            => Task.FromResult<(bool, IReadOnlyList<string>)>((false, ["KEYED-TENANT-SHOULD-NEVER-BE-CONSULTED-HERE"]));

        public Task<bool> IsPreviouslyUsedAsync(string password, IEnumerable<string> hashes, CancellationToken ct = default)
            => Task.FromResult(false);
    }

    private sealed class SentinelPasswordValidator : IPasswordValidator
    {
        public const string SentinelError = "SENTINEL-CUSTOM-RULE-REJECTED";

        public Task<(bool IsValid, IReadOnlyList<string> Errors)> IsValidAsync(string password, CancellationToken ct = default)
            => Task.FromResult<(bool, IReadOnlyList<string>)>((false, [SentinelError]));

        public Task<bool> IsPreviouslyUsedAsync(string password, IEnumerable<string> hashes, CancellationToken ct = default)
            => Task.FromResult(true);
    }

    // -------------------------------------------------------------------------
    // A distinct, Sentinel-like validator with its OWN error message, used by the round-3
    // self-heal tests to prove the re-wrap picked up THIS one specifically, not a stale
    // reference back to Sentinel. Like Sentinel, it rejects unconditionally (IsValid=false) so
    // HaveIBeenPwnedPasswordValidator.IsValidAsync short-circuits before ever reaching its real
    // breach-check network call against the live HIBP API.
    // -------------------------------------------------------------------------

    private sealed class ShadowingPasswordValidator : IPasswordValidator
    {
        public const string ShadowError = "SHADOWING-VALIDATOR-REJECTED";

        public Task<(bool IsValid, IReadOnlyList<string> Errors)> IsValidAsync(string password, CancellationToken ct = default)
            => Task.FromResult<(bool, IReadOnlyList<string>)>((false, [ShadowError]));

        public Task<bool> IsPreviouslyUsedAsync(string password, IEnumerable<string> hashes, CancellationToken ct = default)
            => Task.FromResult(false);
    }
}
