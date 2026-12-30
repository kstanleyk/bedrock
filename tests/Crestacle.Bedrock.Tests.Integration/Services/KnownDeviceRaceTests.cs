using System.Data.Common;
using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>
/// Regression coverage for round-18's finding: <c>AnomalyDetector.RecordDeviceAsync</c>'s
/// check-then-act (<c>GetByFingerprintAsync</c> then <c>AddAsync</c>) is not atomic. Two
/// concurrent, fully-correct logins for the SAME user from the SAME brand-new device (a
/// double-submit, a client's timeout retry, or simply a user's very first login landing twice)
/// can both see "no existing device" before either commits; the loser's <c>KnownDevice</c>
/// insert then collides on <c>uq_known_devices_user_fingerprint</c>.
/// <c>BedrockUnitOfWork</c> used to translate that collision into
/// <c>BedrockValidationException("This device is already registered.")</c> -- the same
/// treatment given to <c>UserCredential</c>/<c>ExternalIdentity</c>/<c>PasskeyCredential</c>
/// races, where the colliding row IS the user's own primary action, so failing the whole
/// operation is correct. A <c>KnownDevice</c> row is pure background bookkeeping for anomaly
/// detection -- a SIDE EFFECT of an unrelated action (logging in) -- so that translation failed
/// the race LOSER's entire, otherwise fully correct login (rolling back its own audit
/// entry/session/tokens too) over a side-effect-only write. Confirmed live.
/// </summary>
public sealed class KnownDeviceRaceTests : IAsyncLifetime
{
    private const string ConnectionString = "DataSource=file:bedrock_known_device_race?mode=memory&cache=shared";
    private const string TestSigningKey = "Bedrock-Integration-Test-Signing-Key-32B!";
    private const string Email = "known-device-race@example.com";
    private const string Password = "ValidP@ssword1!";

    private SqliteConnection _keepAlive = null!;

    public async Task InitializeAsync()
    {
        _keepAlive = new SqliteConnection(ConnectionString);
        await _keepAlive.OpenAsync();

        var options = new DbContextOptionsBuilder<TestBedrockContext>().UseSqlite(ConnectionString).Options;
        await using var ctx = new TestBedrockContext(options);
        await ctx.Database.EnsureCreatedAsync();

        // Seed the account directly (no email-confirmation ceremony needed -- LoginFirstFactorAsync
        // doesn't require EmailConfirmed) via a real service instance so the password hash matches
        // what the real hasher produces.
        var setupService = BuildService(options);
        await setupService.RegisterAsync(Guid.NewGuid(), Email, Password);
    }

    public async Task DisposeAsync() => await _keepAlive.DisposeAsync();

    /// <summary>
    /// Blocks the first SELECT against "known_devices" issued on each of two connections until
    /// both have arrived, then releases both -- forcing both logins' "is this device known?"
    /// checks to interleave before either commits, reproducing the exact race.
    /// </summary>
    private sealed class BarrierCommandInterceptor : DbCommandInterceptor
    {
        private readonly Barrier _barrier = new(2);
        private int _matchCount;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command, CommandExecutedEventData eventData, DbDataReader result,
            CancellationToken ct = default)
        {
            if (command.CommandText.Contains("known_devices", StringComparison.OrdinalIgnoreCase)
                && Interlocked.Increment(ref _matchCount) <= 2)
            {
                await Task.Run(() => _barrier.SignalAndWait(TimeSpan.FromSeconds(10)), ct);
            }

            return await base.ReaderExecutedAsync(command, eventData, result, ct);
        }
    }

    private static ICredentialService BuildService(DbContextOptions<TestBedrockContext> options)
    {
        var context = new TestBedrockContext(options);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<BedrockContext>(context);
        services.AddBedrockEntityFramework<BedrockContext>();
        services.AddBedrockAspNetCore(opts =>
        {
            opts.Jwt.SigningKey = TestSigningKey;
            opts.Jwt.Issuer = "test";
            opts.Jwt.Audience = "test";
            opts.Password.MinLength = 12;
        });
        services.AddDataProtection().UseEphemeralDataProtectionProvider();

        return services.BuildServiceProvider().GetRequiredService<ICredentialService>();
    }

    [Fact]
    public async Task LoginFirstFactorAsync_TwoConcurrentLoginsFromTheSameBrandNewDevice_BothSucceed()
    {
        var sharedBarrier = new BarrierCommandInterceptor();

        var options1 = new DbContextOptionsBuilder<TestBedrockContext>()
            .UseSqlite(ConnectionString).AddInterceptors(sharedBarrier).Options;
        var options2 = new DbContextOptionsBuilder<TestBedrockContext>()
            .UseSqlite(ConnectionString).AddInterceptors(sharedBarrier).Options;

        var service1 = BuildService(options1);
        var service2 = BuildService(options2);

        // Same fingerprint for both: identical User-Agent + IP on both "requests", simulating a
        // genuine double-submit/retry of the SAME brand-new device rather than two different ones.
        var results = await Task.WhenAll(
            service1.LoginFirstFactorAsync(Email, Password, "203.0.113.1", "SameAgent/1.0", "fp1"),
            service2.LoginFirstFactorAsync(Email, Password, "203.0.113.1", "SameAgent/1.0", "fp1"));

        results.Should().AllSatisfy(r => r.Succeeded.Should().BeTrue(
            "both logins presented fully correct credentials and must both succeed -- a benign " +
            "race on the anomaly-detection device-bookkeeping row must never fail a legitimate login"));
    }
}
