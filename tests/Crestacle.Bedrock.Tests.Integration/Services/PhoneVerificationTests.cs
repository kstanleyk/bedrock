using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>Registration-time phone verification (<see cref="ICredentialService.VerifyPhoneAsync"/>)
/// — reuses the generic OTP infrastructure the MFA login challenge already relies on, scored
/// against the real round trip via <see cref="CapturingSmsSender"/>, the same "capture, don't
/// read the stored hash" shape <see cref="CapturingEmailSender"/> already established.</summary>
public sealed class PhoneVerificationTests : IDisposable
{
    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly ICredentialService _service;
    private readonly CapturingSmsSender _smsSender = new();

    private const string ValidPassword = "ValidP@ssword1!";
    private const string Phone = "+14155552671";

    public PhoneVerificationTests()
    {
        (_context, _connection) = DbContextFactory.Create();

        var services = new ServiceCollection()
            .AddLogging()
            .AddSingleton<BedrockContext>(_context)
            .AddSingleton<ISmsSender>(_smsSender)
            .AddBedrockEntityFramework<BedrockContext>()
            .AddBedrockAspNetCore(opts =>
            {
                opts.Jwt.SigningKey = "Bedrock-Integration-Test-Signing-Key-32B!";
                opts.Jwt.Issuer = "test";
                opts.Jwt.Audience = "test";
                opts.Password.MinLength = 12;
                opts.Password.HistoryDepth = 3;
                opts.Lockout.MaxFailedAttempts = 3;
                opts.Lockout.Duration = TimeSpan.FromSeconds(30);
                opts.TokenExpiry.EmailVerificationToken = TimeSpan.FromHours(24);
                opts.TokenExpiry.PasswordResetToken = TimeSpan.FromHours(1);
            })
            .BuildServiceProvider();

        _service = services.GetRequiredService<ICredentialService>();
    }

    [Fact]
    public async Task Register_WithPhoneNumber_SendsOtp_AndVerifyPhoneAsync_Succeeds()
    {
        var email = "phone-register@example.com";
        await _service.RegisterAsync(Guid.NewGuid(), email, ValidPassword, phoneNumber: Phone);

        var rawCode = _smsSender.LastCodeFor(Phone);
        rawCode.Should().NotBeNullOrEmpty();

        var userId = await _service.VerifyPhoneAsync(email, rawCode!);

        userId.Should().NotBeEmpty();
    }

    [Fact]
    public async Task Register_WithoutPhoneNumber_NeverSendsAnOtp()
    {
        await _service.RegisterAsync(Guid.NewGuid(), "no-phone@example.com", ValidPassword);

        _smsSender.LastCodeFor(Phone).Should().BeNull();
    }

    [Fact]
    public async Task VerifyPhoneAsync_WrongCode_Throws()
    {
        var email = "phone-wrong-code@example.com";
        await _service.RegisterAsync(Guid.NewGuid(), email, ValidPassword, phoneNumber: Phone);

        var act = async () => await _service.VerifyPhoneAsync(email, "000000");

        await act.Should().ThrowAsync<BedrockValidationException>();
    }

    [Fact]
    public async Task VerifyPhoneAsync_AlreadyConsumedCode_CannotBeReplayed()
    {
        var email = "phone-replay@example.com";
        await _service.RegisterAsync(Guid.NewGuid(), email, ValidPassword, phoneNumber: Phone);
        var rawCode = _smsSender.LastCodeFor(Phone)!;

        await _service.VerifyPhoneAsync(email, rawCode);
        var act = async () => await _service.VerifyPhoneAsync(email, rawCode);

        await act.Should().ThrowAsync<BedrockValidationException>();
    }

    [Fact]
    public async Task VerifyPhoneAsync_UnknownEmail_Throws()
    {
        var act = async () => await _service.VerifyPhoneAsync("never-registered@example.com", "123456");

        await act.Should().ThrowAsync<BedrockValidationException>();
    }

    [Fact]
    public async Task SetupOtpAsync_SmsOtpWithoutAPhoneNumberOnFile_ThrowsRatherThanSilentlyFallingBackToEmail()
    {
        var userId = Guid.NewGuid();
        await _service.RegisterAsync(userId, "no-phone-mfa@example.com", ValidPassword);

        var act = async () => await _service.SetupOtpAsync(userId, Core.Enumerations.MfaMethod.SmsOtp, "127.0.0.1", "test-agent");

        await act.Should().ThrowAsync<BedrockValidationException>();
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }
}
