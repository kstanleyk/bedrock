using Crestacle.Bedrock.Core.Interfaces;

namespace Crestacle.Bedrock.Tests.Integration.Infrastructure;

/// <summary>
/// Captures the raw OTP code passed to each <see cref="ISmsSender"/> call, keyed by phone
/// number, so tests can exercise the real round trip (service generates and hashes a code, test
/// feeds the raw code back in as the "user-typed" value) instead of reading a stored hash
/// directly from the database -- the same reasoning <see cref="CapturingEmailSender"/> already
/// documents for email tokens.
/// </summary>
internal sealed class CapturingSmsSender : ISmsSender
{
    private readonly Dictionary<string, string> _lastCodeByPhoneNumber = new();

    public string? LastCodeFor(string phoneNumber) => _lastCodeByPhoneNumber.GetValueOrDefault(phoneNumber);

    public Task SendOtpAsync(string toPhoneNumber, string code, CancellationToken ct = default)
    {
        _lastCodeByPhoneNumber[toPhoneNumber] = code;
        return Task.CompletedTask;
    }
}
