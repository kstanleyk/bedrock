using Xunit;

namespace Crestacle.Bedrock.Redis.Tests;

/// <summary>
/// Marks a test as a live Redis integration test. The test is skipped automatically when
/// <c>BEDROCK_TEST_REDIS_CONNECTION</c> is not set, so the default test run never fails for
/// lack of a running Redis instance. Mirrors <c>PostgresFactAttribute</c> in
/// <c>Crestacle.Bedrock.Tests.Integration</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class RedisFactAttribute : FactAttribute
{
    public const string EnvVar = "BEDROCK_TEST_REDIS_CONNECTION";

    public RedisFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(EnvVar)))
            Skip = $"Set {EnvVar} to run live Redis integration tests.";
    }
}
