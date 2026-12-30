using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Repositories;

public sealed class CredentialRepositoryTests : IDisposable
{
    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly ICredentialRepository _repo;
    private readonly IBedrockUnitOfWork _uow;

    public CredentialRepositoryTests()
    {
        (_context, _connection) = DbContextFactory.Create();

        var services = new ServiceCollection()
            .AddSingleton<BedrockContext>(_context)
            .AddBedrockEntityFramework<BedrockContext>()
            .BuildServiceProvider();

        _repo = services.GetRequiredService<ICredentialRepository>();
        _uow = services.GetRequiredService<IBedrockUnitOfWork>();
    }

    [Fact]
    public async Task AddAsync_ThenGetByUserId_ReturnsCredential()
    {
        var userId = Guid.NewGuid();
        var credential = UserCredential.Create(userId, "user@example.com", "hash");
        await _repo.AddAsync(credential);
        await _uow.SaveChangesAsync();

        var result = await _repo.GetByUserIdAsync(userId);

        result.Should().NotBeNull();
        result!.Email.Should().Be("user@example.com");
        result.UserId.Should().Be(userId);
    }

    [Fact]
    public async Task GetByEmailAsync_ExistingEmail_ReturnsCredential()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "find@example.com", "hash");
        await _repo.AddAsync(credential);
        await _uow.SaveChangesAsync();

        var result = await _repo.GetByEmailAsync("find@example.com");

        result.Should().NotBeNull();
        result!.Email.Should().Be("find@example.com");
    }

    [Fact]
    public async Task GetByEmailAsync_UnknownEmail_ReturnsNull()
    {
        var result = await _repo.GetByEmailAsync("unknown@example.com");

        result.Should().BeNull();
    }

    [Fact]
    public async Task GetByEmailAsync_DifferentCasing_StillFindsTheSameCredential()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "CaseTest@Example.com", "hash");
        await _repo.AddAsync(credential);
        await _uow.SaveChangesAsync();

        var result = await _repo.GetByEmailAsync("casetest@example.com");

        result.Should().NotBeNull(
            "every real mail provider treats the address as the identical mailbox regardless of case");
        result!.UserId.Should().Be(credential.UserId);
    }

    [Fact]
    public async Task ExistsByEmailAsync_DifferentCasing_ReturnsTrue()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "DupeCheck@Example.com", "hash");
        await _repo.AddAsync(credential);
        await _uow.SaveChangesAsync();

        var exists = await _repo.ExistsByEmailAsync("dupecheck@EXAMPLE.com");

        exists.Should().BeTrue(
            "a case-insensitive duplicate-registration check must catch a differently-cased variant " +
            "of an already-registered address, not just an exact byte-for-byte match");
    }

    [Fact]
    public async Task ExistsByEmailAsync_AfterAdd_ReturnsTrue()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "exists@example.com", "hash");
        await _repo.AddAsync(credential);
        await _uow.SaveChangesAsync();

        var exists = await _repo.ExistsByEmailAsync("exists@example.com");

        exists.Should().BeTrue();
    }

    [Fact]
    public async Task ExistsByEmailAsync_UnknownEmail_ReturnsFalse()
    {
        var exists = await _repo.ExistsByEmailAsync("nobody@example.com");

        exists.Should().BeFalse();
    }

    [Fact]
    public async Task SaveChangesAsync_TwoDifferentlyCasedDuplicateEmails_ThrowsValidationNotRawDbException()
    {
        // Simulates the losing side of a race where ExistsByEmailAsync's read-then-write check
        // already passed for both callers before either committed -- the real backstop is the
        // NormalizedEmail unique index, and BedrockUnitOfWork must translate the resulting
        // DbUpdateException into the same BedrockValidationException the up-front check throws,
        // not let a raw EF/ADO exception escape as an unhandled 500.
        var first = UserCredential.Create(Guid.NewGuid(), "Dup@Example.com", "hash1");
        var second = UserCredential.Create(Guid.NewGuid(), "dup@example.com", "hash2");
        await _repo.AddAsync(first);
        await _repo.AddAsync(second);

        var act = async () => await _uow.SaveChangesAsync();

        await act.Should().ThrowAsync<BedrockValidationException>()
            .WithMessage("*already registered*");
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }
}
