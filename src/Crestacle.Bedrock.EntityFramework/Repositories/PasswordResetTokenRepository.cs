using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class PasswordResetTokenRepository : IPasswordResetTokenRepository
{
    private readonly BedrockContext _context;

    public PasswordResetTokenRepository(BedrockContext context) => _context = context;

    public async Task<PasswordResetToken?> GetByHashAsync(
        string tokenHash, CancellationToken ct = default)
        => await _context.PasswordResetTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

    public async Task AddAsync(PasswordResetToken token, CancellationToken ct = default)
        => await _context.PasswordResetTokens.AddAsync(token, ct);

    public async Task UpdateAsync(PasswordResetToken token, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<PasswordResetToken>()
            .FirstOrDefault(e => e.Entity.Id == token.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(token);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetByHashAsync reads AsNoTracking, so a blanket
        // `_context.PasswordResetTokens.Update(token)` attach on a genuinely fresh scope loses
        // the row's real concurrency-token (RowVersion/xmin) value and always reports "0 rows
        // affected" (DbUpdateConcurrencyException) on every real call, not just under
        // contention -- confirmed live against Postgres. A tracked stub loaded by primary key
        // first captures the real, current token value before CurrentValues.SetValues overlays
        // the caller's own field values onto it.
        var trackedStub = await _context.PasswordResetTokens.FindAsync([token.Id], ct)
            ?? throw new InvalidOperationException($"PasswordResetToken {token.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(token);
    }

    public async Task InvalidateAllForUserAsync(Guid userId, CancellationToken ct = default)
        => await _context.PasswordResetTokens
            .Where(t => t.UserId == userId && t.UsedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.UsedAt, DateTime.UtcNow), ct);
}
