using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class MagicLinkTokenRepository : IMagicLinkTokenRepository
{
    private readonly BedrockContext _context;

    public MagicLinkTokenRepository(BedrockContext context) => _context = context;

    public async Task<MagicLinkToken?> GetByHashAsync(
        string tokenHash, CancellationToken ct = default)
        => await _context.MagicLinkTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

    public async Task AddAsync(MagicLinkToken token, CancellationToken ct = default)
        => await _context.MagicLinkTokens.AddAsync(token, ct);

    public async Task UpdateAsync(MagicLinkToken token, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<MagicLinkToken>()
            .FirstOrDefault(e => e.Entity.Id == token.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(token);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetByHashAsync reads AsNoTracking, so a blanket
        // `_context.MagicLinkTokens.Update(token)` attach on a genuinely fresh scope loses the
        // row's real concurrency-token (RowVersion/xmin) value and always reports "0 rows
        // affected" (DbUpdateConcurrencyException) on every real call, not just under
        // contention -- confirmed live against Postgres. A tracked stub loaded by primary key
        // first captures the real, current token value before CurrentValues.SetValues overlays
        // the caller's own field values onto it.
        var trackedStub = await _context.MagicLinkTokens.FindAsync([token.Id], ct)
            ?? throw new InvalidOperationException($"MagicLinkToken {token.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(token);
    }

    public async Task InvalidateAllForUserAsync(Guid userId, CancellationToken ct = default)
        => await _context.MagicLinkTokens
            .Where(t => t.UserId == userId && t.UsedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.UsedAt, DateTime.UtcNow), ct);
}
