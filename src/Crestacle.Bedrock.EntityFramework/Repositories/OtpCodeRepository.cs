using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class OtpCodeRepository : IOtpCodeRepository
{
    private readonly BedrockContext _context;

    public OtpCodeRepository(BedrockContext context) => _context = context;

    public async Task<OtpCode?> GetActiveByUserAndPurposeAsync(
        Guid userId, OtpPurpose purpose, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        return await _context.OtpCodes.AsNoTracking()
            .FirstOrDefaultAsync(c =>
                c.UserId == userId &&
                c.Purpose == purpose &&
                c.UsedAt == null &&
                c.InvalidatedAt == null &&
                c.ExpiresAt > now, ct);
    }

    public async Task AddAsync(OtpCode code, CancellationToken ct = default)
        => await _context.OtpCodes.AddAsync(code, ct);

    public async Task UpdateAsync(OtpCode code, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<OtpCode>()
            .FirstOrDefault(e => e.Entity.Id == code.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(code);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetActiveByUserAndPurposeAsync reads AsNoTracking, so a blanket
        // `_context.OtpCodes.Update(code)` attach on a genuinely fresh scope loses the row's
        // real concurrency-token (RowVersion/xmin) value and always reports "0 rows affected"
        // (DbUpdateConcurrencyException) on every real call, not just under contention --
        // confirmed live against Postgres. A tracked stub loaded by primary key first captures
        // the real, current token value before CurrentValues.SetValues overlays the caller's
        // own field values onto it.
        var trackedStub = await _context.OtpCodes.FindAsync([code.Id], ct)
            ?? throw new InvalidOperationException($"OtpCode {code.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(code);
    }

    public async Task InvalidateAllForUserAsync(Guid userId, OtpPurpose purpose, CancellationToken ct = default)
        => await _context.OtpCodes
            .Where(c => c.UserId == userId && c.Purpose == purpose &&
                        c.UsedAt == null && c.InvalidatedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.InvalidatedAt, DateTime.UtcNow), ct);

    public async Task ExpireStaleAsync(CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        await _context.OtpCodes
            .Where(c => c.ExpiresAt < now && c.UsedAt == null && c.InvalidatedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.InvalidatedAt, now), ct);
    }
}
