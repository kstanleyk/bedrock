using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class MfaChallengeRepository : IMfaChallengeRepository
{
    private readonly BedrockContext _context;

    public MfaChallengeRepository(BedrockContext context) => _context = context;

    public async Task<MfaChallenge?> GetByIdAsync(Guid id, CancellationToken ct = default)
        => await _context.MfaChallenges.AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == id, ct);

    public async Task AddAsync(MfaChallenge challenge, CancellationToken ct = default)
        => await _context.MfaChallenges.AddAsync(challenge, ct);

    public async Task UpdateAsync(MfaChallenge challenge, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<MfaChallenge>()
            .FirstOrDefault(e => e.Entity.Id == challenge.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(challenge);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetByIdAsync reads AsNoTracking, so a blanket
        // `_context.MfaChallenges.Update(challenge)` attach on a genuinely fresh scope loses the
        // row's real concurrency-token (RowVersion/xmin) value and always reports "0 rows
        // affected" (DbUpdateConcurrencyException) on every real call, not just under
        // contention -- confirmed live against Postgres. A tracked stub loaded by primary key
        // first captures the real, current token value before CurrentValues.SetValues overlays
        // the caller's own field values onto it.
        var trackedStub = await _context.MfaChallenges.FindAsync([challenge.Id], ct)
            ?? throw new InvalidOperationException($"MfaChallenge {challenge.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(challenge);
    }

    public async Task ExpireStaleAsync(CancellationToken ct = default)
        => await _context.MfaChallenges
            .Where(c => c.ExpiresAt < DateTime.UtcNow)
            .ExecuteDeleteAsync(ct);
}
