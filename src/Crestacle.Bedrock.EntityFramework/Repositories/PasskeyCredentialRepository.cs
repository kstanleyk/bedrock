using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class PasskeyCredentialRepository : IPasskeyCredentialRepository
{
    private readonly BedrockContext _context;

    public PasskeyCredentialRepository(BedrockContext context) => _context = context;

    public async Task AddAsync(PasskeyCredential credential, CancellationToken ct = default)
        => await _context.PasskeyCredentials.AddAsync(credential, ct);

    public async Task<PasskeyCredential?> GetByIdAsync(Guid id, CancellationToken ct = default)
        => await _context.PasskeyCredentials.AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == id, ct);

    public async Task<PasskeyCredential?> GetByCredentialIdAsync(byte[] credentialId, CancellationToken ct = default)
        => await _context.PasskeyCredentials.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CredentialId == credentialId, ct);

    public async Task<IReadOnlyList<PasskeyCredential>> GetForUserAsync(Guid userId, CancellationToken ct = default)
        => await _context.PasskeyCredentials.AsNoTracking()
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

    public async Task UpdateAsync(PasskeyCredential credential, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<PasskeyCredential>()
            .FirstOrDefault(e => e.Entity.Id == credential.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(credential);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetByIdAsync/GetByCredentialIdAsync read AsNoTracking, so a blanket
        // `_context.PasskeyCredentials.Update(credential)` attach on a genuinely fresh scope
        // loses the row's real concurrency-token (RowVersion/xmin) value and always reports
        // "0 rows affected" (DbUpdateConcurrencyException) on every real call, not just under
        // contention -- the RowVersion/xmin token itself was added specifically so
        // PasskeyService.CompleteAuthenticationAsync's cloned-authenticator detection
        // (SignCount check) can't be defeated by two concurrent authentications both loading
        // the same stale SignCount, both passing the check, and both writing -- that protection
        // is worthless if every uncontested call also failed. A tracked stub loaded by primary
        // key first captures the real, current token value before CurrentValues.SetValues
        // overlays the caller's own field values onto it.
        var trackedStub = await _context.PasskeyCredentials.FindAsync([credential.Id], ct)
            ?? throw new InvalidOperationException($"PasskeyCredential {credential.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(credential);
    }

    public async Task DeleteAsync(PasskeyCredential credential, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<PasskeyCredential>()
            .FirstOrDefault(e => e.Entity.Id == credential.Id);
        if (tracked is not null)
        {
            tracked.State = Microsoft.EntityFrameworkCore.EntityState.Deleted;
            return;
        }

        // Same root cause as UpdateAsync above, for DELETE instead of UPDATE: a blanket
        // `_context.PasskeyCredentials.Remove(credential)` attach on a detached (AsNoTracking)
        // instance never captured the row's real concurrency-token value either, so the
        // generated DELETE's WHERE clause would default it to 0 and match zero rows every time,
        // not just under contention.
        var trackedStub = await _context.PasskeyCredentials.FindAsync([credential.Id], ct)
            ?? throw new InvalidOperationException($"PasskeyCredential {credential.Id} not found for delete.");
        _context.Entry(trackedStub).State = Microsoft.EntityFrameworkCore.EntityState.Deleted;
    }
}
