using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework.Repositories;

internal sealed class InvitationRepository : IInvitationRepository
{
    private readonly BedrockContext _context;

    public InvitationRepository(BedrockContext context) => _context = context;

    public async Task AddAsync(Invitation invitation, CancellationToken ct = default)
        => await _context.Invitations.AddAsync(invitation, ct);

    public async Task<Invitation?> GetByHashAsync(string tokenHash, CancellationToken ct = default)
        => await _context.Invitations.AsNoTracking()
            .FirstOrDefaultAsync(i => i.TokenHash == tokenHash, ct);

    public async Task UpdateAsync(Invitation invitation, CancellationToken ct = default)
    {
        var tracked = _context.ChangeTracker.Entries<Invitation>()
            .FirstOrDefault(e => e.Entity.Id == invitation.Id);
        if (tracked is not null)
        {
            tracked.CurrentValues.SetValues(invitation);
            return;
        }

        // Same fix as SessionRepository/CredentialRepository/StepUpChallengeRepository's own
        // UpdateAsync: GetByHashAsync reads AsNoTracking, so a blanket
        // `_context.Invitations.Update(invitation)` attach on a genuinely fresh scope loses the
        // row's real concurrency-token (RowVersion/xmin) value and always reports "0 rows
        // affected" (DbUpdateConcurrencyException) on every real call, not just under
        // contention -- confirmed live against Postgres. A tracked stub loaded by primary key
        // first captures the real, current token value before CurrentValues.SetValues overlays
        // the caller's own field values onto it.
        var trackedStub = await _context.Invitations.FindAsync([invitation.Id], ct)
            ?? throw new InvalidOperationException($"Invitation {invitation.Id} not found for update.");
        _context.Entry(trackedStub).CurrentValues.SetValues(invitation);
    }
}
