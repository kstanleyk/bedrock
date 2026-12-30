using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Bedrock.EntityFramework;

public sealed class BedrockUnitOfWork : IBedrockUnitOfWork
{
    private readonly BedrockContext _context;

    public BedrockUnitOfWork(BedrockContext context)
    {
        _context = context;
    }

    public async Task<int> SaveChangesAsync(CancellationToken ct = default)
    {
        try
        {
            return await _context.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException ex)
        {
            throw new BedrockConcurrencyException(
                "A concurrency conflict occurred. Please retry the operation.", ex);
        }
        catch (DbUpdateException ex) when (ex.Entries.Any(
            e => e.Entity is UserCredential && e.State == EntityState.Added))
        {
            // CredentialService.RegisterAsync's own ExistsByEmailAsync check is read-then-write
            // and cannot stop two concurrent registrations for the same (or a differently-cased
            // variant of the same) address from both passing it before either commits --
            // uq_user_credentials_normalized_email_*'s partial unique indexes are the real,
            // database-enforced backstop. The only entity this project ever inserts a brand-new
            // row for that could plausibly violate a unique constraint here is UserCredential's
            // own email uniqueness, so translate to the identical outcome the up-front check
            // throws, rather than an unhandled 500 for what is, to the loser of the race,
            // indistinguishable from "someone registered this email first."
            throw new BedrockValidationException("Email address is already registered.");
        }
        catch (DbUpdateException ex) when (ex.Entries.Any(
            e => e.Entity is ExternalIdentity && e.State == EntityState.Added))
        {
            // ExternalLoginService.PersistLinkAsync's own GetByProviderAsync check is the same
            // read-then-write shape as the email one above -- two concurrent link attempts for
            // the identical (provider, providerUserId) pair (a double-submit/retry of the OAuth
            // callback) can both pass it before either commits. uq_external_identities_provider
            // _user_*'s partial unique indexes are the real backstop.
            throw new BedrockValidationException("This external identity is already linked to an account.");
        }
        catch (DbUpdateException ex) when (ex.Entries.Any(
            e => e.Entity is KnownDevice && e.State == EntityState.Added))
        {
            // AnomalyDetector.RecordDeviceAsync's own GetByFingerprintAsync check is the same
            // read-then-write shape as the others above -- two concurrent logins for the SAME,
            // brand-new (UserId, FingerprintHash) pair (a double-submit, a client's timeout
            // retry, or simply the very first-ever login from a new device landing twice at
            // once) can both pass it before either commits. uq_known_devices_user_fingerprint
            // is the real backstop. UNLIKE UserCredential/ExternalIdentity/PasskeyCredential
            // above -- where the colliding Added row IS the user's own primary action, so
            // failing the whole operation is correct -- a KnownDevice row is pure background
            // bookkeeping for anomaly detection, a SIDE EFFECT of an unrelated action (logging
            // in). Throwing here (as this used to) failed the race LOSER's entire, otherwise
            // fully-correct login with a confusing "This device is already registered" error,
            // rolling back every other change in the same unit of work (the login's own audit
            // entry, session, tokens) -- confirmed live. Instead: detach only the colliding
            // KnownDevice entries (the concurrent winner already recorded this exact device, so
            // there is nothing left to do for them) and retry for everything else in this same
            // unit of work.
            foreach (var entry in ex.Entries.Where(e => e.Entity is KnownDevice && e.State == EntityState.Added).ToList())
                entry.State = EntityState.Detached;

            return await _context.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.Entries.Any(
            e => e.Entity is PasskeyCredential && e.State == EntityState.Added))
        {
            // PasskeyService.CompleteRegistrationAsync's own check-then-insert is the same
            // read-then-write shape as the others above -- two concurrent registrations of the
            // identical CredentialId (a double-submit/retry of the WebAuthn ceremony, or a
            // genuinely cloned authenticator being registered twice) can both pass whatever
            // up-front check exists before either commits. uq_passkey_credentials_credential_id
            // is the real backstop.
            throw new BedrockValidationException("This passkey is already registered.");
        }
        catch (DbUpdateException ex) when (ex.Entries.Any(
            e => e.Entity is UserCredential && e.State == EntityState.Modified))
        {
            // CredentialService.ConfirmEmailChangeAsync / BedrockAdminService.AdminChangeEmailAsync's
            // own existence checks are the same read-then-write shape as the Added-state UserCredential
            // catch above, but the collision lands on an UPDATE of two DIFFERENT rows instead of an
            // INSERT of one -- two different users' pending email changes (or an admin change racing
            // a self-service one) both targeting the same new address each pass their own check before
            // either commits. UserCredential's only unique constraints besides its PK are the
            // NormalizedEmail ones, so any DbUpdateException on a Modified UserCredential entry here
            // is overwhelmingly this collision, not some other fault.
            throw new BedrockValidationException("Email address is already registered.");
        }
    }
}
