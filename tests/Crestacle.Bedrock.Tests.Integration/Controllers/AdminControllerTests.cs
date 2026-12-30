using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Crestacle.Bedrock.AspNetCore.Models;
using Crestacle.Bedrock.Core;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers;

/// <summary>F6 — Admin management API integration tests.</summary>
public sealed class AdminControllerTests : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly BedrockTestServer _server;
    private readonly HttpClient _client;
    private readonly CapturingEmailSender _emailSender = new();

    private const string ValidPassword = "ValidP@ssword1!";

    public AdminControllerTests()
    {
        _server = new BedrockTestServer(
            configureServices: s =>
            {
                s.AddSingleton<IBedrockClaimsEnricher, AdminClaimsEnricher>();
                s.AddSingleton<IEmailSender>(_emailSender);
            });
        _client = _server.Client;
    }

    // -------------------------------------------------------------------------
    // GET /admin/users
    // -------------------------------------------------------------------------

    [Fact]
    public async Task GetUsers_WithAdminToken_Returns200WithPagedResult()
    {
        var email = "admin-list@example.com";
        await RegisterAndActivateAsync(email);
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.GetAsync("/api/bedrock/admin/users");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await ReadBedrockResponseAsync<PagedResult<CredentialSummary>>(response);
        body.Data.Should().NotBeNull();
        body.Data!.Items.Should().NotBeEmpty();
        body.Data!.TotalCount.Should().BeGreaterThan(0);

        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // GET /admin/users/{userId}
    // -------------------------------------------------------------------------

    [Fact]
    public async Task GetUser_WithAdminToken_Returns200WithDetail()
    {
        var email = "admin-detail@example.com";
        await RegisterAndActivateAsync(email);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.GetAsync($"/api/bedrock/admin/users/{userId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await ReadBedrockResponseAsync<CredentialDetail>(response);
        body.Data.Should().NotBeNull();
        body.Data!.UserId.Should().Be(userId);
        body.Data!.Email.Should().Be(email);
        body.Data!.EmailConfirmed.Should().BeTrue();

        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task GetUser_UnknownUserId_Returns404()
    {
        var email = "admin-detail-notfound@example.com";
        await RegisterAndActivateAsync(email);
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.GetAsync($"/api/bedrock/admin/users/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // POST /admin/users/{userId}/lock
    // -------------------------------------------------------------------------

    [Fact]
    public async Task LockUser_WithAdminToken_UserIsLockedOut()
    {
        // Admin and target must be distinct users: LockUserAsync now revokes the target's
        // refresh tokens/sessions (see BedrockAdminService.LockUserAsync) so a lock actually cuts
        // an already-authenticated user off -- locking the SAME user the admin token belongs to
        // would blacklist the admin's own in-flight access token mid-test.
        var adminEmail = "admin-lock-actor@example.com";
        var targetEmail = "admin-lock-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));

        var lockResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/lock", null);
        lockResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var detailResponse = await _client.GetAsync($"/api/bedrock/admin/users/{userId}");
        var detail = (await ReadBedrockResponseAsync<CredentialDetail>(detailResponse)).Data!;
        detail.IsLockedOut.Should().BeTrue();

        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task LockUser_WithAdminToken_RevokesTargetsExistingRefreshToken()
    {
        // The whole point of an admin lock is to cut an already-authenticated user off
        // immediately, not just block new logins -- verify the target's existing refresh
        // token stops working after the lock.
        var adminEmail = "admin-lock-revoke-actor@example.com";
        var targetEmail = "admin-lock-revoke-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;

        var targetLoginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(targetEmail, ValidPassword));
        var targetRefreshCookie = targetLoginResponse.GetRefreshCookieValue();
        targetRefreshCookie.Should().NotBeNullOrEmpty();

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));
        var lockResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/lock", null);
        lockResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;

        _client.SetRefreshCookie(targetRefreshCookie);
        var refreshResponse = await _client.PostAsJsonAsync("/api/bedrock/auth/refresh", new RefreshRequest());
        _client.SetRefreshCookie(null);

        // The admin lock's RevokeAllAsync call revokes the token itself, so RefreshAsync's
        // existing invalid-token check fires before its (separate, defense-in-depth) IsLockedOut
        // check ever runs -- either way, the refresh must NOT be silently honored.
        refreshResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest,
            "the target's refresh token must have been revoked by the admin lock");
    }

    [Fact]
    public async Task Refresh_AccountLockedButRefreshTokenStillValid_Returns423NotNewTokens()
    {
        // Unlike an admin lock (which revokes the refresh token itself via RevokeAllAsync), a
        // self-triggered lockout from repeated failed logins leaves any refresh token issued
        // BEFORE the lockout fully valid in the refresh-token table. RefreshAsync's own
        // IsLockedOut() check (not the admin-lock path) is what must catch this case.
        var email = "refresh-self-lockout@example.com";
        await RegisterAndActivateAsync(email);

        var loginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(email, ValidPassword));
        var refreshCookie = loginResponse.GetRefreshCookieValue();
        refreshCookie.Should().NotBeNullOrEmpty();

        // Trip the lockout via repeated failed logins (default MaxFailedAttempts = 5) without
        // ever touching the refresh-token table.
        for (var i = 0; i < 5; i++)
        {
            await _client.PostAsJsonAsync(
                "/api/bedrock/auth/login", new LoginRequest(email, "WrongPassword1!"));
        }

        _client.SetRefreshCookie(refreshCookie);
        var refreshResponse = await _client.PostAsJsonAsync("/api/bedrock/auth/refresh", new RefreshRequest());
        _client.SetRefreshCookie(null);

        refreshResponse.StatusCode.Should().Be(HttpStatusCode.Locked,
            "a refresh token issued before a self-triggered lockout must stop working once the account is locked");
    }

    // -------------------------------------------------------------------------
    // POST /admin/users/{userId}/unlock
    // -------------------------------------------------------------------------

    [Fact]
    public async Task UnlockUser_WithAdminToken_UserIsNoLongerLockedOut()
    {
        // Admin and target must be distinct users -- see LockUser_WithAdminToken_UserIsLockedOut's
        // comment: locking the SAME user the admin token belongs to would revoke that very token.
        var adminEmail = "admin-unlock-actor@example.com";
        var targetEmail = "admin-unlock-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));

        await _client.PostAsync($"/api/bedrock/admin/users/{userId}/lock", null);

        var unlockResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/unlock", null);
        unlockResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var detailResponse = await _client.GetAsync($"/api/bedrock/admin/users/{userId}");
        var detail = (await ReadBedrockResponseAsync<CredentialDetail>(detailResponse)).Data!;
        detail.IsLockedOut.Should().BeFalse();

        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // POST /admin/users/{userId}/reset-mfa
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ResetMfa_WithAdminToken_Returns200()
    {
        var email = "admin-resetmfa@example.com";
        await RegisterAndActivateAsync(email);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/reset-mfa", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // POST /admin/users/{userId}/expire-password
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ExpirePassword_WithAdminToken_PasswordExpiresAtIsInPast()
    {
        // Admin and target must be distinct users: ExpirePasswordAsync now revokes the target's
        // sessions (see BedrockAdminService.ExpirePasswordAsync) -- locking the SAME user the
        // admin token belongs to would blacklist the admin's own in-flight access token mid-test.
        var adminEmail = "admin-expirepwd-actor@example.com";
        var targetEmail = "admin-expirepwd-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));

        var expireResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/expire-password", null);
        expireResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var detailResponse = await _client.GetAsync($"/api/bedrock/admin/users/{userId}");
        var detail = (await ReadBedrockResponseAsync<CredentialDetail>(detailResponse)).Data!;
        detail.PasswordExpiresAt.Should().NotBeNull();
        detail.PasswordExpiresAt!.Value.Should().BeBefore(DateTime.UtcNow.AddSeconds(1));

        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task ExpirePassword_ThenLoginWithCorrectPassword_Returns403PasswordExpired()
    {
        // ExpirePasswordAsync previously set a field (UserCredential.PasswordExpiresAt) that
        // nothing in the login path ever checked -- an admin "force a password change" control
        // that changed a DB field and otherwise did nothing. LoginFirstFactorAsync must now
        // block login outright (not just flag it) until the password is actually reset.
        var adminEmail = "admin-expirepwd-actor@example.com";
        var targetEmail = "admin-expirepwd-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));
        var expireResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/expire-password", null);
        expireResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;

        var loginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(targetEmail, ValidPassword));

        loginResponse.StatusCode.Should().Be(HttpStatusCode.Forbidden,
            "the correct password must still be rejected outright once an admin has expired it");
        var body = await ReadBedrockResponseAsync<LoginResponse>(loginResponse);
        body.Code.Should().Be(BedrockErrorCodes.PasswordExpired);
        body.Data.Should().BeNull("no token pair must be issued for an expired password");
    }

    [Fact]
    public async Task ExpirePassword_ThenAdminResetsPassword_LoginWithNewPasswordSucceeds()
    {
        // Regression for the recovery path: UserCredential.SetPassword must clear
        // PasswordExpiresAt, otherwise an admin password-reset (the documented recovery action
        // for exactly this situation) can never actually un-expire the account.
        var adminEmail = "admin-expirepwd-recover-actor@example.com";
        var targetEmail = "admin-expirepwd-recover-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));
        await _client.PostAsync($"/api/bedrock/admin/users/{userId}/expire-password", null);

        const string newPassword = "BrandNewP@ssword1!";
        var resetResponse = await _client.PostAsJsonAsync(
            $"/api/bedrock/admin/users/{userId}/reset-password", new AdminResetPasswordRequest(newPassword));
        resetResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;

        var loginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(targetEmail, newPassword));

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "a brand-new password set after an expiry must actually un-expire the account");
        var body = await ReadBedrockResponseAsync<LoginResponse>(loginResponse);
        body.Data!.AccessToken.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ExpirePassword_WithAdminToken_RevokesTargetsExistingRefreshToken()
    {
        // Regression: ExpirePasswordAsync only set a DB flag that LoginFirstFactorAsync checks --
        // RefreshAsync never checks it (neither modality uses the password), so a user who already
        // holds a refresh token could keep refreshing forever and never hit the block this admin
        // action is meant to force. ExpirePasswordAsync must revoke existing sessions too, the same
        // way LockUserAsync does, so the target is forced through a full login (where the
        // password-expired check actually runs) the next time they need a new access token.
        var adminEmail = "admin-expirepwd-revoke-actor@example.com";
        var targetEmail = "admin-expirepwd-revoke-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;

        var targetLoginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(targetEmail, ValidPassword));
        var targetRefreshCookie = targetLoginResponse.GetRefreshCookieValue();
        targetRefreshCookie.Should().NotBeNullOrEmpty();

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));
        var expireResponse = await _client.PostAsync($"/api/bedrock/admin/users/{userId}/expire-password", null);
        expireResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;

        _client.SetRefreshCookie(targetRefreshCookie);
        var refreshResponse = await _client.PostAsJsonAsync("/api/bedrock/auth/refresh", new RefreshRequest());
        _client.SetRefreshCookie(null);

        refreshResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest,
            "the target's refresh token must have been revoked when the admin expired their password");
    }

    // -------------------------------------------------------------------------
    // DELETE /admin/users/{userId}/sessions
    // -------------------------------------------------------------------------

    [Fact]
    public async Task RevokeAllSessions_WithAdminToken_Returns200()
    {
        var email = "admin-revokesessions@example.com";
        await RegisterAndActivateAsync(email);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.DeleteAsync($"/api/bedrock/admin/users/{userId}/sessions");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // DELETE /admin/users/{userId}/anonymize
    // -------------------------------------------------------------------------

    [Fact]
    public async Task AnonymizeUser_WithAdminToken_Returns200AndRecordsActingAdminInAuditMetadata()
    {
        // Regression: AnonymizeAsync previously recorded every erasure with ip="system"/
        // metadata=null regardless of whether it was self-service or admin-triggered -- the one
        // destructive admin action whose audit trail couldn't answer "which admin did this,"
        // unlike every sibling BedrockAdminService action (Lock/Unlock/ResetMfa/ExpirePassword/
        // etc.), which all record metadata: adminId.ToString(). Admin and target must be distinct
        // users: anonymization revokes the target's sessions, same self-targeting pitfall as
        // Lock/ExpirePassword.
        var adminEmail = "admin-anonymize-actor@example.com";
        var targetEmail = "admin-anonymize-target@example.com";
        await RegisterAndActivateAsync(adminEmail);
        await RegisterAndActivateAsync(targetEmail);
        var adminId = _server.DbContext.UserCredentials.First(c => c.Email == adminEmail).UserId;
        var targetId = _server.DbContext.UserCredentials.First(c => c.Email == targetEmail).UserId;

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(adminEmail));
        var response = await _client.DeleteAsync($"/api/bedrock/admin/users/{targetId}/anonymize");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;

        var auditEntry = _server.DbContext.AuditEntries
            .Single(a => a.UserId == targetId && a.EventType == AuditEventType.AccountAnonymized);
        auditEntry.Metadata.Should().Be(adminId.ToString(),
            "the audit entry must record which admin triggered the erasure, not just that it happened");
        auditEntry.IpAddress.Should().NotBe("admin",
            "the real caller IP must be recorded for this irreversible action, not the generic " +
            "'admin' literal convention other (non-destructive) admin actions use -- the acting " +
            "admin's identity is already captured via Metadata above");
    }

    // -------------------------------------------------------------------------
    // POST /admin/users/{userId}/change-email
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ChangeEmail_WithAdminToken_UpdatesEmailAndRevokesSessions()
    {
        var email = "admin-changeemail@example.com";
        await RegisterAndActivateAsync(email);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        const string newEmail = "admin-changeemail-new@example.com";
        var response = await _client.PostAsJsonAsync(
            $"/api/bedrock/admin/users/{userId}/change-email", new AdminChangeEmailRequest(newEmail));

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        // Changing your own email revokes all sessions (same as ResetPassword), so the token
        // above is now blocklisted - re-authenticate with the new address to confirm both the
        // persisted change and that login now works with it.
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(newEmail));

        var detailResponse = await _client.GetAsync($"/api/bedrock/admin/users/{userId}");
        var detail = (await ReadBedrockResponseAsync<CredentialDetail>(detailResponse)).Data!;
        detail.Email.Should().Be(newEmail);

        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task ChangeEmail_SameEmail_IsNoOpAnd200()
    {
        var email = "admin-changeemail-noop@example.com";
        await RegisterAndActivateAsync(email);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.PostAsJsonAsync(
            $"/api/bedrock/admin/users/{userId}/change-email", new AdminChangeEmailRequest(email));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task ChangeEmail_AddressAlreadyInUse_Returns401()
    {
        var email = "admin-changeemail-dup1@example.com";
        var otherEmail = "admin-changeemail-dup2@example.com";
        await RegisterAndActivateAsync(email);
        await RegisterAndActivateAsync(otherEmail);
        var userId = _server.DbContext.UserCredentials.First(c => c.Email == email).UserId;
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.PostAsJsonAsync(
            $"/api/bedrock/admin/users/{userId}/change-email", new AdminChangeEmailRequest(otherEmail));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task ChangeEmail_UnknownUserId_Returns404()
    {
        var email = "admin-changeemail-notfound@example.com";
        await RegisterAndActivateAsync(email);
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await GetAdminTokenAsync(email));

        var response = await _client.PostAsJsonAsync(
            $"/api/bedrock/admin/users/{Guid.NewGuid()}/change-email",
            new AdminChangeEmailRequest("nobody@example.com"));

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    // -------------------------------------------------------------------------
    // Authorization — non-admin tokens are rejected with 403
    // -------------------------------------------------------------------------

    [Fact]
    public async Task AdminEndpoints_WithoutAdminClaim_Return403()
    {
        var plainEmailSender = new CapturingEmailSender();
        using var plainServer = new BedrockTestServer(
            configureServices: s => s.AddSingleton<IEmailSender>(plainEmailSender));
        using var plainClient = plainServer.Client;

        var email = "admin-noadmin@example.com";
        await RegisterAndActivateAsync(email, plainClient, plainEmailSender);

        var loginResponse = await plainClient.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));
        var loginBody = await ReadBedrockResponseAsync<LoginResponse>(loginResponse);
        var regularToken = loginBody.Data!.AccessToken!;

        plainClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", regularToken);

        var userId = plainServer.DbContext.UserCredentials.First(c => c.Email == email).UserId;

        (await plainClient.GetAsync("/api/bedrock/admin/users"))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await plainClient.GetAsync($"/api/bedrock/admin/users/{userId}"))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await plainClient.PostAsync($"/api/bedrock/admin/users/{userId}/lock", null))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private async Task RegisterAndActivateAsync(string email)
        => await RegisterAndActivateAsync(email, _client, _emailSender);

    private static async Task RegisterAndActivateAsync(
        string email, HttpClient client, CapturingEmailSender emailSender)
    {
        await client.PostAsJsonAsync("/api/bedrock/auth/register", new RegisterRequest(email, ValidPassword));

        var rawToken = CapturingEmailSender.ExtractToken(emailSender.LastBodyFor(email)!);

        await client.PostAsJsonAsync("/api/bedrock/auth/confirm-email", new ConfirmEmailRequest(rawToken));
    }

    private async Task<string> GetAdminTokenAsync(string email)
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));
        var body = await ReadBedrockResponseAsync<LoginResponse>(response);
        return body.Data!.AccessToken!;
    }

    private static async Task<BedrockResponse<T>> ReadBedrockResponseAsync<T>(HttpResponseMessage response)
    {
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<BedrockResponse<T>>(json, JsonOptions)!;
    }

    public void Dispose() => _server.Dispose();

    private sealed class AdminClaimsEnricher : IBedrockClaimsEnricher
    {
        public Task<IDictionary<string, string>> EnrichAsync(Guid userId, CancellationToken ct = default)
            => Task.FromResult<IDictionary<string, string>>(
                new Dictionary<string, string> { ["bedrock_admin"] = "true" });
    }
}
