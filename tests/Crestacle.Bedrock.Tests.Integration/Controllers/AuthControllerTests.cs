using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Crestacle.Bedrock.AspNetCore.Models;
using Crestacle.Bedrock.Core.DomainEvents;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers;

public sealed class AuthControllerTests : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly BedrockTestServer _server;
    private readonly HttpClient _client;
    private readonly CapturingEmailSender _emailSender = new();
    private readonly CapturingEventPublisher _eventPublisher = new();

    private const string ValidPassword = "ValidP@ssword1!";

    public AuthControllerTests()
    {
        _server = new BedrockTestServer(
            configureServices: services =>
            {
                services.AddSingleton<IEmailSender>(_emailSender);
                services.AddSingleton<IBedrockEventPublisher>(_eventPublisher);
            });
        _client = _server.Client;
    }

    // -------------------------------------------------------------------------
    // POST /api/bedrock/auth/register
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Register_ValidRequest_Returns200()
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/register",
            new RegisterRequest("ctrl-register@example.com", ValidPassword));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await ReadBedrockResponseAsync(response);
        body.Success.Should().BeTrue();
    }

    [Fact]
    public async Task Register_DuplicateEmail_Returns400()
    {
        var email = "ctrl-dup@example.com";
        await _client.PostAsJsonAsync("/api/bedrock/auth/register", new RegisterRequest(email, ValidPassword));

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/register",
            new RegisterRequest(email, ValidPassword));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var body = await ReadBedrockResponseAsync(response);
        body.Success.Should().BeFalse();
        body.Errors.Should().NotBeEmpty();
    }

    [Fact]
    public async Task Register_WeakPassword_Returns400()
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/register",
            new RegisterRequest("ctrl-weak@example.com", "short"));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // -------------------------------------------------------------------------
    // POST /api/bedrock/auth/confirm-email
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ConfirmEmail_ValidToken_Returns200()
    {
        var email = "ctrl-confirm@example.com";
        await _client.PostAsJsonAsync("/api/bedrock/auth/register", new RegisterRequest(email, ValidPassword));

        // The real raw token a user would receive by email (not the stored hash).
        var rawToken = CapturingEmailSender.ExtractToken(_emailSender.LastBodyFor(email)!);

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/confirm-email",
            new ConfirmEmailRequest(rawToken));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ConfirmEmail_InvalidToken_Returns400()
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/confirm-email",
            new ConfirmEmailRequest("invalid-token-hash"));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // -------------------------------------------------------------------------
    // POST /api/bedrock/auth/login
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Login_ValidCredentials_ReturnsTokens()
    {
        var email = "ctrl-login@example.com";
        await RegisterAndActivateAsync(email);

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await ReadBedrockResponseAsync<LoginResponse>(response);
        body.Success.Should().BeTrue();
        body.Data!.AccessToken.Should().NotBeNullOrEmpty();

        // Since the HttpOnly-cookie hardening, the refresh token is never present in the JSON
        // body — only in a Set-Cookie header — so the real contract to assert is the opposite.
        body.Data.RefreshToken.Should().BeNull();
        response.GetRefreshCookieValue().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_InvalidPassword_Returns401()
    {
        var email = "ctrl-badpw@example.com";
        await RegisterAndActivateAsync(email);

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, "WrongPassword1!"));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Login_LockedOutAccount_Returns423WithRetryAfter()
    {
        var email = "ctrl-locked@example.com";
        await RegisterAndActivateAsync(email);

        for (var i = 0; i < 5; i++)
        {
            await _client.PostAsJsonAsync(
                "/api/bedrock/auth/login",
                new LoginRequest(email, "WrongPassword1!"));
        }

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, "WrongPassword1!"));

        response.StatusCode.Should().Be((HttpStatusCode)423);
        response.Headers.Should().ContainKey("Retry-After");

        var lockedOutWithCorrectPassword = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));

        lockedOutWithCorrectPassword.StatusCode.Should().Be((HttpStatusCode)423);
    }

    [Fact]
    public async Task Login_AccountJustBecameLockedOut_PublishesAccountLockedEvent()
    {
        var email = "ctrl-locked-event@example.com";
        await RegisterAndActivateAsync(email);

        for (var i = 0; i < 4; i++)
        {
            await _client.PostAsJsonAsync(
                "/api/bedrock/auth/login",
                new LoginRequest(email, "WrongPassword1!"));
        }
        _eventPublisher.Published.OfType<AccountLockedEvent>().Should().BeEmpty(
            "the account must not be considered locked before the threshold is actually crossed");

        // The 5th failed attempt is the one that actually trips the lock.
        await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, "WrongPassword1!"));

        _eventPublisher.Published.OfType<AccountLockedEvent>().Should().ContainSingle(
            "exactly one AccountLockedEvent must be published the moment the account becomes locked");

        // A subsequent attempt against the already-locked account must not publish it again.
        await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, "WrongPassword1!"));

        _eventPublisher.Published.OfType<AccountLockedEvent>().Should().ContainSingle(
            "AccountLockedEvent marks the transition into lockout, not every subsequent attempt against an already-locked account");
    }

    [Fact]
    public async Task Login_UnknownEmail_Returns401()
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest("nobody@example.com", ValidPassword));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // -------------------------------------------------------------------------
    // POST /api/bedrock/auth/refresh
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Refresh_ValidToken_ReturnsNewTokens()
    {
        var email = "ctrl-refresh@example.com";
        await RegisterAndActivateAsync(email);

        var loginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));
        var refreshCookie = loginResponse.GetRefreshCookieValue();
        refreshCookie.Should().NotBeNullOrEmpty();

        _client.SetRefreshCookie(refreshCookie);
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/refresh",
            new RefreshRequest());
        _client.SetRefreshCookie(null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await ReadBedrockResponseAsync<TokenResponse>(response);
        body.Success.Should().BeTrue();
        body.Data!.AccessToken.Should().NotBeNullOrEmpty();

        // The refresh cookie must rotate to a genuinely new value, not be reissued unchanged.
        var rotatedCookie = response.GetRefreshCookieValue();
        rotatedCookie.Should().NotBeNullOrEmpty();
        rotatedCookie.Should().NotBe(refreshCookie);
    }

    [Fact]
    public async Task Login_SetRefreshCookie_PathAttributeActuallyCoversTheRefreshRoute()
    {
        // Regression: the default SessionOptions.RefreshCookiePath ("/api/v1/auth") did not
        // actually match AddBedrockControllers's real compiled default basePath ("api/bedrock"),
        // so a genuine browser cookie jar would never send the refresh cookie back on
        // "/api/bedrock/auth/refresh" -- cookie-based refresh silently failed out of the box.
        // This test checks the real RFC 6265 Path-prefix relationship directly, since this
        // project's own GetRefreshCookieValue/SetRefreshCookie helpers manually copy the cookie
        // value forward and never exercise Path matching at all -- exactly why this went
        // uncaught by every other passing test.
        var email = "ctrl-refresh-cookie-path@example.com";
        await RegisterAndActivateAsync(email);

        var loginResponse = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login", new LoginRequest(email, ValidPassword));

        var cookiePath = loginResponse.GetRefreshCookiePath();
        cookiePath.Should().NotBeNullOrEmpty();

        const string refreshRouteAbsolutePath = "/api/bedrock/auth/refresh";
        refreshRouteAbsolutePath.Should().StartWith(cookiePath!,
            "a real browser only sends the cookie back on requests whose path starts with the " +
            "cookie's own Path attribute -- if the refresh route isn't under it, cookie-based " +
            "refresh is silently broken no matter what this test suite's manual-copy helpers show");
    }

    [Fact]
    public async Task Refresh_InvalidToken_Returns400()
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/refresh",
            new RefreshRequest("not-a-valid-refresh-token"));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // -------------------------------------------------------------------------
    // POST /api/bedrock/auth/revoke
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Revoke_AuthenticatedUser_Returns200()
    {
        var email = "ctrl-revoke@example.com";
        await RegisterAndActivateAsync(email);
        var tokens = await LoginAsync(email);

        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokens.AccessToken);

        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/revoke",
            new RevokeRequest(tokens.RefreshToken!));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        _client.DefaultRequestHeaders.Authorization = null;
    }

    [Fact]
    public async Task Revoke_Unauthenticated_Returns200()
    {
        // Revoke is anonymous — service handles unknown/invalid tokens gracefully, always returns OK
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/revoke",
            new RevokeRequest("some-unknown-token"));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private async Task RegisterAndActivateAsync(string email)
    {
        await _client.PostAsJsonAsync("/api/bedrock/auth/register", new RegisterRequest(email, ValidPassword));

        var rawToken = CapturingEmailSender.ExtractToken(_emailSender.LastBodyFor(email)!);

        await _client.PostAsJsonAsync("/api/bedrock/auth/confirm-email", new ConfirmEmailRequest(rawToken));
    }

    private async Task<LoginResponse> LoginAsync(string email)
    {
        var response = await _client.PostAsJsonAsync(
            "/api/bedrock/auth/login",
            new LoginRequest(email, ValidPassword));

        var body = await ReadBedrockResponseAsync<LoginResponse>(response);
        return body.Data!;
    }

    private static async Task<BedrockResponse> ReadBedrockResponseAsync(HttpResponseMessage response)
    {
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<BedrockResponse>(json, JsonOptions)!;
    }

    private static async Task<BedrockResponse<T>> ReadBedrockResponseAsync<T>(HttpResponseMessage response)
    {
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<BedrockResponse<T>>(json, JsonOptions)!;
    }

    public void Dispose() => _server.Dispose();
}
