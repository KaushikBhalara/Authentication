// =============================================================================
// MANUAL JWT VALIDATION — no JwtBearer middleware
// =============================================================================
// Steps this code performs:
//   1. Fetch /.well-known/openid-configuration  → discover jwks_uri
//   2. Fetch jwks_uri                           → get public signing keys
//   3. On each request, extract the Bearer token from the Authorization header
//   4. Call JsonWebTokenHandler.ValidateTokenAsync() with those keys
//   5. Allow or reject based on the result
// =============================================================================

using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

const string Authority = "https://dev-zyi04b4gcyzt6mvn.us.auth0.com/";
const string Audience  = "https://dev-zyi04b4gcyzt6mvn.us.auth0.com/api/v2/";

// ── 1. Register the OIDC configuration manager as a singleton ─────────────────
// ConfigurationManager automatically fetches /.well-known/openid-configuration
// and refreshes the signing keys periodically (every 5 minutes by default).
builder.Services.AddSingleton<IConfigurationManager<OpenIdConnectConfiguration>>(
    new ConfigurationManager<OpenIdConnectConfiguration>(
        metadataAddress: $"{Authority}.well-known/openid-configuration",
        configRetriever: new OpenIdConnectConfigurationRetriever(),
        docRetriever:    new HttpDocumentRetriever { RequireHttps = true }
    )
);

builder.Services.AddSingleton<JsonWebTokenHandler>();

var app = builder.Build();

// ── 2. Manual token validation middleware ─────────────────────────────────────
// This replaces what UseAuthentication() + AddJwtBearer() normally do.
app.Use(async (ctx, next) =>
{
    // Only intercept routes that need protection (skip /public)
    if (ctx.Request.Path.StartsWithSegments("/protected"))
    {
        // Step A: extract the raw token from the Authorization header
        var authHeader = ctx.Request.Headers.Authorization.ToString();
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            ctx.Response.StatusCode = 401;
            await ctx.Response.WriteAsync("Missing or invalid Authorization header.");
            return;
        }

        var token = authHeader["Bearer ".Length..].Trim();

        // Step B: fetch the signing keys from .well-known/jwks_uri
        // (cached & auto-refreshed by ConfigurationManager)
        var configManager = ctx.RequestServices
            .GetRequiredService<IConfigurationManager<OpenIdConnectConfiguration>>();

        var oidcConfig = await configManager.GetConfigurationAsync(ctx.RequestAborted);

        // Step C: build validation parameters using the discovered keys
        var validationParams = new TokenValidationParameters
        {
            ValidIssuer      = Authority,
            ValidAudience    = Audience,
            IssuerSigningKeys = oidcConfig.SigningKeys,  // <-- public keys from JWKS

            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateLifetime         = true,
            ValidateIssuerSigningKey = true,
        };

        // Step D: validate the token
        var handler = ctx.RequestServices.GetRequiredService<JsonWebTokenHandler>();
        var result  = await handler.ValidateTokenAsync(token, validationParams);

        if (!result.IsValid)
        {
            // Key not found locally? Force a JWKS refresh and retry once.
            // This handles key rotation — new keys on the auth server side.
            if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                configManager.RequestRefresh();
                oidcConfig = await configManager.GetConfigurationAsync(ctx.RequestAborted);
                validationParams.IssuerSigningKeys = oidcConfig.SigningKeys;
                result = await handler.ValidateTokenAsync(token, validationParams);
            }

            if (!result.IsValid)
            {
                ctx.Response.StatusCode = 401;
                await ctx.Response.WriteAsync($"Token invalid: {result.Exception?.Message}");
                return;
            }
        }

        // Step E: make claims available to the endpoint via HttpContext.User
        ctx.User = new System.Security.Claims.ClaimsPrincipal(result.ClaimsIdentity);
    }

    await next();
});

// ── 3. Protected endpoint ─────────────────────────────────────────────────────
app.MapGet("/protected", (HttpContext ctx) =>
{
    var clientId = ctx.User.FindFirst("azp")?.Value
                ?? ctx.User.FindFirst("client_id")?.Value
                ?? "unknown";

    return Results.Ok(new
    {
        Message  = "Token manually validated via .well-known + ValidateTokenAsync!",
        ClientId = clientId,
        Sub      = ctx.User.FindFirst("sub")?.Value,
        Claims   = ctx.User.Claims.Select(c => new { c.Type, c.Value })
    });
});

// ── 4. Public endpoint ────────────────────────────────────────────────────────
app.MapGet("/public", () =>
    Results.Ok(new { Message = "Public — no token needed." }));

app.Run();

// =============================================================================
// WHAT HAPPENS UNDER THE HOOD
// =============================================================================
// GET /.well-known/openid-configuration  →  returns JSON with "jwks_uri"
// GET {jwks_uri}                         →  returns public RSA keys
//
// ValidateTokenAsync checks:
//   - Signature  : token was signed with one of the JWKS keys
//   - Issuer     : matches Authority
//   - Audience   : matches Audience
//   - Expiry     : token is not expired (exp claim)
//
// This is exactly what the JwtBearer middleware does internally — we're just
// making each step visible.
// =============================================================================
