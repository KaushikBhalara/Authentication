// =============================================================================
// CLIENT CREDENTIALS FLOW DEMO  –  Auth0
// =============================================================================
// Flow:
//   1. CLIENT sends client_id + client_secret to Auth0 → gets access_token (JWT)
//   2. CLIENT calls this API with: Authorization: Bearer <access_token>
//   3. This API validates the JWT against Auth0's public keys → 200 or 401
// =============================================================================

var builder = WebApplication.CreateBuilder(args);

// ── 1. Authentication ─────────────────────────────────────────────────────────
builder.Services.AddAuthentication("Bearer")
    .AddJwtBearer("Bearer", options =>
    {
        // Auth0 tenant — trailing slash is required by Auth0
        options.Authority = "https://dev-zyi04b4gcyzt6mvn.us.auth0.com/";

        
        // Must match the "audience" value you sent when requesting the token
        options.Audience = "https://dev-zyi04b4gcyzt6mvn.us.auth0.com/api/v2/";

        options.RequireHttpsMetadata = true;
    });

// ── 2. Authorization ──────────────────────────────────────────────────────────
builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

// ── 3. Protected endpoint ─────────────────────────────────────────────────────
app.MapGet("/protected", (HttpContext ctx) =>
{
    var clientId = ctx.User.FindFirst("azp")?.Value              // Auth0 uses "azp" for client id
                ?? ctx.User.FindFirst("client_id")?.Value
                ?? "unknown";

    var sub = ctx.User.FindFirst("sub")?.Value ?? "unknown";

    return Results.Ok(new
    {
        Message  = "Access granted via Client Credentials flow!",
        ClientId = clientId,
        Sub      = sub,
        Claims   = ctx.User.Claims.Select(c => new { c.Type, c.Value })
    });
})
.RequireAuthorization();

// ── 4. Public endpoint ────────────────────────────────────────────────────────
app.MapGet("/public", () =>
    Results.Ok(new { Message = "This endpoint is public — no token needed." }));

app.Run();

// =============================================================================
// HOW TO TEST
// =============================================================================
// Step 1 – Get a token from Auth0:
//
//   curl --location 'https://dev-zyi04b4gcyzt6mvn.us.auth0.com/oauth/token' \
//     --header 'content-type: application/json' \
//     --data '{
//       "client_id":     "FWRFqEgOcAFAtjIls8TlCzdgqpllysXw",
//       "client_secret": "WK11WR57pYKPuK_JBrPeDeJJr4eecgL6efuIxUIQaZUE6g39CE9S9iyfGOX5Z6_j",
//       "audience":      "https://dev-zyi04b4gcyzt6mvn.us.auth0.com/api/v2/",
//       "grant_type":    "client_credentials"
//     }'
//
// Step 2 – Call the protected endpoint:
//
//   curl http://localhost:5000/protected \
//     -H "Authorization: Bearer <access_token>"
//
// Step 3 – Expect 401 (no token):
//
//   curl http://localhost:5000/protected
// =============================================================================
