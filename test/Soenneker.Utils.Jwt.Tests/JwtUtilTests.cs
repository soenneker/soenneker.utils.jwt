using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using Soenneker.Utils.Jwt.Abstract;
using Soenneker.Tests.HostedUnit;

namespace Soenneker.Utils.Jwt.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public class JwtUtilTests : HostedUnitTest
{
    private readonly IJwtUtil _util;

    public JwtUtilTests(Host host) : base(host)
    {
        _util = Resolve<IJwtUtil>(true);
    }

    [Test]
    public void Create_preserves_claim_types_and_protects_reserved_names()
    {
        string key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "other", ["iat"] = "other", ["jti"] = "other", ["nbf"] = "other", ["exp"] = "other",
            ["custom"] = 42, ["omitted"] = null!, ["aud"] = "audience"
        };

        string token = _util.Create("subject", claims, TimeSpan.FromMinutes(1), key);
        JwtSecurityToken decoded = new JwtSecurityTokenHandler().ReadJwtToken(token);
        using JsonDocument document = JsonDocument.Parse(decoded.Payload.SerializeToJson());
        JsonElement payload = document.RootElement;

        if (decoded.Subject != "subject" || !Guid.TryParseExact(decoded.Id, "N", out _) ||
            payload.GetProperty("custom").GetString() != "42" || payload.TryGetProperty("omitted", out _) ||
            payload.GetProperty("aud").GetString() != "audience" ||
            payload.GetProperty("exp").GetInt64() - payload.GetProperty("iat").GetInt64() != 60 ||
            payload.GetProperty("iat").GetInt64() - payload.GetProperty("nbf").GetInt64() != 5)
            throw new InvalidOperationException("Unexpected token payload.");

        if (_util.Verify(token, signingKey: key) is null)
            throw new InvalidOperationException("Token did not verify.");
    }
}
