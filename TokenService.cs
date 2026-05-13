using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using CTS.Config;
using CTS.Models;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace CTS.Services
{
    public class StoredRefreshToken
    {
        public string UserId { get; set; }
        public string ClientType { get; set; }
        public DateTime ExpiresAt { get; set; }
    }

    public class TokenService
    {
        private readonly JwtConfig _config;
        private readonly SymmetricSecurityKey _signingKey;

        // Production: replace with Redis / distributed cache
        private static readonly Dictionary<string, StoredRefreshToken> _refreshTokens
            = new Dictionary<string, StoredRefreshToken>();
        private static readonly HashSet<string> _revokedJtis
            = new HashSet<string>();
        private static readonly object _lock = new object();

        public TokenService(IOptions<JwtConfig> config)
        {
            _config     = config.Value;
            // HS256 symmetric key — no PEM files, no BouncyCastle, no conflicts
            _signingKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(_config.SecretKey));
        }

        /// <summary>
        /// Generates a short-lived HS256 JWT.
        /// Angular 9 and Android both validate against the same secret via this backend.
        /// </summary>
        public string GenerateAccessToken(User user)
        {
            var jti = Guid.NewGuid().ToString();

            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub,   user.Id),
                new Claim(JwtRegisteredClaimNames.Email, user.Email),
                new Claim(JwtRegisteredClaimNames.Jti,   jti),
                new Claim(ClaimTypes.Role,               user.Role)
            };

            var credentials = new SigningCredentials(
                _signingKey, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer:             _config.Issuer,
                audience:           _config.Audience,
                claims:             claims,
                notBefore:          DateTime.UtcNow,
                expires:            DateTime.UtcNow.AddMinutes(
                                        _config.AccessTokenExpiryMinutes),
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        /// <summary>
        /// Opaque refresh token — stored server-side as SHA-256 hash.
        /// Android stores raw token in EncryptedSharedPreferences.
        /// Angular 9 receives it in httpOnly cookie.
        /// </summary>
        public string GenerateRefreshToken(string userId, string clientType = "web")
        {
            var bytes = new byte[64];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(bytes);

            var token = Convert.ToBase64String(bytes);
            var hash  = HashToken(token);

            lock (_lock)
            {
                _refreshTokens[hash] = new StoredRefreshToken
                {
                    UserId     = userId,
                    ClientType = clientType,
                    ExpiresAt  = DateTime.UtcNow.AddDays(_config.RefreshTokenExpiryDays)
                };
            }

            return token;
        }

        /// <summary>
        /// Refresh token rotation — old token invalidated immediately on use.
        /// Replay of a stolen refresh token is detected and rejected.
        /// </summary>
        public (string newToken, StoredRefreshToken stored) RotateRefreshToken(
            string oldToken, string userId)
        {
            var oldHash = HashToken(oldToken);

            lock (_lock)
            {
                if (!_refreshTokens.TryGetValue(oldHash, out var stored))
                    throw new SecurityTokenException("Invalid refresh token");

                if (stored.UserId != userId)
                    throw new SecurityTokenException("Token user mismatch");

                if (stored.ExpiresAt < DateTime.UtcNow)
                {
                    _refreshTokens.Remove(oldHash);
                    throw new SecurityTokenException("Refresh token expired");
                }

                _refreshTokens.Remove(oldHash);  // Invalidate old immediately
                var newToken = GenerateRefreshToken(userId, stored.ClientType);
                return (newToken, stored);
            }
        }

        public ClaimsPrincipal ValidateAccessToken(string token)
        {
            var parameters = new TokenValidationParameters
            {
                ValidateIssuer           = true,
                ValidIssuer              = _config.Issuer,
                ValidateAudience         = true,
                ValidAudience            = _config.Audience,
                ValidateLifetime         = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey         = _signingKey,
                ClockSkew                = TimeSpan.FromSeconds(30)
            };

            var handler   = new JwtSecurityTokenHandler();
            var principal = handler.ValidateToken(token, parameters,
                                out var validatedToken);

            // JTI revocation check
            if (validatedToken is JwtSecurityToken jwt
                && _revokedJtis.Contains(jwt.Id))
                throw new SecurityTokenException("Token has been revoked");

            return principal;
        }

        public void RevokeToken(string jti)
        {
            lock (_lock) { _revokedJtis.Add(jti); }
        }

        private static string HashToken(string token)
        {
            using (var sha = SHA256.Create())
            {
                var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(token));
                return BitConverter.ToString(bytes).Replace("-", "");
            }
        }
    }
}