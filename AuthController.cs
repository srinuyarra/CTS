using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using CTS.Models;
using CTS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;

namespace CTS.Controllers
{
    [ApiController]
    [Route("auth")]
    public class AuthController : ControllerBase
    {
        private readonly TokenService  _tokenService;
        private readonly UserService   _userService;
        private readonly IHostEnvironment _env;

        public AuthController(
            TokenService tokenService,
            UserService userService,
            IHostEnvironment env)
        {
            _tokenService = tokenService;
            _userService  = userService;
            _env          = env;
        }

        /// <summary>
        /// POST /auth/login
        /// Android/mobile → JSON body with tokens (Bearer)
        /// Angular 9 web  → httpOnly cookies
        /// </summary>
        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginRequest req)
        {
            if (string.IsNullOrWhiteSpace(req.Email) ||
                string.IsNullOrWhiteSpace(req.Password))
                return BadRequest(new ErrorResponse("Email and password required"));

            var user = _userService.FindByEmail(req.Email);

            // Always run BCrypt — prevents user enumeration via timing
            if (user == null)
            {
                BCrypt.Net.BCrypt.Verify(req.Password,
                    "$2b$12$invalidhashforenumerationXXXXXX");
                return Unauthorized(new ErrorResponse("Invalid credentials"));
            }

            if (!_userService.VerifyPassword(user, req.Password) || !user.IsActive)
                return Unauthorized(new ErrorResponse("Invalid credentials"));

            var accessToken  = _tokenService.GenerateAccessToken(user);
            var refreshToken = _tokenService.GenerateRefreshToken(
                                   user.Id, req.ClientType);

            // Android / mobile: return tokens in response body
            if (req.ClientType == "android" || req.ClientType == "mobile")
            {
                return Ok(new TokenResponse
                {
                    AccessToken  = accessToken,
                    RefreshToken = refreshToken,
                    TokenType    = "Bearer",
                    ExpiresIn    = _tokenService.AccessTokenExpirySeconds
                });
            }

            // Angular 9 web: set httpOnly cookies
            SetAuthCookies(accessToken, refreshToken);
            return Ok(new WebLoginResponse
            {
                Message = "Login successful",
                Role    = user.Role
            });
        }

        /// <summary>
        /// POST /auth/refresh
        /// Android: sends refreshToken + userId in body
        /// Angular 9: sends via httpOnly cookie automatically
        /// </summary>
        [HttpPost("refresh")]
        public IActionResult Refresh([FromBody] RefreshRequest req)
        {
            var oldToken = req.RefreshToken
                        ?? Request.Cookies["refresh_token"];

            if (string.IsNullOrEmpty(oldToken))
                return Unauthorized(new ErrorResponse("Refresh token required"));

            if (string.IsNullOrEmpty(req.UserId))
                return BadRequest(new ErrorResponse("UserId required"));

            try
            {
                var (newRefreshToken, stored) =
                    _tokenService.RotateRefreshToken(oldToken, req.UserId);

                var user = _userService.FindById(req.UserId);
                if (user == null)
                    return BadRequest(new ErrorResponse("User not found"));

                var newAccessToken = _tokenService.GenerateAccessToken(user);

                if (stored.ClientType == "android" ||
                    stored.ClientType == "mobile")
                {
                    return Ok(new TokenResponse
                    {
                        AccessToken  = newAccessToken,
                        RefreshToken = newRefreshToken,
                        TokenType    = "Bearer",
                        ExpiresIn    = _tokenService.AccessTokenExpirySeconds
                    });
                }

                SetAuthCookies(newAccessToken, newRefreshToken);
                return Ok(new { message = "Tokens refreshed" });
            }
            catch (Exception ex)
            {
                return Unauthorized(new ErrorResponse(ex.Message));
            }
        }

        /// <summary>
        /// POST /auth/logout
        /// Revokes JTI and clears cookies
        /// </summary>
        [HttpPost("logout")]
        [Authorize]
        public IActionResult Logout()
        {
            var jti = User.FindFirstValue(JwtRegisteredClaimNames.Jti);
            if (!string.IsNullOrEmpty(jti))
                _tokenService.RevokeToken(jti);

            Response.Cookies.Delete("access_token");
            Response.Cookies.Delete("refresh_token");

            return Ok(new { message = "Logged out successfully" });
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void SetAuthCookies(string accessToken, string refreshToken)
        {
            var secure = _env.IsProduction();

            // Angular 9: access token cookie
            Response.Cookies.Append("access_token", accessToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure   = secure,
                    SameSite = SameSiteMode.Strict,
                    MaxAge   = TimeSpan.FromMinutes(15)
                });

            // Scoped to /auth/refresh only — limits exposure
            Response.Cookies.Append("refresh_token", refreshToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure   = secure,
                    SameSite = SameSiteMode.Strict,
                    MaxAge   = TimeSpan.FromDays(7),
                    Path     = "/auth/refresh"
                });
        }
    }
}