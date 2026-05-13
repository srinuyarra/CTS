using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace CTS.Middleware
{
    /// <summary>
    /// Detects Android vs Angular 9 web client.
    /// For web: injects httpOnly cookie token into Authorization header
    /// so the same JWT middleware works for both clients.
    /// </summary>
    public class ClientTypeMiddleware
    {
        private readonly RequestDelegate _next;

        public ClientTypeMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            var userAgent      = context.Request.Headers["User-Agent"]
                                     .ToString().ToLower();
            var explicitClient = context.Request.Headers["X-Client-Type"]
                                     .ToString();

            string clientType;
            if      (explicitClient == "android")        clientType = "android";
            else if (explicitClient == "mobile")         clientType = "mobile";
            else if (explicitClient == "web")            clientType = "web";
            else if (userAgent.Contains("okhttp"))       clientType = "android";
            else if (userAgent.Contains("android"))      clientType = "android";
            else                                         clientType = "web";

            context.Items["ClientType"] = clientType;

            // Angular 9: no Authorization header — inject from cookie
            if (clientType == "web"
                && !context.Request.Headers.ContainsKey("Authorization")
                && context.Request.Cookies.TryGetValue(
                       "access_token", out var cookieToken))
            {
                context.Request.Headers.Add(
                    "Authorization", "Bearer " + cookieToken);
            }

            await _next(context);
        }
    }
}