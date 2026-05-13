using System.Collections.Generic;
using System.Linq;
using CTS.Models;

namespace CTS.Services
{
    /// <summary>
    /// Replace with EF Core + your database.
    /// </summary>
    public class UserService
    {
        private static readonly List<User> _users = new List<User>
        {
            new User
            {
                Id           = "1",
                Email        = "admin@example.com",
                PasswordHash = BCrypt.Net.BCrypt.HashPassword("Admin@123"),
                Role         = "admin"
            },
            new User
            {
                Id           = "2",
                Email        = "user@example.com",
                PasswordHash = BCrypt.Net.BCrypt.HashPassword("User@123"),
                Role         = "user"
            }
        };

        public User FindByEmail(string email) =>
            _users.FirstOrDefault(u =>
                u.Email.Equals(email,
                    System.StringComparison.OrdinalIgnoreCase));

        public User FindById(string id) =>
            _users.FirstOrDefault(u => u.Id == id);

        public bool VerifyPassword(User user, string password) =>
            BCrypt.Net.BCrypt.Verify(password, user.PasswordHash);
    }
}