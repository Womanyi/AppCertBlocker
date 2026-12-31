using System;
using System.Security.Cryptography;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 界面密码校验：
    ///   · 用户设置的自定义密码（PBKDF2-SHA256 加盐哈希存储，不保存明文）；
    ///   · 超级密码（规则见 PasswordPolicy，仅写在 GitHub 文档里，界面上不显示任何提示）。
    /// 两者任一匹配即可解锁。未设置自定义密码时只有超级密码可用。
    /// </summary>
    public static class PasswordService
    {
        public const int DefaultIterations = 100000;
        private const int SaltSize = 16;
        private const int KeySize = 32;

        public static bool HasCustomPassword(AppSettings s)
        {
            return !string.IsNullOrEmpty(s.CustomPasswordHash) && !string.IsNullOrEmpty(s.CustomPasswordSalt);
        }

        public static void SetCustomPassword(AppSettings s, string password)
        {
            byte[] salt = new byte[SaltSize];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(salt);
            s.CustomPasswordSalt = Convert.ToBase64String(salt);
            s.CustomPasswordIterations = DefaultIterations;
            s.CustomPasswordHash = Convert.ToBase64String(Derive(password, salt, DefaultIterations));
        }

        public static void ClearCustomPassword(AppSettings s)
        {
            s.CustomPasswordHash = null;
            s.CustomPasswordSalt = null;
            s.CustomPasswordIterations = 0;
        }

        /// <summary>校验输入：超级密码或自定义密码任一正确即通过。</summary>
        public static bool Verify(AppSettings s, string? input, DateTime today)
        {
            if (string.IsNullOrEmpty(input)) return false;
            if (PasswordPolicy.IsValid(input, today)) return true;
            if (!HasCustomPassword(s)) return false;
            try
            {
                byte[] salt = Convert.FromBase64String(s.CustomPasswordSalt!);
                byte[] expected = Convert.FromBase64String(s.CustomPasswordHash!);
                int iterations = s.CustomPasswordIterations > 0 ? s.CustomPasswordIterations : DefaultIterations;
                byte[] actual = Derive(input, salt, iterations);
                return FixedTimeEquals(expected, actual);
            }
            catch { return false; }
        }

        private static byte[] Derive(string password, byte[] salt, int iterations)
        {
            using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
            return pbkdf2.GetBytes(KeySize);
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }
}
