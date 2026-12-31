using System;
using System.Globalization;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 超级密码规则： <c>superpassword</c> + （当前本地日期 + 1 天），日期格式 <c>yyyy.M.d</c>（月、日不补零）。
    /// 例：2026-12-31 → superpassword2027.1.1；2026-12-29 → superpassword2026.12.30。
    /// 密码每天变化，用于锁定配置界面（不是加密边界；详见 README）。
    /// </summary>
    public static class PasswordPolicy
    {
        public const string Prefix = "superpassword";

        /// <summary>给定「今天」时应当输入的超级密码。</summary>
        public static string ExpectedForDate(DateTime today)
        {
            DateTime tomorrow = today.Date.AddDays(1);
            return Prefix + tomorrow.ToString("yyyy.M.d", CultureInfo.InvariantCulture);
        }

        /// <summary>校验输入（去除首尾空白；区分大小写），与「今天」对应的超级密码比较。</summary>
        public static bool IsValid(string? input, DateTime today)
        {
            if (string.IsNullOrEmpty(input)) return false;
            return string.Equals(input.Trim(), ExpectedForDate(today), StringComparison.Ordinal);
        }
    }
}
