using System;
using System.IO;

namespace AppCertBlocker.Core
{
    /// <summary>规则匹配的纯函数实现，方便单元测试。</summary>
    public static class RuleMatcher
    {
        public static string NormalizePath(string path)
        {
            string p = path.Trim().Trim('"');
            try { p = Path.GetFullPath(p); } catch { }
            if (p.Length > 3) p = p.TrimEnd('\\', '/');
            return p;
        }

        /// <summary>
        /// 路径规则：以 \ 结尾表示目录（匹配该目录及所有子目录下的文件），否则精确匹配文件。
        /// </summary>
        public static bool MatchPath(string ruleValue, string filePath)
        {
            if (string.IsNullOrWhiteSpace(ruleValue) || string.IsNullOrWhiteSpace(filePath)) return false;
            bool isDir = ruleValue.TrimEnd().EndsWith("\\", StringComparison.Ordinal) || ruleValue.TrimEnd().EndsWith("/", StringComparison.Ordinal);
            string r = NormalizePath(ruleValue);
            string f = NormalizePath(filePath);
            if (string.IsNullOrEmpty(r) || string.IsNullOrEmpty(f)) return false;
            if (isDir)
            {
                return string.Equals(f, r, StringComparison.OrdinalIgnoreCase)
                    || f.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase);
            }
            return string.Equals(f, r, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>文件名规则：只比较文件名部分（含扩展名），忽略大小写。</summary>
        public static bool MatchFileName(string ruleValue, string filePath)
        {
            if (string.IsNullOrWhiteSpace(ruleValue) || string.IsNullOrWhiteSpace(filePath)) return false;
            return string.Equals(Path.GetFileName(filePath.Trim()), ruleValue.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>SHA256 规则：64 位十六进制，忽略大小写。</summary>
        public static bool MatchSha256(string ruleValue, string? sha256)
        {
            if (string.IsNullOrWhiteSpace(ruleValue) || string.IsNullOrWhiteSpace(sha256)) return false;
            return string.Equals(ruleValue.Trim(), sha256.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>证书指纹比较：忽略大小写与所有非十六进制字符。</summary>
        public static bool MatchThumbprint(string ruleValue, string? thumbprint)
        {
            string a = CleanHex(ruleValue);
            string b = CleanHex(thumbprint ?? "");
            return a.Length > 0 && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        public static string CleanHex(string? s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new System.Text.StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (Uri.IsHexDigit(c)) sb.Append(c);
            }
            return sb.ToString();
        }
    }
}
