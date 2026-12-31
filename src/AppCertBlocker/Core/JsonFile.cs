using System;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// JSON 文件读写（UTF-8 无 BOM、原子写入）。使用 .NET Framework 自带的 JavaScriptSerializer，无第三方依赖。
    /// </summary>
    public static class JsonFile
    {
        public static JavaScriptSerializer CreateSerializer() => new JavaScriptSerializer
        {
            MaxJsonLength = int.MaxValue,
            RecursionLimit = 64
        };

        public static T Load<T>(string path, Func<T> fallback) where T : class
        {
            try
            {
                if (File.Exists(path))
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    T? value = CreateSerializer().Deserialize<T>(json);
                    if (value != null) return value;
                }
            }
            catch
            {
                // 文件损坏时保留一份 .bad 副本，再用默认值继续
                try { File.Copy(path, path + ".bad", true); } catch { }
            }
            return fallback();
        }

        public static void Save<T>(string path, T value)
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string json = CreateSerializer().Serialize(value);
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            if (File.Exists(path)) File.Delete(path);
            File.Move(tmp, path);
        }
    }
}
