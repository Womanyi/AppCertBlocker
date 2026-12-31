using System;
using System.IO;
using System.Windows;

namespace AppCertBlocker
{
    /// <summary>在运行时切换深色 / 浅色主题。</summary>
    public static class ThemeManager
    {
        public static void Apply(string theme)
        {
            try
            {
                string name = string.Equals(theme, "Light", StringComparison.OrdinalIgnoreCase) ? "Light" : "Dark";
                var uri = new Uri($"pack://application:,,,/AppCertBlocker;component/Themes/{name}.xaml", UriKind.Absolute);
                var dict = new ResourceDictionary { Source = uri };
                var merged = Application.Current.Resources.MergedDictionaries;
                int index = -1;
                for (int i = 0; i < merged.Count; i++)
                {
                    string source = merged[i].Source?.OriginalString ?? "";
                    if (source.IndexOf("Themes/Dark.xaml", StringComparison.OrdinalIgnoreCase) >= 0
                        || source.IndexOf("Themes/Light.xaml", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        index = i;
                        break;
                    }
                }
                if (index >= 0) merged[index] = dict;
                else merged.Insert(0, dict);
            }
            catch { }
        }
    }
}
