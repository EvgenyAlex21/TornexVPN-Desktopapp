using Microsoft.Win32;
using System.Reflection;
using System.Runtime.Versioning;

namespace TornexVPN.Desktop.Core;

public static class UrlProtocolRegistration
{
    public static readonly string[] AndroidCompatibleSchemes =
    [
        "tornex", "incy", "v2raytun",
        "vless", "vmess", "trojan", "ss", "socks", "socks5",
        "hy2", "hysteria2", "tuic", "anytls"
    ];

    public static void RegisterForCurrentUser(IEnumerable<string>? schemes = null)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Регистрация URL-схем доступна только в Windows.");
        var executable = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(executable)) throw new InvalidOperationException("Не удалось определить путь к TornexVPN.exe.");

        string command;
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var assembly = Assembly.GetEntryAssembly()?.Location;
            if (string.IsNullOrWhiteSpace(assembly)) throw new InvalidOperationException("Не удалось определить сборку Tornex для регистрации URL-схем.");
            command = "\"" + executable + "\" \"" + assembly + "\" \"%1\"";
        }
        else
        {
            command = "\"" + executable + "\" \"%1\"";
        }
        foreach (var scheme in (schemes ?? AndroidCompatibleSchemes).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(scheme) || scheme.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '+' and not '-' and not '.'))
                throw new ArgumentException("Некорректное имя URL-схемы: " + scheme);
            using var key = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{scheme}", writable: true)
                ?? throw new InvalidOperationException("Не удалось создать HKCU protocol key для " + scheme);
            key.SetValue("", "URL:Tornex VPN Protocol");
            key.SetValue("URL Protocol", "");
            using var icon = key.CreateSubKey("DefaultIcon", writable: true);
            icon?.SetValue("", "\"" + executable + "\",0");
            using var open = key.CreateSubKey(@"shell\open\command", writable: true)
                ?? throw new InvalidOperationException("Не удалось создать команду открытия для " + scheme);
            open.SetValue("", command);
        }
    }

    public static IReadOnlyList<string> GetRegisteredSchemes()
    {
        if (!OperatingSystem.IsWindows()) return [];
        return AndroidCompatibleSchemes.Where(IsRegisteredSchemeOnWindows).ToArray();
    }

    [SupportedOSPlatform("windows")]
    private static bool IsRegisteredSchemeOnWindows(string scheme)
    {
        using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{scheme}\shell\open\command");
        return key?.GetValue(null) is string command && IsTornexCommand(command);
    }

    public static void UnregisterForCurrentUser(IEnumerable<string>? schemes = null)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Удаление URL-схем доступно только в Windows.");
        foreach (var scheme in (schemes ?? AndroidCompatibleSchemes).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{scheme}", writable: false);
            using var commandKey = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{scheme}\shell\open\command", writable: false);
            if (commandKey?.GetValue(null) is string command && IsTornexCommand(command))
                Registry.CurrentUser.DeleteSubKeyTree($@"Software\Classes\{scheme}", throwOnMissingSubKey: false);
        }
    }

    private static bool IsTornexCommand(string command) =>
        command.Contains("TornexVPN.exe", StringComparison.OrdinalIgnoreCase) ||
        command.Contains("TornexVPN.dll", StringComparison.OrdinalIgnoreCase);
}
