using Microsoft.Win32;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Optional Windows user-level HTTP/HTTPS proxy. TUN remains the main VPN mode.</summary>
public static class SystemProxyService
{
    private const string RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;
    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", ExactSpelling = true, SetLastError = true)] private static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int bufferLength);

    public static void Enable(int port)
    {
        AppPaths.EnsureDirectories();
        using var key = Registry.CurrentUser.CreateSubKey(RegistryPath, writable: true) ?? throw new InvalidOperationException("Не удалось открыть настройки системного proxy Windows.");
        if (!File.Exists(AppPaths.ProxyBackupFile))
        {
            var state = new ProxyState
            {
                Enabled = Convert.ToInt32(key.GetValue("ProxyEnable", 0)),
                Server = key.GetValue("ProxyServer")?.ToString(),
                Override = key.GetValue("ProxyOverride")?.ToString(),
                AutoConfigUrl = key.GetValue("AutoConfigURL")?.ToString()
            };
            var json = JsonSerializer.SerializeToUtf8Bytes(state);
            var protectedBytes = Protect(json);
            File.WriteAllBytes(AppPaths.ProxyBackupFile, protectedBytes);
            CryptographicOperations.ZeroMemory(json);
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", $"http=127.0.0.1:{port};https=127.0.0.1:{port}", RegistryValueKind.String);
        key.SetValue("ProxyOverride", "localhost;127.*;[::1]", RegistryValueKind.String);
        key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
        Refresh();
    }

    public static void RestoreIfStale() => Restore();
    public static void Restore()
    {
        if (!File.Exists(AppPaths.ProxyBackupFile)) return;
        var protectedBytes = File.ReadAllBytes(AppPaths.ProxyBackupFile);
        var json = Unprotect(protectedBytes);
        try
        {
            var state = JsonSerializer.Deserialize<ProxyState>(json) ?? new ProxyState();
            using var key = Registry.CurrentUser.CreateSubKey(RegistryPath, writable: true) ?? throw new InvalidOperationException("Не удалось открыть настройки системного proxy Windows.");
            key.SetValue("ProxyEnable", state.Enabled, RegistryValueKind.DWord);
            RestoreString(key, "ProxyServer", state.Server);
            RestoreString(key, "ProxyOverride", state.Override);
            RestoreString(key, "AutoConfigURL", state.AutoConfigUrl);
            Refresh();
        }
        finally { CryptographicOperations.ZeroMemory(json); CryptographicOperations.ZeroMemory(protectedBytes); }
        // Keep the DPAPI backup if restoration throws; it is needed for recovery on the next launch.
        File.Delete(AppPaths.ProxyBackupFile);
    }

    private static void RestoreString(RegistryKey key, string name, string? value) { if (value is null) key.DeleteValue(name, throwOnMissingValue: false); else key.SetValue(name, value, RegistryValueKind.String); }
    private static void Refresh() { InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0); }
    private static byte[] Protect(byte[] bytes) => EncryptedStore.ProtectForCurrentUser(bytes);
    private static byte[] Unprotect(byte[] bytes) => EncryptedStore.UnprotectForCurrentUser(bytes);

    private sealed class ProxyState { public int Enabled { get; set; } public string? Server { get; set; } public string? Override { get; set; } public string? AutoConfigUrl { get; set; } }
}
