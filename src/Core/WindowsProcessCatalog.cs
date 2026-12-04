using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Windows counterpart of Android's installed-app picker. Windows does not expose
/// Android package names, so routing entries are executable file names. The catalog
/// combines visible running desktop applications with Start Menu shortcuts.
/// </summary>
public sealed record WindowsProcessEntry(string DisplayName, string ExecutableName, string ExecutablePath, string Group);

[SupportedOSPlatform("windows")]
public static class WindowsProcessCatalog
{
    public static IReadOnlyList<WindowsProcessEntry> Enumerate()
    {
        if (!OperatingSystem.IsWindows()) return [];

        var entries = new Dictionary<string, WindowsProcessEntry>(StringComparer.OrdinalIgnoreCase);
        void Add(string displayName, string? executablePath, string group)
        {
            if (string.IsNullOrWhiteSpace(executablePath)) return;
            try
            {
                executablePath = Environment.ExpandEnvironmentVariables(executablePath.Trim().Trim('"'));
                if (!Path.IsPathFullyQualified(executablePath) || !File.Exists(executablePath) ||
                    !Path.GetExtension(executablePath).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return;
                var executableName = Path.GetFileName(executablePath);
                if (string.IsNullOrWhiteSpace(executableName)) return;
                var entry = new WindowsProcessEntry(
                    string.IsNullOrWhiteSpace(displayName) ? Path.GetFileNameWithoutExtension(executableName) : displayName.Trim(),
                    executableName,
                    executablePath,
                    group);
                // Prefer a running process record; it reflects the exact executable currently in use.
                if (!entries.TryGetValue(executableName, out var current) ||
                    (group == "Запущенные" && current.Group != "Запущенные"))
                    entries[executableName] = entry;
            }
            catch { /* Invalid, inaccessible or stale Start Menu entry. */ }
        }

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                if (process.Id == Environment.ProcessId || process.MainWindowHandle == IntPtr.Zero) continue;
                var path = process.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(path)) Add(process.MainWindowTitle, path, "Запущенные");
            }
            catch
            {
                // Protected/elevated processes often deny access to MainModule.
            }
            finally { process.Dispose(); }
        }

        // Discover installed Win32 applications from both machine/user uninstall registry views.
        // We only accept DisplayIcon targets that resolve to an existing .exe; UninstallString is
        // never executed or treated as an application launch target.
        foreach (var registration in EnumerateInstalledApplications())
            Add(registration.DisplayName, registration.ExecutablePath, "Установленные");

        var startMenuRoots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
        }.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (var root in startMenuRoots)
        {
            IEnumerable<string> shortcuts;
            try { shortcuts = Directory.EnumerateFiles(root, "*.lnk", SearchOption.AllDirectories).ToArray(); }
            catch { continue; }

            foreach (var shortcutPath in shortcuts)
            {
                try
                {
                    var target = ResolveShortcutTarget(shortcutPath);
                    if (target is not null)
                        Add(Path.GetFileNameWithoutExtension(shortcutPath), target, "Меню Пуск");
                }
                catch { /* Ignore damaged shortcuts and unavailable COM registrations. */ }
            }
        }

        return entries.Values
            .OrderBy(x => x.Group switch { "Запущенные" => 0, "Меню Пуск" => 1, _ => 2 })
            .ThenBy(x => x.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }

    private static IReadOnlyList<(string DisplayName, string? ExecutablePath)> EnumerateInstalledApplications()
    {
        var results = new List<(string DisplayName, string? ExecutablePath)>();
        var paths = new[]
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };
        var hives = new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser };
        var views = new[] { RegistryView.Registry64, RegistryView.Registry32 };
        foreach (var hive in hives)
        foreach (var view in views)
        foreach (var path in paths)
        {
            RegistryKey? baseKey = null;
            RegistryKey? uninstall = null;
            try
            {
                baseKey = RegistryKey.OpenBaseKey(hive, view);
                uninstall = baseKey.OpenSubKey(path, writable: false);
                if (uninstall is null) continue;
                foreach (var subKeyName in uninstall.GetSubKeyNames())
                {
                    using var app = uninstall.OpenSubKey(subKeyName, writable: false);
                    if (app is null) continue;
                    var displayName = app.GetValue("DisplayName") as string;
                    var displayIcon = app.GetValue("DisplayIcon") as string;
                    if (string.IsNullOrWhiteSpace(displayName) || string.IsNullOrWhiteSpace(displayIcon)) continue;
                    var executable = ExtractExecutablePath(displayIcon);
                    if (executable is not null) results.Add((displayName, executable));
                }
            }
            catch
            {
                // Registry permissions and malformed installer registrations vary by vendor.
            }
            finally
            {
                uninstall?.Dispose();
                baseKey?.Dispose();
            }
        }
        return results;
    }

    private static string? ExtractExecutablePath(string displayIcon)
    {
        var value = Environment.ExpandEnvironmentVariables(displayIcon.Trim());
        string candidate;
        if (value.StartsWith('"'))
        {
            var endQuote = value.IndexOf('"', 1);
            if (endQuote <= 1) return null;
            candidate = value[1..endQuote];
        }
        else
        {
            var exeEnd = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeEnd < 0) return null;
            candidate = value[..(exeEnd + 4)].Trim();
        }
        candidate = candidate.Trim();
        return Path.IsPathFullyQualified(candidate) && File.Exists(candidate) ? candidate : null;
    }

    private static string? ResolveShortcutTarget(string shortcutPath)
    {
        var shellType = Type.GetTypeFromProgID("WScript.Shell", throwOnError: false);
        if (shellType is null) return null;
        object? shell = null;
        object? shortcut = null;
        try
        {
            shell = Activator.CreateInstance(shellType);
            if (shell is null) return null;
            shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, [shortcutPath]);
            if (shortcut is null) return null;
            var value = shortcut.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, shortcut, null);
            return value as string;
        }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut)) Marshal.FinalReleaseComObject(shortcut);
            if (shell is not null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
    }
}
