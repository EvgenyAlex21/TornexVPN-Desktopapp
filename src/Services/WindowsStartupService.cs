using System.Diagnostics;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>
/// Registers Tornex at the current user's logon through Task Scheduler.
/// The application manifest requests elevation for TUN; a Run registry key
/// would otherwise trigger a UAC prompt on every sign-in.
/// </summary>
public static class WindowsStartupService
{
    private const string TaskName = "TornexVPN-StartAtLogon";

    public static async Task SetEnabledAsync(bool enabled, CancellationToken cancellationToken = default)
    {
        if (enabled)
        {
            var executable = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(executable) || !File.Exists(executable))
                throw new InvalidOperationException("Не удалось определить путь к исполняемому файлу TornexVPN.exe.");

            var action = $"\"{executable}\" --startup";
            var result = await RunSchtasksAsync(
                ["/Create", "/TN", TaskName, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", action],
                cancellationToken);
            if (result.ExitCode != 0)
                throw new InvalidOperationException("Планировщик заданий не зарегистрировал автозапуск Tornex: " + result.Output.Trim());
        }
        else
        {
            var query = await RunSchtasksAsync(["/Query", "/TN", TaskName], cancellationToken);
            if (query.ExitCode != 0) return; // It is already absent.
            var result = await RunSchtasksAsync(["/Delete", "/TN", TaskName, "/F"], cancellationToken);
            if (result.ExitCode != 0)
                throw new InvalidOperationException("Не удалось удалить задачу автозапуска Tornex: " + result.Output.Trim());
        }
    }

    public static async Task<bool> IsEnabledAsync(CancellationToken cancellationToken = default)
    {
        var result = await RunSchtasksAsync(["/Query", "/TN", TaskName], cancellationToken);
        return result.ExitCode == 0;
    }

    private static async Task<(int ExitCode, string Output)> RunSchtasksAsync(string[] arguments, CancellationToken cancellationToken)
    {
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Не удалось запустить schtasks.exe.");
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken).WaitAsync(TimeSpan.FromSeconds(15), cancellationToken);
        return (process.ExitCode, (await stdout) + Environment.NewLine + (await stderr));
    }
}
