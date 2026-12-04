using System.Diagnostics;
using System.Reflection;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Registers a lightweight Windows Task Scheduler trigger. The worker checks due
/// subscriptions and exits immediately when the GUI client is already running.
/// </summary>
public static class WindowsSubscriptionTaskScheduler
{
    private const string TaskName = "TornexVPN Subscription Refresh";
    private const int CheckIntervalMinutes = 15;

    public static async Task SyncAsync(AppSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return;
        var enabled = snapshot.Settings.AutoRefreshSubscriptions && snapshot.Subscriptions.Any(x => x.Enabled);
        if (!enabled)
        {
            var deleted = await RunSchtasksAsync(["/Delete", "/TN", TaskName, "/F"], cancellationToken);
            if (deleted.ExitCode != 0 && !deleted.Output.Contains("cannot find", StringComparison.OrdinalIgnoreCase) &&
                !deleted.Output.Contains("не удается найти", StringComparison.OrdinalIgnoreCase))
                StartupLog.Write("Не удалось удалить задачу фонового обновления: " + deleted.Output.Trim());
            return;
        }

        var executable = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName;
        if (string.IsNullOrWhiteSpace(executable))
            throw new InvalidOperationException("Не удалось определить путь к TornexVPN.exe для планировщика заданий.");

        string taskCommand;
        if (Path.GetFileName(executable).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
        {
            var assemblyPath = Assembly.GetEntryAssembly()?.Location;
            if (string.IsNullOrWhiteSpace(assemblyPath) || !File.Exists(assemblyPath))
                throw new InvalidOperationException("Запуск из dotnet.exe требует доступного TornexVPN.Desktop.dll; опубликуйте приложение через build-release.ps1.");
            taskCommand = $"\"{executable}\" \"{assemblyPath}\" --background-refresh";
        }
        else
        {
            taskCommand = $"\"{executable}\" --background-refresh";
        }

        var result = await RunSchtasksAsync(
        [
            "/Create", "/TN", TaskName,
            "/SC", "MINUTE", "/MO", CheckIntervalMinutes.ToString(),
            "/TR", taskCommand,
            "/F", "/IT", "/RL", "LIMITED"
        ], cancellationToken);

        if (result.ExitCode != 0)
            throw new InvalidOperationException("Планировщик заданий Windows не принял задачу: " + result.Output.Trim());
        StartupLog.Write($"Фоновое обновление подписок зарегистрировано в Windows Task Scheduler (проверка каждые {CheckIntervalMinutes} минут; интервалы подписок учитываются внутри задачи).");
    }

    private static async Task<(int ExitCode, string Output)> RunSchtasksAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "schtasks.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);
        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Не удалось запустить schtasks.exe.");
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        return (process.ExitCode, (await stdout) + Environment.NewLine + (await stderr));
    }
}
