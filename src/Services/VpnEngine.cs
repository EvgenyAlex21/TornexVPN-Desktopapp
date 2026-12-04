using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Owns one sing-box process and its per-session plaintext config.</summary>
public sealed class VpnEngine : IDisposable
{
    private Process? _process;
    private string? _configPath;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _exitSync = new();
    private readonly HashSet<int> _expectedExitProcessIds = [];

    public bool IsRunning => _process is { HasExited: false };
    public event Action<string>? LogReceived;
    public event Action<bool, string>? StateChanged;

    public async Task StartAsync(NodeProfile profile, AppSettings settings, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (IsRunning) throw new InvalidOperationException("VPN уже запущен");
            // Dispose a completed process object before replacing the current session.
            _process?.Dispose();
            _process = null;
            _configPath = null;

            if (!File.Exists(AppPaths.CoreExecutable))
                throw new FileNotFoundException("sing-box не установлен. Нажмите «Установить ядро».", AppPaths.CoreExecutable);

            AppPaths.EnsureDirectories();
            CleanupStaleConfigs();
            var config = SingBoxConfigBuilder.Build(profile, settings);
            var configPath = Path.Combine(AppPaths.RuntimeDirectory, $"session-{Guid.NewGuid():N}.json");
            _configPath = configPath;
            await File.WriteAllTextAsync(configPath, config, new UTF8Encoding(false), cancellationToken);

            LogReceived?.Invoke("Проверка конфигурации sing-box…");
            var check = await RunCheckAsync(configPath, cancellationToken);
            if (check.ExitCode != 0)
            {
                DeleteConfigFile(configPath);
                _configPath = null;
                throw new InvalidOperationException("sing-box отклонил конфигурацию:\n" + check.Output);
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = AppPaths.CoreExecutable,
                WorkingDirectory = AppPaths.CoreDirectory,
                UseShellExecute = false,
                CreateNoWindow = false,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            startInfo.ArgumentList.Add("run");
            startInfo.ArgumentList.Add("-c");
            startInfo.ArgumentList.Add(configPath);

            var process = new Process { StartInfo = startInfo };
            _process = process;
            process.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke(e.Data);
            };
            process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke(e.Data);
            };

            if (!process.Start()) throw new InvalidOperationException("Не удалось запустить sing-box");
            var processId = process.Id;
            process.Exited += (_, _) =>
            {
                var exitCode = SafeExitCode(process);
                DeleteConfigFile(configPath);
                bool expected;
                lock (_exitSync) expected = _expectedExitProcessIds.Remove(processId);
                if (!expected && ReferenceEquals(_process, process))
                    StateChanged?.Invoke(false, $"Ядро завершилось (код {exitCode}).");
            };
            // Enabling events after the handler is attached also catches a process that
            // exits in the small interval between Start() and this assignment.
            process.EnableRaisingEvents = true;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await Task.Delay(350, cancellationToken);
            if (process.HasExited)
                throw new InvalidOperationException($"sing-box сразу завершился (код {process.ExitCode}). Проверьте журнал.");

            StateChanged?.Invoke(true, "Ядро запущено. Проверка прохождения трафика не выполнена автоматически.");
        }
        catch
        {
            var failed = _process;
            if (failed is { HasExited: false })
            {
                try { lock (_exitSync) _expectedExitProcessIds.Add(failed.Id); } catch { }
                try { failed.Kill(entireProcessTree: true); } catch { }
                try { await failed.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
            }
            failed?.Dispose();
            _process = null;
            TryDeleteConfig();
            throw;
        }
        finally { _gate.Release(); }
    }

    public async Task StopAsync()
    {
        await _gate.WaitAsync();
        try
        {
            var process = _process;
            var configPath = _configPath;
            if (process is null)
            {
                DeleteConfigFile(configPath);
                _configPath = null;
                return;
            }

            if (!process.HasExited)
            {
                var processId = process.Id;
                lock (_exitSync) _expectedExitProcessIds.Add(processId);
                LogReceived?.Invoke("Остановка sing-box…");

                try
                {
                    if (!TrySendConsoleBreak(processId))
                        LogReceived?.Invoke("Не удалось отправить сигнал остановки; будет использован резервный способ завершения.");
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
                }
                catch (TimeoutException)
                {
                    LogReceived?.Invoke("Ядро не завершилось по сигналу; выполняется принудительное завершение как запасной вариант.");
                    try
                    {
                        process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                    }
                    catch (Exception ex) { LogReceived?.Invoke("Ошибка завершения процесса: " + ex.Message); }
                }
                catch (Exception ex)
                {
                    LogReceived?.Invoke("Ошибка штатной остановки: " + ex.Message);
                }

                if (!process.HasExited)
                {
                    lock (_exitSync) _expectedExitProcessIds.Remove(processId);
                    throw new InvalidOperationException("Не удалось остановить sing-box. Процесс оставлен под контролем клиента; повторите отключение или завершите приложение после проверки состояния сети.");
                }
            }

            if (ReferenceEquals(_process, process)) _process = null;
            if (string.Equals(_configPath, configPath, StringComparison.OrdinalIgnoreCase)) _configPath = null;
            DeleteConfigFile(configPath);
            process.Dispose();
            StateChanged?.Invoke(false, "Отключено");
        }
        finally { _gate.Release(); }
    }

    private async Task<(int ExitCode, string Output)> RunCheckAsync(string configPath, CancellationToken token)
    {
        var info = new ProcessStartInfo(AppPaths.CoreExecutable)
        {
            WorkingDirectory = AppPaths.CoreDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        info.ArgumentList.Add("check");
        info.ArgumentList.Add("-c");
        info.ArgumentList.Add(configPath);
        using var check = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить проверку sing-box");
        var stdout = check.StandardOutput.ReadToEndAsync(token);
        var stderr = check.StandardError.ReadToEndAsync(token);
        await check.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(25), token);
        return (check.ExitCode, (await stdout) + (await stderr));
    }

    private static int SafeExitCode(Process process)
    {
        try { return process.ExitCode; }
        catch { return -1; }
    }

    private static void DeleteConfigFile(string? path)
    {
        try { if (!string.IsNullOrWhiteSpace(path) && File.Exists(path)) File.Delete(path); }
        catch { }
    }

    private void TryDeleteConfig()
    {
        DeleteConfigFile(_configPath);
        _configPath = null;
    }

    private static void CleanupStaleConfigs()
    {
        try
        {
            foreach (var file in Directory.GetFiles(AppPaths.RuntimeDirectory, "session-*.json"))
                if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddMinutes(-15)) File.Delete(file);
        }
        catch { }
    }

    private const uint CtrlBreakEvent = 1;
    private delegate bool ConsoleControlHandler(uint controlType);
    private static readonly ConsoleControlHandler IgnoreOwnConsoleBreak = _ => true;

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AttachConsole(uint processId);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GenerateConsoleCtrlEvent(uint controlEvent, uint processGroupId);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(ConsoleControlHandler? handler, bool add);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeConsole();

    private static bool TrySendConsoleBreak(int processId)
    {
        // sing-box needs a console control event to clean up its TUN/Wintun resources.
        // The helper console is created hidden (not CREATE_NO_WINDOW) so Ctrl+Break can be delivered.
        if (!AttachConsole((uint)processId)) return false;
        try
        {
            SetConsoleCtrlHandler(IgnoreOwnConsoleBreak, true);
            return GenerateConsoleCtrlEvent(CtrlBreakEvent, 0);
        }
        finally
        {
            SetConsoleCtrlHandler(IgnoreOwnConsoleBreak, false);
            FreeConsole();
        }
    }

    public void Dispose()
    {
        if (IsRunning)
        {
            try { lock (_exitSync) _expectedExitProcessIds.Add(_process!.Id); } catch { }
            try { _process!.Kill(entireProcessTree: true); } catch { }
        }
        _process?.Dispose();
        _process = null;
        _gate.Dispose();
        TryDeleteConfig();
    }
}
