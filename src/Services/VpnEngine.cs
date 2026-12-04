using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Owns one sing-box process and its per-session plaintext config.</summary>
public sealed class VpnEngine : IDisposable
{
    private Process? _process;
    private Process? _xrayProcess;
    private string? _configPath;
    private string? _xrayConfigPath;
    public int ControllerPort { get; private set; }
    public string? ControllerSecret { get; private set; }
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
            _process?.Dispose();
            _process = null;
            _configPath = null;
            CleanupXrayProcess();
            ControllerPort = ReserveLoopbackPort();
            ControllerSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

            if (!File.Exists(AppPaths.CoreExecutable))
                throw new FileNotFoundException("sing-box не установлен. Нажмите «Установить ядро».", AppPaths.CoreExecutable);

            AppPaths.EnsureDirectories();
            CleanupStaleConfigs();
            var effectiveProfile = profile;
            if (XrayCoreConfigBuilder.RequiresXrayCore(profile))
            {
                if (!File.Exists(AppPaths.XrayExecutable))
                    throw new FileNotFoundException("Этот профиль использует транспорт Xray (например, XHTTP/KCP) или полный Xray JSON. Сначала установите Xray-core кнопкой подключения.", AppPaths.XrayExecutable);
                var socksPort = ReserveLoopbackPort();
                var xrayJson = XrayCoreConfigBuilder.Build(profile, socksPort);
                var xrayPath = Path.Combine(AppPaths.RuntimeDirectory, $"xray-session-{Guid.NewGuid():N}.json");
                _xrayConfigPath = xrayPath;
                await File.WriteAllTextAsync(xrayPath, xrayJson, new UTF8Encoding(false), cancellationToken);
                await StartXrayAsync(xrayPath, socksPort, cancellationToken);
                effectiveProfile = new NodeProfile
                {
                    Id = profile.Id,
                    Name = profile.Name + " · Xray bridge",
                    Protocol = "SOCKS5",
                    Host = "127.0.0.1",
                    Port = socksPort,
                    RawConfig = $"socks://127.0.0.1:{socksPort}#Tornex-Xray-bridge"
                };
                LogReceived?.Invoke("Xray-core поднят на локальном SOCKS; системный TUN остаётся под управлением sing-box.");
            }

            var config = SingBoxConfigBuilder.Build(effectiveProfile, settings, ControllerPort, ControllerSecret);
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
            process.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke(e.Data); };

            if (!process.Start()) throw new InvalidOperationException("Не удалось запустить sing-box");
            var processId = process.Id;
            process.Exited += (_, _) =>
            {
                var exitCode = SafeExitCode(process);
                DeleteConfigFile(configPath);
                bool expected;
                lock (_exitSync) expected = _expectedExitProcessIds.Remove(processId);
                if (!expected && ReferenceEquals(_process, process))
                {
                    CleanupXrayProcess();
                    ControllerPort = 0;
                    ControllerSecret = null;
                    StateChanged?.Invoke(false, $"Ядро завершилось (код {exitCode}).");
                }
            };
            process.EnableRaisingEvents = true;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await Task.Delay(350, cancellationToken);
            if (process.HasExited)
                throw new InvalidOperationException($"sing-box сразу завершился (код {process.ExitCode}). Проверьте журнал.");

            StateChanged?.Invoke(true, "Ядро запущено. Внешний трафик ещё не проверен.");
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
            CleanupXrayProcess();
            ControllerPort = 0;
            ControllerSecret = null;
            throw;
        }
        finally { _gate.Release(); }
    }

    private async Task StartXrayAsync(string configPath, int socksPort, CancellationToken token)
    {
        var info = new ProcessStartInfo
        {
            FileName = AppPaths.XrayExecutable,
            WorkingDirectory = AppPaths.XrayDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        info.ArgumentList.Add("run");
        info.ArgumentList.Add("-config");
        info.ArgumentList.Add(configPath);
        var process = new Process { StartInfo = info, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke("[Xray] " + e.Data); };
        process.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) LogReceived?.Invoke("[Xray] " + e.Data); };
        if (!process.Start()) throw new InvalidOperationException("Не удалось запустить Xray-core.");
        _xrayProcess = process;
        process.Exited += (_, _) =>
        {
            if (ReferenceEquals(_xrayProcess, process))
                _ = HandleUnexpectedXrayExitAsync(process);
        };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        var deadline = DateTimeOffset.UtcNow.AddSeconds(12);
        while (DateTimeOffset.UtcNow < deadline)
        {
            token.ThrowIfCancellationRequested();
            if (process.HasExited) throw new InvalidOperationException($"Xray-core завершился при запуске (код {process.ExitCode}). Проверьте журнал.");
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, socksPort, token);
                return;
            }
            catch (SocketException) { }
            await Task.Delay(150, token);
        }
        throw new TimeoutException("Xray-core не открыл локальный SOCKS-порт за 12 секунд.");
    }

    private async Task HandleUnexpectedXrayExitAsync(Process process)
    {
        var exitCode = SafeExitCode(process);
        LogReceived?.Invoke($"[Xray] sidecar аварийно завершился (код {exitCode}); закрываем системный туннель, чтобы приложение не осталось в частично работающем состоянии.");
        try { await StopAsync(); }
        catch (Exception ex) { LogReceived?.Invoke("Не удалось штатно закрыть туннель после сбоя Xray: " + ex.Message); }
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private void CleanupXrayProcess()
    {
        var process = _xrayProcess;
        _xrayProcess = null;
        if (process is not null)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            try { process.Dispose(); } catch { }
        }
        DeleteConfigFile(_xrayConfigPath);
        _xrayConfigPath = null;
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
                CleanupXrayProcess();
                ControllerPort = 0;
                ControllerSecret = null;
                StateChanged?.Invoke(false, "Отключено");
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
            CleanupXrayProcess();
            ControllerPort = 0;
            ControllerSecret = null;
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
        CleanupXrayProcess();
        ControllerPort = 0;
        ControllerSecret = null;
        _gate.Dispose();
        TryDeleteConfig();
    }
}
