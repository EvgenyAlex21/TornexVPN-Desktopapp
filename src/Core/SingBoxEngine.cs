using System.Diagnostics;
using System.Security.Principal;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using TornexVPN.Desktop.Core.Engine;

namespace TornexVPN.Desktop.Core;

/// <summary>Owns the sing-box process, Windows TUN configuration and lifecycle.</summary>
public sealed class SingBoxEngine : IAsyncDisposable
{
    private readonly string _dataDirectory;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private Process? _process;
    private NodeProfile? _activeProfile;
    private AppSettings? _activeSettings;
    private volatile bool _stopping;
    private volatile bool _disposed;
    private int _reconnectLoopRunning;
    private readonly StringBuilder _recentLog = new();

    public event Action<EngineStatus>? StatusChanged;
    public event Action<string>? LogLine;
    public EngineStatus Status { get; private set; } = EngineStatus.Offline;
    /// <summary>Монитор трафика (Clash API ядра) — доступен, пока ядро запущено.</summary>
    public TrafficMonitor? Traffic { get; private set; }

    private static int FindFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; } finally { listener.Stop(); }
    }
    public string ConfigPath => Path.Combine(_dataDirectory, "active-windows.json");
    public string LogPath => Path.Combine(_dataDirectory, "sing-box.log");
    public string BinaryPath => Path.Combine(AppContext.BaseDirectory, "runtime", "sing-box.exe");

    public SingBoxEngine(string dataDirectory) => _dataDirectory = dataDirectory;

    public async Task ConnectAsync(NodeProfile profile, AppSettings settings, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_process is { HasExited: false }) return;
            _activeProfile = profile;
            _activeSettings = settings;
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows-движок Tornex запускается только в Windows 10/11.");
            if (!IsAdministrator()) throw new InvalidOperationException("Для создания Windows TUN требуется запуск Tornex VPN от имени администратора.");
            if (!File.Exists(BinaryPath)) throw new FileNotFoundException("Не найден sing-box.exe. Сначала выполните windows/tools/Get-SingBox.ps1.", BinaryPath);

            SetStatus(new EngineStatus(TunnelState.Starting, "Проверяем конфигурацию sing-box…"));
            Directory.CreateDirectory(_dataDirectory);
            var apiPort = FindFreePort();
            var apiSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            var config = SingBoxConfigFactory.Build(profile, settings, new BuildOptions(_dataDirectory, apiPort, apiSecret));
            Traffic?.Dispose();
            Traffic = new TrafficMonitor(apiPort, apiSecret);
            await File.WriteAllTextAsync(ConfigPath, config, new UTF8Encoding(false), cancellationToken);

            var check = await RunOneShotAsync("check", ["-c", ConfigPath], cancellationToken);
            if (check.ExitCode != 0)
                throw new InvalidOperationException("sing-box отклонил конфигурацию: " + ShortOutput(check.Output));

            await StopInternalAsync();
            _stopping = false;
            var startInfo = new ProcessStartInfo
            {
                FileName = BinaryPath,
                WorkingDirectory = Path.GetDirectoryName(BinaryPath)!,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            startInfo.ArgumentList.Add("run");
            startInfo.ArgumentList.Add("-c");
            startInfo.ArgumentList.Add(ConfigPath);
            var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
            process.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) RecordLog(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) RecordLog(e.Data); };
            process.Exited += (_, _) =>
            {
                if (_stopping || _disposed) return;
                var exitCode = TryGetExitCode(process);
                SetStatus(new EngineStatus(TunnelState.Failed, $"sing-box завершился (код {exitCode}). Откройте журнал диагностики."));
                if (_activeSettings?.AutoReconnect == true && _activeProfile is not null)
                    _ = RunReconnectLoopAsync(_activeProfile, _activeSettings);
            };
            try
            {
                if (!process.Start()) throw new InvalidOperationException("Не удалось запустить sing-box.exe.");
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                _process = process;
            }
            catch
            {
                process.Dispose();
                throw;
            }

            await Task.Delay(1200, cancellationToken);
            if (process.HasExited)
                throw new InvalidOperationException("sing-box завершился при запуске. " + ShortOutput(ReadRecentLog()));
            SetStatus(new EngineStatus(TunnelState.Running, "Ядро запущено; проверяем доступность интернета", DateTimeOffset.UtcNow));
            _ = VerifyTrafficAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            // A failed start must not leave a half-started core owning the TUN adapter.
            await StopInternalAsync();
            SetStatus(new EngineStatus(TunnelState.Failed, ex.Message));
            throw;
        }
        finally { _gate.Release(); }
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            _activeProfile = null;
            _activeSettings = null;
            await StopInternalAsync();
            SetStatus(EngineStatus.Offline);
        }
        finally { _gate.Release(); }
    }

    private async Task RunReconnectLoopAsync(NodeProfile profile, AppSettings settings)
    {
        if (Interlocked.CompareExchange(ref _reconnectLoopRunning, 1, 0) != 0) return;
        try
        {
            var attempt = 0;
            while (!_disposed && settings.AutoReconnect && !_lifetime.IsCancellationRequested)
            {
                if (_stopping || _activeProfile?.Id != profile.Id) return;
                attempt++;
                var waitSeconds = Math.Min(30, 1 << Math.Min(attempt, 5));
                SetStatus(new EngineStatus(TunnelState.Reconnecting, $"Связь потеряна. Повторная попытка {attempt} через {waitSeconds} с…"));
                await Task.Delay(TimeSpan.FromSeconds(waitSeconds), _lifetime.Token);
                if (_stopping || _disposed || _activeProfile?.Id != profile.Id) return;

                try
                {
                    await ConnectAsync(profile, settings, _lifetime.Token);
                }
                catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    if (!_disposed && _activeProfile?.Id == profile.Id) _stopping = false;
                    SetStatus(new EngineStatus(TunnelState.Reconnecting, $"Повторное подключение не удалось: {ex.Message}"));
                    continue;
                }

                var process = _process;
                if (process is null) continue;
                try { await process.WaitForExitAsync(_lifetime.Token); }
                catch (OperationCanceledException) { return; }
                catch (ObjectDisposedException) when (_stopping || _disposed) { return; }
                if (_stopping || _disposed) return;
            }
        }
        catch (OperationCanceledException) { }
        finally { Interlocked.Exchange(ref _reconnectLoopRunning, 0); }
    }

    private async Task VerifyTrafficAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(7) };
            using var response = await client.GetAsync("https://www.gstatic.com/generate_204", timeout.Token);
            if (response.IsSuccessStatusCode && Status.State == TunnelState.Running)
                SetStatus(new EngineStatus(TunnelState.Running, "Ядро запущено; HTTPS-проверка прошла", Status.ConnectedAt));
            else if (Status.State == TunnelState.Running)
                SetStatus(new EngineStatus(TunnelState.Running, "TUN активен; HTTPS-проверка не подтвердила доступ к интернету", Status.ConnectedAt));
        }
        catch
        {
            if (Status.State == TunnelState.Running)
                SetStatus(new EngineStatus(TunnelState.Running, "TUN активен; проверьте доступность трафика и настройки сервера", Status.ConnectedAt));
        }
    }

    private async Task StopInternalAsync()
    {
        var process = _process;
        _process = null;
        _stopping = true;
        if (process is null) return;
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        catch { }
        finally { process.Dispose(); }
    }

    private async Task<(int ExitCode, string Output)> RunOneShotAsync(string command, IReadOnlyList<string> args, CancellationToken ct)
    {
        var info = new ProcessStartInfo
        {
            FileName = BinaryPath, WorkingDirectory = Path.GetDirectoryName(BinaryPath)!,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        info.ArgumentList.Add(command);
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить sing-box.exe.");
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        return (process.ExitCode, (await stdout) + Environment.NewLine + (await stderr));
    }

    private void RecordLog(string line)
    {
        lock (_recentLog)
        {
            _recentLog.AppendLine(line);
            if (_recentLog.Length > 20_000) _recentLog.Remove(0, _recentLog.Length - 20_000);
        }
        try { File.AppendAllText(LogPath, $"{DateTimeOffset.Now:O} {line}{Environment.NewLine}"); } catch { }
        LogLine?.Invoke(line);
    }

    private string ReadRecentLog() { lock (_recentLog) return _recentLog.ToString(); }
    private static string ShortOutput(string output) => string.Join(" ", output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).TakeLast(4)).Trim();
    private static int TryGetExitCode(Process process) { try { return process.ExitCode; } catch { return -1; } }
    private void SetStatus(EngineStatus status) { Status = status; StatusChanged?.Invoke(status); }

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public async ValueTask DisposeAsync()
    {
        _disposed = true;
        _activeProfile = null;
        _activeSettings = null;
        _lifetime.Cancel();
        await _gate.WaitAsync();
        try { await StopInternalAsync(); }
        finally { _gate.Release(); _gate.Dispose(); _lifetime.Dispose(); }
    }
}
