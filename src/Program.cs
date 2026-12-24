using System.Diagnostics;
using System.Runtime.InteropServices;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Collections.Concurrent;
using Avalonia;
using TornexVPN.Desktop.Core;

namespace TornexVPN.Desktop;

internal static class Program
{
    public static IReadOnlyList<string> StartupArguments { get; private set; } = Array.Empty<string>();
    private static readonly object ActivationGate = new();
    private static readonly ConcurrentQueue<IReadOnlyList<string>> PendingPipeActivations = new();
    private static Action<IReadOnlyList<string>>? _activationReceived;
    public static event Action<IReadOnlyList<string>>? ActivationReceived
    {
        add
        {
            if (value is null) return;
            List<IReadOnlyList<string>> pending = [];
            lock (ActivationGate)
            {
                _activationReceived += value;
                while (PendingPipeActivations.TryDequeue(out var activation)) pending.Add(activation);
            }
            foreach (var activation in pending) value(activation);
        }
        remove { lock (ActivationGate) _activationReceived -= value; }
    }
    private static readonly string PipeName = CreatePipeName();
    private static readonly string InstanceMutexName = OperatingSystem.IsWindows()
        ? @"Local\TornexVPN.Desktop.SingleInstance." + PipeName[("TornexVPN.Activation.".Length)..]
        : "TornexVPN.Desktop.SingleInstance." + PipeName[("TornexVPN.Activation.".Length)..];
    private static readonly string SubscriptionRefreshMutexName = OperatingSystem.IsWindows()
        ? @"Local\TornexVPN.SubscriptionBackgroundRefresh"
        : "TornexVPN.SubscriptionBackgroundRefresh";

    private static string CreatePipeName()
    {
        var identity = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName
            : Environment.UserName;
        var session = OperatingSystem.IsWindows() ? Process.GetCurrentProcess().SessionId : 0;
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity + ":" + session)));
        return "TornexVPN.Activation." + digest[..20];
    }
    private static CancellationTokenSource? _pipeCancellation;

    [STAThread]
    public static void Main(string[] args)
    {
        if (args.Any(argument => argument.Equals("--background-refresh", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                StartupLog.Write("Запуск фонового обновления подписок без графического интерфейса.");
                SubscriptionBackgroundRefreshRunner.RunAsync().GetAwaiter().GetResult();
                return;
            }
            catch (Exception ex)
            {
                StartupLog.Write("Фоновое обновление подписок завершилось ошибкой", ex);
                Environment.ExitCode = 1;
                return;
            }
        }

        StartupArguments = args.Where(argument => !argument.Equals("--background-refresh", StringComparison.OrdinalIgnoreCase)).ToArray();

        using var instanceMutex = new Mutex(initiallyOwned: true, name: InstanceMutexName, out var isPrimaryInstance);
        if (!isPrimaryInstance)
        {
            TryForwardActivation(StartupArguments.Count > 0 ? StartupArguments : new[] { "--show" });
            return;
        }

        using var subscriptionRefreshMutex = new Mutex(false, SubscriptionRefreshMutexName);
        var ownsSubscriptionRefreshMutex = false;
        try
        {
            try
            {
                subscriptionRefreshMutex.WaitOne();
                ownsSubscriptionRefreshMutex = true;
            }
            catch (AbandonedMutexException)
            {
                ownsSubscriptionRefreshMutex = true;
                StartupLog.Write("Захват блокировки фонового обновления после аварийного завершения предыдущего процесса.");
            }

            StartActivationPipe();
            AppDomain.CurrentDomain.UnhandledException += (_, e) =>
                StartupLog.Write($"Необработанное исключение AppDomain (IsTerminating={e.IsTerminating})", e.ExceptionObject as Exception);
            TaskScheduler.UnobservedTaskException += (_, e) =>
            {
                StartupLog.Write("Необработанное исключение фоновой задачи", e.Exception);
                e.SetObserved();
            };

            StartupLog.Write($"Этап 1/5: вход в Main. PID={Environment.ProcessId}; BaseDirectory={AppContext.BaseDirectory}");
            StartupLog.Write("Этап 2/5: создание AppBuilder.");
            var builder = BuildAvaloniaApp();
            StartupLog.Write("Этап 3/5: AppBuilder создан. Запуск ClassicDesktopLifetime.");
            builder.StartWithClassicDesktopLifetime(args);
            StartupLog.Write("Этап 5/5: цикл приложения завершился штатно.");
        }
        catch (Exception ex)
        {
            StartupLog.Write("Критическая ошибка запуска приложения", ex);
            try
            {
                MessageBoxW(
                    IntPtr.Zero,
                    $"TornexVPN не удалось запустить.\n\n{ex}\n\nЖурнал: {StartupLog.LogPath}",
                    "TornexVPN — ошибка запуска",
                    0x00000010);
            }
            catch
            {
            }
        }
        finally
        {
            try { _pipeCancellation?.Cancel(); } catch { }
            if (ownsSubscriptionRefreshMutex)
            {
                try { subscriptionRefreshMutex.ReleaseMutex(); } catch (ApplicationException) { }
            }
            try { instanceMutex.ReleaseMutex(); } catch (ApplicationException) { }
        }
    }

    private static void StartActivationPipe()
    {
        _pipeCancellation = new CancellationTokenSource();
        var token = _pipeCancellation.Token;
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await using var pipe = new NamedPipeServerStream(PipeName, PipeDirection.In, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await pipe.WaitForConnectionAsync(token);
                    using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
                    var line = await reader.ReadLineAsync(token);
                    if (string.IsNullOrWhiteSpace(line) || line.Length > 2_500_000) continue;
                    var values = JsonSerializer.Deserialize<string[]>(line);
                    if (values is { Length: > 0 and <= 16 }) PublishActivation(values);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
                catch (Exception ex) { StartupLog.Write("Ошибка канала внешней активации", ex); await Task.Delay(250, token).ConfigureAwait(false); }
            }
        }, token);
    }

    private static void PublishActivation(IReadOnlyList<string> activation)
    {
        Action<IReadOnlyList<string>>? handlers;
        lock (ActivationGate)
        {
            handlers = _activationReceived;
            if (handlers is null)
            {
                PendingPipeActivations.Enqueue(activation);
                return;
            }
        }
        try { handlers(activation); }
        catch (Exception ex) { StartupLog.Write("Обработчик внешней активации завершился ошибкой", ex); }
    }

    private static void TryForwardActivation(IReadOnlyList<string> arguments)
    {
        Exception? lastError = null;
        for (var attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.Out, PipeOptions.CurrentUserOnly);
                pipe.Connect(500);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), bufferSize: 1024, leaveOpen: true) { AutoFlush = true };
                writer.WriteLine(JsonSerializer.Serialize(arguments));
                return;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
            {
                lastError = ex;
                if (attempt < 9) Thread.Sleep(150);
            }
        }

        StartupLog.Write("Не удалось передать внешнюю команду уже запущенному Tornex", lastError);
        if (arguments.Any(a => a.Contains("://", StringComparison.Ordinal)))
        {
            try
            {
                MessageBoxW(IntPtr.Zero,
                    "Tornex уже запущен, но не удалось передать ему внешнюю ссылку. Откройте главное окно через значок в системном трее и повторите импорт.",
                    "Tornex VPN", 0x00000030);
            }
            catch { }
        }
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        StartupLog.Write("BuildAvaloniaApp: Configure<App>().");
        var builder = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
        StartupLog.Write("BuildAvaloniaApp: platform detection and trace logging configured.");
        return builder;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
