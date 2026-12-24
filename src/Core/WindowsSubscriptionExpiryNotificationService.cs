using System.Runtime.InteropServices;
using System.Text.Json;

namespace TornexVPN.Desktop.Core;

/// <summary>Persists per-expiry delivery markers and displays Windows notification-area balloons.</summary>
public static class WindowsSubscriptionExpiryNotificationService
{
    private const string StateFileName = "subscription-expiry-notifications.json";

    /// <summary>Shows the desktop equivalent of Android's successful subscription-refresh notification.</summary>
    public static Task<bool> NotifySubscriptionUpdatedAsync(
        string? subscriptionName,
        int serverCount,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return Task.FromResult(false);
        var safeName = SafeText(subscriptionName, 80);
        var count = Math.Max(0, serverCount);
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return WindowsNotificationAreaBalloon.Show(
                    "Подписка обновлена",
                    $"«{safeName}»: серверов {count}.");
            }
            catch (Exception ex)
            {
                StartupLog.Write("Не удалось показать уведомление об обновлении подписки.", ex);
                return false;
            }
        }, cancellationToken);
    }

    public static void CheckAndNotify(
        IEnumerable<SubscriptionProfile> subscriptions,
        string dataDirectory)
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(dataDirectory);
        var statePath = Path.Combine(dataDirectory, StateFileName);
        var delivered = LoadDeliveredMarkers(statePath);
        var changed = false;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        foreach (var subscription in subscriptions)
        {
            var expiry = subscription.Usage?.ExpiresAtEpochSeconds;
            if (expiry is null or <= 0) continue;

            var remaining = expiry.Value - now;
            var milestone = remaining switch
            {
                <= 0 => ("expired", "Срок подписки закончился", $"Подписка «{SafeText(subscription.Name, 80)}» больше не действует."),
                <= 3600 => ("1h", "Подписка закончится в течение часа", $"Подписка «{SafeText(subscription.Name, 80)}» скоро закончится."),
                <= 86400 => ("24h", "Подписка закончится в течение 24 часов", $"Подписка «{SafeText(subscription.Name, 80)}» заканчивается в течение суток."),
                <= 259200 => ("3d", "Подписка закончится в течение 3 дней", $"Подписка «{SafeText(subscription.Name, 80)}» заканчивается в течение трёх дней."),
                _ => default
            };
            if (string.IsNullOrEmpty(milestone.Item1)) continue;

            var marker = $"{subscription.Id}:{milestone.Item1}:{expiry.Value}";
            if (delivered.Contains(marker)) continue;

            if (WindowsNotificationAreaBalloon.Show(milestone.Item2, milestone.Item3))
            {
                delivered.Add(marker);
                changed = true;
                StartupLog.Write($"Показано уведомление об окончании подписки «{subscription.Name}»: {milestone.Item1}.");
            }
        }

        if (changed) SaveDeliveredMarkers(statePath, delivered);
    }

    private static HashSet<string> LoadDeliveredMarkers(string path)
    {
        try
        {
            if (!File.Exists(path)) return new HashSet<string>(StringComparer.Ordinal);
            var markers = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(path)) ?? [];
            return new HashSet<string>(markers, StringComparer.Ordinal);
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось прочитать список уже отправленных уведомлений о подписках.", ex);
            return new HashSet<string>(StringComparer.Ordinal);
        }
    }

    private static void SaveDeliveredMarkers(string path, HashSet<string> markers)
    {
        try
        {
            var temporary = path + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(markers.Order(StringComparer.Ordinal).ToList()));
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось сохранить список отправленных уведомлений о подписках.", ex);
        }
    }

    private static string SafeText(string? value, int maximumLength)
    {
        var safe = (value ?? "Подписка").Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim();
        return safe.Length <= maximumLength ? safe : safe[..maximumLength];
    }
}

/// <summary>Uses the Windows notification-area balloon API, available to unpackaged desktop apps.</summary>
internal static class WindowsNotificationAreaBalloon
{
    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint NifInfo = 0x00000010;
    private const uint NiifInfo = 0x00000001;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint Size;
        public IntPtr WindowHandle;
        public uint Id;
        public uint Flags;
        public uint CallbackMessage;
        public IntPtr IconHandle;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Tip;
        public uint State;
        public uint StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Info;
        public uint TimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string InfoTitle;
        public uint InfoFlags;
        public Guid ItemGuid;
        public IntPtr BalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIcon(uint message, ref NotifyIconData data);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowEx(
        uint extendedStyle, string className, string windowName, uint style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu,
        IntPtr instance, IntPtr parameter);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyWindow(IntPtr windowHandle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string? moduleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIcon(IntPtr instance, IntPtr iconName);

    public static bool Show(string title, string message)
    {
        if (!OperatingSystem.IsWindows()) return false;
        var windowHandle = CreateWindowEx(
            0, "STATIC", "Tornex VPN notifications", 0,
            0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, GetModuleHandle(null), IntPtr.Zero);
        if (windowHandle == IntPtr.Zero) return false;

        var data = new NotifyIconData
        {
            Size = (uint)Marshal.SizeOf<NotifyIconData>(),
            WindowHandle = windowHandle,
            Id = unchecked((uint)HashCode.Combine(title, message, Environment.ProcessId)),
            Flags = NifIcon | NifTip,
            IconHandle = LoadIcon(IntPtr.Zero, new IntPtr(32516)),
            Tip = "Tornex VPN",
            Info = Truncate(message, 255),
            InfoTitle = Truncate(title, 63),
            InfoFlags = NiifInfo,
            TimeoutOrVersion = 8000
        };

        if (!Shell_NotifyIcon(NimAdd, ref data))
        {
            DestroyWindow(windowHandle);
            return false;
        }

        try
        {
            data.Flags = NifInfo;
            if (!Shell_NotifyIcon(NimModify, ref data)) return false;
            Thread.Sleep(TimeSpan.FromSeconds(8));
            return true;
        }
        finally
        {
            Shell_NotifyIcon(NimDelete, ref data);
            DestroyWindow(windowHandle);
        }
    }

    private static string Truncate(string value, int limit) =>
        value.Length <= limit ? value : value[..limit];
}
