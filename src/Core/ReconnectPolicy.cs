using System;

namespace TornexVPN.Desktop.Core;

/// <summary>Retry timing mirrored from the Android ReconnectPolicy.</summary>
public static class ReconnectPolicy
{
    public const int MaximumRetries = 5;

    private static readonly TimeSpan[] RetryDelays =
    [
        TimeSpan.FromSeconds(1),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(4),
        TimeSpan.FromSeconds(8),
        TimeSpan.FromSeconds(16)
    ];

    public static TimeSpan Delay(int retryNumber)
    {
        if (retryNumber is < 1 or > MaximumRetries)
            throw new ArgumentOutOfRangeException(nameof(retryNumber), $"Retry number must be between 1 and {MaximumRetries}.");

        return RetryDelays[retryNumber - 1];
    }

    public static bool ShouldRetry(int retriesScheduled, bool enabled, bool userRequestedStop) =>
        enabled && !userRequestedStop && retriesScheduled < MaximumRetries;
}
