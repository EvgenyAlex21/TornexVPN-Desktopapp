using System.Text.RegularExpressions;

namespace TornexVPN.Desktop.Core;

/// <summary>Android-compatible WIFI / LTE / MOBILE name tags used by profile filtering.</summary>
public static class NetworkProfileFilter
{
    private static readonly Regex NetworkTags = new(
        @"(?i)(?:^|[^A-Z0-9])(LTE|MOBILE|WIFI)(?:$|[^A-Z0-9])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static bool Matches(string profileName, string currentNetworkType)
    {
        var tags = NetworkTags.Matches(profileName ?? string.Empty)
            .Cast<Match>()
            .Select(match => match.Groups[1].Value.ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);

        if (tags.Count == 0 || currentNetworkType is not ("wifi" or "mobile")) return true;
        return currentNetworkType switch
        {
            "wifi" => tags.Contains("WIFI"),
            "mobile" => tags.Contains("LTE") || tags.Contains("MOBILE"),
            _ => true
        };
    }
}
