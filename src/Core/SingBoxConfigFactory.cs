using TornexVPN.Desktop.Core.Engine;

namespace TornexVPN.Desktop.Core;

/// <summary>Совместимая обёртка: вся логика сборки конфигурации живёт в <see cref="SingBoxConfigBuilder"/> (перенос Android-билдера).</summary>
public static class SingBoxConfigFactory
{
    public static string Build(NodeProfile profile, AppSettings settings, BuildOptions? options = null) =>
        TornexVPN.Desktop.Core.Engine.SingBoxConfigBuilder.Build(profile, settings, options);
}
