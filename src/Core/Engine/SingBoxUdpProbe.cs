using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>
/// Real UDP-protocol probe for Hysteria2, TUIC and WireGuard profiles.
/// A temporary sing-box instance exposes a loopback SOCKS5 inbound; the probe then
/// completes an HTTPS request through that inbound. This tests handshake and data path,
/// unlike an arbitrary UDP datagram that most VPN servers are not required to answer.
/// </summary>
public static class SingBoxUdpProbe
{
    public static async Task<(long? Milliseconds, string Summary)> ProbeAsync(
        NodeProfile profile, AppSettings settings, TimeSpan timeout)
    {
        if (!OperatingSystem.IsWindows()) return (null, "UDP-проверка доступна только в Windows.");
        var binaryPath = Path.Combine(AppContext.BaseDirectory, "runtime", "sing-box.exe");
        if (!File.Exists(binaryPath)) return (null, "Не найден sing-box.exe для UDP-проверки.");
        if (!Uri.TryCreate(settings.PingTestUrl, UriKind.Absolute, out var testUri) ||
            !testUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(testUri.Host) || !string.IsNullOrEmpty(testUri.UserInfo))
            return (null, "Для UDP-проверки нужен корректный HTTPS URL без учётных данных.");

        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 3000, 30000);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
        var temporaryDirectory = Path.Combine(Path.GetTempPath(), "TornexUdpProbe", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporaryDirectory);
        Process? process = null;
        var log = new StringBuilder();
        try
        {
            var socksPort = FindFreePort();
            var configText = SingBoxConfigFactory.Build(profile, settings, new BuildOptions(temporaryDirectory));
            var config = JsonNode.Parse(configText) as JsonObject
                ?? throw new FormatException("sing-box UDP probe: итоговая конфигурация не является JSON-объектом.");
            ReplaceTunWithProbeSocks(config, socksPort, temporaryDirectory);
            var configPath = Path.Combine(temporaryDirectory, "udp-probe.json");
            await File.WriteAllTextAsync(configPath, config.ToJsonString(), new UTF8Encoding(false), cts.Token).ConfigureAwait(false);

            var check = await RunOneShotAsync(binaryPath, "check", configPath, cts.Token).ConfigureAwait(false);
            if (check.ExitCode != 0)
                throw new InvalidOperationException("sing-box отклонил временную UDP-конфигурацию: " + ShortOutput(check.Output));

            var startInfo = new ProcessStartInfo
            {
                FileName = binaryPath,
                WorkingDirectory = Path.GetDirectoryName(binaryPath)!,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            startInfo.ArgumentList.Add("run");
            startInfo.ArgumentList.Add("-c");
            startInfo.ArgumentList.Add(configPath);
            process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
            process.OutputDataReceived += (_, e) => AppendLog(log, e.Data);
            process.ErrorDataReceived += (_, e) => AppendLog(log, e.Data);
            if (!process.Start()) throw new InvalidOperationException("Не удалось запустить временный sing-box для UDP-проверки.");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            await WaitForSocksListenerAsync(socksPort, process, timeoutMs, cts.Token).ConfigureAwait(false);
            var started = Stopwatch.GetTimestamp();
            using var handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(Math.Min(timeoutMs, 8000)),
                UseCookies = false,
                UseProxy = false,
                AllowAutoRedirect = false,
                ConnectCallback = async (context, token) => await ConnectThroughSocks5Async(socksPort, context.DnsEndPoint.Host, context.DnsEndPoint.Port, token).ConfigureAwait(false)
            };
            using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            using var request = new HttpRequestMessage(HttpMethod.Get, testUri);
            request.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
            request.Headers.Pragma.ParseAdd("no-cache");
            request.Headers.UserAgent.ParseAdd("Tornex-UDP-Probe/1.0 Windows");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                throw new HttpRequestException($"HTTPS-проверка через UDP-профиль вернула HTTP {(int)response.StatusCode}.");

            // Consume a bounded amount of response data so a successful handshake/header
            // alone is not mistaken for a working UDP tunnel data path.
            await using (var body = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false))
            {
                var buffer = new byte[4096];
                var remaining = 64 * 1024;
                while (remaining > 0)
                {
                    var read = await body.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, remaining)), cts.Token).ConfigureAwait(false);
                    if (read <= 0) break;
                    remaining -= read;
                }
            }
            var elapsed = Math.Max(1, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return (elapsed, $"UDP-туннель подтверждён: HTTPS GET прошёл через {profile.Protocol}, {elapsed} мс");
        }
        catch (OperationCanceledException)
        {
            return (null, $"UDP-проверка не прошла: таймаут {timeoutMs} мс (рукопожатие или HTTPS через туннель не завершились).");
        }
        catch (Exception ex)
        {
            var details = ShortOutput(log.ToString());
            return (null, "UDP-проверка не прошла: " + ex.Message + (details.Length > 0 ? " · sing-box: " + details : ""));
        }
        finally
        {
            if (process is not null)
            {
                try
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
                    }
                }
                catch { }
                process.Dispose();
            }
            try { Directory.Delete(temporaryDirectory, recursive: true); } catch { }
        }
    }

    private static void ReplaceTunWithProbeSocks(JsonObject config, int socksPort, string temporaryDirectory)
    {
        // Probe runs beside the normal client. Replace every configured inbound, not only
        // TUN: local SOCKS/HTTP and imported Xray inbounds could otherwise bind occupied ports.
        // Any route rules targeting an old inbound are redirected to the temporary probe inlet.
        var inboundTags = (config["inbounds"] as JsonArray)?.OfType<JsonObject>()
            .Select(x => (string?)x["tag"]).OfType<string>()
            .Where(x => !string.IsNullOrWhiteSpace(x)).ToHashSet(StringComparer.Ordinal)
            ?? new HashSet<string>(StringComparer.Ordinal);
        config["inbounds"] = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "socks", ["tag"] = "tornex-udp-probe-in",
                ["listen"] = "127.0.0.1", ["listen_port"] = socksPort
            }
        };
        ReplaceInboundReferences(config, inboundTags, "tornex-udp-probe-in");
        if (config["experimental"] is JsonObject experimental)
        {
            experimental.Remove("clash_api");
            if (experimental["cache_file"] is JsonObject cache)
                cache["path"] = Path.Combine(temporaryDirectory, "probe-cache.db");
        }
    }

    private static void ReplaceInboundReferences(JsonNode? node, HashSet<string> oldTags, string newTag)
    {
        if (node is JsonObject obj)
        {
            if (obj["inbound"] is JsonValue inbound && inbound.TryGetValue<string>(out var value) && oldTags.Contains(value))
                obj["inbound"] = newTag;
            else if (obj["inbound"] is JsonArray array)
            {
                for (var i = 0; i < array.Count; i++)
                    if (array[i] is JsonValue v && v.TryGetValue<string>(out var tag) && oldTags.Contains(tag)) array[i] = newTag;
            }
            foreach (var child in obj.Select(x => x.Value).Where(x => x is not null)) ReplaceInboundReferences(child, oldTags, newTag);
        }
        else if (node is JsonArray arr)
        {
            foreach (var child in arr.Where(x => x is not null)) ReplaceInboundReferences(child, oldTags, newTag);
        }
    }

    private static async Task<Stream> ConnectThroughSocks5Async(int proxyPort, string destinationHost, int destinationPort, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, proxyPort), ct).ConfigureAwait(false);
            var stream = new NetworkStream(socket, ownsSocket: true);
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);
            var greeting = new byte[2];
            await ReadExactlyAsync(stream, greeting, ct).ConfigureAwait(false);
            if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("Локальный SOCKS5 не принял метод без авторизации.");

            byte[] request;
            if (IPAddress.TryParse(destinationHost, out var ip))
            {
                var address = ip.GetAddressBytes();
                request = new byte[4 + address.Length + 2];
                request[0] = 5; request[1] = 1; request[2] = 0; request[3] = address.Length == 4 ? (byte)1 : (byte)4;
                Buffer.BlockCopy(address, 0, request, 4, address.Length);
                request[^2] = (byte)(destinationPort >> 8); request[^1] = (byte)destinationPort;
            }
            else
            {
                string asciiHost;
                try { asciiHost = new System.Globalization.IdnMapping().GetAscii(destinationHost.TrimEnd('.')); }
                catch (ArgumentException ex) { throw new IOException("Недопустимое доменное имя для SOCKS5 CONNECT.", ex); }
                var hostBytes = Encoding.ASCII.GetBytes(asciiHost);
                if (hostBytes.Length is < 1 or > 255) throw new IOException("Недопустимое доменное имя для SOCKS5 CONNECT.");
                request = new byte[5 + hostBytes.Length + 2];
                request[0] = 5; request[1] = 1; request[2] = 0; request[3] = 3; request[4] = (byte)hostBytes.Length;
                Buffer.BlockCopy(hostBytes, 0, request, 5, hostBytes.Length);
                request[^2] = (byte)(destinationPort >> 8); request[^1] = (byte)destinationPort;
            }
            await stream.WriteAsync(request, ct).ConfigureAwait(false);
            var reply = new byte[4];
            await ReadExactlyAsync(stream, reply, ct).ConfigureAwait(false);
            if (reply[0] != 5 || reply[1] != 0) throw new IOException($"SOCKS5 CONNECT отклонён (код {reply[1]}).");
            var remainderLength = reply[3] switch { 1 => 4, 4 => 16, 3 => 1, _ => throw new IOException("Некорректный SOCKS5 address type.") };
            var remainder = new byte[remainderLength];
            await ReadExactlyAsync(stream, remainder, ct).ConfigureAwait(false);
            if (reply[3] == 3)
            {
                var domain = new byte[remainder[0] + 2];
                await ReadExactlyAsync(stream, domain, ct).ConfigureAwait(false);
            }
            else
            {
                var port = new byte[2];
                await ReadExactlyAsync(stream, port, ct).ConfigureAwait(false);
            }
            return stream;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..], ct).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("SOCKS5-сервер закрыл соединение во время рукопожатия.");
            offset += read;
        }
    }

    private static async Task WaitForSocksListenerAsync(int port, Process process, int timeoutMs, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow.AddMilliseconds(Math.Min(timeoutMs, 10000));
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (process.HasExited) throw new InvalidOperationException($"sing-box завершился до запуска SOCKS5 (код {process.ExitCode}).");
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
                return;
            }
            catch (SocketException) { }
            await Task.Delay(100, ct).ConfigureAwait(false);
        }
        throw new TimeoutException("Локальный SOCKS5 sing-box не начал принимать соединения.");
    }

    private static async Task<(int ExitCode, string Output)> RunOneShotAsync(string binary, string command, string configPath, CancellationToken ct)
    {
        var info = new ProcessStartInfo
        {
            FileName = binary, WorkingDirectory = Path.GetDirectoryName(binary)!,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        info.ArgumentList.Add(command);
        info.ArgumentList.Add("-c");
        info.ArgumentList.Add(configPath);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить проверку sing-box.");
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(ct);
            var stderr = process.StandardError.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            return (process.ExitCode, (await stdout.ConfigureAwait(false)) + Environment.NewLine + (await stderr.ConfigureAwait(false)));
        }
        catch
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
                }
            }
            catch { }
            throw;
        }
    }

    private static int FindFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    private static void AppendLog(StringBuilder builder, string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        lock (builder)
        {
            builder.AppendLine(line);
            if (builder.Length > 6000) builder.Remove(0, builder.Length - 6000);
        }
    }

    private static string ShortOutput(string value) => string.Join(" ", value.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).TakeLast(4)).Trim();
}
