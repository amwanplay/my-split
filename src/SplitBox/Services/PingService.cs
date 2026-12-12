using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using SplitBox.Models;

namespace SplitBox.Services;

/// <summary>
/// Асинхронный сервис параллельного замера TCP-пинга до VPN-серверов
/// с ограничением конкурентности (SemaphoreSlim), таймаутом 2500 мс и поддержкой CancellationToken.
/// </summary>
public sealed class PingService
{
    public const int DefaultTimeoutMs = 2500;
    public const int DefaultMaxConcurrency = 12;

    /// <summary>
    /// Измеряет TCP-пинг (в миллисекундах) до одного сервера.
    /// Возвращает -1 при таймауте или недоступности сервера.
    /// </summary>
    public async Task<int> PingServerAsync(
        ServerProfile server,
        int timeoutMs = DefaultTimeoutMs,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);

        var clampedTimeoutMs = Math.Clamp(timeoutMs, 200, 30000);
        if (string.IsNullOrWhiteSpace(server.Address) || server.Port is < 1 or > 65535)
        {
            server.PingMs = -1;
            return -1;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linkedCts.CancelAfter(clampedTimeoutMs);

        var ip = await ResolvePreferredIpAsync(server.Address.Trim(), linkedCts.Token, cancellationToken)
            .ConfigureAwait(false);

        if (ip is null)
        {
            server.PingMs = -1;
            return -1;
        }

        var ping = await MeasureTcpConnectAsync(ip, server.Port, linkedCts.Token, cancellationToken)
            .ConfigureAwait(false);

        server.PingMs = ping;
        return ping;
    }

    /// <summary>
    /// Параллельно измеряет TCP-пинг для коллекции серверов с ограничением одновременных подключений.
    /// Обновляет ServerProfile.PingMs и вызывает onServerPinged по мере готовности каждого сервера.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, int>> PingAllAsync(
        IEnumerable<ServerProfile> servers,
        int maxConcurrency = DefaultMaxConcurrency,
        int timeoutMs = DefaultTimeoutMs,
        Action<ServerProfile, int>? onServerPinged = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(servers);

        var serverList = servers as IList<ServerProfile> ?? servers.ToList();
        var results = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);

        if (serverList.Count == 0)
        {
            return results;
        }

        var effectiveConcurrency = Math.Max(1, maxConcurrency);
        var clampedTimeoutMs = Math.Clamp(timeoutMs, 200, 30000);

        // Кэш DNS на время одного пакетного замера исключает повторные DNS-запросы к общим доменам.
        var dnsCache = new ConcurrentDictionary<string, Lazy<Task<IPAddress?>>>(StringComparer.OrdinalIgnoreCase);

        using var semaphore = new SemaphoreSlim(effectiveConcurrency, effectiveConcurrency);
        var tasks = new List<Task>(serverList.Count);

        foreach (var server in serverList)
        {
            tasks.Add(PingSingleInBatchAsync(
                server,
                semaphore,
                dnsCache,
                clampedTimeoutMs,
                results,
                onServerPinged,
                cancellationToken));
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return results;
    }

    private static async Task PingSingleInBatchAsync(
        ServerProfile server,
        SemaphoreSlim semaphore,
        ConcurrentDictionary<string, Lazy<Task<IPAddress?>>> dnsCache,
        int timeoutMs,
        ConcurrentDictionary<string, int> results,
        Action<ServerProfile, int>? onServerPinged,
        CancellationToken cancellationToken)
    {
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            int ping;
            if (string.IsNullOrWhiteSpace(server.Address) || server.Port is < 1 or > 65535)
            {
                ping = -1;
            }
            else
            {
                var host = server.Address.Trim();
                var ip = await GetOrResolveHostAsync(host, dnsCache, timeoutMs, cancellationToken)
                    .ConfigureAwait(false);

                if (ip is null)
                {
                    ping = -1;
                }
                else
                {
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    connectCts.CancelAfter(timeoutMs);

                    ping = await MeasureTcpConnectAsync(ip, server.Port, connectCts.Token, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            server.PingMs = ping;
            results[server.Id] = ping;
            onServerPinged?.Invoke(server, ping);
        }
        finally
        {
            semaphore.Release();
        }
    }

    private static Task<IPAddress?> GetOrResolveHostAsync(
        string host,
        ConcurrentDictionary<string, Lazy<Task<IPAddress?>>> dnsCache,
        int timeoutMs,
        CancellationToken batchCancellationToken)
    {
        if (IPAddress.TryParse(host, out var directIp))
        {
            return Task.FromResult<IPAddress?>(directIp);
        }

        var lazyTask = dnsCache.GetOrAdd(
            host,
            h => new Lazy<Task<IPAddress?>>(
                () => ResolveWithOwnTimeoutAsync(h, timeoutMs, batchCancellationToken),
                LazyThreadSafetyMode.ExecutionAndPublication));

        return lazyTask.Value;
    }

    private static async Task<IPAddress?> ResolveWithOwnTimeoutAsync(
        string host,
        int timeoutMs,
        CancellationToken batchCancellationToken)
    {
        using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(batchCancellationToken);
        dnsCts.CancelAfter(timeoutMs);

        return await ResolvePreferredIpAsync(host, dnsCts.Token, batchCancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<IPAddress?> ResolvePreferredIpAsync(
        string host,
        CancellationToken timeoutLinkedToken,
        CancellationToken callerToken)
    {
        if (IPAddress.TryParse(host, out var ip))
        {
            return ip;
        }

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, timeoutLinkedToken).ConfigureAwait(false);
            if (addresses.Length == 0)
            {
                return null;
            }

            // Предпочитаем IPv4, чтобы избежать ложных таймаутов в сетях без IPv6-маршрутизации.
            return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                   ?? addresses[0];
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static async Task<int> MeasureTcpConnectAsync(
        IPAddress ip,
        int port,
        CancellationToken timeoutLinkedToken,
        CancellationToken callerToken)
    {
        using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        var stopwatch = Stopwatch.StartNew();
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), timeoutLinkedToken).ConfigureAwait(false);
            stopwatch.Stop();
            return Math.Max(1, (int)Math.Round(stopwatch.Elapsed.TotalMilliseconds));
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            return -1;
        }
        catch (SocketException)
        {
            return -1;
        }
        catch (ObjectDisposedException)
        {
            return -1;
        }
    }
}
