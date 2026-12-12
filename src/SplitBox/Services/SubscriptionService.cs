using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using SplitBox.Models;

namespace SplitBox.Services;

/// <summary>
/// Результат загрузки и разбора подписки или одиночной прокси-ссылки.
/// </summary>
public sealed class SubscriptionFetchResult
{
    public IReadOnlyList<ServerProfile> Servers { get; init; } = Array.Empty<ServerProfile>();

    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    public string? ProfileTitle { get; init; }

    public long? UploadBytes { get; init; }

    public long? DownloadBytes { get; init; }

    public long? TotalBytes { get; init; }

    public long? ExpireUnix { get; init; }

    public string DetectedFormat { get; init; } = "unknown";
}

/// <summary>
/// Сервис загрузки подписок по HTTP(S), автоопределения формата (Base64 / текст / sing-box JSON),
/// разбора заголовков subscription-userinfo и profile-title, а также прямого импорта одиночных ссылок.
/// </summary>
public sealed class SubscriptionService : IDisposable
{
    public const string DefaultUserAgent = "v2rayN/7.12";

    private const int DefaultRequestTimeoutSeconds = 25;
    private const int MaxResponseBytes = 10 * 1024 * 1024; // 10 МБ

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly LinkParser _linkParser;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly Action<string>? _warningLogger;
    private int _disposed;

    public SubscriptionService(
        LinkParser? linkParser = null,
        HttpClient? httpClient = null,
        Action<string>? warningLogger = null)
    {
        _warningLogger = warningLogger;
        _linkParser = linkParser ?? new LinkParser(warningLogger);

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.All,
                ConnectTimeout = TimeSpan.FromSeconds(15),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AllowAutoRedirect = true,
                MaxAutomaticRedirections = 5
            };

            _httpClient = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(DefaultRequestTimeoutSeconds)
            };
            _ownsHttpClient = true;
        }
    }

    /// <summary>
    /// Загружает и парсит подписку, обновляя её метаданные (LastUpdated, квоты трафика, название).
    /// Если в Url указана одиночная прокси-ссылка, разбирает её напрямую без HTTP-запроса.
    /// </summary>
    public async Task<SubscriptionFetchResult> FetchAsync(
        Subscription subscription,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(subscription);

        var url = subscription.Url?.Trim();
        if (string.IsNullOrEmpty(url))
        {
            throw new ArgumentException("URL подписки не может быть пустым.", nameof(subscription));
        }

        // Прямой импорт, если в поле подписки передана одиночная прокси-ссылка.
        if (LinkParser.IsSupportedUri(url))
        {
            var directResult = ParseContent(url, subscription.Id);
            subscription.LastUpdated = DateTimeOffset.UtcNow;
            if (string.IsNullOrWhiteSpace(subscription.Name) && directResult.Servers.Count > 0)
            {
                subscription.Name = directResult.Servers[0].Name;
            }

            return directResult;
        }

        var result = await FetchUrlAsync(
            url,
            subscription.Id,
            subscription.UserAgent,
            cancellationToken).ConfigureAwait(false);

        subscription.LastUpdated = DateTimeOffset.UtcNow;

        if (result.UploadBytes.HasValue)
        {
            subscription.UploadBytes = result.UploadBytes.Value;
        }

        if (result.DownloadBytes.HasValue)
        {
            subscription.DownloadBytes = result.DownloadBytes.Value;
        }

        if (result.TotalBytes.HasValue)
        {
            subscription.TotalBytes = result.TotalBytes.Value;
        }

        if (result.ExpireUnix.HasValue)
        {
            subscription.ExpireUnix = result.ExpireUnix.Value;
        }

        if (string.IsNullOrWhiteSpace(subscription.Name) && !string.IsNullOrWhiteSpace(result.ProfileTitle))
        {
            subscription.Name = result.ProfileTitle;
        }

        return result;
    }

    /// <summary>
    /// Универсальный импорт из произвольного ввода пользователя:
    /// HTTP(S)-ссылка на подписку, одиночная прокси-ссылка, список ссылок, Base64 или JSON sing-box.
    /// </summary>
    public Task<SubscriptionFetchResult> ImportAsync(
        string input,
        string? subscriptionId = null,
        string? userAgent = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(input))
        {
            return Task.FromResult(new SubscriptionFetchResult
            {
                DetectedFormat = "empty"
            });
        }

        var trimmed = input.TrimStart('\uFEFF').Trim();
        var isSingleLine = !trimmed.Contains('\n') && !trimmed.Contains('\r');

        if (isSingleLine && IsHttpUrl(trimmed))
        {
            return FetchUrlAsync(trimmed, subscriptionId, userAgent, cancellationToken);
        }

        return Task.FromResult(ParseContent(trimmed, subscriptionId));
    }

    /// <summary>
    /// Скачивает подписку по HTTP(S)-адресу и разбирает заголовки + тело ответа.
    /// </summary>
    public async Task<SubscriptionFetchResult> FetchUrlAsync(
        string url,
        string? subscriptionId = null,
        string? userAgent = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException($"Некорректный HTTP(S) URL подписки: '{url}'.", nameof(url));
        }

        var effectiveUserAgent = string.IsNullOrWhiteSpace(userAgent)
            ? DefaultUserAgent
            : userAgent.Trim();

        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.TryAddWithoutValidation("User-Agent", effectiveUserAgent);
        request.Headers.TryAddWithoutValidation("Accept", "*/*");

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        response.EnsureSuccessStatusCode();

        var profileTitle = ExtractProfileTitle(response);
        var (upload, download, total, expire) = ExtractSubscriptionUserInfo(response);

        var body = await ReadContentBoundedAsync(response.Content, MaxResponseBytes, cancellationToken)
            .ConfigureAwait(false);

        var parsed = ParseContent(body, subscriptionId);

        return new SubscriptionFetchResult
        {
            Servers = parsed.Servers,
            Warnings = parsed.Warnings,
            DetectedFormat = parsed.DetectedFormat,
            ProfileTitle = profileTitle,
            UploadBytes = upload,
            DownloadBytes = download,
            TotalBytes = total,
            ExpireUnix = expire
        };
    }

    /// <summary>
    /// Разбирает тело подписки или прямой ввод с автоопределением формата:
    /// одиночная ссылка / sing-box JSON / список ссылок / Base64 (в т.ч. URL-safe без padding).
    /// </summary>
    public SubscriptionFetchResult ParseContent(string content, string? subscriptionId = null)
    {
        var warnings = new List<string>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return new SubscriptionFetchResult
            {
                DetectedFormat = "empty"
            };
        }

        var trimmed = content.TrimStart('\uFEFF').Trim();
        var isSingleLine = !trimmed.Contains('\n') && !trimmed.Contains('\r');

        // 1. Одиночная прокси-ссылка
        if (isSingleLine && LinkParser.IsSupportedUri(trimmed))
        {
            var single = _linkParser.ParseLink(trimmed, subscriptionId, out var warning);
            if (single is not null)
            {
                return new SubscriptionFetchResult
                {
                    Servers = [single],
                    Warnings = warnings,
                    DetectedFormat = "single-link"
                };
            }

            if (!string.IsNullOrEmpty(warning))
            {
                warnings.Add(warning);
                EmitWarning(warning);
            }

            return new SubscriptionFetchResult
            {
                Servers = Array.Empty<ServerProfile>(),
                Warnings = warnings,
                DetectedFormat = "single-link"
            };
        }

        // 2. Готовый sing-box JSON
        if ((trimmed.StartsWith('{') || trimmed.StartsWith('[')) &&
            TryParseSingBoxJson(trimmed, subscriptionId, warnings, out var jsonServers))
        {
            return new SubscriptionFetchResult
            {
                Servers = jsonServers,
                Warnings = warnings,
                DetectedFormat = "sing-box-json"
            };
        }

        // 3. Обычный текстовый список ссылок
        if (LinkParser.ContainsAnySupportedScheme(trimmed))
        {
            var lines = SplitLines(trimmed);
            var plainServers = _linkParser.ParseLinks(lines, subscriptionId, warnings);
            return new SubscriptionFetchResult
            {
                Servers = plainServers,
                Warnings = warnings,
                DetectedFormat = "plain-links"
            };
        }

        // 4. Base64 (стандартный, URL-safe, с отсутствующим padding '=')
        if (LinkParser.TryDecodeBase64ToUtf8(trimmed, out var decoded))
        {
            var decodedTrimmed = decoded.Trim();

            if ((decodedTrimmed.StartsWith('{') || decodedTrimmed.StartsWith('[')) &&
                TryParseSingBoxJson(decodedTrimmed, subscriptionId, warnings, out var base64JsonServers))
            {
                return new SubscriptionFetchResult
                {
                    Servers = base64JsonServers,
                    Warnings = warnings,
                    DetectedFormat = "base64-sing-box-json"
                };
            }

            var decodedLines = SplitLines(decodedTrimmed);
            var base64Servers = _linkParser.ParseLinks(decodedLines, subscriptionId, warnings);
            return new SubscriptionFetchResult
            {
                Servers = base64Servers,
                Warnings = warnings,
                DetectedFormat = "base64-links"
            };
        }

        // 5. Фолбэк: пробуем построчно, чтобы зафиксировать конкретные предупреждения по строкам
        var fallbackServers = _linkParser.ParseLinks(SplitLines(trimmed), subscriptionId, warnings);
        return new SubscriptionFetchResult
        {
            Servers = fallbackServers,
            Warnings = warnings,
            DetectedFormat = "unknown"
        };
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    private bool TryParseSingBoxJson(
        string jsonText,
        string? subscriptionId,
        List<string> warnings,
        out IReadOnlyList<ServerProfile> servers)
    {
        servers = Array.Empty<ServerProfile>();

        try
        {
            using var doc = JsonDocument.Parse(jsonText, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip
            });

            var root = doc.RootElement;
            var parsedList = new List<ServerProfile>();

            if (root.ValueKind == JsonValueKind.Object)
            {
                if (root.TryGetProperty("outbounds", out var outboundsProp) &&
                    outboundsProp.ValueKind == JsonValueKind.Array)
                {
                    ParseOutboundArray(outboundsProp, subscriptionId, parsedList, warnings);
                    servers = parsedList;
                    return true;
                }

                if (root.TryGetProperty("type", out _))
                {
                    ParseSingleSingBoxOutbound(root, subscriptionId, parsedList, warnings);
                    servers = parsedList;
                    return true;
                }

                return false;
            }

            if (root.ValueKind == JsonValueKind.Array)
            {
                ParseOutboundArray(root, subscriptionId, parsedList, warnings);
                servers = parsedList;
                return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private void ParseOutboundArray(
        JsonElement arrayElement,
        string? subscriptionId,
        List<ServerProfile> target,
        List<string> warnings)
    {
        foreach (var item in arrayElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            ParseSingleSingBoxOutbound(item, subscriptionId, target, warnings);
        }
    }

    private void ParseSingleSingBoxOutbound(
        JsonElement outbound,
        string? subscriptionId,
        List<ServerProfile> target,
        List<string> warnings)
    {
        var type = GetJsonString(outbound, "type")?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(type))
        {
            return;
        }

        // Служебные outbounds sing-box пропускаем без предупреждений.
        if (type is "direct" or "block" or "dns" or "selector" or "urltest")
        {
            return;
        }

        ProxyProtocol protocol;
        switch (type)
        {
            case "vless":
                protocol = ProxyProtocol.Vless;
                break;
            case "vmess":
                protocol = ProxyProtocol.Vmess;
                break;
            case "trojan":
                protocol = ProxyProtocol.Trojan;
                break;
            case "shadowsocks":
                protocol = ProxyProtocol.Shadowsocks;
                break;
            case "hysteria2":
                protocol = ProxyProtocol.Hysteria2;
                break;
            default:
                var unsupportedMsg = $"sing-box JSON: неподдерживаемый тип outbound '{type}', пропущен.";
                warnings.Add(unsupportedMsg);
                EmitWarning(unsupportedMsg);
                return;
        }

        var tag = GetJsonString(outbound, "tag")?.Trim();
        var server = GetJsonString(outbound, "server")?.Trim();
        var port = GetJsonInt(outbound, "server_port");

        string? portHopping = null;
        if (outbound.TryGetProperty("server_ports", out var serverPortsProp) &&
            serverPortsProp.ValueKind == JsonValueKind.Array)
        {
            var ranges = new List<string>();
            foreach (var pElem in serverPortsProp.EnumerateArray())
            {
                if (pElem.ValueKind == JsonValueKind.String)
                {
                    var rangeVal = pElem.GetString()?.Trim();
                    if (!string.IsNullOrEmpty(rangeVal))
                    {
                        ranges.Add(rangeVal.Replace(':', '-'));
                    }
                }
            }

            if (ranges.Count > 0)
            {
                portHopping = string.Join(',', ranges);
                if (port is null or <= 0)
                {
                    var firstToken = ranges[0].Split('-', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (int.TryParse(firstToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedFirstPort))
                    {
                        port = parsedFirstPort;
                    }
                }
            }
        }

        if (string.IsNullOrWhiteSpace(server) || port is null or < 1 or > 65535)
        {
            var invalidMsg = $"sing-box JSON ({tag ?? type}): некорректный адрес или порт сервера, пропущен.";
            warnings.Add(invalidMsg);
            EmitWarning(invalidMsg);
            return;
        }

        var profile = new ServerProfile
        {
            SubscriptionId = subscriptionId,
            Protocol = protocol,
            Name = !string.IsNullOrWhiteSpace(tag) ? tag : $"{server}:{port.Value}",
            Address = server,
            Port = port.Value,
            RawUri = outbound.GetRawText(),
            Uuid = GetJsonString(outbound, "uuid")?.Trim(),
            Password = GetJsonString(outbound, "password"),
            Flow = GetJsonString(outbound, "flow")?.Trim(),
            Method = protocol == ProxyProtocol.Vmess
                ? (GetJsonString(outbound, "security")?.Trim() ?? "auto")
                : GetJsonString(outbound, "method")?.Trim(),
            AlterId = Math.Max(0, GetJsonInt(outbound, "alter_id") ?? 0),
            PacketEncoding = GetJsonString(outbound, "packet_encoding")?.Trim(),
            Plugin = GetJsonString(outbound, "plugin")?.Trim(),
            PluginOptions = GetJsonString(outbound, "plugin_opts")?.Trim(),
            UpMbps = GetJsonInt(outbound, "up_mbps"),
            DownMbps = GetJsonInt(outbound, "down_mbps"),
            PortHopping = portHopping,
            HopInterval = GetJsonString(outbound, "hop_interval")?.Trim(),
            Network = protocol == ProxyProtocol.Hysteria2 ? "udp" : "tcp"
        };

        // Hysteria2 obfs
        if (outbound.TryGetProperty("obfs", out var obfsProp) && obfsProp.ValueKind == JsonValueKind.Object)
        {
            profile.ObfsType = GetJsonString(obfsProp, "type")?.Trim();
            profile.ObfsPassword = GetJsonString(obfsProp, "password");
        }

        // TLS / uTLS / Reality
        if (outbound.TryGetProperty("tls", out var tlsProp) && tlsProp.ValueKind == JsonValueKind.Object)
        {
            var tlsEnabled = GetJsonBool(tlsProp, "enabled");
            profile.TlsEnabled = tlsEnabled;
            profile.ServerName = GetJsonString(tlsProp, "server_name")?.Trim();
            profile.AllowInsecure = GetJsonBool(tlsProp, "insecure");

            if (tlsProp.TryGetProperty("alpn", out var alpnProp) && alpnProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in alpnProp.EnumerateArray())
                {
                    if (a.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(a.GetString()))
                    {
                        profile.Alpn.Add(a.GetString()!.Trim());
                    }
                }
            }

            if (tlsProp.TryGetProperty("utls", out var utlsProp) && utlsProp.ValueKind == JsonValueKind.Object)
            {
                if (!utlsProp.TryGetProperty("enabled", out var utlsEnabled) || utlsEnabled.ValueKind != JsonValueKind.False)
                {
                    profile.Fingerprint = GetJsonString(utlsProp, "fingerprint")?.Trim();
                }
            }

            if (tlsProp.TryGetProperty("reality", out var realityProp) && realityProp.ValueKind == JsonValueKind.Object)
            {
                var realityEnabled = GetJsonBool(realityProp, "enabled");
                profile.RealityEnabled = realityEnabled;
                profile.RealityPublicKey = GetJsonString(realityProp, "public_key")?.Trim();
                profile.RealityShortId = GetJsonString(realityProp, "short_id")?.Trim();
            }

            profile.Security = profile.RealityEnabled
                ? "reality"
                : (profile.TlsEnabled ? "tls" : "none");
        }
        else if (protocol == ProxyProtocol.Hysteria2)
        {
            profile.TlsEnabled = true;
            profile.Security = "tls";
        }

        // Transport (ws / grpc / httpupgrade / http / xhttp)
        if (outbound.TryGetProperty("transport", out var transportProp) &&
            transportProp.ValueKind == JsonValueKind.Object)
        {
            var tType = LinkParser.NormalizeTransportType(GetJsonString(transportProp, "type"));
            profile.Network = tType;
            profile.TransportPath = GetJsonString(transportProp, "path")?.Trim();
            profile.GrpcServiceName = GetJsonString(transportProp, "service_name")?.Trim();
            profile.WsMaxEarlyData = Math.Max(0, GetJsonInt(transportProp, "max_early_data") ?? 0);
            profile.WsEarlyDataHeaderName = GetJsonString(transportProp, "early_data_header_name")?.Trim();
            profile.XhttpMode = GetJsonString(transportProp, "mode")?.Trim();

            if (transportProp.TryGetProperty("extra", out var extraProp) &&
                extraProp.ValueKind is JsonValueKind.Object or JsonValueKind.String)
            {
                profile.XhttpExtra = extraProp.ValueKind == JsonValueKind.String
                    ? extraProp.GetString()
                    : extraProp.GetRawText();
            }

            // Host может быть в transport.host (строка или массив) или в transport.headers.Host
            if (transportProp.TryGetProperty("host", out var hostProp))
            {
                if (hostProp.ValueKind == JsonValueKind.String)
                {
                    profile.TransportHost = hostProp.GetString()?.Trim();
                }
                else if (hostProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var h in hostProp.EnumerateArray())
                    {
                        if (h.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(h.GetString()))
                        {
                            profile.TransportHost = h.GetString()!.Trim();
                            break;
                        }
                    }
                }
            }

            if (string.IsNullOrEmpty(profile.TransportHost) &&
                transportProp.TryGetProperty("headers", out var headersProp) &&
                headersProp.ValueKind == JsonValueKind.Object)
            {
                foreach (var hdr in headersProp.EnumerateObject())
                {
                    if (hdr.Name.Equals("Host", StringComparison.OrdinalIgnoreCase))
                    {
                        if (hdr.Value.ValueKind == JsonValueKind.String)
                        {
                            profile.TransportHost = hdr.Value.GetString()?.Trim();
                        }
                        else if (hdr.Value.ValueKind == JsonValueKind.Array)
                        {
                            profile.TransportHost = hdr.Value.EnumerateArray()
                                .FirstOrDefault(v => v.ValueKind == JsonValueKind.String)
                                .GetString()?.Trim();
                        }
                        break;
                    }
                }
            }
        }

        profile.Normalize();
        target.Add(profile);
    }

    private static (long? Upload, long? Download, long? Total, long? Expire) ExtractSubscriptionUserInfo(
        HttpResponseMessage response)
    {
        if (!TryGetHeaderValue(response, "subscription-userinfo", out var headerValue) ||
            string.IsNullOrWhiteSpace(headerValue))
        {
            return (null, null, null, null);
        }

        long? upload = null;
        long? download = null;
        long? total = null;
        long? expire = null;

        foreach (var part in headerValue.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eqIdx = part.IndexOf('=');
            if (eqIdx <= 0)
            {
                continue;
            }

            var key = part[..eqIdx].Trim().ToLowerInvariant();
            var rawVal = part[(eqIdx + 1)..].Trim();
            if (!TryParseFlexibleLong(rawVal, out var parsedValue))
            {
                continue;
            }

            switch (key)
            {
                case "upload":
                    upload = Math.Max(0L, parsedValue);
                    break;
                case "download":
                    download = Math.Max(0L, parsedValue);
                    break;
                case "total":
                    total = Math.Max(0L, parsedValue);
                    break;
                case "expire":
                    expire = Math.Max(0L, parsedValue);
                    break;
            }
        }

        return (upload, download, total, expire);
    }

    private static string? ExtractProfileTitle(HttpResponseMessage response)
    {
        if (TryGetHeaderValue(response, "profile-title", out var rawTitle) &&
            !string.IsNullOrWhiteSpace(rawTitle))
        {
            return DecodeProfileTitle(rawTitle);
        }

        var disposition = response.Content.Headers.ContentDisposition;
        var fileName = disposition?.FileNameStar ?? disposition?.FileName;
        if (!string.IsNullOrWhiteSpace(fileName))
        {
            var cleaned = fileName.Trim().Trim('"');
            cleaned = Path.GetFileNameWithoutExtension(cleaned);
            if (!string.IsNullOrWhiteSpace(cleaned))
            {
                return DecodeProfileTitle(cleaned);
            }
        }

        return null;
    }

    private static string DecodeProfileTitle(string rawTitle)
    {
        var trimmed = rawTitle.Trim();

        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            var encoded = trimmed["base64:".Length..].Trim();
            if (LinkParser.TryDecodeBase64ToUtf8(encoded, out var decodedBase64) &&
                !string.IsNullOrWhiteSpace(decodedBase64))
            {
                return decodedBase64.Trim();
            }
        }

        if (trimmed.Contains('%'))
        {
            trimmed = LinkParser.SafeUnescapeDataString(trimmed).Trim();
        }

        // HttpClient читает сырые не-ASCII заголовки как Latin-1: пытаемся корректно восстановить UTF-8.
        if (trimmed.Any(ch => ch > 127 && ch <= 255))
        {
            try
            {
                var latin1Bytes = Encoding.Latin1.GetBytes(trimmed);
                var utf8Text = StrictUtf8.GetString(latin1Bytes);
                if (!string.IsNullOrWhiteSpace(utf8Text))
                {
                    return utf8Text.Trim();
                }
            }
            catch (DecoderFallbackException)
            {
                // Невалидный UTF-8 — оставляем исходную строку.
            }
        }

        return trimmed;
    }

    private static bool TryGetHeaderValue(HttpResponseMessage response, string headerName, out string? value)
    {
        if (response.Headers.TryGetValues(headerName, out var values))
        {
            value = values.FirstOrDefault();
            return true;
        }

        if (response.Content.Headers.TryGetValues(headerName, out var contentValues))
        {
            value = contentValues.FirstOrDefault();
            return true;
        }

        value = null;
        return false;
    }

    private static async Task<string> ReadContentBoundedAsync(
        HttpContent content,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > 0 and var declaredLength && declaredLength > maxBytes)
        {
            throw new InvalidOperationException(
                $"Размер ответа подписки превышает допустимый лимит ({maxBytes / (1024 * 1024)} МБ).");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var memory = new MemoryStream();
        var buffer = new byte[16384];
        var totalRead = 0;

        while (true)
        {
            var bytesRead = await stream
                .ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                .ConfigureAwait(false);

            if (bytesRead == 0)
            {
                break;
            }

            totalRead += bytesRead;
            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException(
                    $"Размер ответа подписки превышает допустимый лимит ({maxBytes / (1024 * 1024)} МБ).");
            }

            memory.Write(buffer, 0, bytesRead);
        }

        return Encoding.UTF8.GetString(memory.GetBuffer(), 0, (int)memory.Length);
    }

    private static bool IsHttpUrl(string value)
    {
        return value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
               value.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    }

    private static string[] SplitLines(string text)
    {
        return text.Split(["\r\n", "\n", "\r"], StringSplitOptions.RemoveEmptyEntries);
    }

    private static bool TryParseFlexibleLong(string raw, out long value)
    {
        if (long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
        {
            return true;
        }

        if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var dbl) &&
            !double.IsNaN(dbl) && !double.IsInfinity(dbl) &&
            dbl >= long.MinValue && dbl <= long.MaxValue)
        {
            value = (long)Math.Round(dbl);
            return true;
        }

        value = 0;
        return false;
    }

    private static string? GetJsonString(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.String => prop.GetString(),
            JsonValueKind.Number => prop.GetRawText(),
            _ => null
        };
    }

    private static int? GetJsonInt(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var num))
        {
            return num;
        }

        if (prop.ValueKind == JsonValueKind.String &&
            int.TryParse(prop.GetString()?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
        {
            return parsed;
        }

        return null;
    }

    private static bool GetJsonBool(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return false;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.Number => prop.TryGetInt32(out var n) && n != 0,
            JsonValueKind.String => prop.GetString()?.Trim().ToLowerInvariant() is "1" or "true" or "yes",
            _ => false
        };
    }

    private void EmitWarning(string message)
    {
        Trace.TraceWarning($"[SubscriptionService] {message}");
        _warningLogger?.Invoke(message);
    }
}
