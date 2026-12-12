using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using SplitBox.Models;

namespace SplitBox.Services;

/// <summary>
/// Надёжный парсер прокси-ссылок VLESS, VMess, Trojan, Shadowsocks (обычный и SIP002) и Hysteria2.
/// Битые и неподдерживаемые строки пропускаются с записью предупреждения без прерывания импорта.
/// </summary>
public sealed class LinkParser
{
    private static readonly string[] SupportedSchemes =
    [
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria2://",
        "hy2://"
    ];

    private readonly Action<string>? _warningLogger;

    public LinkParser(Action<string>? warningLogger = null)
    {
        _warningLogger = warningLogger;
    }

    /// <summary>
    /// Проверяет, начинается ли строка с поддерживаемой схемы прокси-ссылки.
    /// </summary>
    public static bool IsSupportedUri(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.TrimStart('\uFEFF').Trim();
        foreach (var scheme in SupportedSchemes)
        {
            if (trimmed.StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Проверяет, содержит ли текст хотя бы одну поддерживаемую схему прокси-ссылки.
    /// </summary>
    public static bool ContainsAnySupportedScheme(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (var scheme in SupportedSchemes)
        {
            if (text.Contains(scheme, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Парсит набор строк в список профилей серверов. Некорректные строки пропускаются с предупреждением.
    /// </summary>
    public IReadOnlyList<ServerProfile> ParseLinks(
        IEnumerable<string> lines,
        string? subscriptionId = null,
        IList<string>? warnings = null)
    {
        ArgumentNullException.ThrowIfNull(lines);

        var profiles = new List<ServerProfile>();
        var lineNumber = 0;

        foreach (var rawLine in lines)
        {
            lineNumber++;
            var trimmed = rawLine?.TrimStart('\uFEFF').Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#') || trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            var profile = ParseLink(trimmed, subscriptionId, out var warning);
            if (profile is not null)
            {
                profiles.Add(profile);
            }
            else if (!string.IsNullOrEmpty(warning))
            {
                var numberedWarning = $"Строка {lineNumber}: {warning}";
                warnings?.Add(numberedWarning);
                EmitWarning(numberedWarning);
            }
        }

        return profiles;
    }

    /// <summary>
    /// Парсит одиночную прокси-ссылку. В случае ошибки возвращает null и заполняет warning.
    /// </summary>
    public ServerProfile? ParseLink(string rawLine, string? subscriptionId, out string? warning)
    {
        warning = null;

        if (string.IsNullOrWhiteSpace(rawLine))
        {
            return null;
        }

        var trimmed = rawLine.TrimStart('\uFEFF').Trim();
        if (trimmed.StartsWith('#') || trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            ServerProfile? profile;

            if (trimmed.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
            {
                profile = ParseVless(trimmed, out warning);
            }
            else if (trimmed.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            {
                profile = ParseVmess(trimmed, out warning);
            }
            else if (trimmed.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
            {
                profile = ParseTrojan(trimmed, out warning);
            }
            else if (trimmed.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
            {
                profile = ParseShadowsocks(trimmed, out warning);
            }
            else if (trimmed.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) ||
                     trimmed.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase))
            {
                profile = ParseHysteria2(trimmed, out warning);
            }
            else
            {
                var schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
                warning = schemeEnd > 0
                    ? $"Неподдерживаемый протокол '{trimmed[..schemeEnd]}://'."
                    : $"Нераспознанная строка ссылки: '{TruncateForLog(trimmed)}'.";
                return null;
            }

            if (profile is null)
            {
                warning ??= $"Не удалось разобрать ссылку: '{TruncateForLog(trimmed)}'.";
                return null;
            }

            profile.SubscriptionId = subscriptionId;
            profile.RawUri = trimmed;
            profile.Normalize();
            return profile;
        }
        catch (Exception ex)
        {
            warning = $"Ошибка разбора ссылки '{TruncateForLog(trimmed)}': {ex.Message}";
            return null;
        }
    }

    private static ServerProfile? ParseVless(string uri, out string? error)
    {
        if (!TrySplitGenericUri(uri, out _, out var userInfo, out var host, out var portRaw, out var query, out var fragment, out error))
        {
            return null;
        }

        var uuid = SafeUnescapeDataString(userInfo).Trim();
        if (string.IsNullOrEmpty(uuid))
        {
            error = "VLESS: отсутствует UUID пользователя.";
            return null;
        }

        if (!TryParsePort(portRaw, defaultPort: 443, out var port))
        {
            error = $"VLESS: некорректный порт '{portRaw}'.";
            return null;
        }

        var security = GetQuery(query, "security")?.ToLowerInvariant();
        if (string.IsNullOrEmpty(security))
        {
            security = !string.IsNullOrEmpty(GetQuery(query, "pbk")) ? "reality" : "none";
        }

        var isReality = security == "reality";
        var tlsEnabled = security is "tls" or "reality";

        var profile = new ServerProfile
        {
            Protocol = ProxyProtocol.Vless,
            Name = !string.IsNullOrEmpty(fragment) ? fragment : $"{host}:{port}",
            Address = host,
            Port = port,
            Uuid = uuid,
            Method = GetQuery(query, "encryption"),
            Flow = GetQuery(query, "flow"),
            PacketEncoding = GetQuery(query, "packetEncoding") ?? GetQuery(query, "packet_encoding"),
            Security = security,
            TlsEnabled = tlsEnabled,
            RealityEnabled = isReality,
            ServerName = GetQuery(query, "sni") ?? GetQuery(query, "peer"),
            Fingerprint = GetQuery(query, "fp"),
            AllowInsecure = ParseBoolQuery(query, "allowInsecure") || ParseBoolQuery(query, "insecure"),
            Alpn = ParseCsvList(GetQuery(query, "alpn")),
            RealityPublicKey = GetQuery(query, "pbk"),
            RealityShortId = GetQuery(query, "sid"),
            RealitySpiderX = GetQuery(query, "spx")
        };

        ApplyTransportFromQuery(profile, query);

        if (isReality && string.IsNullOrWhiteSpace(profile.RealityPublicKey))
        {
            error = "VLESS Reality: отсутствует обязательный параметр pbk.";
            return null;
        }

        return profile;
    }

    private static ServerProfile? ParseVmess(string uri, out string? error)
    {
        error = null;
        var body = uri["vmess://".Length..].Trim();

        // Поддержка необязательного #remark после base64 или в URI-форме.
        var fragment = string.Empty;
        var hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            fragment = SafeUnescapeDataString(body[(hashIdx + 1)..]).Trim();
            body = body[..hashIdx];
        }

        // Классический формат vmess://<base64-json>
        if (TryDecodeBase64ToUtf8(body, out var decoded) && decoded.TrimStart().StartsWith('{'))
        {
            return ParseVmessJson(decoded, fragment, out error);
        }

        // Альтернативный URI-формат vmess://<uuid>@<host>:<port>?...
        if (body.Contains('@'))
        {
            return ParseVmessUri(uri, out error);
        }

        error = "VMess: не удалось декодировать Base64 JSON или разобрать URI.";
        return null;
    }

    private static ServerProfile? ParseVmessJson(string json, string fallbackName, out string? error)
    {
        error = null;

        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            error = "VMess JSON: корневой элемент не является объектом.";
            return null;
        }

        var root = document.RootElement;
        var address = GetJsonString(root, "add")?.Trim();
        var uuid = GetJsonString(root, "id")?.Trim();
        var port = GetJsonInt(root, "port");

        if (string.IsNullOrEmpty(address))
        {
            error = "VMess JSON: отсутствует адрес сервера (add).";
            return null;
        }

        if (string.IsNullOrEmpty(uuid))
        {
            error = "VMess JSON: отсутствует UUID пользователя (id).";
            return null;
        }

        if (port is null or < 1 or > 65535)
        {
            error = "VMess JSON: некорректный или отсутствующий порт (port).";
            return null;
        }

        var name = GetJsonString(root, "ps")?.Trim();
        if (string.IsNullOrEmpty(name))
        {
            name = !string.IsNullOrEmpty(fallbackName) ? fallbackName : $"{address}:{port.Value}";
        }

        var rawNet = GetJsonString(root, "net");
        var network = NormalizeTransportType(rawNet);
        var hostHeader = GetJsonString(root, "host")?.Trim();
        var path = GetJsonString(root, "path")?.Trim();
        var headerType = GetJsonString(root, "type")?.Trim();
        var tlsRaw = GetJsonString(root, "tls")?.Trim().ToLowerInvariant();
        var tlsEnabled = tlsRaw is "tls" or "true" or "1";
        var sni = GetJsonString(root, "sni")?.Trim();
        if (string.IsNullOrEmpty(sni) && tlsEnabled && !string.IsNullOrEmpty(hostHeader))
        {
            sni = hostHeader;
        }

        var allowInsecure = GetJsonBool(root, "insecure") ||
                            GetJsonBool(root, "allowInsecure") ||
                            GetJsonBool(root, "skip-cert-verify");

        var profile = new ServerProfile
        {
            Protocol = ProxyProtocol.Vmess,
            Name = name,
            Address = address,
            Port = port.Value,
            Uuid = uuid,
            AlterId = Math.Max(0, GetJsonInt(root, "aid") ?? 0),
            Method = string.IsNullOrWhiteSpace(GetJsonString(root, "scy"))
                ? "auto"
                : GetJsonString(root, "scy")!.Trim(),
            Security = tlsEnabled ? "tls" : "none",
            TlsEnabled = tlsEnabled,
            ServerName = sni,
            Fingerprint = GetJsonString(root, "fp")?.Trim(),
            Alpn = ParseCsvList(GetJsonString(root, "alpn")),
            AllowInsecure = allowInsecure,
            Network = network,
            HeaderType = string.IsNullOrWhiteSpace(headerType) ? null : headerType,
            TransportHost = string.IsNullOrWhiteSpace(hostHeader) ? null : hostHeader,
            TransportPath = string.IsNullOrWhiteSpace(path) ? null : path
        };

        if (network == "grpc")
        {
            profile.GrpcServiceName = GetJsonString(root, "serviceName")?.Trim();
            if (string.IsNullOrEmpty(profile.GrpcServiceName))
            {
                profile.GrpcServiceName = profile.TransportPath;
            }
        }
        else if (network == "ws")
        {
            ExtractWsEarlyDataFromPath(profile);
        }

        return profile;
    }

    private static ServerProfile? ParseVmessUri(string uri, out string? error)
    {
        if (!TrySplitGenericUri(uri, out _, out var userInfo, out var host, out var portRaw, out var query, out var fragment, out error))
        {
            return null;
        }

        var uuid = SafeUnescapeDataString(userInfo).Trim();
        if (string.IsNullOrEmpty(uuid))
        {
            error = "VMess URI: отсутствует UUID пользователя.";
            return null;
        }

        if (!TryParsePort(portRaw, defaultPort: 443, out var port))
        {
            error = $"VMess URI: некорректный порт '{portRaw}'.";
            return null;
        }

        var security = GetQuery(query, "security")?.ToLowerInvariant();
        var tlsEnabled = security == "tls" || ParseBoolQuery(query, "tls");

        var profile = new ServerProfile
        {
            Protocol = ProxyProtocol.Vmess,
            Name = !string.IsNullOrEmpty(fragment) ? fragment : $"{host}:{port}",
            Address = host,
            Port = port,
            Uuid = uuid,
            Method = GetQuery(query, "encryption") ?? GetQuery(query, "scy") ?? "auto",
            AlterId = TryParseInt(GetQuery(query, "aid"), out var aid) ? Math.Max(0, aid) : 0,
            Security = tlsEnabled ? "tls" : "none",
            TlsEnabled = tlsEnabled,
            ServerName = GetQuery(query, "sni") ?? GetQuery(query, "peer"),
            Fingerprint = GetQuery(query, "fp"),
            Alpn = ParseCsvList(GetQuery(query, "alpn")),
            AllowInsecure = ParseBoolQuery(query, "allowInsecure") || ParseBoolQuery(query, "insecure")
        };

        ApplyTransportFromQuery(profile, query);
        return profile;
    }

    private static ServerProfile? ParseTrojan(string uri, out string? error)
    {
        if (!TrySplitGenericUri(uri, out _, out var userInfo, out var host, out var portRaw, out var query, out var fragment, out error))
        {
            return null;
        }

        var password = SafeUnescapeDataString(userInfo);
        if (string.IsNullOrEmpty(password))
        {
            error = "Trojan: отсутствует пароль.";
            return null;
        }

        if (!TryParsePort(portRaw, defaultPort: 443, out var port))
        {
            error = $"Trojan: некорректный порт '{portRaw}'.";
            return null;
        }

        var security = GetQuery(query, "security")?.ToLowerInvariant();
        if (string.IsNullOrEmpty(security))
        {
            security = !string.IsNullOrEmpty(GetQuery(query, "pbk")) ? "reality" : "tls";
        }

        var isReality = security == "reality";
        var tlsEnabled = security != "none";

        var profile = new ServerProfile
        {
            Protocol = ProxyProtocol.Trojan,
            Name = !string.IsNullOrEmpty(fragment) ? fragment : $"{host}:{port}",
            Address = host,
            Port = port,
            Password = password,
            Security = security,
            TlsEnabled = tlsEnabled,
            RealityEnabled = isReality,
            ServerName = GetQuery(query, "sni") ?? GetQuery(query, "peer"),
            Fingerprint = GetQuery(query, "fp"),
            Alpn = ParseCsvList(GetQuery(query, "alpn")),
            AllowInsecure = ParseBoolQuery(query, "allowInsecure") || ParseBoolQuery(query, "insecure"),
            RealityPublicKey = GetQuery(query, "pbk"),
            RealityShortId = GetQuery(query, "sid"),
            RealitySpiderX = GetQuery(query, "spx")
        };

        ApplyTransportFromQuery(profile, query);
        return profile;
    }

    private static ServerProfile? ParseShadowsocks(string uri, out string? error)
    {
        error = null;
        var rest = uri["ss://".Length..].Trim();

        var fragment = string.Empty;
        var hashIdx = rest.IndexOf('#');
        if (hashIdx >= 0)
        {
            fragment = SafeUnescapeDataString(rest[(hashIdx + 1)..]).Trim();
            rest = rest[..hashIdx];
        }

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var queryIdx = rest.IndexOf('?');
        if (queryIdx >= 0)
        {
            query = ParseQueryString(rest[(queryIdx + 1)..]);
            rest = rest[..queryIdx];
        }

        string method;
        string password;
        string host;
        int port;

        var atIdx = rest.LastIndexOf('@');
        if (atIdx >= 0)
        {
            // SIP002: ss://<base64(method:password) или method:password>@<host>:<port>
            var userInfoRaw = rest[..atIdx];
            var authorityRaw = StripPathFromAuthority(rest[(atIdx + 1)..]);

            if (!TrySplitHostPort(authorityRaw, out host, out var portRaw, out error))
            {
                return null;
            }

            if (!TryParsePort(portRaw, defaultPort: null, out port))
            {
                error = $"Shadowsocks: некорректный порт '{portRaw}'.";
                return null;
            }

            var unescapedUserInfo = SafeUnescapeDataString(userInfoRaw);
            string credentials;
            if (unescapedUserInfo.Contains(':'))
            {
                credentials = unescapedUserInfo;
            }
            else if (TryDecodeBase64ToUtf8(userInfoRaw, out var decodedCreds) ||
                     TryDecodeBase64ToUtf8(unescapedUserInfo, out decodedCreds))
            {
                credentials = decodedCreds;
            }
            else
            {
                error = "Shadowsocks SIP002: не удалось декодировать метод и пароль.";
                return null;
            }

            if (!TrySplitMethodAndPassword(credentials, out method, out password))
            {
                error = "Shadowsocks SIP002: некорректный формат method:password.";
                return null;
            }
        }
        else
        {
            // Классический формат: ss://<base64(method:password@host:port)>
            var cleanedBase64 = rest.TrimEnd('/');
            if (!TryDecodeBase64ToUtf8(cleanedBase64, out var decoded))
            {
                error = "Shadowsocks: не удалось декодировать Base64.";
                return null;
            }

            var decodedAtIdx = decoded.LastIndexOf('@');
            if (decodedAtIdx <= 0 || decodedAtIdx >= decoded.Length - 1)
            {
                error = "Shadowsocks: в декодированной строке отсутствует '@host:port'.";
                return null;
            }

            var credentials = decoded[..decodedAtIdx];
            var authorityRaw = StripPathFromAuthority(decoded[(decodedAtIdx + 1)..]);

            if (!TrySplitMethodAndPassword(credentials, out method, out password))
            {
                error = "Shadowsocks: некорректный формат method:password.";
                return null;
            }

            if (!TrySplitHostPort(authorityRaw, out host, out var portRaw, out error))
            {
                return null;
            }

            if (!TryParsePort(portRaw, defaultPort: null, out port))
            {
                error = $"Shadowsocks: некорректный порт '{portRaw}'.";
                return null;
            }
        }

        string? plugin = null;
        string? pluginOpts = null;
        var rawPlugin = GetQuery(query, "plugin");
        if (!string.IsNullOrWhiteSpace(rawPlugin))
        {
            var semiIdx = rawPlugin.IndexOf(';');
            if (semiIdx >= 0)
            {
                plugin = rawPlugin[..semiIdx].Trim();
                pluginOpts = rawPlugin[(semiIdx + 1)..].Trim();
            }
            else
            {
                plugin = rawPlugin.Trim();
            }
        }

        return new ServerProfile
        {
            Protocol = ProxyProtocol.Shadowsocks,
            Name = !string.IsNullOrEmpty(fragment) ? fragment : $"{host}:{port}",
            Address = host,
            Port = port,
            Method = method,
            Password = password,
            Plugin = string.IsNullOrEmpty(plugin) ? null : plugin,
            PluginOptions = string.IsNullOrEmpty(pluginOpts) ? null : pluginOpts,
            Security = "none",
            TlsEnabled = false,
            Network = "tcp"
        };
    }

    private static ServerProfile? ParseHysteria2(string uri, out string? error)
    {
        if (!TrySplitGenericUri(uri, out _, out var userInfo, out var host, out var portRaw, out var query, out var fragment, out error))
        {
            return null;
        }

        var password = SafeUnescapeDataString(userInfo);
        if (string.IsNullOrEmpty(password))
        {
            error = "Hysteria2: отсутствует пароль/токен авторизации.";
            return null;
        }

        if (!TryParseHysteria2Port(portRaw, out var port, out var authorityHopping))
        {
            error = $"Hysteria2: некорректный порт '{portRaw}'.";
            return null;
        }

        var obfsType = GetQuery(query, "obfs")?.ToLowerInvariant();
        if (obfsType == "none")
        {
            obfsType = null;
        }

        var obfsPassword = GetQuery(query, "obfs-password") ?? GetQuery(query, "obfs_password");
        var portHopping = GetQuery(query, "mport") ?? authorityHopping;
        var hopInterval = GetQuery(query, "hop_interval") ?? GetQuery(query, "hop-interval");

        return new ServerProfile
        {
            Protocol = ProxyProtocol.Hysteria2,
            Name = !string.IsNullOrEmpty(fragment) ? fragment : $"{host}:{port}",
            Address = host,
            Port = port,
            Password = password,
            Security = "tls",
            TlsEnabled = true,
            ServerName = GetQuery(query, "sni") ?? GetQuery(query, "peer"),
            AllowInsecure = ParseBoolQuery(query, "insecure") || ParseBoolQuery(query, "allowInsecure"),
            Alpn = ParseCsvList(GetQuery(query, "alpn")),
            ObfsType = obfsType,
            ObfsPassword = obfsPassword,
            UpMbps = ParseBandwidthMbps(GetQuery(query, "upmbps") ?? GetQuery(query, "up")),
            DownMbps = ParseBandwidthMbps(GetQuery(query, "downmbps") ?? GetQuery(query, "down")),
            PortHopping = portHopping,
            HopInterval = hopInterval,
            Network = "udp"
        };
    }

    private static void ApplyTransportFromQuery(ServerProfile profile, Dictionary<string, string> query)
    {
        var rawType = GetQuery(query, "type") ?? GetQuery(query, "net");
        profile.Network = NormalizeTransportType(rawType);

        profile.HeaderType = GetQuery(query, "headerType") ?? GetQuery(query, "header_type");
        profile.TransportHost = GetQuery(query, "host");
        profile.TransportPath = GetQuery(query, "path");

        switch (profile.Network)
        {
            case "grpc":
                profile.GrpcServiceName = GetQuery(query, "serviceName")
                                          ?? GetQuery(query, "service_name")
                                          ?? profile.TransportPath;
                break;

            case "ws":
                if (TryParseInt(GetQuery(query, "ed"), out var ed) && ed > 0)
                {
                    profile.WsMaxEarlyData = ed;
                }

                profile.WsEarlyDataHeaderName = GetQuery(query, "eh") ?? GetQuery(query, "earlyDataHeaderName");
                ExtractWsEarlyDataFromPath(profile);

                if (profile.WsMaxEarlyData > 0 && string.IsNullOrWhiteSpace(profile.WsEarlyDataHeaderName))
                {
                    profile.WsEarlyDataHeaderName = "Sec-WebSocket-Protocol";
                }
                break;

            case "xhttp":
                profile.XhttpMode = GetQuery(query, "mode");
                profile.XhttpExtra = GetQuery(query, "extra");
                break;
        }
    }

    private static void ExtractWsEarlyDataFromPath(ServerProfile profile)
    {
        if (string.IsNullOrEmpty(profile.TransportPath))
        {
            return;
        }

        var qIdx = profile.TransportPath.IndexOf('?');
        if (qIdx < 0)
        {
            return;
        }

        var pathPart = profile.TransportPath[..qIdx];
        var queryPart = profile.TransportPath[(qIdx + 1)..];
        var remaining = new List<string>();
        var foundEd = false;

        foreach (var pair in queryPart.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eqIdx = pair.IndexOf('=');
            if (eqIdx > 0)
            {
                var key = pair[..eqIdx].Trim();
                var val = pair[(eqIdx + 1)..].Trim();
                if (key.Equals("ed", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out var edValue) &&
                    edValue > 0)
                {
                    if (profile.WsMaxEarlyData <= 0)
                    {
                        profile.WsMaxEarlyData = edValue;
                    }

                    if (string.IsNullOrWhiteSpace(profile.WsEarlyDataHeaderName))
                    {
                        profile.WsEarlyDataHeaderName = "Sec-WebSocket-Protocol";
                    }

                    foundEd = true;
                    continue;
                }
            }

            remaining.Add(pair);
        }

        if (foundEd)
        {
            var cleanPath = string.IsNullOrEmpty(pathPart) ? "/" : pathPart;
            profile.TransportPath = remaining.Count > 0
                ? $"{cleanPath}?{string.Join('&', remaining)}"
                : cleanPath;
        }
    }

    internal static string NormalizeTransportType(string? rawType)
    {
        if (string.IsNullOrWhiteSpace(rawType))
        {
            return "tcp";
        }

        return rawType.Trim().ToLowerInvariant() switch
        {
            "tcp" or "raw" => "tcp",
            "ws" or "websocket" => "ws",
            "grpc" => "grpc",
            "httpupgrade" => "httpupgrade",
            "xhttp" or "splithttp" => "xhttp",
            "http" or "h2" => "http",
            var other => other
        };
    }

    internal static bool TryDecodeBase64ToUtf8(string? input, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (char.IsWhiteSpace(ch))
            {
                continue;
            }

            sb.Append(ch switch
            {
                '-' => '+',
                '_' => '/',
                _ => ch
            });
        }

        if (sb.Length == 0)
        {
            return false;
        }

        var mod = sb.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod == 2)
        {
            sb.Append("==");
        }
        else if (mod == 3)
        {
            sb.Append('=');
        }

        var normalized = sb.ToString();
        var buffer = new byte[(normalized.Length / 4) * 3];
        if (!Convert.TryFromBase64String(normalized, buffer, out var bytesWritten) || bytesWritten == 0)
        {
            return false;
        }

        var text = Encoding.UTF8.GetString(buffer, 0, bytesWritten);
        if (text.Contains('\0'))
        {
            return false;
        }

        decoded = text.TrimStart('\uFEFF');
        return true;
    }

    internal static string SafeUnescapeDataString(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        try
        {
            return Uri.UnescapeDataString(value);
        }
        catch
        {
            return value;
        }
    }

    internal static List<string> ParseCsvList(string? raw)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return result;
        }

        foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!string.IsNullOrWhiteSpace(part))
            {
                result.Add(part);
            }
        }

        return result;
    }

    private static bool TrySplitGenericUri(
        string uri,
        out string scheme,
        out string userInfo,
        out string host,
        out string portRaw,
        out Dictionary<string, string> query,
        out string fragment,
        out string? error)
    {
        scheme = string.Empty;
        userInfo = string.Empty;
        host = string.Empty;
        portRaw = string.Empty;
        query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        fragment = string.Empty;
        error = null;

        var schemeEnd = uri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0)
        {
            error = "Отсутствует схема URI.";
            return false;
        }

        scheme = uri[..schemeEnd].ToLowerInvariant();
        var rest = uri[(schemeEnd + 3)..];

        var hashIdx = rest.IndexOf('#');
        if (hashIdx >= 0)
        {
            fragment = SafeUnescapeDataString(rest[(hashIdx + 1)..]).Trim();
            rest = rest[..hashIdx];
        }

        var queryIdx = rest.IndexOf('?');
        if (queryIdx >= 0)
        {
            query = ParseQueryString(rest[(queryIdx + 1)..]);
            rest = rest[..queryIdx];
        }

        string authority;
        var atIdx = rest.LastIndexOf('@');
        if (atIdx >= 0)
        {
            userInfo = rest[..atIdx];
            authority = StripPathFromAuthority(rest[(atIdx + 1)..]);
        }
        else
        {
            authority = StripPathFromAuthority(rest);
        }

        return TrySplitHostPort(authority, out host, out portRaw, out error);
    }

    private static string StripPathFromAuthority(string authorityWithOptionalPath)
    {
        var slashIdx = authorityWithOptionalPath.IndexOf('/');
        return slashIdx >= 0 ? authorityWithOptionalPath[..slashIdx] : authorityWithOptionalPath;
    }

    private static bool TrySplitHostPort(string authority, out string host, out string portRaw, out string? error)
    {
        host = string.Empty;
        portRaw = string.Empty;
        error = null;

        var trimmed = authority.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            error = "Отсутствует адрес сервера.";
            return false;
        }

        if (trimmed.StartsWith('['))
        {
            var closeBracket = trimmed.IndexOf(']');
            if (closeBracket <= 1)
            {
                error = "Некорректный IPv6-адрес сервера.";
                return false;
            }

            host = trimmed[1..closeBracket].Trim();
            var remainder = trimmed[(closeBracket + 1)..].Trim();
            if (remainder.StartsWith(':'))
            {
                portRaw = remainder[1..].Trim();
            }
        }
        else
        {
            var colonIdx = trimmed.LastIndexOf(':');
            if (colonIdx >= 0)
            {
                host = trimmed[..colonIdx].Trim();
                portRaw = trimmed[(colonIdx + 1)..].Trim();
            }
            else
            {
                host = trimmed;
            }
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            error = "Пустой адрес сервера.";
            return false;
        }

        return true;
    }

    private static Dictionary<string, string> ParseQueryString(string queryStr)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(queryStr))
        {
            return result;
        }

        foreach (var pair in queryStr.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eqIdx = pair.IndexOf('=');
            if (eqIdx >= 0)
            {
                var key = SafeUnescapeDataString(pair[..eqIdx]).Trim();
                var val = SafeUnescapeDataString(pair[(eqIdx + 1)..]);
                if (!string.IsNullOrEmpty(key))
                {
                    result[key] = val;
                }
            }
            else
            {
                var key = SafeUnescapeDataString(pair).Trim();
                if (!string.IsNullOrEmpty(key))
                {
                    result[key] = string.Empty;
                }
            }
        }

        return result;
    }

    private static string? GetQuery(Dictionary<string, string> query, string key)
    {
        return query.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val)
            ? val.Trim()
            : null;
    }

    private static bool ParseBoolQuery(Dictionary<string, string> query, string key)
    {
        if (!query.TryGetValue(key, out var raw))
        {
            return false;
        }

        return raw.Trim().ToLowerInvariant() is "1" or "true" or "yes";
    }

    private static bool TryParsePort(string portRaw, int? defaultPort, out int port)
    {
        if (string.IsNullOrWhiteSpace(portRaw))
        {
            if (defaultPort.HasValue)
            {
                port = defaultPort.Value;
                return true;
            }

            port = 0;
            return false;
        }

        return int.TryParse(portRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out port)
               && port is >= 1 and <= 65535;
    }

    private static bool TryParseHysteria2Port(string portRaw, out int port, out string? hoppingRange)
    {
        hoppingRange = null;

        if (string.IsNullOrWhiteSpace(portRaw))
        {
            port = 443;
            return true;
        }

        if (int.TryParse(portRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) &&
            port is >= 1 and <= 65535)
        {
            return true;
        }

        // Поддержка диапазонов портов в authority: "443,20000-50000" или "20000-50000"
        if (portRaw.Contains(',') || portRaw.Contains('-'))
        {
            var firstToken = portRaw.Split([',', '-'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault();

            if (firstToken is not null &&
                int.TryParse(firstToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) &&
                port is >= 1 and <= 65535)
            {
                hoppingRange = portRaw;
                return true;
            }
        }

        port = 0;
        return false;
    }

    private static bool TrySplitMethodAndPassword(string credentials, out string method, out string password)
    {
        method = string.Empty;
        password = string.Empty;

        var colonIdx = credentials.IndexOf(':');
        if (colonIdx <= 0)
        {
            return false;
        }

        method = credentials[..colonIdx].Trim();
        password = credentials[(colonIdx + 1)..];
        return !string.IsNullOrEmpty(method);
    }

    private static int? ParseBandwidthMbps(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        var end = 0;
        while (end < trimmed.Length && (char.IsDigit(trimmed[end]) || trimmed[end] == '.'))
        {
            end++;
        }

        if (end == 0)
        {
            return null;
        }

        if (double.TryParse(trimmed[..end], NumberStyles.Float, CultureInfo.InvariantCulture, out var num) && num > 0)
        {
            return (int)Math.Round(num);
        }

        return null;
    }

    private static bool TryParseInt(string? raw, out int value)
    {
        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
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
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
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

    private static string TruncateForLog(string text, int maxLength = 72)
    {
        return text.Length <= maxLength ? text : text[..maxLength] + "...";
    }

    private void EmitWarning(string message)
    {
        Trace.TraceWarning($"[LinkParser] {message}");
        _warningLogger?.Invoke(message);
    }
}
