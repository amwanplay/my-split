namespace SplitBox.Models;

/// <summary>
/// Настройки DNS для генерации актуального конфига sing-box (типизированные серверы DNS).
/// </summary>
public sealed class DnsSettings
{
    /// <summary>
    /// Тип удалённого DNS-сервера для VPN-трафика: "https", "tls", "udp".
    /// </summary>
    public string RemoteDnsType { get; set; } = "https";

    /// <summary>
    /// Адрес удалённого DNS-сервера (например, "1.1.1.1" или "dns.google").
    /// </summary>
    public string RemoteDnsServer { get; set; } = "1.1.1.1";

    /// <summary>
    /// Порт удалённого DNS-сервера (443 для DoH, 853 для DoT, 53 для UDP).
    /// </summary>
    public int RemoteDnsPort { get; set; } = 443;

    /// <summary>
    /// Путь DoH-запросов (актуально при RemoteDnsType == "https").
    /// </summary>
    public string RemoteDnsPath { get; set; } = "/dns-query";

    /// <summary>
    /// Тип локального/прямого DNS-сервера для direct-трафика и default_domain_resolver: "local" или "udp".
    /// </summary>
    public string DirectDnsType { get; set; } = "local";

    /// <summary>
    /// Адрес прямого DNS-сервера (используется при DirectDnsType == "udp").
    /// </summary>
    public string DirectDnsServer { get; set; } = "77.88.8.8";

    /// <summary>
    /// Порт прямого DNS-сервера (используется при DirectDnsType == "udp").
    /// </summary>
    public int DirectDnsPort { get; set; } = 53;

    /// <summary>
    /// Стратегия резолвинга DNS в sing-box: "ipv4_only", "prefer_ipv4", "prefer_ipv6".
    /// </summary>
    public string Strategy { get; set; } = "ipv4_only";

    public void Normalize()
    {
        RemoteDnsType = string.IsNullOrWhiteSpace(RemoteDnsType)
            ? "https"
            : RemoteDnsType.Trim().ToLowerInvariant();

        if (RemoteDnsType is not ("https" or "tls" or "udp"))
        {
            RemoteDnsType = "https";
        }

        RemoteDnsServer = string.IsNullOrWhiteSpace(RemoteDnsServer)
            ? "1.1.1.1"
            : RemoteDnsServer.Trim();

        if (RemoteDnsPort is <= 0 or > 65535)
        {
            RemoteDnsPort = RemoteDnsType switch
            {
                "https" => 443,
                "tls" => 853,
                _ => 53
            };
        }

        RemoteDnsPath = string.IsNullOrWhiteSpace(RemoteDnsPath)
            ? "/dns-query"
            : (RemoteDnsPath.StartsWith('/') ? RemoteDnsPath.Trim() : "/" + RemoteDnsPath.Trim());

        DirectDnsType = string.IsNullOrWhiteSpace(DirectDnsType)
            ? "local"
            : DirectDnsType.Trim().ToLowerInvariant();

        if (DirectDnsType is not ("local" or "udp"))
        {
            DirectDnsType = "local";
        }

        DirectDnsServer = string.IsNullOrWhiteSpace(DirectDnsServer)
            ? "77.88.8.8"
            : DirectDnsServer.Trim();

        if (DirectDnsPort is <= 0 or > 65535)
        {
            DirectDnsPort = 53;
        }

        Strategy = string.IsNullOrWhiteSpace(Strategy)
            ? "ipv4_only"
            : Strategy.Trim().ToLowerInvariant();

        if (Strategy is not ("ipv4_only" or "prefer_ipv4" or "prefer_ipv6"))
        {
            Strategy = "ipv4_only";
        }
    }
}

/// <summary>
/// Корневая модель пользовательских настроек, сохраняемая в data/settings.json.
/// </summary>
public sealed class AppSettings
{
    public int SchemaVersion { get; set; } = 1;

    public List<Subscription> Subscriptions { get; set; } = new();

    public List<ServerProfile> Servers { get; set; } = new();

    public string? SelectedServerId { get; set; }

    /// <summary>
    /// Идентификаторы недавно использованных серверов (для быстрого выбора из системного трея).
    /// </summary>
    public List<string> RecentServerIds { get; set; } = new();

    /// <summary>
    /// Режим маршрутизации (по умолчанию Whitelist — через VPN идут только выбранные приложения).
    /// </summary>
    public RoutingMode RoutingMode { get; set; } = RoutingMode.Whitelist;

    public List<AppRule> AppRules { get; set; } = new();

    public DnsSettings Dns { get; set; } = new();

    public bool StartMinimizedToTray { get; set; }

    public bool MinimizeToTrayOnClose { get; set; } = true;

    public bool AutoConnectOnStartup { get; set; }

    public string LogLevel { get; set; } = "info";

    public int TunMtu { get; set; } = 9000;

    public bool StrictRoute { get; set; } = true;

    public bool BypassLan { get; set; } = true;

    /// <summary>
    /// Блокировка QUIC (UDP 443) для VPN-трафика: браузеры автоматически переключаются на более стабильный TCP/HTTPS.
    /// </summary>
    public bool BlockQuic { get; set; } = true;

    public void Normalize()
    {
        if (SchemaVersion < 1)
        {
            SchemaVersion = 1;
        }

        Subscriptions ??= new List<Subscription>();
        Servers ??= new List<ServerProfile>();
        RecentServerIds ??= new List<string>();
        AppRules ??= new List<AppRule>();
        Dns ??= new DnsSettings();
        Dns.Normalize();

        foreach (var server in Servers)
        {
            server.Normalize();
        }

        foreach (var rule in AppRules)
        {
            rule.Normalize();
        }

        var existingServerIds = new HashSet<string>(Servers.Select(s => s.Id), StringComparer.Ordinal);
        RecentServerIds = RecentServerIds
            .Where(id => !string.IsNullOrWhiteSpace(id) && existingServerIds.Contains(id))
            .Distinct(StringComparer.Ordinal)
            .Take(8)
            .ToList();

        if (!Enum.IsDefined(RoutingMode))
        {
            RoutingMode = RoutingMode.Whitelist;
        }

        LogLevel = string.IsNullOrWhiteSpace(LogLevel)
            ? "info"
            : LogLevel.Trim().ToLowerInvariant();

        if (LogLevel is not ("trace" or "debug" or "info" or "warn" or "error"))
        {
            LogLevel = "info";
        }

        if (TunMtu is < 1280 or > 65535)
        {
            TunMtu = 9000;
        }
    }
}
