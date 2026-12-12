using System.Text.Json.Serialization;

namespace SplitBox.Models;

/// <summary>
/// Поддерживаемые протоколы исходящих прокси-подключений.
/// </summary>
public enum ProxyProtocol
{
    Vless = 0,
    Vmess = 1,
    Trojan = 2,
    Shadowsocks = 3,
    Hysteria2 = 4
}

/// <summary>
/// Полная конфигурация одного VPN-сервера (VLESS, VMess, Trojan, Shadowsocks, Hysteria2).
/// </summary>
public sealed class ServerProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>
    /// Идентификатор родительской подписки; null для серверов, добавленных вручную.
    /// </summary>
    public string? SubscriptionId { get; set; }

    public string Name { get; set; } = string.Empty;

    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Vless;

    public string Address { get; set; } = string.Empty;

    public int Port { get; set; } = 443;

    /// <summary>
    /// Задержка в миллисекундах: null — не проверялась, -1 — недоступен/таймаут, >= 0 — успешный отклик.
    /// </summary>
    public int? PingMs { get; set; }

    public string RawUri { get; set; } = string.Empty;

    // --- Параметры аутентификации и протокола ---

    /// <summary>
    /// UUID пользователя (VLESS / VMess).
    /// </summary>
    public string? Uuid { get; set; }

    /// <summary>
    /// Пароль (Trojan / Shadowsocks / Hysteria2).
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    /// VLESS flow (например, "xtls-rprx-vision").
    /// </summary>
    public string? Flow { get; set; }

    /// <summary>
    /// Метод шифрования (Shadowsocks cipher или VMess security, например "auto", "2022-blake3-aes-128-gcm").
    /// </summary>
    public string? Method { get; set; }

    /// <summary>
    /// VMess alterId (для современных серверов 0).
    /// </summary>
    public int AlterId { get; set; }

    /// <summary>
    /// Кодирование UDP-пакетов для VLESS/VMess (например, "xudp" или "packetaddr").
    /// </summary>
    public string? PacketEncoding { get; set; }

    /// <summary>
    /// SIP003-плагин Shadowsocks (если используется).
    /// </summary>
    public string? Plugin { get; set; }

    /// <summary>
    /// Опции SIP003-плагина Shadowsocks.
    /// </summary>
    public string? PluginOptions { get; set; }

    // --- Параметры Hysteria2 ---

    /// <summary>
    /// Тип обфускации Hysteria2 (например, "salamander").
    /// </summary>
    public string? ObfsType { get; set; }

    /// <summary>
    /// Пароль обфускации Hysteria2.
    /// </summary>
    public string? ObfsPassword { get; set; }

    /// <summary>
    /// Ограничение исходящей полосы Hysteria2 (Мбит/с).
    /// </summary>
    public int? UpMbps { get; set; }

    /// <summary>
    /// Ограничение входящей полосы Hysteria2 (Мбит/с).
    /// </summary>
    public int? DownMbps { get; set; }

    /// <summary>
    /// Диапазоны портов для port hopping Hysteria2 (например, "20000-50000").
    /// </summary>
    public string? PortHopping { get; set; }

    /// <summary>
    /// Интервал смены портов Hysteria2 (например, "30s").
    /// </summary>
    public string? HopInterval { get; set; }

    // --- TLS, uTLS и Reality ---

    /// <summary>
    /// Тип защиты канала из URI: "none", "tls", "reality".
    /// </summary>
    public string? Security { get; set; }

    public bool TlsEnabled { get; set; }

    /// <summary>
    /// SNI (Server Name Indication).
    /// </summary>
    public string? ServerName { get; set; }

    public bool AllowInsecure { get; set; }

    /// <summary>
    /// Отпечаток uTLS (например, "chrome", "firefox", "safari", "randomized").
    /// </summary>
    public string? Fingerprint { get; set; }

    public List<string> Alpn { get; set; } = new();

    public bool RealityEnabled { get; set; }

    /// <summary>
    /// Публичный ключ Reality (параметр pbk).
    /// </summary>
    public string? RealityPublicKey { get; set; }

    /// <summary>
    /// Короткий идентификатор Reality (параметр sid).
    /// </summary>
    public string? RealityShortId { get; set; }

    /// <summary>
    /// Параметр spiderX для Reality (параметр spx из ссылки vless://).
    /// </summary>
    public string? RealitySpiderX { get; set; }

    // --- Транспортный слой (TCP / WS / gRPC / HTTPUpgrade / XHTTP / HTTP) ---

    /// <summary>
    /// Тип транспорта: "tcp", "ws", "grpc", "httpupgrade", "xhttp", "http".
    /// </summary>
    public string Network { get; set; } = "tcp";

    /// <summary>
    /// Заголовок Host / authority для WS, HTTPUpgrade, XHTTP, HTTP.
    /// </summary>
    public string? TransportHost { get; set; }

    /// <summary>
    /// Путь для WS, HTTPUpgrade, XHTTP, HTTP.
    /// </summary>
    public string? TransportPath { get; set; }

    /// <summary>
    /// Имя сервиса gRPC (serviceName).
    /// </summary>
    public string? GrpcServiceName { get; set; }

    /// <summary>
    /// Максимальный размер early data для WebSocket (параметр ed).
    /// </summary>
    public int WsMaxEarlyData { get; set; }

    /// <summary>
    /// Имя заголовка early data для WebSocket (по умолчанию "Sec-WebSocket-Protocol").
    /// </summary>
    public string? WsEarlyDataHeaderName { get; set; }

    /// <summary>
    /// Режим XHTTP ("auto", "packet-up", "stream-up", "stream-one").
    /// </summary>
    public string? XhttpMode { get; set; }

    /// <summary>
    /// Дополнительный JSON-блок extra из URI для XHTTP.
    /// </summary>
    public string? XhttpExtra { get; set; }

    /// <summary>
    /// Тип маскировки заголовка TCP ("none", "http").
    /// </summary>
    public string? HeaderType { get; set; }

    [JsonIgnore]
    public string ProtocolLabel => Protocol switch
    {
        ProxyProtocol.Vless => RealityEnabled ? "VLESS · Reality" : "VLESS",
        ProxyProtocol.Vmess => "VMess",
        ProxyProtocol.Trojan => "Trojan",
        ProxyProtocol.Shadowsocks => "Shadowsocks",
        ProxyProtocol.Hysteria2 => "Hysteria2",
        _ => Protocol.ToString()
    };

    [JsonIgnore]
    public string EndpointDisplay => $"{Address}:{Port}";

    public void Normalize()
    {
        Id = string.IsNullOrWhiteSpace(Id) ? Guid.NewGuid().ToString("N") : Id.Trim();
        Name = string.IsNullOrWhiteSpace(Name) ? EndpointDisplay : Name.Trim();
        Address = Address?.Trim() ?? string.Empty;
        Network = string.IsNullOrWhiteSpace(Network) ? "tcp" : Network.Trim().ToLowerInvariant();
        Alpn ??= new List<string>();
    }
}
