using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Win32;
using SplitBox.Models;

namespace SplitBox.Core;

/// <summary>
/// Параметры локального Clash API (127.0.0.1 + динамический свободный порт + случайный secret)
/// для чтения скорости трафика up/down при открытом окне приложения.
/// </summary>
public sealed record ClashApiEndpoint(string Host, int Port, string Secret)
{
    public string ControllerAddress => $"{Host}:{Port}";

    public Uri TrafficWebSocketUri =>
        new($"ws://{Host}:{Port}/traffic?token={Uri.EscapeDataString(Secret)}");
}

/// <summary>
/// Генератор актуальной конфигурации JSON для sing-box 1.12–1.15+
/// с поддержкой per-app split tunneling (Whitelist / Blacklist), блокировки QUIC,
/// защиты от DNS/IPv6-утечек и без устаревших полей.
/// </summary>
public sealed class SingBoxConfigGenerator
{
    public const string TunInterfaceName = "SplitBox";

    private const string TunIpv4AddressCidr = "172.18.0.1/30";
    private const string TunIpv6AddressCidr = "fdfe:dcba:9876::1/126";
    private const string ProxyTag = "proxy";
    private const string DirectTag = "direct";
    private const string RemoteDnsTag = "remote";
    private const string LocalDnsTag = "local";

    private static readonly string[] PrivateDomainSuffixes =
    [
        "localhost",
        "local",
        "lan",
        "home",
        "home.arpa",
        "arpa",
        "internal",
        "intranet",
        "corp"
    ];

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver()
    };

    /// <summary>
    /// Выделяет свободный локальный TCP-порт на 127.0.0.1 и криптостойкий случайный secret для Clash API.
    /// </summary>
    public static ClashApiEndpoint AllocateLoopbackClashApi()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var secretBytes = RandomNumberGenerator.GetBytes(24);
        var secret = Convert.ToHexString(secretBytes).ToLowerInvariant();
        return new ClashApiEndpoint("127.0.0.1", port, secret);
    }

    /// <summary>
    /// Проверяет, действительно ли IPv6 включён в Windows (не отключён в реестре Tcpip6 и на сетевых интерфейсах),
    /// чтобы избежать ошибки Wintun "set ipv6 address: Element not found".
    /// </summary>
    public static bool IsWindowsIpv6Available()
    {
        if (!Socket.OSSupportsIPv6)
        {
            return false;
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
                writable: false);

            if (key?.GetValue("DisabledComponents") is int disabledComponents)
            {
                // Бит 0 (0x01) отключает IPv6 на не-туннельных интерфейсах, бит 4 (0x10) — на всех интерфейсах (0xFF — полное отключение).
                if ((disabledComponents & 0x11) != 0)
                {
                    return false;
                }
            }
        }
        catch
        {
            // При недоступности ветки реестра опираемся на состояние сетевых интерфейсов.
        }

        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Any(ni => ni.OperationalStatus == OperationalStatus.Up &&
                           ni.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                           ni.Supports(NetworkInterfaceComponent.IPv6));
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Генерирует валидный JSON-конфиг sing-box 1.12–1.15+ для выбранного сервера и пользовательских правил.
    /// </summary>
    public string Generate(
        ServerProfile server,
        AppSettings settings,
        ClashApiEndpoint? clashApi = null,
        bool? includeTunIpv6 = null)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(settings);

        server.Normalize();
        settings.Normalize();

        ValidateServer(server);

        var useTunIpv6 = includeTunIpv6 ?? IsWindowsIpv6Available();
        var (processNames, processPaths) = CollectActiveAppMatchers(settings.AppRules);
        var selfProcessNames = GetSelfExclusionProcessNames();

        var root = new JsonObject
        {
            ["log"] = BuildLogSection(settings),
            ["dns"] = BuildDnsSection(settings, processNames, processPaths, selfProcessNames, useTunIpv6),
            ["inbounds"] = BuildInboundsSection(settings, useTunIpv6),
            ["outbounds"] = BuildOutboundsSection(server),
            ["route"] = BuildRouteSection(settings, processNames, processPaths, selfProcessNames)
        };

        if (clashApi is not null)
        {
            root["experimental"] = new JsonObject
            {
                ["clash_api"] = new JsonObject
                {
                    ["external_controller"] = clashApi.ControllerAddress,
                    ["secret"] = clashApi.Secret
                }
            };
        }

        return root.ToJsonString(PrettyJsonOptions);
    }

    private static void ValidateServer(ServerProfile server)
    {
        if (string.IsNullOrWhiteSpace(server.Address))
        {
            throw new InvalidOperationException("У выбранного сервера не указан адрес.");
        }

        if (server.Port is < 1 or > 65535)
        {
            throw new InvalidOperationException($"Некорректный порт сервера: {server.Port}.");
        }

        if (server.Network.Equals("xhttp", StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException(
                "Официальное ядро sing-box не поддерживает транспорт XHTTP (это транспорт Xray-core). " +
                "Выберите сервер с TCP/Reality, WebSocket, gRPC или HTTPUpgrade.");
        }

        switch (server.Protocol)
        {
            case ProxyProtocol.Vless:
            case ProxyProtocol.Vmess:
                if (string.IsNullOrWhiteSpace(server.Uuid))
                {
                    throw new InvalidOperationException($"Для сервера {server.ProtocolLabel} отсутствует UUID.");
                }
                if (server.RealityEnabled && string.IsNullOrWhiteSpace(server.RealityPublicKey))
                {
                    throw new InvalidOperationException("Для сервера Reality отсутствует публичный ключ (pbk).");
                }
                break;

            case ProxyProtocol.Trojan:
            case ProxyProtocol.Hysteria2:
                if (string.IsNullOrWhiteSpace(server.Password))
                {
                    throw new InvalidOperationException($"Для сервера {server.ProtocolLabel} отсутствует пароль.");
                }
                break;

            case ProxyProtocol.Shadowsocks:
                if (string.IsNullOrWhiteSpace(server.Method))
                {
                    throw new InvalidOperationException("Для сервера Shadowsocks не указан метод шифрования.");
                }
                break;
        }
    }

    private static JsonObject BuildLogSection(AppSettings settings)
    {
        return new JsonObject
        {
            ["disabled"] = false,
            ["level"] = settings.LogLevel,
            ["timestamp"] = true
        };
    }

    private static JsonObject BuildDnsSection(
        AppSettings settings,
        List<string> processNames,
        List<string> processPaths,
        List<string> selfProcessNames,
        bool useTunIpv6)
    {
        var dns = settings.Dns;

        var (remoteServerObj, remoteDnsHost) = BuildRemoteDnsServer(dns);
        var localServerObj = BuildLocalDnsServer(dns);

        var rules = new JsonArray();

        // Если Remote DNS задан доменом (например, dns.google), резолвим его через local без петли.
        if (!string.IsNullOrWhiteSpace(remoteDnsHost) && !IPAddress.TryParse(remoteDnsHost, out _))
        {
            rules.Add(new JsonObject
            {
                ["domain"] = new JsonArray(remoteDnsHost),
                ["action"] = "route",
                ["server"] = LocalDnsTag
            });
        }

        // Локальные и приватные домены всегда резолвятся локально, чтобы не ломать LAN/роутер/localhost.
        rules.Add(new JsonObject
        {
            ["domain_suffix"] = ToJsonArray(PrivateDomainSuffixes),
            ["action"] = "route",
            ["server"] = LocalDnsTag
        });

        // Сам клиент и ядро sing-box всегда используют локальный DNS (адрес VPN-сервера резолвится через default_domain_resolver).
        rules.Add(new JsonObject
        {
            ["process_name"] = ToJsonArray(selfProcessNames),
            ["action"] = "route",
            ["server"] = LocalDnsTag
        });

        // В режиме Blacklist исключённые приложения с собственным UDP/53 DNS идут в local.
        if (settings.RoutingMode == RoutingMode.Blacklist)
        {
            if (processNames.Count > 0)
            {
                rules.Add(new JsonObject
                {
                    ["process_name"] = ToJsonArray(processNames),
                    ["action"] = "route",
                    ["server"] = LocalDnsTag
                });
            }

            if (processPaths.Count > 0)
            {
                rules.Add(new JsonObject
                {
                    ["process_path"] = ToJsonArray(processPaths),
                    ["action"] = "route",
                    ["server"] = LocalDnsTag
                });
            }
        }

        // ВАЖНО для Windows: системная служба DNS Client (svchost.exe) отправляет DNS-запросы от имени браузеров и приложений.
        // Поэтому в обоих режимах (Whitelist и Blacklist) final DNS должен идти через remote (DoH поверх proxy),
        // иначе приложения из Whitelist получают локальные GeoDNS-ответы от провайдера (проблема с Google AI Studio и т.д.).
        return new JsonObject
        {
            ["servers"] = new JsonArray(remoteServerObj, localServerObj),
            ["rules"] = rules,
            ["final"] = RemoteDnsTag,
            ["strategy"] = useTunIpv6 ? dns.Strategy : "ipv4_only"
        };
    }

    private static (JsonObject ServerObject, string EffectiveHost) BuildRemoteDnsServer(DnsSettings dns)
    {
        var type = dns.RemoteDnsType;
        var host = dns.RemoteDnsServer.Trim();
        var port = dns.RemoteDnsPort;
        var path = dns.RemoteDnsPath;

        // Если пользователь вставил полный URL вроде https://dns.google/dns-query, аккуратно разбираем его.
        if (host.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(host, UriKind.Absolute, out var uri))
        {
            if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            {
                type = "https";
            }
            else if (uri.Scheme.Equals("tls", StringComparison.OrdinalIgnoreCase))
            {
                type = "tls";
            }
            else if (uri.Scheme.Equals("udp", StringComparison.OrdinalIgnoreCase))
            {
                type = "udp";
            }

            if (!string.IsNullOrWhiteSpace(uri.Host))
            {
                host = uri.Host;
            }

            if (!uri.IsDefaultPort && uri.Port is > 0 and <= 65535)
            {
                port = uri.Port;
            }
            else
            {
                port = type switch
                {
                    "https" => 443,
                    "tls" => 853,
                    _ => 53
                };
            }

            if (type == "https" && !string.IsNullOrWhiteSpace(uri.AbsolutePath) && uri.AbsolutePath != "/")
            {
                path = uri.AbsolutePath;
            }
        }
        else if (host.Contains('/'))
        {
            var slashIdx = host.IndexOf('/');
            var pathPart = host[slashIdx..].Trim();
            host = host[..slashIdx].Trim();
            if (type == "https" && !string.IsNullOrWhiteSpace(pathPart))
            {
                path = pathPart;
            }
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            host = "1.1.1.1";
        }

        var serverObj = new JsonObject
        {
            ["type"] = type,
            ["tag"] = RemoteDnsTag,
            ["server"] = host,
            ["server_port"] = port,
            ["detour"] = ProxyTag
        };

        if (!IPAddress.TryParse(host, out _))
        {
            serverObj["domain_resolver"] = LocalDnsTag;
        }

        if (type == "https")
        {
            serverObj["path"] = path;
        }

        return (serverObj, host);
    }

    private static JsonObject BuildLocalDnsServer(DnsSettings dns)
    {
        // Для типизированных DNS-серверов sing-box 1.12+ прямое подключение используется по умолчанию;
        // явный "detour": "direct" запрещён ядром и вызывает фатальную ошибку запуска.
        if (dns.DirectDnsType == "udp")
        {
            return new JsonObject
            {
                ["type"] = "udp",
                ["tag"] = LocalDnsTag,
                ["server"] = dns.DirectDnsServer,
                ["server_port"] = dns.DirectDnsPort
            };
        }

        return new JsonObject
        {
            ["type"] = "local",
            ["tag"] = LocalDnsTag
        };
    }

    private static JsonArray BuildInboundsSection(AppSettings settings, bool useTunIpv6)
    {
        var addresses = new JsonArray(TunIpv4AddressCidr);
        if (useTunIpv6)
        {
            // Захватываем и IPv6 в TUN только когда IPv6 реально включён в Windows, чтобы не утекал мимо VPN.
            addresses.Add(TunIpv6AddressCidr);
        }

        var tunInbound = new JsonObject
        {
            ["type"] = "tun",
            ["tag"] = "tun-in",
            ["interface_name"] = TunInterfaceName,
            ["address"] = addresses,
            ["mtu"] = settings.TunMtu,
            ["auto_route"] = true,
            ["strict_route"] = settings.StrictRoute
        };

        return new JsonArray(tunInbound);
    }

    private static JsonArray BuildOutboundsSection(ServerProfile server)
    {
        var proxyOutbound = server.Protocol switch
        {
            ProxyProtocol.Vless => BuildVlessOutbound(server),
            ProxyProtocol.Vmess => BuildVmessOutbound(server),
            ProxyProtocol.Trojan => BuildTrojanOutbound(server),
            ProxyProtocol.Shadowsocks => BuildShadowsocksOutbound(server),
            ProxyProtocol.Hysteria2 => BuildHysteria2Outbound(server),
            _ => throw new NotSupportedException($"Неподдерживаемый протокол: {server.Protocol}.")
        };

        var directOutbound = new JsonObject
        {
            ["type"] = "direct",
            ["tag"] = DirectTag
        };

        return new JsonArray(proxyOutbound, directOutbound);
    }

    private static JsonObject BuildVlessOutbound(ServerProfile server)
    {
        var obj = new JsonObject
        {
            ["type"] = "vless",
            ["tag"] = ProxyTag,
            ["server"] = server.Address,
            ["server_port"] = server.Port,
            ["uuid"] = server.Uuid!
        };

        var isPlainTcp = server.Network == "tcp" &&
                         !string.Equals(server.HeaderType, "http", StringComparison.OrdinalIgnoreCase);

        if (isPlainTcp && (server.TlsEnabled || server.RealityEnabled) && !string.IsNullOrWhiteSpace(server.Flow))
        {
            var normalizedFlow = NormalizeVlessFlow(server.Flow);
            if (!string.IsNullOrEmpty(normalizedFlow))
            {
                obj["flow"] = normalizedFlow;
            }
        }

        obj["packet_encoding"] = string.IsNullOrWhiteSpace(server.PacketEncoding)
            ? "xudp"
            : server.PacketEncoding.Trim();

        var tls = BuildTlsObject(server, requireTls: false, allowUtls: true);
        if (tls is not null)
        {
            obj["tls"] = tls;
        }

        var transport = BuildTransportObject(server);
        if (transport is not null)
        {
            obj["transport"] = transport;
        }

        return obj;
    }

    private static JsonObject BuildVmessOutbound(ServerProfile server)
    {
        var obj = new JsonObject
        {
            ["type"] = "vmess",
            ["tag"] = ProxyTag,
            ["server"] = server.Address,
            ["server_port"] = server.Port,
            ["uuid"] = server.Uuid!,
            ["security"] = string.IsNullOrWhiteSpace(server.Method) ? "auto" : server.Method.Trim(),
            ["alter_id"] = Math.Max(0, server.AlterId)
        };

        if (!string.IsNullOrWhiteSpace(server.PacketEncoding))
        {
            obj["packet_encoding"] = server.PacketEncoding.Trim();
        }

        var tls = BuildTlsObject(server, requireTls: false, allowUtls: true);
        if (tls is not null)
        {
            obj["tls"] = tls;
        }

        var transport = BuildTransportObject(server);
        if (transport is not null)
        {
            obj["transport"] = transport;
        }

        return obj;
    }

    private static JsonObject BuildTrojanOutbound(ServerProfile server)
    {
        var obj = new JsonObject
        {
            ["type"] = "trojan",
            ["tag"] = ProxyTag,
            ["server"] = server.Address,
            ["server_port"] = server.Port,
            ["password"] = server.Password!
        };

        var tls = BuildTlsObject(server, requireTls: false, allowUtls: true);
        if (tls is not null)
        {
            obj["tls"] = tls;
        }

        var transport = BuildTransportObject(server);
        if (transport is not null)
        {
            obj["transport"] = transport;
        }

        return obj;
    }

    private static JsonObject BuildShadowsocksOutbound(ServerProfile server)
    {
        var obj = new JsonObject
        {
            ["type"] = "shadowsocks",
            ["tag"] = ProxyTag,
            ["server"] = server.Address,
            ["server_port"] = server.Port,
            ["method"] = server.Method!.Trim(),
            ["password"] = server.Password ?? string.Empty
        };

        if (!string.IsNullOrWhiteSpace(server.Plugin))
        {
            obj["plugin"] = server.Plugin.Trim();
            if (!string.IsNullOrWhiteSpace(server.PluginOptions))
            {
                obj["plugin_opts"] = server.PluginOptions.Trim();
            }
        }

        return obj;
    }

    private static JsonObject BuildHysteria2Outbound(ServerProfile server)
    {
        var obj = new JsonObject
        {
            ["type"] = "hysteria2",
            ["tag"] = ProxyTag,
            ["server"] = server.Address
        };

        var hoppingRanges = ParseHysteria2PortHopping(server.PortHopping);
        if (hoppingRanges.Count > 0)
        {
            obj["server_ports"] = ToJsonArray(hoppingRanges);
            if (!string.IsNullOrWhiteSpace(server.HopInterval))
            {
                obj["hop_interval"] = server.HopInterval.Trim();
            }
        }
        else
        {
            obj["server_port"] = server.Port;
        }

        obj["password"] = server.Password!;

        if (server.UpMbps is > 0)
        {
            obj["up_mbps"] = server.UpMbps.Value;
        }

        if (server.DownMbps is > 0)
        {
            obj["down_mbps"] = server.DownMbps.Value;
        }

        if (!string.IsNullOrWhiteSpace(server.ObfsType))
        {
            obj["obfs"] = new JsonObject
            {
                ["type"] = server.ObfsType.Trim().ToLowerInvariant(),
                ["password"] = server.ObfsPassword ?? string.Empty
            };
        }

        obj["tls"] = BuildTlsObject(server, requireTls: true, allowUtls: false)!;

        return obj;
    }

    private static JsonObject? BuildTlsObject(ServerProfile server, bool requireTls, bool allowUtls)
    {
        var enabled = requireTls || server.TlsEnabled || server.RealityEnabled;
        if (!enabled)
        {
            return null;
        }

        var tls = new JsonObject
        {
            ["enabled"] = true
        };

        var serverName = FirstNonEmpty(server.ServerName, server.TransportHost);
        if (string.IsNullOrEmpty(serverName) && !IPAddress.TryParse(server.Address, out _))
        {
            serverName = server.Address;
        }

        if (!string.IsNullOrEmpty(serverName))
        {
            tls["server_name"] = serverName;
        }

        if (server.RealityEnabled)
        {
            var fingerprint = FirstNonEmpty(server.Fingerprint, "chrome")!;
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = fingerprint
            };

            var reality = new JsonObject
            {
                ["enabled"] = true,
                ["public_key"] = server.RealityPublicKey!.Trim()
            };

            if (!string.IsNullOrWhiteSpace(server.RealityShortId))
            {
                reality["short_id"] = server.RealityShortId.Trim();
            }

            tls["reality"] = reality;
            return tls;
        }

        if (server.AllowInsecure)
        {
            tls["insecure"] = true;
        }

        if (server.Alpn.Count > 0)
        {
            var alpnValues = server.Alpn
                .Where(a => !string.IsNullOrWhiteSpace(a))
                .Select(a => a.Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList();

            if (alpnValues.Count > 0)
            {
                tls["alpn"] = ToJsonArray(alpnValues);
            }
        }

        if (allowUtls && !string.IsNullOrWhiteSpace(server.Fingerprint))
        {
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = server.Fingerprint.Trim()
            };
        }

        return tls;
    }

    private static JsonObject? BuildTransportObject(ServerProfile server)
    {
        var network = server.Network.ToLowerInvariant();
        if (network == "tcp" && string.Equals(server.HeaderType, "http", StringComparison.OrdinalIgnoreCase))
        {
            network = "http";
        }

        switch (network)
        {
            case "tcp":
            case "udp":
                return null;

            case "ws":
            {
                var ws = new JsonObject
                {
                    ["type"] = "ws",
                    ["path"] = FirstNonEmpty(server.TransportPath, "/")!
                };

                if (!string.IsNullOrWhiteSpace(server.TransportHost))
                {
                    ws["headers"] = new JsonObject
                    {
                        ["Host"] = server.TransportHost.Trim()
                    };
                }

                if (server.WsMaxEarlyData > 0)
                {
                    ws["max_early_data"] = server.WsMaxEarlyData;
                    ws["early_data_header_name"] = FirstNonEmpty(
                        server.WsEarlyDataHeaderName,
                        "Sec-WebSocket-Protocol")!;
                }

                return ws;
            }

            case "grpc":
            {
                var grpc = new JsonObject
                {
                    ["type"] = "grpc"
                };

                var serviceName = FirstNonEmpty(server.GrpcServiceName, server.TransportPath);
                if (!string.IsNullOrEmpty(serviceName))
                {
                    grpc["service_name"] = serviceName;
                }

                return grpc;
            }

            case "httpupgrade":
            {
                var upgrade = new JsonObject
                {
                    ["type"] = "httpupgrade",
                    ["path"] = FirstNonEmpty(server.TransportPath, "/")!
                };

                if (!string.IsNullOrWhiteSpace(server.TransportHost))
                {
                    upgrade["host"] = server.TransportHost.Trim();
                }

                return upgrade;
            }

            case "http":
            {
                var http = new JsonObject
                {
                    ["type"] = "http",
                    ["path"] = FirstNonEmpty(server.TransportPath, "/")!
                };

                if (!string.IsNullOrWhiteSpace(server.TransportHost))
                {
                    var hosts = server.TransportHost
                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (hosts.Length > 0)
                    {
                        http["host"] = ToJsonArray(hosts);
                    }
                }

                return http;
            }

            default:
                throw new NotSupportedException($"Транспорт '{server.Network}' не поддерживается ядром sing-box.");
        }
    }

    private static JsonObject BuildRouteSection(
        AppSettings settings,
        List<string> processNames,
        List<string> processPaths,
        List<string> selfProcessNames)
    {
        var rules = new JsonArray
        {
            new JsonObject
            {
                ["action"] = "sniff"
            },
            new JsonObject
            {
                ["protocol"] = "dns",
                ["action"] = "hijack-dns"
            },
            new JsonObject
            {
                ["process_name"] = ToJsonArray(selfProcessNames),
                ["outbound"] = DirectTag
            }
        };

        if (settings.BypassLan)
        {
            rules.Add(new JsonObject
            {
                ["ip_is_private"] = true,
                ["outbound"] = DirectTag
            });
        }

        if (settings.RoutingMode == RoutingMode.Whitelist)
        {
            // Блокируем QUIC только для приложений, которые направляются через VPN, не затрагивая прямой трафик.
            if (processNames.Count > 0)
            {
                if (settings.BlockQuic)
                {
                    rules.Add(new JsonObject
                    {
                        ["process_name"] = ToJsonArray(processNames),
                        ["protocol"] = "quic",
                        ["action"] = "reject"
                    });
                    rules.Add(new JsonObject
                    {
                        ["process_name"] = ToJsonArray(processNames),
                        ["network"] = "udp",
                        ["port"] = 443,
                        ["action"] = "reject"
                    });
                }

                rules.Add(new JsonObject
                {
                    ["process_name"] = ToJsonArray(processNames),
                    ["outbound"] = ProxyTag
                });
            }

            if (processPaths.Count > 0)
            {
                if (settings.BlockQuic)
                {
                    rules.Add(new JsonObject
                    {
                        ["process_path"] = ToJsonArray(processPaths),
                        ["protocol"] = "quic",
                        ["action"] = "reject"
                    });
                    rules.Add(new JsonObject
                    {
                        ["process_path"] = ToJsonArray(processPaths),
                        ["network"] = "udp",
                        ["port"] = 443,
                        ["action"] = "reject"
                    });
                }

                rules.Add(new JsonObject
                {
                    ["process_path"] = ToJsonArray(processPaths),
                    ["outbound"] = ProxyTag
                });
            }

            return new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = LocalDnsTag,
                ["rules"] = rules,
                ["final"] = DirectTag
            };
        }

        // Режим Blacklist: сначала исключённые приложения идут напрямую, затем (при включённой опции) блокируется QUIC для всего VPN-трафика.
        if (processNames.Count > 0)
        {
            rules.Add(new JsonObject
            {
                ["process_name"] = ToJsonArray(processNames),
                ["outbound"] = DirectTag
            });
        }

        if (processPaths.Count > 0)
        {
            rules.Add(new JsonObject
            {
                ["process_path"] = ToJsonArray(processPaths),
                ["outbound"] = DirectTag
            });
        }

        if (settings.BlockQuic)
        {
            rules.Add(new JsonObject
            {
                ["protocol"] = "quic",
                ["action"] = "reject"
            });
            rules.Add(new JsonObject
            {
                ["network"] = "udp",
                ["port"] = 443,
                ["action"] = "reject"
            });
        }

        return new JsonObject
        {
            ["auto_detect_interface"] = true,
            ["default_domain_resolver"] = LocalDnsTag,
            ["rules"] = rules,
            ["final"] = ProxyTag
        };
    }

    private static (List<string> ProcessNames, List<string> ProcessPaths) CollectActiveAppMatchers(
        IEnumerable<AppRule> appRules)
    {
        var names = new List<string>();
        var paths = new List<string>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in appRules)
        {
            if (rule is null || !rule.Enabled)
            {
                continue;
            }

            if (rule.MatchByPath && !string.IsNullOrWhiteSpace(rule.ExecutablePath))
            {
                var normalizedPath = NormalizeWindowsPath(rule.ExecutablePath);
                if (!string.IsNullOrEmpty(normalizedPath) && seenPaths.Add(normalizedPath))
                {
                    paths.Add(normalizedPath);
                }

                continue;
            }

            var rawName = !string.IsNullOrWhiteSpace(rule.ProcessName)
                ? rule.ProcessName.Trim()
                : (!string.IsNullOrWhiteSpace(rule.ExecutablePath)
                    ? Path.GetFileName(rule.ExecutablePath.Trim())
                    : string.Empty);

            if (string.IsNullOrWhiteSpace(rawName))
            {
                continue;
            }

            if (!Path.HasExtension(rawName))
            {
                rawName += ".exe";
            }

            if (seenNames.Add(rawName))
            {
                names.Add(rawName);
            }
        }

        return (names, paths);
    }

    private static List<string> GetSelfExclusionProcessNames()
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var currentExeName = Path.GetFileName(Environment.ProcessPath);
        if (!string.IsNullOrWhiteSpace(currentExeName) && seen.Add(currentExeName))
        {
            result.Add(currentExeName);
        }

        if (seen.Add("SplitBox.exe"))
        {
            result.Add("SplitBox.exe");
        }

        if (seen.Add("sing-box.exe"))
        {
            result.Add("sing-box.exe");
        }

        return result;
    }

    private static string NormalizeWindowsPath(string rawPath)
    {
        var trimmed = rawPath.Trim().Trim('"');
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        try
        {
            return Path.GetFullPath(trimmed);
        }
        catch
        {
            return trimmed.Replace('/', '\\');
        }
    }

    private static string? NormalizeVlessFlow(string rawFlow)
    {
        var trimmed = rawFlow.Trim();
        if (trimmed.Equals("xtls-rprx-vision-udp443", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("xtls-rprx-vision", StringComparison.OrdinalIgnoreCase))
        {
            return "xtls-rprx-vision";
        }

        return null;
    }

    private static List<string> ParseHysteria2PortHopping(string? portHopping)
    {
        var ranges = new List<string>();
        if (string.IsNullOrWhiteSpace(portHopping))
        {
            return ranges;
        }

        foreach (var token in portHopping.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.Contains('-') || token.Contains(':'))
            {
                var normalized = token.Replace('-', ':');
                var parts = normalized.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (parts.Length == 2 &&
                    int.TryParse(parts[0], out var start) &&
                    int.TryParse(parts[1], out var end) &&
                    start is >= 1 and <= 65535 &&
                    end is >= 1 and <= 65535 &&
                    start <= end)
                {
                    ranges.Add($"{start}:{end}");
                }
            }
            else if (int.TryParse(token, out var singlePort) && singlePort is >= 1 and <= 65535)
            {
                ranges.Add($"{singlePort}:{singlePort}");
            }
        }

        return ranges;
    }

    private static string? FirstNonEmpty(params string?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                return candidate.Trim();
            }
        }

        return null;
    }

    private static JsonArray ToJsonArray(IEnumerable<string> items)
    {
        var array = new JsonArray();
        foreach (var item in items)
        {
            array.Add(item);
        }

        return array;
    }
}
