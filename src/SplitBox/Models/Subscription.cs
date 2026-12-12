using System.Text.Json.Serialization;

namespace SplitBox.Models;

/// <summary>
/// Подписка на список прокси-серверов и метаданные квоты из заголовка subscription-userinfo.
/// </summary>
public sealed class Subscription
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string Name { get; set; } = string.Empty;

    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// User-Agent, передаваемый при загрузке подписки (по умолчанию совместим с популярными клиентами).
    /// </summary>
    public string UserAgent { get; set; } = "v2rayN/7.12";

    public DateTimeOffset? LastUpdated { get; set; }

    public long UploadBytes { get; set; }

    public long DownloadBytes { get; set; }

    public long TotalBytes { get; set; }

    public long ExpireUnix { get; set; }

    [JsonIgnore]
    public long UsedBytes => Math.Max(0L, UploadBytes) + Math.Max(0L, DownloadBytes);

    [JsonIgnore]
    public long? RemainingBytes => TotalBytes > 0 ? Math.Max(0L, TotalBytes - UsedBytes) : null;

    [JsonIgnore]
    public DateTimeOffset? ExpireDateUtc =>
        ExpireUnix > 0 ? DateTimeOffset.FromUnixTimeSeconds(ExpireUnix) : null;
}
