using System.Globalization;
using System.Windows.Media;
using SplitBox.Models;

namespace SplitBox.ViewModels;

/// <summary>
/// ViewModel-обёртка подписки с форматированием квот трафика и срока действия.
/// </summary>
public sealed class SubscriptionItemViewModel : ObservableObject
{
    private int _serverCount;

    public Subscription Model { get; }

    public SubscriptionItemViewModel(Subscription model, int serverCount)
    {
        Model = model ?? throw new ArgumentNullException(nameof(model));
        _serverCount = serverCount;
    }

    public string Id => Model.Id;
    public string Name => string.IsNullOrWhiteSpace(Model.Name) ? Model.Url : Model.Name;
    public string Url => Model.Url;
    public string UserAgent => Model.UserAgent;

    public int ServerCount
    {
        get => _serverCount;
        private set => SetProperty(ref _serverCount, value);
    }

    public string LastUpdatedText => Model.LastUpdated.HasValue
        ? $"Обновлено: {Model.LastUpdated.Value.ToLocalTime():dd.MM.yyyy HH:mm}"
        : "Не обновлялась";

    public bool HasTrafficQuota => Model.TotalBytes > 0 || Model.UsedBytes > 0;

    public string TrafficText
    {
        get
        {
            if (Model.TotalBytes > 0)
            {
                return $"{FormatBytes(Model.UsedBytes)} / {FormatBytes(Model.TotalBytes)}";
            }

            if (Model.UsedBytes > 0)
            {
                return $"Использовано: {FormatBytes(Model.UsedBytes)}";
            }

            return string.Empty;
        }
    }

    public double TrafficUsagePercent
    {
        get
        {
            if (Model.TotalBytes <= 0)
            {
                return 0d;
            }

            return Math.Clamp((double)Model.UsedBytes / Model.TotalBytes * 100d, 0d, 100d);
        }
    }

    public bool HasExpireDate => Model.ExpireDateUtc.HasValue;

    public bool IsExpired => Model.ExpireDateUtc.HasValue && Model.ExpireDateUtc.Value <= DateTimeOffset.UtcNow;

    public string ExpireText
    {
        get
        {
            if (!Model.ExpireDateUtc.HasValue)
            {
                return string.Empty;
            }

            var localDate = Model.ExpireDateUtc.Value.ToLocalTime();
            var remaining = localDate - DateTimeOffset.Now;
            if (remaining.TotalSeconds <= 0)
            {
                return $"Истекла {localDate:dd.MM.yyyy}";
            }

            var days = (int)Math.Ceiling(remaining.TotalDays);
            return $"До {localDate:dd.MM.yyyy} ({days} дн.)";
        }
    }

    public void Refresh(int serverCount)
    {
        ServerCount = serverCount;
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(Url));
        OnPropertyChanged(nameof(UserAgent));
        OnPropertyChanged(nameof(LastUpdatedText));
        OnPropertyChanged(nameof(HasTrafficQuota));
        OnPropertyChanged(nameof(TrafficText));
        OnPropertyChanged(nameof(TrafficUsagePercent));
        OnPropertyChanged(nameof(HasExpireDate));
        OnPropertyChanged(nameof(IsExpired));
        OnPropertyChanged(nameof(ExpireText));
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 Б";
        }

        string[] units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
        double value = bytes;
        var idx = 0;
        while (value >= 1024d && idx < units.Length - 1)
        {
            value /= 1024d;
            idx++;
        }

        return idx == 0
            ? $"{value:0} {units[idx]}"
            : string.Format(CultureInfo.InvariantCulture, "{0:0.##} {1}", value, units[idx]);
    }
}

/// <summary>
/// ViewModel-обёртка профиля сервера для списка, поиска, сортировки и отображения пинга.
/// </summary>
public sealed class ServerItemViewModel : ObservableObject
{
    private bool _isSelected;
    private bool _isActiveConnected;
    private string _subscriptionName;

    public ServerProfile Model { get; }

    public ServerItemViewModel(ServerProfile model, string subscriptionName)
    {
        Model = model ?? throw new ArgumentNullException(nameof(model));
        _subscriptionName = subscriptionName;
    }

    public string Id => Model.Id;
    public string? SubscriptionId => Model.SubscriptionId;
    public string Name => Model.Name;
    public string Address => Model.Address;
    public int Port => Model.Port;
    public string EndpointDisplay => Model.EndpointDisplay;
    public string ProtocolLabel => Model.ProtocolLabel;
    public string TransportLabel => Model.Network.ToUpperInvariant();
    public int? PingMs => Model.PingMs;

    public string SubscriptionName
    {
        get => _subscriptionName;
        set => SetProperty(ref _subscriptionName, value);
    }

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }

    public bool IsActiveConnected
    {
        get => _isActiveConnected;
        set => SetProperty(ref _isActiveConnected, value);
    }

    public string PingDisplay => Model.PingMs switch
    {
        null => "—",
        < 0 => "Таймаут",
        var ms => $"{ms} мс"
    };

    /// <summary>
    /// Категория пинга для цветовой индикации в XAML ("good", "medium", "bad", "timeout", "none").
    /// </summary>
    public string PingCategory => Model.PingMs switch
    {
        null => "none",
        < 0 => "timeout",
        <= 120 => "good",
        <= 280 => "medium",
        _ => "bad"
    };

    public void NotifyPingUpdated()
    {
        OnPropertyChanged(nameof(PingMs));
        OnPropertyChanged(nameof(PingDisplay));
        OnPropertyChanged(nameof(PingCategory));
    }
}

/// <summary>
/// ViewModel-обёртка правила раздельного туннелирования для приложения.
/// </summary>
public sealed class AppRuleItemViewModel : ObservableObject
{
    private readonly Action<AppRuleItemViewModel> _onRuleChanged;

    public AppRule Model { get; }
    public ImageSource? Icon { get; }

    public AppRuleItemViewModel(AppRule model, ImageSource? icon, Action<AppRuleItemViewModel> onRuleChanged)
    {
        Model = model ?? throw new ArgumentNullException(nameof(model));
        Icon = icon;
        _onRuleChanged = onRuleChanged ?? throw new ArgumentNullException(nameof(onRuleChanged));
    }

    public string Id => Model.Id;
    public string DisplayName => Model.DisplayName;
    public string ProcessName => Model.ProcessName;
    public string ExecutablePath => Model.ExecutablePath;
    public bool CanMatchByPath => !string.IsNullOrWhiteSpace(Model.ExecutablePath);

    public bool Enabled
    {
        get => Model.Enabled;
        set
        {
            if (Model.Enabled == value)
            {
                return;
            }

            Model.Enabled = value;
            OnPropertyChanged();
            _onRuleChanged(this);
        }
    }

    public bool MatchByPath
    {
        get => Model.MatchByPath && CanMatchByPath;
        set
        {
            var effective = value && CanMatchByPath;
            if (Model.MatchByPath == effective)
            {
                return;
            }

            Model.MatchByPath = effective;
            OnPropertyChanged();
            OnPropertyChanged(nameof(MatchModeText));
            OnPropertyChanged(nameof(TargetSummary));
            _onRuleChanged(this);
        }
    }

    public string MatchModeText => MatchByPath ? "По пути" : "По имени";

    public string TargetSummary => MatchByPath && CanMatchByPath
        ? Model.ExecutablePath
        : Model.ProcessName;
}
