using System.Collections;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using SplitBox.Core;
using SplitBox.Models;
using SplitBox.Services;

namespace SplitBox.ViewModels;

/// <summary>
/// Главная ViewModel клиента SplitBox: управление подключением sing-box, подписками, пингом,
/// правилами раздельного туннелирования по приложениям, логами, скоростью трафика и настройками.
/// </summary>
public sealed class MainViewModel : ObservableObject, IDisposable
{
    private readonly SettingsService _settingsService;
    private readonly SubscriptionService _subscriptionService;
    private readonly PingService _pingService;
    private readonly ProcessScannerService _processScanner;
    private readonly SingBoxProcessManager _processManager;
    private readonly Dispatcher _dispatcher;
    private readonly DispatcherTimer _sessionTimer;

    private CancellationTokenSource? _trafficCts;
    private CancellationTokenSource? _pingAllCts;
    private DateTimeOffset? _connectedAtUtc;

    private bool _isWindowVisible = true;
    private bool _hasPendingChanges;
    private bool _isSubscriptionBusy;
    private bool _isPingingAll;
    private bool _isPingingSelected;
    private bool _isScanningProcesses;
    private bool _sortByPing;
    private bool _disposed;

    private string _statusDetail = "Готов к подключению";
    private string? _errorMessage;
    private string _sessionDurationText = "00:00:00";
    private string _uploadSpeedText = "0 Б/с";
    private string _downloadSpeedText = "0 Б/с";
    private long _uploadBytesPerSec;
    private long _downloadBytesPerSec;

    private string _newSubscriptionUrl = string.Empty;
    private string _newSubscriptionName = string.Empty;
    private string _newSubscriptionUserAgent = string.Empty;
    private string _serverSearchQuery = string.Empty;
    private string _processSearchQuery = string.Empty;
    private string _manualProcessName = string.Empty;

    private ServerItemViewModel? _selectedServer;

    public AppSettings Settings { get; }

    public ObservableCollection<SubscriptionItemViewModel> Subscriptions { get; } = new();
    public ObservableCollection<ServerItemViewModel> Servers { get; } = new();
    public ObservableCollection<AppRuleItemViewModel> AppRules { get; } = new();
    public ObservableCollection<RunningProcessInfo> RunningProcesses { get; } = new();
    public ObservableCollection<LogEntry> LogEntries { get; } = new();

    public ICollectionView FilteredServers { get; }
    public ICollectionView FilteredRunningProcesses { get; }

    public event Action? TrayStateChanged;

    /// <summary>
    /// Запрос системного уведомления из трея (используется при ошибках подключения, пока окно скрыто).
    /// </summary>
    public event Action<string, string, bool>? NotificationRequested;

    // --- Команды ---
    public AsyncRelayCommand ToggleConnectionCommand { get; }
    public AsyncRelayCommand ApplyChangesCommand { get; }
    public AsyncRelayCommand PingSelectedServerCommand { get; }
    public AsyncRelayCommand PingAllServersCommand { get; }
    public RelayCommand CancelPingAllCommand { get; }
    public AsyncRelayCommand AddSubscriptionCommand { get; }
    public AsyncRelayCommand<SubscriptionItemViewModel> UpdateSubscriptionCommand { get; }
    public AsyncRelayCommand UpdateAllSubscriptionsCommand { get; }
    public RelayCommand<SubscriptionItemViewModel> DeleteSubscriptionCommand { get; }
    public RelayCommand<ServerItemViewModel> SelectServerCommand { get; }
    public AsyncRelayCommand<ServerItemViewModel> ConnectServerCommand { get; }
    public RelayCommand<ServerItemViewModel> DeleteServerCommand { get; }
    public AsyncRelayCommand ScanProcessesCommand { get; }
    public RelayCommand<RunningProcessInfo> AddProcessRuleCommand { get; }
    public RelayCommand AddManualProcessNameCommand { get; }
    public RelayCommand<AppRuleItemViewModel> RemoveAppRuleCommand { get; }
    public RelayCommand CopyLogsCommand { get; }
    public RelayCommand ClearLogsCommand { get; }
    public RelayCommand OpenDataFolderCommand { get; }
    public RelayCommand DismissErrorCommand { get; }

    public MainViewModel(
        SettingsService settingsService,
        AppSettings settings,
        SubscriptionService subscriptionService,
        PingService pingService,
        ProcessScannerService processScanner,
        SingBoxProcessManager processManager,
        Dispatcher dispatcher)
    {
        _settingsService = settingsService ?? throw new ArgumentNullException(nameof(settingsService));
        Settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _subscriptionService = subscriptionService ?? throw new ArgumentNullException(nameof(subscriptionService));
        _pingService = pingService ?? throw new ArgumentNullException(nameof(pingService));
        _processScanner = processScanner ?? throw new ArgumentNullException(nameof(processScanner));
        _processManager = processManager ?? throw new ArgumentNullException(nameof(processManager));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

        FilteredServers = CollectionViewSource.GetDefaultView(Servers);
        FilteredServers.Filter = FilterServerPredicate;

        FilteredRunningProcesses = CollectionViewSource.GetDefaultView(RunningProcesses);
        FilteredRunningProcesses.Filter = FilterRunningProcessPredicate;

        ToggleConnectionCommand = new AsyncRelayCommand(ToggleConnectionAsync, CanToggleConnection, ReportError);
        ApplyChangesCommand = new AsyncRelayCommand(ApplyChangesAsync, () => IsConnected && HasPendingChanges, ReportError);
        PingSelectedServerCommand = new AsyncRelayCommand(PingSelectedServerAsync, () => SelectedServer is not null && !IsPingingSelected, ReportError);
        PingAllServersCommand = new AsyncRelayCommand(PingAllServersAsync, () => Servers.Count > 0 && !IsPingingAll, ReportError);
        CancelPingAllCommand = new RelayCommand(CancelPingAll, () => IsPingingAll);

        AddSubscriptionCommand = new AsyncRelayCommand(AddSubscriptionAsync, () => !IsSubscriptionBusy && !string.IsNullOrWhiteSpace(NewSubscriptionUrl), ReportError);
        UpdateSubscriptionCommand = new AsyncRelayCommand<SubscriptionItemViewModel>(UpdateSubscriptionAsync, s => s is not null && !IsSubscriptionBusy, ReportError);
        UpdateAllSubscriptionsCommand = new AsyncRelayCommand(UpdateAllSubscriptionsAsync, () => Subscriptions.Count > 0 && !IsSubscriptionBusy, ReportError);
        DeleteSubscriptionCommand = new RelayCommand<SubscriptionItemViewModel>(DeleteSubscription, s => s is not null && !IsSubscriptionBusy);
        SelectServerCommand = new RelayCommand<ServerItemViewModel>(SelectServer, s => s is not null);
        ConnectServerCommand = new AsyncRelayCommand<ServerItemViewModel>(ConnectToServerAsync, s => s is not null && !IsTransitioning, ReportError);
        DeleteServerCommand = new RelayCommand<ServerItemViewModel>(DeleteServer, s => s is not null);

        ScanProcessesCommand = new AsyncRelayCommand(ScanRunningProcessesAsync, () => !IsScanningProcesses, ReportError);
        AddProcessRuleCommand = new RelayCommand<RunningProcessInfo>(AddProcessRule, p => p is not null);
        AddManualProcessNameCommand = new RelayCommand(AddManualProcessNameRule, () => !string.IsNullOrWhiteSpace(ManualProcessName));
        RemoveAppRuleCommand = new RelayCommand<AppRuleItemViewModel>(RemoveAppRule, r => r is not null);

        CopyLogsCommand = new RelayCommand(CopyLogsToClipboard);
        ClearLogsCommand = new RelayCommand(ClearLogs);
        OpenDataFolderCommand = new RelayCommand(OpenDataFolder);
        DismissErrorCommand = new RelayCommand(() => ErrorMessage = null);

        _sessionTimer = new DispatcherTimer(DispatcherPriority.Normal, _dispatcher)
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _sessionTimer.Tick += OnSessionTimerTick;

        LoadInitialState();

        _processManager.StateChanged += OnCoreStateChanged;
        _processManager.UnexpectedExit += OnCoreUnexpectedExit;
        _processManager.Logs.EntryAdded += OnLogEntryAdded;
    }

    // --- Свойства состояния подключения (Главная) ---

    public SingBoxState ConnectionState => _processManager.State;
    public bool IsConnected => ConnectionState == SingBoxState.Running;
    public bool IsTransitioning => ConnectionState is SingBoxState.Starting or SingBoxState.Stopping;
    public bool IsFaulted => ConnectionState == SingBoxState.Faulted;

    public string StatusTitle => ConnectionState switch
    {
        SingBoxState.Running => "Подключено",
        SingBoxState.Starting => "Подключение...",
        SingBoxState.Stopping => "Отключение...",
        SingBoxState.Faulted => "Ошибка ядра",
        _ => "Отключено"
    };

    public string ConnectButtonText => ConnectionState switch
    {
        SingBoxState.Running => "Отключить",
        SingBoxState.Starting => "Подключение...",
        SingBoxState.Stopping => "Отключение...",
        _ => "Подключить"
    };

    public string StatusDetail
    {
        get => _statusDetail;
        private set => SetProperty(ref _statusDetail, value);
    }

    public string? ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasErrorMessage));
            }
        }
    }

    public bool HasErrorMessage => !string.IsNullOrWhiteSpace(_errorMessage);

    public string SessionDurationText
    {
        get => _sessionDurationText;
        private set => SetProperty(ref _sessionDurationText, value);
    }

    public long UploadBytesPerSec
    {
        get => _uploadBytesPerSec;
        private set => SetProperty(ref _uploadBytesPerSec, value);
    }

    public long DownloadBytesPerSec
    {
        get => _downloadBytesPerSec;
        private set => SetProperty(ref _downloadBytesPerSec, value);
    }

    public string UploadSpeedText
    {
        get => _uploadSpeedText;
        private set => SetProperty(ref _uploadSpeedText, value);
    }

    public string DownloadSpeedText
    {
        get => _downloadSpeedText;
        private set => SetProperty(ref _downloadSpeedText, value);
    }

    public ServerItemViewModel? SelectedServer
    {
        get => _selectedServer;
        set
        {
            if (_selectedServer == value)
            {
                return;
            }

            if (_selectedServer is not null)
            {
                _selectedServer.IsSelected = false;
            }

            _selectedServer = value;

            if (_selectedServer is not null)
            {
                _selectedServer.IsSelected = true;
            }

            Settings.SelectedServerId = _selectedServer?.Id;
            SaveSettingsQuietly();

            if (IsConnected && _processManager.ActiveServer?.Id != _selectedServer?.Id)
            {
                HasPendingChanges = true;
            }

            OnPropertyChanged();
            OnPropertyChanged(nameof(SelectedServerName));
            OnPropertyChanged(nameof(SelectedServerMeta));
            OnPropertyChanged(nameof(SelectedServerPingDisplay));
            ToggleConnectionCommand.RaiseCanExecuteChanged();
            PingSelectedServerCommand.RaiseCanExecuteChanged();
            TrayStateChanged?.Invoke();
        }
    }

    public string SelectedServerName => SelectedServer?.Name ?? "Сервер не выбран";

    public string SelectedServerMeta => SelectedServer is not null
        ? $"{SelectedServer.ProtocolLabel} · {SelectedServer.EndpointDisplay}"
        : "Добавьте подписку или ссылку на вкладке «Подписки и серверы»";

    public string SelectedServerPingDisplay => SelectedServer?.PingDisplay ?? "—";

    // --- Свойства маршрутизации и приложений (Split Tunneling) ---

    public RoutingMode RoutingMode
    {
        get => Settings.RoutingMode;
        set
        {
            if (Settings.RoutingMode == value)
            {
                return;
            }

            Settings.RoutingMode = value;
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();

            OnPropertyChanged();
            OnPropertyChanged(nameof(IsWhitelistMode));
            OnPropertyChanged(nameof(IsBlacklistMode));
            OnPropertyChanged(nameof(RoutingModeSummary));
        }
    }

    public bool IsWhitelistMode
    {
        get => Settings.RoutingMode == RoutingMode.Whitelist;
        set
        {
            if (value)
            {
                RoutingMode = RoutingMode.Whitelist;
            }
        }
    }

    public bool IsBlacklistMode
    {
        get => Settings.RoutingMode == RoutingMode.Blacklist;
        set
        {
            if (value)
            {
                RoutingMode = RoutingMode.Blacklist;
            }
        }
    }

    public string RoutingModeSummary
    {
        get
        {
            var enabledCount = AppRules.Count(r => r.Enabled);
            return Settings.RoutingMode == RoutingMode.Whitelist
                ? $"Белый список: через VPN идут только выбранные приложения ({enabledCount} вкл.)"
                : $"Чёрный список: через VPN идёт всё, кроме выбранных приложений ({enabledCount} искл.)";
        }
    }

    public bool HasPendingChanges
    {
        get => _hasPendingChanges;
        private set
        {
            if (SetProperty(ref _hasPendingChanges, value))
            {
                ApplyChangesCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsScanningProcesses
    {
        get => _isScanningProcesses;
        private set
        {
            if (SetProperty(ref _isScanningProcesses, value))
            {
                ScanProcessesCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ProcessSearchQuery
    {
        get => _processSearchQuery;
        set
        {
            if (SetProperty(ref _processSearchQuery, value))
            {
                FilteredRunningProcesses.Refresh();
            }
        }
    }

    public string ManualProcessName
    {
        get => _manualProcessName;
        set
        {
            if (SetProperty(ref _manualProcessName, value))
            {
                AddManualProcessNameCommand.RaiseCanExecuteChanged();
            }
        }
    }

    // --- Свойства подписок и серверов ---

    public string NewSubscriptionUrl
    {
        get => _newSubscriptionUrl;
        set
        {
            if (SetProperty(ref _newSubscriptionUrl, value))
            {
                AddSubscriptionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string NewSubscriptionName
    {
        get => _newSubscriptionName;
        set => SetProperty(ref _newSubscriptionName, value);
    }

    public string NewSubscriptionUserAgent
    {
        get => _newSubscriptionUserAgent;
        set => SetProperty(ref _newSubscriptionUserAgent, value);
    }

    public bool IsSubscriptionBusy
    {
        get => _isSubscriptionBusy;
        private set
        {
            if (SetProperty(ref _isSubscriptionBusy, value))
            {
                AddSubscriptionCommand.RaiseCanExecuteChanged();
                UpdateSubscriptionCommand.RaiseCanExecuteChanged();
                UpdateAllSubscriptionsCommand.RaiseCanExecuteChanged();
                DeleteSubscriptionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ServerSearchQuery
    {
        get => _serverSearchQuery;
        set
        {
            if (SetProperty(ref _serverSearchQuery, value))
            {
                FilteredServers.Refresh();
            }
        }
    }

    public bool SortByPing
    {
        get => _sortByPing;
        set
        {
            if (SetProperty(ref _sortByPing, value))
            {
                ApplyServerSorting();
            }
        }
    }

    public bool IsPingingAll
    {
        get => _isPingingAll;
        private set
        {
            if (SetProperty(ref _isPingingAll, value))
            {
                PingAllServersCommand.RaiseCanExecuteChanged();
                CancelPingAllCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsPingingSelected
    {
        get => _isPingingSelected;
        private set
        {
            if (SetProperty(ref _isPingingSelected, value))
            {
                PingSelectedServerCommand.RaiseCanExecuteChanged();
            }
        }
    }

    // --- Настройки приложения и DNS ---

    public bool StartMinimizedToTray
    {
        get => Settings.StartMinimizedToTray;
        set
        {
            if (Settings.StartMinimizedToTray == value)
            {
                return;
            }

            Settings.StartMinimizedToTray = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
        }
    }

    public bool MinimizeToTrayOnClose
    {
        get => Settings.MinimizeToTrayOnClose;
        set
        {
            if (Settings.MinimizeToTrayOnClose == value)
            {
                return;
            }

            Settings.MinimizeToTrayOnClose = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
        }
    }

    public bool AutoConnectOnStartup
    {
        get => Settings.AutoConnectOnStartup;
        set
        {
            if (Settings.AutoConnectOnStartup == value)
            {
                return;
            }

            Settings.AutoConnectOnStartup = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
        }
    }

    public bool BypassLan
    {
        get => Settings.BypassLan;
        set
        {
            if (Settings.BypassLan == value)
            {
                return;
            }

            Settings.BypassLan = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();
        }
    }

    public bool BlockQuic
    {
        get => Settings.BlockQuic;
        set
        {
            if (Settings.BlockQuic == value)
            {
                return;
            }

            Settings.BlockQuic = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();
        }
    }

    public bool StrictRoute
    {
        get => Settings.StrictRoute;
        set
        {
            if (Settings.StrictRoute == value)
            {
                return;
            }

            Settings.StrictRoute = value;
            OnPropertyChanged();
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();
        }
    }

    public string RemoteDnsServer
    {
        get => Settings.Dns.RemoteDnsServer;
        set
        {
            var normalized = string.IsNullOrWhiteSpace(value) ? "1.1.1.1" : value.Trim();
            if (string.Equals(Settings.Dns.RemoteDnsServer, normalized, StringComparison.Ordinal))
            {
                return;
            }

            Settings.Dns.RemoteDnsServer = normalized;
            OnPropertyChanged();
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();
        }
    }

    public string RemoteDnsType
    {
        get => Settings.Dns.RemoteDnsType;
        set
        {
            var normalized = string.IsNullOrWhiteSpace(value) ? "https" : value.Trim().ToLowerInvariant();
            if (string.Equals(Settings.Dns.RemoteDnsType, normalized, StringComparison.Ordinal))
            {
                return;
            }

            Settings.Dns.RemoteDnsType = normalized;
            Settings.Dns.RemoteDnsPort = normalized switch
            {
                "https" => 443,
                "tls" => 853,
                _ => 53
            };
            OnPropertyChanged();
            SaveSettingsQuietly();
            MarkPendingChangesIfConnected();
        }
    }

    public IReadOnlyList<string> AvailableRemoteDnsTypes { get; } = ["https", "tls", "udp"];

    // --- Публичные методы для интеграции с окном и треем ---

    /// <summary>
    /// Уведомляет ViewModel о видимости главного окна: при сворачивании в трей
    /// таймер сессии и WebSocket-опрос скорости трафика мгновенно ставятся на паузу.
    /// </summary>
    public void SetWindowVisibility(bool isVisible)
    {
        if (_disposed || _isWindowVisible == isVisible)
        {
            return;
        }

        _isWindowVisible = isVisible;

        if (_isWindowVisible && IsConnected)
        {
            UpdateSessionDurationText();
            _sessionTimer.Start();
            StartTrafficPolling();
        }
        else
        {
            _sessionTimer.Stop();
            StopTrafficPolling(resetDisplay: !IsConnected);
        }
    }

    /// <summary>
    /// Добавляет правило приложения по выбранному пользователем .exe-файлу.
    /// </summary>
    public bool AddManualExecutableRule(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var fullPath = executablePath.Trim().Trim('"');
        var processName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        var displayName = ProcessScannerService.ResolveDisplayName(fullPath, processName);
        var icon = _processScanner.ExtractIcon(fullPath);
        return AddOrEnableAppRule(displayName, processName, fullPath, icon);
    }

    /// <summary>
    /// Подключает сервер по идентификатору (используется из контекстного меню трея).
    /// </summary>
    public async Task ConnectToServerByIdAsync(string serverId)
    {
        var serverVm = Servers.FirstOrDefault(s => s.Id == serverId);
        if (serverVm is null)
        {
            return;
        }

        await ConnectToServerAsync(serverVm);
    }

    /// <summary>
    /// Возвращает список недавних серверов для отображения в системном трее.
    /// </summary>
    public IReadOnlyList<TrayRecentServer> GetRecentServersForTray(int maxCount = 6)
    {
        var activeId = IsConnected ? _processManager.ActiveServer?.Id : SelectedServer?.Id;
        var map = Servers.ToDictionary(s => s.Id, StringComparer.Ordinal);
        var result = new List<TrayRecentServer>(maxCount);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var id in Settings.RecentServerIds)
        {
            if (result.Count >= maxCount)
            {
                break;
            }

            if (map.TryGetValue(id, out var vm) && seen.Add(id))
            {
                result.Add(new TrayRecentServer(vm.Id, vm.Name, vm.Id == activeId));
            }
        }

        if (SelectedServer is not null && result.Count < maxCount && seen.Add(SelectedServer.Id))
        {
            result.Insert(0, new TrayRecentServer(SelectedServer.Id, SelectedServer.Name, SelectedServer.Id == activeId));
        }

        foreach (var srv in Servers)
        {
            if (result.Count >= maxCount)
            {
                break;
            }

            if (seen.Add(srv.Id))
            {
                result.Add(new TrayRecentServer(srv.Id, srv.Name, srv.Id == activeId));
            }
        }

        return result;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        _processManager.StateChanged -= OnCoreStateChanged;
        _processManager.UnexpectedExit -= OnCoreUnexpectedExit;
        _processManager.Logs.EntryAdded -= OnLogEntryAdded;

        _sessionTimer.Stop();
        _sessionTimer.Tick -= OnSessionTimerTick;

        TrayStateChanged = null;
        NotificationRequested = null;

        StopTrafficPolling(resetDisplay: false);
        CancelPingAll();
        _pingAllCts?.Dispose();
    }

    // --- Реализация команд подключения ---

    private bool CanToggleConnection()
    {
        if (IsTransitioning)
        {
            return false;
        }

        return IsConnected || SelectedServer is not null;
    }

    private async Task ToggleConnectionAsync()
    {
        if (IsConnected)
        {
            await _processManager.StopAsync();
            HasPendingChanges = false;
            return;
        }

        if (SelectedServer is null)
        {
            ErrorMessage = "Выберите сервер перед подключением.";
            NotifyIfWindowHidden("SplitBox", ErrorMessage, isError: true);
            return;
        }

        await ConnectCoreAsync(SelectedServer);
    }

    private async Task ConnectToServerAsync(ServerItemViewModel? serverVm)
    {
        if (serverVm is null)
        {
            return;
        }

        SelectedServer = serverVm;
        await ConnectCoreAsync(serverVm);
    }

    private async Task ApplyChangesAsync()
    {
        if (SelectedServer is null)
        {
            ErrorMessage = "Выберите сервер для применения изменений.";
            return;
        }

        await ConnectCoreAsync(SelectedServer);
    }

    private async Task ConnectCoreAsync(ServerItemViewModel serverVm)
    {
        ErrorMessage = null;
        RecordRecentServer(serverVm.Id);

        var result = await _processManager.StartAsync(
            serverVm.Model,
            Settings,
            enableClashApi: true);

        if (!result.Succeeded)
        {
            ErrorMessage = result.ErrorMessage ?? "Не удалось запустить sing-box.";
            NotifyIfWindowHidden("SplitBox — ошибка запуска", ErrorMessage, isError: true);
            return;
        }

        HasPendingChanges = false;
        UpdateActiveServerMarkers(serverVm.Id);
    }

    // --- Подписки и серверы ---

    private async Task AddSubscriptionAsync()
    {
        var input = NewSubscriptionUrl.Trim();
        if (string.IsNullOrEmpty(input))
        {
            return;
        }

        ErrorMessage = null;
        IsSubscriptionBusy = true;

        try
        {
            var customUa = string.IsNullOrWhiteSpace(NewSubscriptionUserAgent)
                ? SubscriptionService.DefaultUserAgent
                : NewSubscriptionUserAgent.Trim();

            var isHttpUrl = input.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                            input.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

            if (isHttpUrl)
            {
                var sub = new Subscription
                {
                    Name = NewSubscriptionName.Trim(),
                    Url = input,
                    UserAgent = customUa
                };

                var result = await _subscriptionService.FetchAsync(sub);
                if (result.Servers.Count == 0)
                {
                    ErrorMessage = "Подписка загружена, но в ответе не найдено поддерживаемых серверов.";
                    return;
                }

                if (string.IsNullOrWhiteSpace(sub.Name))
                {
                    sub.Name = result.ProfileTitle
                               ?? (Uri.TryCreate(input, UriKind.Absolute, out var uri) ? uri.Host : "Подписка");
                }

                Settings.Subscriptions.Add(sub);
                Settings.Servers.AddRange(result.Servers);
                SaveSettingsQuietly();

                RebuildSubscriptionAndServerCollections(preferredServerId: SelectedServer?.Id ?? result.Servers[0].Id);
                _processManager.Logs.Append(
                    "INFO",
                    "subscription",
                    $"Добавлена подписка «{sub.Name}»: {result.Servers.Count} серв. (формат: {result.DetectedFormat}).");
            }
            else
            {
                var result = await _subscriptionService.ImportAsync(input, subscriptionId: null, userAgent: customUa);
                if (result.Servers.Count == 0)
                {
                    ErrorMessage = "Не удалось распознать серверы в указанной ссылке/тексте.";
                    return;
                }

                Settings.Servers.AddRange(result.Servers);
                SaveSettingsQuietly();

                RebuildSubscriptionAndServerCollections(preferredServerId: result.Servers[0].Id);
                _processManager.Logs.Append(
                    "INFO",
                    "subscription",
                    $"Импортировано вручную: {result.Servers.Count} серв. (формат: {result.DetectedFormat}).");
            }

            NewSubscriptionUrl = string.Empty;
            NewSubscriptionName = string.Empty;
            NewSubscriptionUserAgent = string.Empty;
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Ошибка загрузки подписки: {ex.Message}";
            _processManager.Logs.Append("ERROR", "subscription", ex.Message);
        }
        finally
        {
            IsSubscriptionBusy = false;
        }
    }

    private async Task UpdateSubscriptionAsync(SubscriptionItemViewModel? subVm)
    {
        if (subVm is null)
        {
            return;
        }

        ErrorMessage = null;
        IsSubscriptionBusy = true;
        try
        {
            await RefreshSingleSubscriptionCoreAsync(subVm);
            SaveSettingsQuietly();
            RebuildSubscriptionAndServerCollections(preferredServerId: SelectedServer?.Id);
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Ошибка обновления «{subVm.Name}»: {ex.Message}";
            _processManager.Logs.Append("ERROR", "subscription", $"Ошибка обновления «{subVm.Name}»: {ex.Message}");
        }
        finally
        {
            IsSubscriptionBusy = false;
        }
    }

    private async Task UpdateAllSubscriptionsAsync()
    {
        if (Subscriptions.Count == 0)
        {
            return;
        }

        ErrorMessage = null;
        IsSubscriptionBusy = true;

        var errors = new List<string>();
        try
        {
            foreach (var subVm in Subscriptions.ToList())
            {
                try
                {
                    await RefreshSingleSubscriptionCoreAsync(subVm);
                }
                catch (Exception ex)
                {
                    errors.Add($"{subVm.Name}: {ex.Message}");
                    _processManager.Logs.Append("ERROR", "subscription", $"Ошибка обновления «{subVm.Name}»: {ex.Message}");
                }
            }

            SaveSettingsQuietly();
            RebuildSubscriptionAndServerCollections(preferredServerId: SelectedServer?.Id);

            if (errors.Count > 0)
            {
                ErrorMessage = $"Не все подписки обновились:\n{string.Join(Environment.NewLine, errors)}";
            }
        }
        finally
        {
            IsSubscriptionBusy = false;
        }
    }

    private async Task RefreshSingleSubscriptionCoreAsync(SubscriptionItemViewModel subVm)
    {
        var selectedName = SelectedServer?.SubscriptionId == subVm.Id ? SelectedServer.Name : null;
        var selectedEndpoint = SelectedServer?.SubscriptionId == subVm.Id ? SelectedServer.EndpointDisplay : null;

        var result = await _subscriptionService.FetchAsync(subVm.Model);
        if (result.Servers.Count == 0)
        {
            throw new InvalidOperationException("Сервер вернул пустой список конфигураций.");
        }

        if (selectedName is not null && SelectedServer is not null)
        {
            var matched = result.Servers.FirstOrDefault(s =>
                s.Name.Equals(selectedName, StringComparison.OrdinalIgnoreCase) &&
                s.EndpointDisplay.Equals(selectedEndpoint, StringComparison.OrdinalIgnoreCase));

            if (matched is not null)
            {
                matched.Id = SelectedServer.Id;
            }
        }

        Settings.Servers.RemoveAll(s => s.SubscriptionId == subVm.Id);
        Settings.Servers.AddRange(result.Servers);

        subVm.Refresh(result.Servers.Count);
        _processManager.Logs.Append(
            "INFO",
            "subscription",
            $"Подписка «{subVm.Name}» обновлена: {result.Servers.Count} серв.");
    }

    private void DeleteSubscription(SubscriptionItemViewModel? subVm)
    {
        if (subVm is null)
        {
            return;
        }

        Settings.Subscriptions.RemoveAll(s => s.Id == subVm.Id);
        Settings.Servers.RemoveAll(s => s.SubscriptionId == subVm.Id);
        SaveSettingsQuietly();

        RebuildSubscriptionAndServerCollections(preferredServerId: SelectedServer?.Id);
        _processManager.Logs.Append("INFO", "subscription", $"Подписка «{subVm.Name}» удалена.");
    }

    private void SelectServer(ServerItemViewModel? serverVm)
    {
        if (serverVm is not null)
        {
            SelectedServer = serverVm;
        }
    }

    private void DeleteServer(ServerItemViewModel? serverVm)
    {
        if (serverVm is null)
        {
            return;
        }

        Settings.Servers.RemoveAll(s => s.Id == serverVm.Id);
        Settings.RecentServerIds.RemoveAll(id => id == serverVm.Id);
        SaveSettingsQuietly();

        var nextId = SelectedServer?.Id == serverVm.Id ? null : SelectedServer?.Id;
        RebuildSubscriptionAndServerCollections(preferredServerId: nextId);
    }

    // --- Замер пинга ---

    private async Task PingSelectedServerAsync()
    {
        var target = SelectedServer;
        if (target is null)
        {
            return;
        }

        IsPingingSelected = true;
        try
        {
            await _pingService.PingServerAsync(target.Model);
            target.NotifyPingUpdated();
            OnPropertyChanged(nameof(SelectedServerPingDisplay));

            if (SortByPing)
            {
                FilteredServers.Refresh();
            }
        }
        finally
        {
            IsPingingSelected = false;
        }
    }

    private async Task PingAllServersAsync()
    {
        if (Servers.Count == 0)
        {
            return;
        }

        CancelPingAll();
        _pingAllCts?.Dispose();
        _pingAllCts = new CancellationTokenSource();
        var ct = _pingAllCts.Token;

        IsPingingAll = true;
        var vmMap = Servers.ToDictionary(s => s.Id, StringComparer.Ordinal);
        var profiles = Servers.Select(s => s.Model).ToList();

        try
        {
            await _pingService.PingAllAsync(
                profiles,
                maxConcurrency: PingService.DefaultMaxConcurrency,
                timeoutMs: PingService.DefaultTimeoutMs,
                onServerPinged: (profile, _) =>
                {
                    if (vmMap.TryGetValue(profile.Id, out var vm))
                    {
                        _dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
                        {
                            vm.NotifyPingUpdated();
                            if (SelectedServer?.Id == vm.Id)
                            {
                                OnPropertyChanged(nameof(SelectedServerPingDisplay));
                            }
                        });
                    }
                },
                cancellationToken: ct);

            if (SortByPing)
            {
                FilteredServers.Refresh();
            }
        }
        catch (OperationCanceledException)
        {
            // Отменено пользователем.
        }
        finally
        {
            IsPingingAll = false;
        }
    }

    private void CancelPingAll()
    {
        try
        {
            _pingAllCts?.Cancel();
        }
        catch
        {
            // Игнорируем повторную отмену.
        }
    }

    // --- Сканер процессов и правила приложений ---

    private async Task ScanRunningProcessesAsync()
    {
        IsScanningProcesses = true;
        try
        {
            var scanned = await _processScanner.ScanRunningProcessesAsync(includeSystemNoise: false);
            RunningProcesses.Clear();
            foreach (var item in scanned)
            {
                RunningProcesses.Add(item);
            }

            FilteredRunningProcesses.Refresh();
        }
        finally
        {
            IsScanningProcesses = false;
        }
    }

    private void AddProcessRule(RunningProcessInfo? processInfo)
    {
        if (processInfo is null)
        {
            return;
        }

        AddOrEnableAppRule(
            processInfo.DisplayName,
            processInfo.ProcessName,
            processInfo.ExecutablePath,
            processInfo.Icon);
    }

    private void AddManualProcessNameRule()
    {
        var raw = ManualProcessName.Trim().Trim('"');
        if (string.IsNullOrEmpty(raw))
        {
            return;
        }

        if (raw.Contains('\\') || raw.Contains('/'))
        {
            AddManualExecutableRule(raw);
        }
        else
        {
            var processName = Path.HasExtension(raw) ? raw : raw + ".exe";
            var displayName = Path.GetFileNameWithoutExtension(processName);
            AddOrEnableAppRule(displayName, processName, executablePath: string.Empty, icon: null);
        }

        ManualProcessName = string.Empty;
    }

    private bool AddOrEnableAppRule(string displayName, string processName, string executablePath, System.Windows.Media.ImageSource? icon)
    {
        var existing = AppRules.FirstOrDefault(r =>
            (!string.IsNullOrWhiteSpace(executablePath) &&
             r.ExecutablePath.Equals(executablePath, StringComparison.OrdinalIgnoreCase)) ||
            r.ProcessName.Equals(processName, StringComparison.OrdinalIgnoreCase));

        if (existing is not null)
        {
            if (!existing.Enabled)
            {
                existing.Enabled = true;
            }

            return false;
        }

        var rule = new AppRule
        {
            DisplayName = displayName,
            ProcessName = processName,
            ExecutablePath = executablePath,
            MatchByPath = false,
            Enabled = true
        };
        rule.Normalize();

        Settings.AppRules.Add(rule);
        AppRules.Add(new AppRuleItemViewModel(rule, icon ?? _processScanner.ExtractIcon(rule.ExecutablePath), OnAppRuleChanged));

        SaveSettingsQuietly();
        MarkPendingChangesIfConnected();
        OnPropertyChanged(nameof(RoutingModeSummary));
        return true;
    }

    private void RemoveAppRule(AppRuleItemViewModel? ruleVm)
    {
        if (ruleVm is null)
        {
            return;
        }

        Settings.AppRules.RemoveAll(r => r.Id == ruleVm.Id);
        AppRules.Remove(ruleVm);

        SaveSettingsQuietly();
        MarkPendingChangesIfConnected();
        OnPropertyChanged(nameof(RoutingModeSummary));
    }

    private void OnAppRuleChanged(AppRuleItemViewModel _)
    {
        SaveSettingsQuietly();
        MarkPendingChangesIfConnected();
        OnPropertyChanged(nameof(RoutingModeSummary));
    }

    // --- Логи и служебные команды ---

    private void CopyLogsToClipboard()
    {
        var snapshot = _processManager.Logs.Snapshot();
        if (snapshot.Length == 0)
        {
            return;
        }

        var sb = new StringBuilder(snapshot.Length * 96);
        foreach (var entry in snapshot)
        {
            sb.AppendLine(entry.FormattedLine);
        }

        try
        {
            Clipboard.SetText(sb.ToString());
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Не удалось скопировать лог в буфер обмена: {ex.Message}";
        }
    }

    private void ClearLogs()
    {
        _processManager.Logs.Clear();
        LogEntries.Clear();
    }

    private void OpenDataFolder()
    {
        try
        {
            Directory.CreateDirectory(_settingsService.DataDirectory);
            using var _ = Process.Start(new ProcessStartInfo
            {
                FileName = _settingsService.DataDirectory,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Не удалось открыть папку data: {ex.Message}";
        }
    }

    // --- Обработчики событий ядра и таймеры ---

    private void OnSessionTimerTick(object? sender, EventArgs e)
    {
        UpdateSessionDurationText();
    }

    private void OnCoreStateChanged(object? sender, SingBoxStateChangedEventArgs e)
    {
        _dispatcher.BeginInvoke(() =>
        {
            if (_disposed)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(e.Detail))
            {
                StatusDetail = e.Detail;
            }

            if (e.NewState == SingBoxState.Running)
            {
                _connectedAtUtc = DateTimeOffset.UtcNow;
                UpdateSessionDurationText();
                UpdateActiveServerMarkers(_processManager.ActiveServer?.Id);

                if (_isWindowVisible)
                {
                    _sessionTimer.Start();
                    StartTrafficPolling();
                }
            }
            else if (e.NewState is SingBoxState.Stopped or SingBoxState.Faulted)
            {
                _connectedAtUtc = null;
                _sessionTimer.Stop();
                StopTrafficPolling(resetDisplay: true);
                SessionDurationText = "00:00:00";
                UpdateActiveServerMarkers(activeServerId: null);
                HasPendingChanges = false;
            }

            OnPropertyChanged(nameof(ConnectionState));
            OnPropertyChanged(nameof(IsConnected));
            OnPropertyChanged(nameof(IsTransitioning));
            OnPropertyChanged(nameof(IsFaulted));
            OnPropertyChanged(nameof(StatusTitle));
            OnPropertyChanged(nameof(ConnectButtonText));

            ToggleConnectionCommand.RaiseCanExecuteChanged();
            ApplyChangesCommand.RaiseCanExecuteChanged();
            ConnectServerCommand.RaiseCanExecuteChanged();
            TrayStateChanged?.Invoke();
        });
    }

    private void OnCoreUnexpectedExit(object? sender, SingBoxCrashEventArgs e)
    {
        _dispatcher.BeginInvoke(() =>
        {
            if (_disposed)
            {
                return;
            }

            ErrorMessage = $"Ядро sing-box неожиданно завершилось (код {e.ExitCode}):\n{e.ErrorSummary}";
        });
    }

    private void OnLogEntryAdded(LogEntry entry)
    {
        _dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (_disposed)
            {
                return;
            }

            LogEntries.Add(entry);
            var capacity = _processManager.Logs.Capacity;
            while (LogEntries.Count > capacity)
            {
                LogEntries.RemoveAt(0);
            }
        });
    }

    private void StartTrafficPolling()
    {
        StopTrafficPolling(resetDisplay: false);

        var endpoint = _processManager.ActiveClashApi;
        if (endpoint is null || !_isWindowVisible || !IsConnected)
        {
            return;
        }

        _trafficCts = new CancellationTokenSource();
        var token = _trafficCts.Token;
        _ = RunTrafficWebSocketLoopAsync(endpoint, token);
    }

    private void StopTrafficPolling(bool resetDisplay)
    {
        var cts = Interlocked.Exchange(ref _trafficCts, null);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch
            {
                // Игнорируем ошибку отмены.
            }

            cts.Dispose();
        }

        if (resetDisplay)
        {
            UploadBytesPerSec = 0;
            DownloadBytesPerSec = 0;
            UploadSpeedText = "0 Б/с";
            DownloadSpeedText = "0 Б/с";
        }
    }

    private async Task RunTrafficWebSocketLoopAsync(ClashApiEndpoint endpoint, CancellationToken ct)
    {
        var buffer = new byte[2048];

        while (!ct.IsCancellationRequested)
        {
            using var ws = new ClientWebSocket();
            try
            {
                await ws.ConnectAsync(endpoint.TrafficWebSocketUri, ct).ConfigureAwait(false);

                while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
                {
                    var result = await ws.ReceiveAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        break;
                    }

                    if (result.MessageType == WebSocketMessageType.Text && result.Count > 0)
                    {
                        ParseAndApplyTrafficSample(buffer.AsSpan(0, result.Count));
                    }
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch
            {
                // Clash API мог ещё не успеть открыться — повторяем попытку через секунду.
            }

            try
            {
                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private void ParseAndApplyTrafficSample(ReadOnlySpan<byte> utf8Payload)
    {
        try
        {
            var reader = new Utf8JsonReader(utf8Payload);
            long up = 0;
            long down = 0;

            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    continue;
                }

                if (reader.ValueTextEquals("up"u8) && reader.Read() && reader.TryGetInt64(out var u))
                {
                    up = Math.Max(0L, u);
                }
                else if (reader.ValueTextEquals("down"u8) && reader.Read() && reader.TryGetInt64(out var d))
                {
                    down = Math.Max(0L, d);
                }
            }

            _dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                if (_disposed || !_isWindowVisible || !IsConnected)
                {
                    return;
                }

                UploadBytesPerSec = up;
                DownloadBytesPerSec = down;
                UploadSpeedText = FormatSpeed(up);
                DownloadSpeedText = FormatSpeed(down);
            });
        }
        catch
        {
            // Пропускаем неполный кадр.
        }
    }

    private void UpdateSessionDurationText()
    {
        if (!_connectedAtUtc.HasValue)
        {
            SessionDurationText = "00:00:00";
            return;
        }

        var elapsed = DateTimeOffset.UtcNow - _connectedAtUtc.Value;
        if (elapsed < TimeSpan.Zero)
        {
            elapsed = TimeSpan.Zero;
        }

        SessionDurationText = $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
    }

    // --- Вспомогательные методы состояния ---

    private void LoadInitialState()
    {
        RebuildSubscriptionAndServerCollections(preferredServerId: Settings.SelectedServerId);

        AppRules.Clear();
        foreach (var rule in Settings.AppRules)
        {
            var icon = _processScanner.ExtractIcon(rule.ExecutablePath);
            AppRules.Add(new AppRuleItemViewModel(rule, icon, OnAppRuleChanged));
        }

        LogEntries.Clear();
        foreach (var entry in _processManager.Logs.Snapshot())
        {
            LogEntries.Add(entry);
        }

        OnPropertyChanged(nameof(RoutingModeSummary));
    }

    private void RebuildSubscriptionAndServerCollections(string? preferredServerId)
    {
        var serverCountBySub = Settings.Servers
            .Where(s => !string.IsNullOrEmpty(s.SubscriptionId))
            .GroupBy(s => s.SubscriptionId!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        var subNames = Settings.Subscriptions.ToDictionary(
            s => s.Id,
            s => string.IsNullOrWhiteSpace(s.Name) ? s.Url : s.Name,
            StringComparer.Ordinal);

        Subscriptions.Clear();
        foreach (var sub in Settings.Subscriptions)
        {
            var count = serverCountBySub.GetValueOrDefault(sub.Id, 0);
            Subscriptions.Add(new SubscriptionItemViewModel(sub, count));
        }

        Servers.Clear();
        var activeCoreId = IsConnected ? _processManager.ActiveServer?.Id : null;
        foreach (var srv in Settings.Servers)
        {
            var subName = srv.SubscriptionId is not null && subNames.TryGetValue(srv.SubscriptionId, out var name)
                ? name
                : "Вручную";

            var vm = new ServerItemViewModel(srv, subName)
            {
                IsActiveConnected = activeCoreId == srv.Id
            };
            Servers.Add(vm);
        }

        ApplyServerSorting();

        var resolvedSelected = Servers.FirstOrDefault(s => s.Id == preferredServerId)
                               ?? Servers.FirstOrDefault();

        _selectedServer = null;
        SelectedServer = resolvedSelected;

        PingAllServersCommand.RaiseCanExecuteChanged();
        UpdateAllSubscriptionsCommand.RaiseCanExecuteChanged();
        TrayStateChanged?.Invoke();
    }

    private void UpdateActiveServerMarkers(string? activeServerId)
    {
        foreach (var srv in Servers)
        {
            srv.IsActiveConnected = activeServerId is not null && srv.Id == activeServerId;
        }
    }

    private void RecordRecentServer(string serverId)
    {
        Settings.RecentServerIds.RemoveAll(id => id == serverId);
        Settings.RecentServerIds.Insert(0, serverId);
        if (Settings.RecentServerIds.Count > 8)
        {
            Settings.RecentServerIds.RemoveRange(8, Settings.RecentServerIds.Count - 8);
        }

        SaveSettingsQuietly();
        TrayStateChanged?.Invoke();
    }

    private void MarkPendingChangesIfConnected()
    {
        if (IsConnected)
        {
            HasPendingChanges = true;
        }
    }

    private void ApplyServerSorting()
    {
        if (FilteredServers is ListCollectionView listView)
        {
            listView.CustomSort = SortByPing ? ServerPingComparer.Instance : null;
        }

        FilteredServers.Refresh();
    }

    private bool FilterServerPredicate(object obj)
    {
        if (obj is not ServerItemViewModel srv)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(ServerSearchQuery))
        {
            return true;
        }

        var q = ServerSearchQuery.Trim();
        return srv.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               srv.Address.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               srv.ProtocolLabel.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               srv.SubscriptionName.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterRunningProcessPredicate(object obj)
    {
        if (obj is not RunningProcessInfo proc)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(ProcessSearchQuery))
        {
            return true;
        }

        var q = ProcessSearchQuery.Trim();
        return proc.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               proc.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               proc.ExecutablePath.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void SaveSettingsQuietly()
    {
        try
        {
            _settingsService.Save(Settings);
        }
        catch (Exception ex)
        {
            _processManager.Logs.Append("ERROR", "settings", $"Ошибка сохранения настроек: {ex.Message}");
        }
    }

    private void NotifyIfWindowHidden(string title, string message, bool isError)
    {
        if (!_isWindowVisible)
        {
            NotificationRequested?.Invoke(title, message, isError);
        }
    }

    private void ReportError(Exception ex)
    {
        ErrorMessage = ex.Message;
        _processManager.Logs.Append("ERROR", "app", ex.Message);
        NotifyIfWindowHidden("SplitBox — ошибка", ex.Message, isError: true);
    }

    private static string FormatSpeed(long bytesPerSec)
    {
        if (bytesPerSec <= 0)
        {
            return "0 Б/с";
        }

        string[] units = ["Б/с", "КБ/с", "МБ/с", "ГБ/с"];
        double value = bytesPerSec;
        var idx = 0;
        while (value >= 1024d && idx < units.Length - 1)
        {
            value /= 1024d;
            idx++;
        }

        return idx == 0
            ? $"{value:0} {units[idx]}"
            : string.Format(CultureInfo.InvariantCulture, "{0:0.#} {1}", value, units[idx]);
    }

    private sealed class ServerPingComparer : IComparer
    {
        public static readonly ServerPingComparer Instance = new();

        public int Compare(object? x, object? y)
        {
            if (x is not ServerItemViewModel a || y is not ServerItemViewModel b)
            {
                return 0;
            }

            var rankA = GetRank(a.PingMs);
            var rankB = GetRank(b.PingMs);
            if (rankA != rankB)
            {
                return rankA.CompareTo(rankB);
            }

            if (rankA == 0 && a.PingMs != b.PingMs)
            {
                return a.PingMs!.Value.CompareTo(b.PingMs!.Value);
            }

            return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
        }

        private static int GetRank(int? pingMs) => pingMs switch
        {
            >= 0 => 0,
            null => 1,
            _ => 2
        };
    }
}
