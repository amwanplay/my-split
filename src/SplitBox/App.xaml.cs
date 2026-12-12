using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using SplitBox.Core;
using SplitBox.Models;
using SplitBox.Services;
using SplitBox.ViewModels;
using SplitBox.Views;

namespace SplitBox;

public partial class App : Application
{
    private const string SingleInstanceMutexName = @"Local\SplitBox_SingleInstance_Mutex_v1";
    private const string ActivateEventName = @"Local\SplitBox_ActivateWindow_Event_v1";

    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _activateEvent;
    private RegisteredWaitHandle? _activateWaitHandle;

    private bool _isExplicitExit;
    private bool _isShuttingDown;
    private int _resourcesDisposed;

    public SettingsService SettingsService { get; private set; } = null!;
    public AppSettings CurrentSettings { get; private set; } = null!;
    public RingLogBuffer LogBuffer { get; private set; } = null!;
    public SubscriptionService SubscriptionService { get; private set; } = null!;
    public PingService PingService { get; private set; } = null!;
    public ProcessScannerService ProcessScannerService { get; private set; } = null!;
    public SingBoxProcessManager ProcessManager { get; private set; } = null!;
    public MainViewModel MainViewModel { get; private set; } = null!;
    public TrayIconService TrayIconService { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (!AcquireSingleInstanceOrActivateExisting())
        {
            Shutdown(0);
            return;
        }

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        SessionEnding += OnWpfSessionEnding;
        SystemEvents.SessionEnding += OnSystemSessionEnding;
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;

        SettingsService = new SettingsService();
        CurrentSettings = SettingsService.Load();

        LogBuffer = new RingLogBuffer(RingLogBuffer.DefaultCapacity);
        if (!string.IsNullOrEmpty(SettingsService.LastLoadWarning))
        {
            LogBuffer.Append("WARN", "settings", SettingsService.LastLoadWarning);
        }

        var linkParser = new LinkParser(msg => LogBuffer.Append("WARN", "parser", msg));
        SubscriptionService = new SubscriptionService(linkParser, warningLogger: msg => LogBuffer.Append("WARN", "subscription", msg));
        PingService = new PingService();
        ProcessScannerService = new ProcessScannerService();
        ProcessManager = new SingBoxProcessManager(SettingsService, new SingBoxConfigGenerator(), LogBuffer);

        MainViewModel = new MainViewModel(
            SettingsService,
            CurrentSettings,
            SubscriptionService,
            PingService,
            ProcessScannerService,
            ProcessManager,
            Dispatcher);

        TrayIconService = new TrayIconService();
        TrayIconService.OpenWindowRequested += OnTrayOpenWindowRequested;
        TrayIconService.ToggleConnectionRequested += OnTrayToggleConnectionRequested;
        TrayIconService.SelectServerRequested += OnTraySelectServerRequested;
        TrayIconService.ExitRequested += OnTrayExitRequested;

        MainViewModel.TrayStateChanged += RefreshTrayIcon;
        MainViewModel.NotificationRequested += OnViewModelNotificationRequested;
        ProcessManager.UnexpectedExit += OnUnexpectedCoreExitForTray;
        RefreshTrayIcon();

        var mainWindow = new MainWindow(MainViewModel, ProcessScannerService);
        mainWindow.Closing += OnMainWindowClosing;
        mainWindow.StateChanged += OnMainWindowStateOrVisibilityChanged;
        mainWindow.IsVisibleChanged += OnMainWindowStateOrVisibilityChanged;
        MainWindow = mainWindow;

        var startMinimized = CurrentSettings.StartMinimizedToTray ||
                             e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));

        if (startMinimized)
        {
            MainViewModel.SetWindowVisibility(false);
        }
        else
        {
            mainWindow.Show();
            MainViewModel.SetWindowVisibility(true);
        }

        if (CurrentSettings.AutoConnectOnStartup && MainViewModel.SelectedServer is not null)
        {
            Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () =>
            {
                if (MainViewModel.ToggleConnectionCommand.CanExecute(null))
                {
                    MainViewModel.ToggleConnectionCommand.Execute(null);
                }
            });
        }
    }

    public void ShowAndActivateMainWindow()
    {
        if (MainWindow is null)
        {
            return;
        }

        if (!MainWindow.IsVisible)
        {
            MainWindow.Show();
        }

        if (MainWindow.WindowState == WindowState.Minimized)
        {
            MainWindow.WindowState = WindowState.Normal;
        }

        MainWindow.Activate();
        MainWindow.Topmost = true;
        MainWindow.Topmost = false;
        MainWindow.Focus();

        MainViewModel.SetWindowVisibility(true);
    }

    public async Task ExitApplicationAsync()
    {
        if (_isShuttingDown)
        {
            return;
        }

        _isShuttingDown = true;
        _isExplicitExit = true;

        try
        {
            MainViewModel?.SetWindowVisibility(false);

            if (ProcessManager is not null)
            {
                using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                try
                {
                    await ProcessManager.StopAsync(stopCts.Token);
                }
                catch
                {
                    // Гарантированная остановка выполнится в DisposeAllResources().
                }
            }

            SaveSettingsSafely();
        }
        finally
        {
            DisposeAllResources();
            Shutdown(0);
        }
    }

    private bool AcquireSingleInstanceOrActivateExisting()
    {
        _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
        if (!createdNew)
        {
            try
            {
                using var existingEvent = EventWaitHandle.OpenExisting(ActivateEventName);
                existingEvent.Set();
            }
            catch
            {
                // Первая копия находится в процессе запуска или завершения.
            }

            _singleInstanceMutex.Dispose();
            _singleInstanceMutex = null;
            return false;
        }

        _activateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
        _activateWaitHandle = ThreadPool.RegisterWaitForSingleObject(
            _activateEvent,
            (_, _) => Dispatcher.BeginInvoke(ShowAndActivateMainWindow),
            state: null,
            millisecondsTimeOutInterval: Timeout.Infinite,
            executeOnlyOnce: false);

        return true;
    }

    private void OnTrayOpenWindowRequested() => Dispatcher.BeginInvoke(ShowAndActivateMainWindow);

    private void OnTrayToggleConnectionRequested()
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (MainViewModel.ToggleConnectionCommand.CanExecute(null))
            {
                MainViewModel.ToggleConnectionCommand.Execute(null);
            }
        });
    }

    private void OnTraySelectServerRequested(string serverId)
    {
        Dispatcher.BeginInvoke(() => _ = MainViewModel.ConnectToServerByIdAsync(serverId));
    }

    private void OnTrayExitRequested()
    {
        Dispatcher.BeginInvoke(() => _ = ExitApplicationAsync());
    }

    private void OnViewModelNotificationRequested(string title, string message, bool isError)
    {
        TrayIconService?.ShowNotification(title, message, isError);
    }

    private void OnMainWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_isExplicitExit)
        {
            return;
        }

        if (CurrentSettings.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            MainWindow?.Hide();
            MainViewModel.SetWindowVisibility(false);
            return;
        }

        e.Cancel = true;
        _ = ExitApplicationAsync();
    }

        private void OnMainWindowStateOrVisibilityChanged(object sender, DependencyPropertyChangedEventArgs e)
        => OnMainWindowStateOrVisibilityChanged(sender, EventArgs.Empty);
    private void OnMainWindowStateOrVisibilityChanged(object? sender, EventArgs e)
    {
        if (MainWindow is null)
        {
            return;
        }

        var visible = MainWindow.IsVisible && MainWindow.WindowState != WindowState.Minimized;
        MainViewModel.SetWindowVisibility(visible);
    }

    private void RefreshTrayIcon()
    {
        if (TrayIconService is null || MainViewModel is null)
        {
            return;
        }

        var activeName = ProcessManager.IsRunning
            ? ProcessManager.ActiveServer?.Name
            : MainViewModel.SelectedServer?.Name;

        TrayIconService.UpdateStatus(
            ProcessManager.State,
            activeName,
            MainViewModel.GetRecentServersForTray());
    }

    private void OnUnexpectedCoreExitForTray(object? sender, SingBoxCrashEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            RefreshTrayIcon();
            if (MainWindow is null || !MainWindow.IsVisible)
            {
                TrayIconService?.ShowNotification(
                    "SplitBox — ошибка ядра",
                    $"sing-box остановился (код {e.ExitCode}). Откройте окно для просмотра лога.",
                    isError: true);
            }
        });
    }

    private void OnWpfSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        HandleOsShutdown();
    }

    private void OnSystemSessionEnding(object? sender, SessionEndingEventArgs e)
    {
        HandleOsShutdown();
    }

    private void OnProcessExit(object? sender, EventArgs e)
    {
        DisposeAllResources();
    }

    private void HandleOsShutdown()
    {
        _isExplicitExit = true;
        SaveSettingsSafely();
        DisposeAllResources();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogBuffer?.Append("FATAL", "ui", e.Exception.ToString());
        MessageBox.Show(
            $"Произошла непредвиденная ошибка:\n{e.Exception.Message}",
            "SplitBox",
            MessageBoxButton.OK,
            MessageBoxImage.Error);

        e.Handled = true;
    }

    private void SaveSettingsSafely()
    {
        if (SettingsService is null || CurrentSettings is null)
        {
            return;
        }

        try
        {
            SettingsService.Save(CurrentSettings);
        }
        catch
        {
            // Не блокируем выход/завершение работы Windows при ошибке записи.
        }
    }

    private void DisposeAllResources()
    {
        if (Interlocked.Exchange(ref _resourcesDisposed, 1) != 0)
        {
            return;
        }

        DispatcherUnhandledException -= OnDispatcherUnhandledException;
        SessionEnding -= OnWpfSessionEnding;
        SystemEvents.SessionEnding -= OnSystemSessionEnding;
        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;

        var mainWindow = MainWindow;
        if (mainWindow is not null)
        {
            try
            {
                mainWindow.Closing -= OnMainWindowClosing;
                mainWindow.StateChanged -= OnMainWindowStateOrVisibilityChanged;
                mainWindow.IsVisibleChanged -= OnMainWindowStateOrVisibilityChanged;
            }
            catch
            {
                // Игнорируем отписку при кросс-поточном завершении Windows.
            }
        }

        var waitHandle = Interlocked.Exchange(ref _activateWaitHandle, null);
        waitHandle?.Unregister(null);

        var actEvent = Interlocked.Exchange(ref _activateEvent, null);
        actEvent?.Dispose();

        if (TrayIconService is not null)
        {
            TrayIconService.OpenWindowRequested -= OnTrayOpenWindowRequested;
            TrayIconService.ToggleConnectionRequested -= OnTrayToggleConnectionRequested;
            TrayIconService.SelectServerRequested -= OnTraySelectServerRequested;
            TrayIconService.ExitRequested -= OnTrayExitRequested;
        }

        if (MainViewModel is not null)
        {
            MainViewModel.TrayStateChanged -= RefreshTrayIcon;
            MainViewModel.NotificationRequested -= OnViewModelNotificationRequested;
            MainViewModel.Dispose();
        }

        if (ProcessManager is not null)
        {
            ProcessManager.UnexpectedExit -= OnUnexpectedCoreExitForTray;
            ProcessManager.Dispose();
        }

        TrayIconService?.Dispose();
        SubscriptionService?.Dispose();

        var mutex = Interlocked.Exchange(ref _singleInstanceMutex, null);
        if (mutex is not null)
        {
            try
            {
                mutex.ReleaseMutex();
            }
            catch
            {
                // Мьютекс мог быть освобождён из другого потока при аварийном завершении.
            }

            mutex.Dispose();
        }
    }
}
