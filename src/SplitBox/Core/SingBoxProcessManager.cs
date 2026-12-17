using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using SplitBox.Models;
using SplitBox.Services;

namespace SplitBox.Core;

public enum SingBoxState
{
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Stopping = 3,
    Faulted = 4
}

public sealed record SingBoxOperationResult(
    bool Succeeded,
    string? ErrorMessage = null,
    ClashApiEndpoint? ClashApi = null)
{
    public static SingBoxOperationResult Success(ClashApiEndpoint? clashApi = null) =>
        new(true, null, clashApi);

    public static SingBoxOperationResult Failure(string errorMessage) =>
        new(false, errorMessage, null);
}

public sealed record SingBoxCheckResult(
    bool IsValid,
    string? ErrorMessage = null);

public sealed class SingBoxStateChangedEventArgs(SingBoxState oldState, SingBoxState newState, string? detail = null)
    : EventArgs
{
    public SingBoxState OldState { get; } = oldState;
    public SingBoxState NewState { get; } = newState;
    public string? Detail { get; } = detail;
}

public sealed class SingBoxCrashEventArgs(int exitCode, string errorSummary)
    : EventArgs
{
    public int ExitCode { get; } = exitCode;
    public string ErrorSummary { get; } = errorSummary;
}

/// <summary>
/// Управляет жизненным циклом sing-box.exe:
/// проверяет наличие и доступность бинарника, валидирует конфиг через sing-box check,
/// запускает скрытый процесс, мгновенно привязывает его к Win32JobObject,
/// выполняет корректный graceful stop через CTRL_C_EVENT для чистого закрытия Wintun-адаптера,
/// удаляет зависший Wintun-адаптер "SplitBox" через Win32 SetupAPI,
/// автоматически откатывается на IPv4-only TUN при отключённом IPv6 в Windows,
/// сбрасывает DNS-кэш Windows при подключении/отключении и собирает логи в RingLogBuffer.
/// </summary>
public sealed partial class SingBoxProcessManager : IDisposable
{
    private const int CheckTimeoutMs = 10_000;
    private const int StartupProbeMs = 450;
    private const int GracefulStopTimeoutMs = 2_500;
    private const int ForceStopWaitTimeoutMs = 2_000;
    private const int RestartSettleDelayMs = 400;
    private const int TunRemovalSettleDelayMs = 500;
    private const int DisposeWaitTimeoutMs = 1_000;
    private const int RecentErrorTailLimit = 12;
    private const uint CtrlCEvent = 0;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly object ConsoleSignalLock = new();

    private readonly SettingsService _settingsService;
    private readonly SingBoxConfigGenerator _configGenerator;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private Process? _process;
    private Win32JobObject? _jobObject;
    private ServerProfile? _lastStartedServer;
    private AppSettings? _lastStartedSettings;
    private bool _lastEnableClashApi = true;
    private DateTimeOffset _lastStartedAtUtc;

    private int _stateAsInt;
    private long _generationId;
    private int _isStopping;
    private int _startupCompleted;
    private int _tunRecoveryAttempted;
    private int _tunIpv6Unsupported;
    private int _disposed;

    public RingLogBuffer Logs { get; }

    public SingBoxState State => (SingBoxState)Volatile.Read(ref _stateAsInt);

    public bool IsRunning => State == SingBoxState.Running;

    public ClashApiEndpoint? ActiveClashApi { get; private set; }

    public ServerProfile? ActiveServer { get; private set; }

    public int? ActiveProcessId
    {
        get
        {
            var proc = _process;
            if (proc is null)
            {
                return null;
            }

            try
            {
                return proc.HasExited ? null : proc.Id;
            }
            catch
            {
                return null;
            }
        }
    }

    public event EventHandler<SingBoxStateChangedEventArgs>? StateChanged;

    public event EventHandler<SingBoxCrashEventArgs>? UnexpectedExit;

    public SingBoxProcessManager(
        SettingsService settingsService,
        SingBoxConfigGenerator? configGenerator = null,
        RingLogBuffer? logBuffer = null)
    {
        _settingsService = settingsService ?? throw new ArgumentNullException(nameof(settingsService));
        _configGenerator = configGenerator ?? new SingBoxConfigGenerator();
        Logs = logBuffer ?? new RingLogBuffer(RingLogBuffer.DefaultCapacity);
    }

    /// <summary>
    /// Генерирует конфиг в data\active-config.json, проверяет его через sing-box check
    /// и запускает ядро (при уже работающем ядре выполняет безопасный перезапуск).
    /// </summary>
    public Task<SingBoxOperationResult> StartAsync(
        ServerProfile server,
        AppSettings settings,
        bool enableClashApi = true,
        CancellationToken cancellationToken = default)
    {
        return StartOrRestartInternalAsync(
            server,
            settings,
            enableClashApi,
            isTunRecoveryAttempt: false,
            cancellationToken);
    }

    /// <summary>
    /// Перезапускает ядро с новым сервером или обновлёнными правилами маршрутизации.
    /// Если валидация нового конфига не пройдена, существующее подключение не обрывается.
    /// </summary>
    public Task<SingBoxOperationResult> RestartAsync(
        ServerProfile server,
        AppSettings settings,
        bool enableClashApi = true,
        CancellationToken cancellationToken = default)
    {
        return StartOrRestartInternalAsync(
            server,
            settings,
            enableClashApi,
            isTunRecoveryAttempt: false,
            cancellationToken);
    }

    /// <summary>
    /// Корректно останавливает sing-box.exe (сначала graceful CTRL+C для закрытия Wintun)
    /// и освобождает Win32JobObject.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopLockedAsync(targetState: SingBoxState.Stopped, reason: "Отключено пользователем")
                .ConfigureAwait(false);
            TryFlushWindowsDnsCache();
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Запускает `sing-box.exe check -c <configPath>` и возвращает структурированный результат проверки.
    /// </summary>
    public async Task<SingBoxCheckResult> CheckConfigAsync(
        string configPath,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var exePath = _settingsService.SingBoxExePath;
        if (!File.Exists(exePath))
        {
            return new SingBoxCheckResult(false, BuildMissingCoreMessage(exePath));
        }

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            WorkingDirectory = _settingsService.CoreDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.ArgumentList.Add("check");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(configPath);

        using var checkProcess = new Process { StartInfo = psi };
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(CheckTimeoutMs);

        try
        {
            if (!checkProcess.Start())
            {
                return new SingBoxCheckResult(false, "Не удалось запустить sing-box.exe для проверки конфигурации.");
            }

            var stdoutTask = checkProcess.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var stderrTask = checkProcess.StandardError.ReadToEndAsync(timeoutCts.Token);

            await checkProcess.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);

            if (checkProcess.ExitCode == 0)
            {
                return new SingBoxCheckResult(true);
            }

            var rawOutput = !string.IsNullOrWhiteSpace(stderr) ? stderr : stdout;
            var cleaned = FormatCoreErrorOutput(rawOutput);

            if (string.IsNullOrWhiteSpace(cleaned))
            {
                cleaned = $"sing-box check завершился с кодом {checkProcess.ExitCode}.";
            }

            return new SingBoxCheckResult(false, cleaned);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKillProcessQuietly(checkProcess);
            return new SingBoxCheckResult(false, "Превышено время ожидания проверки конфигурации (sing-box check).");
        }
        catch (OperationCanceledException)
        {
            TryKillProcessQuietly(checkProcess);
            throw;
        }
        catch (Exception ex)
        {
            TryKillProcessQuietly(checkProcess);
            return new SingBoxCheckResult(false, FormatCoreLaunchException(ex, exePath));
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Interlocked.Exchange(ref _isStopping, 1);
        Interlocked.Increment(ref _generationId);

        StateChanged = null;
        UnexpectedExit = null;

        TerminateAndDisposeProcessResources(waitBrieflyForExit: true);
        _lifecycleLock.Dispose();
    }

    private async Task<SingBoxOperationResult> StartOrRestartInternalAsync(
        ServerProfile server,
        AppSettings settings,
        bool enableClashApi,
        bool isTunRecoveryAttempt,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(settings);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!isTunRecoveryAttempt)
            {
                Interlocked.Exchange(ref _tunRecoveryAttempted, 0);
            }

            var useTunIpv6 = Volatile.Read(ref _tunIpv6Unsupported) == 0 &&
                             SingBoxConfigGenerator.IsWindowsIpv6Available();

            var result = await LaunchCoreLockedAsync(
                server,
                settings,
                enableClashApi,
                includeTunIpv6: useTunIpv6,
                cancellationToken).ConfigureAwait(false);

            if (!result.Succeeded && useTunIpv6 && IsTunIpv6AddressError(result.ErrorMessage))
            {
                Volatile.Write(ref _tunIpv6Unsupported, 1);
                Logs.Append(
                    "WARN",
                    "tun",
                    "IPv6 недоступен на интерфейсе Wintun. Автоматический перезапуск в режиме IPv4-only...");

                await RemoveStaleTunAdapterIfPresentAsync(cancellationToken).ConfigureAwait(false);

                result = await LaunchCoreLockedAsync(
                    server,
                    settings,
                    enableClashApi,
                    includeTunIpv6: false,
                    cancellationToken).ConfigureAwait(false);
            }

            return result;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    private async Task<SingBoxOperationResult> LaunchCoreLockedAsync(
        ServerProfile server,
        AppSettings settings,
        bool enableClashApi,
        bool includeTunIpv6,
        CancellationToken cancellationToken)
    {
        var exePath = _settingsService.SingBoxExePath;
        if (!File.Exists(exePath))
        {
            var missingMsg = BuildMissingCoreMessage(exePath);
            Logs.Append("ERROR", "core", missingMsg);
            return SingBoxOperationResult.Failure(missingMsg);
        }

        ClashApiEndpoint? clashApi = null;
        string configJson;

        try
        {
            if (enableClashApi)
            {
                clashApi = SingBoxConfigGenerator.AllocateLoopbackClashApi();
            }

            configJson = _configGenerator.Generate(server, settings, clashApi, includeTunIpv6);
        }
        catch (Exception ex)
        {
            Logs.Append("ERROR", "config", $"Ошибка генерации конфигурации: {ex.Message}");
            return SingBoxOperationResult.Failure(ex.Message);
        }

        var activeConfigPath = _settingsService.ActiveConfigPath;
        try
        {
            WriteConfigAtomically(activeConfigPath, configJson);
        }
        catch (Exception ex)
        {
            var ioMsg = $"Не удалось сохранить конфигурацию в {activeConfigPath}: {ex.Message}";
            Logs.Append("ERROR", "config", ioMsg);
            return SingBoxOperationResult.Failure(ioMsg);
        }

        Logs.Append("INFO", "core", "Проверка конфигурации через sing-box check...");
        var checkResult = await CheckConfigAsync(activeConfigPath, cancellationToken).ConfigureAwait(false);
        if (!checkResult.IsValid)
        {
            var checkError = $"Ошибка валидации конфигурации sing-box:\n{checkResult.ErrorMessage}";
            Logs.Append("ERROR", "check", checkResult.ErrorMessage ?? "Неизвестная ошибка проверки.");
            return SingBoxOperationResult.Failure(checkError);
        }

        if (_process is not null)
        {
            await StopLockedAsync(targetState: SingBoxState.Stopped, reason: "Перезапуск ядра")
                .ConfigureAwait(false);
            // Короткая пауза, чтобы Windows PnP гарантированно завершил удаление Wintun-адаптера.
            await Task.Delay(RestartSettleDelayMs, cancellationToken).ConfigureAwait(false);
        }

        await CleanupOrphanedCoreProcessesAsync(cancellationToken).ConfigureAwait(false);
        await RemoveStaleTunAdapterIfPresentAsync(cancellationToken).ConfigureAwait(false);

        SetState(SingBoxState.Starting, $"Запуск ({server.Name})...");
        Interlocked.Exchange(ref _isStopping, 0);
        Interlocked.Exchange(ref _startupCompleted, 0);

        _lastStartedServer = server;
        _lastStartedSettings = settings;
        _lastEnableClashApi = enableClashApi;
        _lastStartedAtUtc = DateTimeOffset.UtcNow;

        var generation = Interlocked.Increment(ref _generationId);
        var recentErrors = new ConcurrentQueue<string>();
        var exitedTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            WorkingDirectory = _settingsService.CoreDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.ArgumentList.Add("run");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(activeConfigPath);

        var process = new Process
        {
            StartInfo = psi,
            EnableRaisingEvents = true
        };

        Win32JobObject? jobObject = null;

        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is not null)
            {
                HandleProcessLine(e.Data, isErrorStream: false, recentErrors);
            }
        };

        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null)
            {
                HandleProcessLine(e.Data, isErrorStream: true, recentErrors);
            }
        };

        process.Exited += (_, _) =>
        {
            var code = SafeGetExitCode(process);
            exitedTcs.TrySetResult(code);
            OnProcessExitedCallback(generation, code, recentErrors);
        };

        try
        {
            jobObject = new Win32JobObject();

            if (!process.Start())
            {
                jobObject.Dispose();
                process.Dispose();
                SetState(SingBoxState.Faulted, "Не удалось запустить процесс sing-box.exe");
                return SingBoxOperationResult.Failure("Не удалось запустить процесс sing-box.exe.");
            }

            // Немедленно привязываем процесс к Job Object с JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
            jobObject.AssignProcess(process);

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            _process = process;
            _jobObject = jobObject;
            ActiveClashApi = clashApi;
            ActiveServer = server;
        }
        catch (Exception ex)
        {
            TryKillProcessQuietly(process);
            jobObject?.Dispose();
            process.Dispose();

            _process = null;
            _jobObject = null;
            ActiveClashApi = null;
            ActiveServer = null;

            var startError = FormatCoreLaunchException(ex, exePath);
            Logs.Append("ERROR", "core", startError);
            SetState(SingBoxState.Faulted, startError);
            return SingBoxOperationResult.Failure(startError);
        }

        var delayTask = Task.Delay(StartupProbeMs, cancellationToken);
        var completed = await Task.WhenAny(exitedTcs.Task, delayTask).ConfigureAwait(false);

        if (completed == exitedTcs.Task)
        {
            await Task.Delay(150, CancellationToken.None).ConfigureAwait(false);

            var exitCode = await exitedTcs.Task.ConfigureAwait(false);
            var summary = BuildRecentErrorSummary(recentErrors, exitCode);

            Interlocked.Exchange(ref _isStopping, 1);
            TerminateAndDisposeProcessResources(waitBrieflyForExit: false);
            TryCleanStaleTunSynchronously();
            SetState(SingBoxState.Faulted, summary);

            Logs.Append("ERROR", "core", $"Ядро sing-box завершилось при запуске (код {exitCode}).");
            return SingBoxOperationResult.Failure($"Ядро sing-box не смогло запуститься:\n{summary}");
        }

        if (cancellationToken.IsCancellationRequested)
        {
            await StopLockedAsync(SingBoxState.Stopped, "Запуск отменён").ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }

        Interlocked.Exchange(ref _startupCompleted, 1);
        TryFlushWindowsDnsCache();
        SetState(SingBoxState.Running, $"Подключено: {server.Name}");

        var pid = ActiveProcessId?.ToString() ?? "?";
        var stackMode = includeTunIpv6 ? "IPv4+IPv6" : "IPv4";
        Logs.Append(
            "INFO",
            "core",
            $"Ядро sing-box запущено (PID {pid}, адаптер: {SingBoxConfigGenerator.TunInterfaceName}, стек: {stackMode}, сервер: {server.Name}).");
        return SingBoxOperationResult.Success(clashApi);
    }

    private async Task StopLockedAsync(SingBoxState targetState, string reason)
    {
        var proc = _process;
        var job = _jobObject;

        if (proc is null && job is null)
        {
            ActiveClashApi = null;
            ActiveServer = null;
            if (State != targetState)
            {
                SetState(targetState, reason);
            }
            return;
        }

        Interlocked.Exchange(ref _isStopping, 1);
        Interlocked.Increment(ref _generationId);
        SetState(SingBoxState.Stopping, reason);

        var gracefulSucceeded = false;

        try
        {
            if (proc is not null && !proc.HasExited)
            {
                // Сначала отправляем CTRL+C, чтобы sing-box штатно закрыл Wintun-адаптер и очистил маршруты Windows.
                gracefulSucceeded = await TryGracefulCtrlCStopAsync(proc, GracefulStopTimeoutMs)
                    .ConfigureAwait(false);
            }

            if (!gracefulSucceeded)
            {
                if (job is not null)
                {
                    try
                    {
                        job.Terminate(0);
                    }
                    catch
                    {
                        if (proc is not null)
                        {
                            TryKillProcessQuietly(proc);
                        }
                    }
                }
                else if (proc is not null)
                {
                    TryKillProcessQuietly(proc);
                }

                if (proc is not null)
                {
                    try
                    {
                        using var waitCts = new CancellationTokenSource(ForceStopWaitTimeoutMs);
                        await proc.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Таймаут ожидания или уже завершившийся процесс — закрываем дескрипторы ниже.
                    }
                }
            }
        }
        finally
        {
            TerminateAndDisposeProcessResources(waitBrieflyForExit: false);

            // Если процесс пришлось завершить принудительно, сразу удаляем оставшийся Wintun-адаптер "SplitBox".
            if (!gracefulSucceeded)
            {
                TryCleanStaleTunSynchronously();
            }

            SetState(targetState, reason);
            var modeText = gracefulSucceeded ? "штатно" : "принудительно";
            Logs.Append("INFO", "core", $"Ядро sing-box остановлено {modeText} ({reason}).");
        }
    }

    private void OnProcessExitedCallback(long generation, int exitCode, ConcurrentQueue<string> recentErrors)
    {
        if (Volatile.Read(ref _disposed) != 0 ||
            Volatile.Read(ref _isStopping) != 0 ||
            Volatile.Read(ref _startupCompleted) == 0 ||
            generation != Volatile.Read(ref _generationId))
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(150).ConfigureAwait(false);

            string? crashSummary = null;
            var shouldRecoverTun = false;
            ServerProfile? recoveryServer = null;
            AppSettings? recoverySettings = null;
            var recoveryEnableClashApi = true;

            try
            {
                await _lifecycleLock.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (Volatile.Read(ref _disposed) != 0 ||
                        Volatile.Read(ref _isStopping) != 0 ||
                        generation != Volatile.Read(ref _generationId))
                    {
                        return;
                    }

                    crashSummary = BuildRecentErrorSummary(recentErrors, exitCode);
                    TerminateAndDisposeProcessResources(waitBrieflyForExit: false);

                    var withinStartupWindow = (DateTimeOffset.UtcNow - _lastStartedAtUtc) < TimeSpan.FromSeconds(35);
                    var isIpv6Err = IsTunIpv6AddressError(crashSummary);
                    var isStaleTunErr = IsStaleTunAdapterError(crashSummary);

                    if (withinStartupWindow &&
                        (isIpv6Err || isStaleTunErr) &&
                        _lastStartedServer is not null &&
                        _lastStartedSettings is not null &&
                        Interlocked.CompareExchange(ref _tunRecoveryAttempted, 1, 0) == 0)
                    {
                        shouldRecoverTun = true;
                        recoveryServer = _lastStartedServer;
                        recoverySettings = _lastStartedSettings;
                        recoveryEnableClashApi = _lastEnableClashApi;

                        if (isIpv6Err)
                        {
                            Volatile.Write(ref _tunIpv6Unsupported, 1);
                            SetState(SingBoxState.Starting, "Переход на IPv4-only TUN...");
                            Logs.Append(
                                "WARN",
                                "tun",
                                "IPv6 недоступен на интерфейсе Wintun. Автоматический перезапуск в режиме IPv4-only...");
                        }
                        else
                        {
                            SetState(SingBoxState.Starting, "Очистка зависшего TUN-адаптера...");
                            Logs.Append(
                                "WARN",
                                "core",
                                $"Обнаружен зависший Wintun-адаптер «{SingBoxConfigGenerator.TunInterfaceName}». Удаляем его из Windows и повторяем запуск...");
                        }
                    }
                    else
                    {
                        SetState(SingBoxState.Faulted, crashSummary);
                        TryFlushWindowsDnsCache();
                        Logs.Append("ERROR", "core", $"Неожиданное завершение sing-box (код {exitCode}): {crashSummary}");
                    }
                }
                finally
                {
                    _lifecycleLock.Release();
                }
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            if (shouldRecoverTun && recoveryServer is not null && recoverySettings is not null)
            {
                try
                {
                    TryCleanStaleTunSynchronously();
                    await Task.Delay(TunRemovalSettleDelayMs).ConfigureAwait(false);

                    var retryResult = await StartOrRestartInternalAsync(
                        recoveryServer,
                        recoverySettings,
                        recoveryEnableClashApi,
                        isTunRecoveryAttempt: true,
                        CancellationToken.None).ConfigureAwait(false);

                    if (!retryResult.Succeeded)
                    {
                        var err = retryResult.ErrorMessage ?? crashSummary ?? "Не удалось восстановить TUN-адаптер.";
                        SetState(SingBoxState.Faulted, err);
                        UnexpectedExit?.Invoke(this, new SingBoxCrashEventArgs(exitCode, err));
                    }
                }
                catch (Exception ex)
                {
                    SetState(SingBoxState.Faulted, ex.Message);
                    UnexpectedExit?.Invoke(this, new SingBoxCrashEventArgs(exitCode, ex.Message));
                }

                return;
            }

            if (crashSummary is not null)
            {
                UnexpectedExit?.Invoke(this, new SingBoxCrashEventArgs(exitCode, crashSummary));
            }
        });
    }

    private async Task RemoveStaleTunAdapterIfPresentAsync(CancellationToken cancellationToken)
    {
        var result = await Task.Run(
            () => Win32TunCleaner.RemoveStaleAdapters(SingBoxConfigGenerator.TunInterfaceName),
            cancellationToken).ConfigureAwait(false);

        foreach (var msg in result.Messages)
        {
            Logs.Append(result.RemovedCount > 0 ? "WARN" : "INFO", "tun", msg);
        }

        if (result.RemovedCount > 0)
        {
            // Даём Windows PnP завершить удаление устройства перед созданием нового адаптера.
            await Task.Delay(TunRemovalSettleDelayMs, cancellationToken).ConfigureAwait(false);
        }
    }

    private void TryCleanStaleTunSynchronously()
    {
        try
        {
            var result = Win32TunCleaner.RemoveStaleAdapters(SingBoxConfigGenerator.TunInterfaceName);
            foreach (var msg in result.Messages)
            {
                Logs.Append(result.RemovedCount > 0 ? "WARN" : "INFO", "tun", msg);
            }
        }
        catch (Exception ex)
        {
            Logs.Append("WARN", "tun", $"Ошибка очистки Wintun-адаптера: {ex.Message}");
        }
    }

    private async Task CleanupOrphanedCoreProcessesAsync(CancellationToken cancellationToken)
    {
        var expectedPath = Path.GetFullPath(_settingsService.SingBoxExePath);
        Process[] candidates;
        try
        {
            candidates = Process.GetProcessesByName("sing-box");
        }
        catch
        {
            return;
        }

        var currentPid = ActiveProcessId;
        var orphans = new List<Process>();

        foreach (var proc in candidates)
        {
            try
            {
                if (currentPid.HasValue && proc.Id == currentPid.Value)
                {
                    proc.Dispose();
                    continue;
                }

                var procPath = TryGetProcessImagePathSafe(proc);
                if (!string.IsNullOrEmpty(procPath) &&
                    Path.GetFullPath(procPath).Equals(expectedPath, StringComparison.OrdinalIgnoreCase))
                {
                    orphans.Add(proc);
                    continue;
                }
            }
            catch
            {
                // Процесс недоступен или уже завершился.
            }

            proc.Dispose();
        }

        if (orphans.Count == 0)
        {
            return;
        }

        Logs.Append("WARN", "core", $"Найдены незавершённые экземпляры sing-box.exe ({orphans.Count}), выполняется очистка...");

        foreach (var orphan in orphans)
        {
            try
            {
                var stopped = await TryGracefulCtrlCStopAsync(orphan, 1500).ConfigureAwait(false);
                if (!stopped)
                {
                    TryKillProcessQuietly(orphan);
                    using var waitCts = new CancellationTokenSource(1000);
                    await orphan.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
                TryKillProcessQuietly(orphan);
            }
            finally
            {
                orphan.Dispose();
            }
        }

        await Task.Delay(RestartSettleDelayMs, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<bool> TryGracefulCtrlCStopAsync(Process process, int timeoutMs)
    {
        try
        {
            if (process.HasExited)
            {
                return true;
            }
        }
        catch
        {
            return true;
        }

        var pid = (uint)process.Id;
        bool attached;

        lock (ConsoleSignalLock)
        {
            FreeConsole();
            attached = AttachConsole(pid);
            if (attached)
            {
                SetConsoleCtrlHandler(IntPtr.Zero, add: true);
                GenerateConsoleCtrlEvent(CtrlCEvent, dwProcessGroupId: 0);
            }
        }

        if (!attached)
        {
            return false;
        }

        try
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            try
            {
                return process.HasExited;
            }
            catch
            {
                return true;
            }
        }
        catch
        {
            try
            {
                return process.HasExited;
            }
            catch
            {
                return true;
            }
        }
        finally
        {
            lock (ConsoleSignalLock)
            {
                FreeConsole();
                SetConsoleCtrlHandler(IntPtr.Zero, add: false);
            }
        }
    }

    private static bool IsTunIpv6AddressError(string? summary)
    {
        if (string.IsNullOrWhiteSpace(summary))
        {
            return false;
        }

        return summary.Contains("set ipv6 address", StringComparison.OrdinalIgnoreCase) &&
               summary.Contains("Element not found", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsStaleTunAdapterError(string? summary)
    {
        if (string.IsNullOrWhiteSpace(summary))
        {
            return false;
        }

        if (IsTunIpv6AddressError(summary))
        {
            return false;
        }

        return summary.Contains("configure tun interface", StringComparison.OrdinalIgnoreCase) &&
               (summary.Contains("Cannot create a file when that file already exists", StringComparison.OrdinalIgnoreCase) ||
                summary.Contains("open existing adapter", StringComparison.OrdinalIgnoreCase) ||
                summary.Contains("Element not found", StringComparison.OrdinalIgnoreCase));
    }

    private void TryFlushWindowsDnsCache()
    {
        try
        {
            DnsFlushResolverCache();
        }
        catch
        {
            // Ошибка очистки системного DNS-кэша не критична.
        }
    }

    private static string? TryGetProcessImagePathSafe(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    private void TerminateAndDisposeProcessResources(bool waitBrieflyForExit)
    {
        var proc = Interlocked.Exchange(ref _process, null);
        var job = Interlocked.Exchange(ref _jobObject, null);

        ActiveClashApi = null;
        ActiveServer = null;

        if (job is not null)
        {
            try
            {
                job.Dispose();
            }
            catch
            {
                // Игнорируем ошибки закрытия Job Object при аварийной очистке.
            }
        }

        if (proc is not null)
        {
            TryKillProcessQuietly(proc);
            if (waitBrieflyForExit)
            {
                try
                {
                    proc.WaitForExit(DisposeWaitTimeoutMs);
                }
                catch
                {
                    // Процесс уже завершён.
                }
            }

            try
            {
                proc.Dispose();
            }
            catch
            {
                // Игнорируем ошибки освобождения Process.
            }
        }
    }

    private void HandleProcessLine(string rawLine, bool isErrorStream, ConcurrentQueue<string> recentErrors)
    {
        var cleanLine = StripAnsiEscapeCodes(rawLine).Trim();
        if (string.IsNullOrEmpty(cleanLine))
        {
            return;
        }

        var level = DetectLogLevel(cleanLine);
        Logs.Append(level, "sing-box", cleanLine);

        if (isErrorStream || level is "ERROR" or "FATAL")
        {
            recentErrors.Enqueue(cleanLine);
            while (recentErrors.Count > RecentErrorTailLimit)
            {
                recentErrors.TryDequeue(out _);
            }
        }
    }

    private void SetState(SingBoxState newState, string? detail = null)
    {
        var previous = (SingBoxState)Interlocked.Exchange(ref _stateAsInt, (int)newState);

        if (previous != newState)
        {
            StateChanged?.Invoke(this, new SingBoxStateChangedEventArgs(previous, newState, detail));
        }
    }

    private void WriteConfigAtomically(string targetPath, string jsonContent)
    {
        Directory.CreateDirectory(_settingsService.DataDirectory);

        var tempPath = Path.Combine(
            _settingsService.DataDirectory,
            $"active-config.{Guid.NewGuid():N}.tmp");

        try
        {
            var bytes = Utf8NoBom.GetBytes(jsonContent);
            using (var fs = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Игнорируем ошибку удаления временного файла.
            }

            throw;
        }
    }

    private static string BuildMissingCoreMessage(string expectedPath)
    {
        return $"Не найден файл ядра sing-box.exe по пути:\n{expectedPath}\n" +
               "Возможные причины: архив распакован не полностью или файл помещён в карантин антивирусом / Защитником Windows. " +
               "Восстановите core\\sing-box.exe и при необходимости добавьте папку SplitBox в исключения антивируса.";
    }

    private static string FormatCoreLaunchException(Exception ex, string exePath)
    {
        if (ex is Win32Exception w32)
        {
            return w32.NativeErrorCode switch
            {
                2 or 3 => BuildMissingCoreMessage(exePath),
                5 => $"Доступ к ядру sing-box.exe запрещён (Win32 код 5).\n" +
                     $"Вероятно, файл заблокирован антивисом или Защитником Windows. Добавьте «{exePath}» в исключения и проверьте права доступа.",
                32 => $"Файл ядра sing-box.exe временно занят другим процессом или проверяется антивирусом (Win32 код 32). Повторите попытку через пару секунд.",
                193 => $"Файл «{exePath}» повреждён или несовместим с 64-разрядной Windows (Win32 код 193). Скачайте официальный sing-box для windows-amd64.",
                225 or 226 => $"Запуск sing-box.exe заблокирован антивирусом / Защитником Windows (Win32 код {w32.NativeErrorCode}).\n" +
                              $"Добавьте папку SplitBox (или «{exePath}») в исключения безопасности Windows.",
                740 => "Для запуска ядра sing-box в режиме TUN требуются права администратора (Win32 код 740). Перезапустите SplitBox от имени администратора.",
                _ => $"Не удалось запустить sing-box.exe (Win32 код {w32.NativeErrorCode}): {w32.Message}"
            };
        }

        return $"Ошибка запуска sing-box.exe: {ex.Message}";
    }

    private static string BuildRecentErrorSummary(ConcurrentQueue<string> recentErrors, int exitCode)
    {
        var lines = recentErrors.ToArray();
        if (lines.Length == 0)
        {
            return $"Процесс sing-box.exe завершился с кодом {exitCode}.";
        }

        var critical = lines
            .Where(l => l.Contains("FATAL", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("ERROR", StringComparison.OrdinalIgnoreCase))
            .TakeLast(4)
            .ToArray();

        return critical.Length > 0
            ? string.Join(Environment.NewLine, critical)
            : string.Join(Environment.NewLine, lines.TakeLast(4));
    }

    private static string FormatCoreErrorOutput(string rawOutput)
    {
        if (string.IsNullOrWhiteSpace(rawOutput))
        {
            return string.Empty;
        }

        var lines = StripAnsiEscapeCodes(rawOutput)
            .Split(["\r\n", "\n", "\r"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return string.Join(Environment.NewLine, lines);
    }

    private static string DetectLogLevel(string line)
    {
        if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase))
        {
            return "FATAL";
        }

        if (line.Contains("ERROR", StringComparison.OrdinalIgnoreCase))
        {
            return "ERROR";
        }

        if (line.Contains("WARN", StringComparison.OrdinalIgnoreCase))
        {
            return "WARN";
        }

        if (line.Contains("DEBUG", StringComparison.OrdinalIgnoreCase))
        {
            return "DEBUG";
        }

        if (line.Contains("TRACE", StringComparison.OrdinalIgnoreCase))
        {
            return "TRACE";
        }

        return "INFO";
    }

    private static int SafeGetExitCode(Process process)
    {
        try
        {
            return process.HasExited ? process.ExitCode : -1;
        }
        catch
        {
            return -1;
        }
    }

    private static void TryKillProcessQuietly(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Процесс уже завершён или недоступен.
        }
    }

    private static string StripAnsiEscapeCodes(string input)
    {
        return string.IsNullOrEmpty(input)
            ? string.Empty
            : AnsiEscapeRegex().Replace(input, string.Empty);
    }

    [GeneratedRegex(@"\x1B\[[0-9;]*[A-Za-z]")]
    private static partial Regex AnsiEscapeRegex();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetConsoleCtrlHandler(IntPtr handlerRoutine, [MarshalAs(UnmanagedType.Bool)] bool add);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();
}
