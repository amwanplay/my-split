using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace SplitBox.Services;

/// <summary>
/// Сгруппированная информация о запущенном приложении Windows (по имени .exe).
/// </summary>
public sealed class RunningProcessInfo
{
    public required string DisplayName { get; init; }
    public required string ProcessName { get; init; }
    public required string ExecutablePath { get; init; }
    public int InstanceCount { get; init; }
    public ImageSource? Icon { get; init; }

    public string Subtitle => InstanceCount > 1
        ? $"{ProcessName} ({InstanceCount} проц.)"
        : ProcessName;
}

/// <summary>
/// Сканер запущенных процессов Windows с группировкой по имени .exe, фильтрацией системного шума
/// и безопасным извлечением иконок через Win32 SHGetFileInfoW + гарантированным DestroyIcon.
/// </summary>
public sealed class ProcessScannerService
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ShgfiIcon = 0x000000100;
    private const uint ShgfiSmallIcon = 0x000000001;

    private static readonly HashSet<string> SystemNoiseProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "idle",
        "system",
        "registry",
        "secure system",
        "memory compression",
        "ntoskrnl.exe",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "conhost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "ctfmon.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "backgroundtaskhost.exe",
        "applicationframehost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "textinputhost.exe",
        "searchindexer.exe",
        "searchhost.exe",
        "searchapp.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "wmiprvse.exe",
        "spoolsv.exe",
        "audiodg.exe",
        "dashost.exe",
        "msdtc.exe",
        "sppsvc.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "wudfhost.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "mpdefendercoreservice.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "smartscreen.exe",
        "werfault.exe",
        "compattelrunner.exe",
        "lockapp.exe",
        "logonui.exe",
        "aggregatorhost.exe",
        "musnotifyicon.exe",
        "crashpad_handler.exe",
        "widgetservice.exe",
        "widgets.exe",
        "phoneexperiencehost.exe",
        "gamingservices.exe",
        "gamingservicesnet.exe",
        "wslservice.exe",
        "vmmem",
        "vmmemwsl",
        "sing-box.exe",
        "splitbox.exe"
    };

    /// <summary>
    /// Асинхронно собирает список запущенных пользовательских приложений, сгруппированных по имени .exe.
    /// </summary>
    public Task<IReadOnlyList<RunningProcessInfo>> ScanRunningProcessesAsync(
        bool includeSystemNoise = false,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => ScanRunningProcessesCore(includeSystemNoise, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Извлекает frozen WPF ImageSource из исполняемого файла и гарантированно освобождает HICON через DestroyIcon.
    /// </summary>
    public ImageSource? ExtractIcon(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return null;
        }

        var shfi = new SHFILEINFOW();
        var result = SHGetFileInfoW(
            executablePath,
            dwFileAttributes: 0,
            ref shfi,
            (uint)Marshal.SizeOf<SHFILEINFOW>(),
            ShgfiIcon | ShgfiSmallIcon);

        if (result == IntPtr.Zero || shfi.hIcon == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var bitmap = Imaging.CreateBitmapSourceFromHIcon(
                shfi.hIcon,
                Int32Rect.Empty,
                BitmapSizeOptions.FromWidthAndHeight(20, 20));
            bitmap.Freeze();
            return bitmap;
        }
        catch
        {
            return null;
        }
        finally
        {
            DestroyIcon(shfi.hIcon);
        }
    }

    /// <summary>
    /// Возвращает читаемое название приложения из метаданных PE-файла или имя файла без расширения.
    /// </summary>
    public static string ResolveDisplayName(string executablePath, string fallbackProcessName)
    {
        if (!string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(executablePath);
                if (!string.IsNullOrWhiteSpace(info.FileDescription))
                {
                    return info.FileDescription.Trim();
                }

                if (!string.IsNullOrWhiteSpace(info.ProductName))
                {
                    return info.ProductName.Trim();
                }
            }
            catch
            {
                // Недоступные метаданные версии — используем имя файла.
            }
        }

        return Path.GetFileNameWithoutExtension(fallbackProcessName);
    }

    private IReadOnlyList<RunningProcessInfo> ScanRunningProcessesCore(
        bool includeSystemNoise,
        CancellationToken cancellationToken)
    {
        var selfExeName = Path.GetFileName(Environment.ProcessPath);
        var grouped = new Dictionary<string, ProcessAccumulator>(StringComparer.OrdinalIgnoreCase);

        var processes = Process.GetProcesses();
        try
        {
            foreach (var proc in processes)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (proc.Id is 0 or 4)
                {
                    continue;
                }

                var exePath = TryQueryProcessImagePath(proc.Id);
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    continue;
                }

                var processName = Path.GetFileName(exePath);
                if (string.IsNullOrWhiteSpace(processName))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(selfExeName) &&
                    processName.Equals(selfExeName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!includeSystemNoise && SystemNoiseProcesses.Contains(processName))
                {
                    continue;
                }

                if (grouped.TryGetValue(processName, out var acc))
                {
                    acc.Count++;
                }
                else
                {
                    grouped[processName] = new ProcessAccumulator(processName, exePath);
                }
            }
        }
        finally
        {
            foreach (var proc in processes)
            {
                proc.Dispose();
            }
        }

        var result = new List<RunningProcessInfo>(grouped.Count);
        foreach (var acc in grouped.Values)
        {
            cancellationToken.ThrowIfCancellationRequested();

            result.Add(new RunningProcessInfo
            {
                DisplayName = ResolveDisplayName(acc.ExecutablePath, acc.ProcessName),
                ProcessName = acc.ProcessName,
                ExecutablePath = acc.ExecutablePath,
                InstanceCount = acc.Count,
                Icon = ExtractIcon(acc.ExecutablePath)
            });
        }

        result.Sort((a, b) =>
        {
            var byName = string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
            return byName != 0
                ? byName
                : string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase);
        });

        return result;
    }

    private static string? TryQueryProcessImagePath(int processId)
    {
        var hProcess = OpenProcess(ProcessQueryLimitedInformation, bInheritHandle: false, processId);
        if (hProcess == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            if (!QueryFullProcessImageNameW(hProcess, dwFlags: 0, buffer, ref size) || size == 0)
            {
                return null;
            }

            return new string(buffer, 0, (int)size);
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private sealed class ProcessAccumulator(string processName, string executablePath)
    {
        public string ProcessName { get; } = processName;
        public string ExecutablePath { get; } = executablePath;
        public int Count { get; set; } = 1;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFOW
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
        public string szTypeName;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(
        string pszPath,
        uint dwFileAttributes,
        ref SHFILEINFOW psfi,
        uint cbSizeFileInfo,
        uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
