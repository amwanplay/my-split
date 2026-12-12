using System.Runtime.InteropServices;
using System.Windows.Interop;
using SplitBox.Core;

namespace SplitBox.Services;

/// <summary>
/// Краткая запись о недавнем сервере для контекстного меню системного трея.
/// </summary>
public sealed record TrayRecentServer(string Id, string Name, bool IsActive);

/// <summary>
/// Лёгкий системный трей на чистом Win32 (Shell_NotifyIconW + CreatePopupMenu + CreateIconIndirect)
/// без зависимостей от WindowsForms и с автоматическим восстановлением иконки после перезапуска explorer.exe.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const uint TrayIconId = 1;
    private const int WmTrayCallback = 0x8000 + 42;
    private const int WmNull = 0x0000;
    private const int WmLButtonUp = 0x0202;
    private const int WmLButtonDblClk = 0x0203;
    private const int WmRButtonUp = 0x0205;
    private const int WmContextMenu = 0x007B;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint NifInfo = 0x00000010;

    private const uint NiifInfo = 0x00000001;
    private const uint NiifError = 0x00000003;

    private const uint MfString = 0x00000000;
    private const uint MfGrayed = 0x00000001;
    private const uint MfChecked = 0x00000008;
    private const uint MfPopup = 0x00000010;
    private const uint MfSeparator = 0x00000800;

    private const uint TpmRightButton = 0x0002;
    private const uint TpmNoNotify = 0x0080;
    private const uint TpmReturnCmd = 0x0100;

    private const uint CmdToggleConnection = 1001;
    private const uint CmdOpenWindow = 1002;
    private const uint CmdExit = 1003;
    private const uint CmdRecentServerBase = 2000;

    private readonly HwndSource _hwndSource;
    private readonly IntPtr _hwnd;
    private readonly uint _taskbarCreatedMessage;
    private readonly IntPtr _iconDisconnected;
    private readonly IntPtr _iconConnecting;
    private readonly IntPtr _iconConnected;
    private readonly IntPtr _iconFaulted;

    private SingBoxState _state = SingBoxState.Stopped;
    private string? _activeServerName;
    private IReadOnlyList<TrayRecentServer> _recentServers = Array.Empty<TrayRecentServer>();
    private bool _iconAdded;
    private int _disposed;

    public event Action? OpenWindowRequested;
    public event Action? ToggleConnectionRequested;
    public event Action<string>? SelectServerRequested;
    public event Action? ExitRequested;

    public TrayIconService()
    {
        var parameters = new HwndSourceParameters("SplitBoxTrayHost")
        {
            Width = 0,
            Height = 0,
            PositionX = 0,
            PositionY = 0,
            WindowStyle = 0,
            ExtendedWindowStyle = 0,
            ParentWindow = IntPtr.Zero
        };

        _hwndSource = new HwndSource(parameters);
        _hwnd = _hwndSource.Handle;
        _hwndSource.AddHook(WndProc);
        _taskbarCreatedMessage = RegisterWindowMessageW("TaskbarCreated");

        _iconDisconnected = CreateStatusIcon(fillR: 100, fillG: 116, fillB: 139, ringR: 203, ringG: 213, ringB: 225, filledCore: false);
        _iconConnecting = CreateStatusIcon(fillR: 245, fillG: 158, fillB: 11, ringR: 254, ringG: 243, ringB: 199, filledCore: true);
        _iconConnected = CreateStatusIcon(fillR: 34, fillG: 197, fillB: 94, ringR: 220, ringG: 252, ringB: 231, filledCore: true);
        _iconFaulted = CreateStatusIcon(fillR: 239, fillG: 68, fillB: 68, ringR: 254, ringG: 226, ringB: 226, filledCore: true);

        AddOrUpdateTrayIcon(add: true);
    }

    /// <summary>
    /// Обновляет визуальный статус иконки, подсказку и список недавних серверов.
    /// </summary>
    public void UpdateStatus(
        SingBoxState state,
        string? activeServerName,
        IReadOnlyList<TrayRecentServer> recentServers)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _state = state;
        _activeServerName = activeServerName;
        _recentServers = recentServers ?? Array.Empty<TrayRecentServer>();

        AddOrUpdateTrayIcon(add: !_iconAdded);
    }

    /// <summary>
    /// Показывает компактное системное уведомление от иконки в трее.
    /// </summary>
    public void ShowNotification(string title, string message, bool isError = false)
    {
        if (Volatile.Read(ref _disposed) != 0 || !_iconAdded)
        {
            return;
        }

        var nid = CreateBaseNotifyIconData();
        nid.uFlags = NifInfo;
        nid.szInfoTitle = Truncate(title, 63);
        nid.szInfo = Truncate(message, 255);
        nid.dwInfoFlags = isError ? NiifError : NiifInfo;

        Shell_NotifyIconW(NimModify, ref nid);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        OpenWindowRequested = null;
        ToggleConnectionRequested = null;
        SelectServerRequested = null;
        ExitRequested = null;

        try
        {
            if (_iconAdded && _hwnd != IntPtr.Zero)
            {
                var nid = CreateBaseNotifyIconData();
                Shell_NotifyIconW(NimDelete, ref nid);
                _iconAdded = false;
            }
        }
        catch
        {
            // Игнорируем ошибки Shell_NotifyIconW при аварийном завершении.
        }
        finally
        {
            try
            {
                if (_hwndSource.CheckAccess())
                {
                    _hwndSource.RemoveHook(WndProc);
                    _hwndSource.Dispose();
                }
                else if (!_hwndSource.Dispatcher.HasShutdownStarted)
                {
                    _hwndSource.Dispatcher.Invoke(() =>
                    {
                        _hwndSource.RemoveHook(WndProc);
                        _hwndSource.Dispose();
                    });
                }
            }
            catch
            {
                // При завершении процесса Windows диспетчер может быть уже остановлен.
            }

            DestroyIconSafe(_iconDisconnected);
            DestroyIconSafe(_iconConnecting);
            DestroyIconSafe(_iconConnected);
            DestroyIconSafe(_iconFaulted);
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return IntPtr.Zero;
        }

        if (_taskbarCreatedMessage != 0 && (uint)msg == _taskbarCreatedMessage)
        {
            _iconAdded = false;
            AddOrUpdateTrayIcon(add: true);
            handled = true;
            return IntPtr.Zero;
        }

        if (msg == WmTrayCallback)
        {
            var mouseMsg = lParam.ToInt32() & 0xFFFF;
            switch (mouseMsg)
            {
                case WmLButtonUp:
                case WmLButtonDblClk:
                    OpenWindowRequested?.Invoke();
                    handled = true;
                    break;

                case WmRButtonUp:
                case WmContextMenu:
                    ShowContextMenu();
                    handled = true;
                    break;
            }
        }

        return IntPtr.Zero;
    }

    private void ShowContextMenu()
    {
        var menu = CreatePopupMenu();
        if (menu == IntPtr.Zero)
        {
            return;
        }

        try
        {
            var statusHeader = _state switch
            {
                SingBoxState.Running => string.IsNullOrWhiteSpace(_activeServerName)
                    ? "SplitBox — Подключено"
                    : $"SplitBox — {_activeServerName}",
                SingBoxState.Starting => "SplitBox — Подключение...",
                SingBoxState.Stopping => "SplitBox — Отключение...",
                SingBoxState.Faulted => "SplitBox — Ошибка ядра",
                _ => "SplitBox — Отключено"
            };

            AppendMenuW(menu, MfString | MfGrayed, UIntPtr.Zero, Truncate(statusHeader, 60));
            AppendMenuW(menu, MfSeparator, UIntPtr.Zero, null);

            var toggleText = _state is SingBoxState.Running or SingBoxState.Starting
                ? "Отключить VPN"
                : "Подключить VPN";
            var toggleFlags = _state is SingBoxState.Starting or SingBoxState.Stopping
                ? MfString | MfGrayed
                : MfString;
            AppendMenuW(menu, toggleFlags, (UIntPtr)CmdToggleConnection, toggleText);

            var recentSnapshot = _recentServers;
            var recentSubMenu = CreatePopupMenu();
            if (recentSubMenu != IntPtr.Zero)
            {
                if (recentSnapshot.Count == 0)
                {
                    AppendMenuW(recentSubMenu, MfString | MfGrayed, UIntPtr.Zero, "Нет недавних серверов");
                }
                else
                {
                    for (var i = 0; i < recentSnapshot.Count && i < 8; i++)
                    {
                        var srv = recentSnapshot[i];
                        var itemFlags = MfString | (srv.IsActive ? MfChecked : 0);
                        AppendMenuW(
                            recentSubMenu,
                            itemFlags,
                            (UIntPtr)(CmdRecentServerBase + (uint)i),
                            Truncate(srv.Name, 48));
                    }
                }

                if (!AppendMenuW(menu, MfPopup | MfString, (UIntPtr)(nuint)recentSubMenu, "Недавние серверы"))
                {
                    DestroyMenu(recentSubMenu);
                }
            }

            AppendMenuW(menu, MfSeparator, UIntPtr.Zero, null);
            AppendMenuW(menu, MfString, (UIntPtr)CmdOpenWindow, "Открыть окно");
            SetMenuDefaultItem(menu, CmdOpenWindow, fByPos: false);
            AppendMenuW(menu, MfString, (UIntPtr)CmdExit, "Выход");

            if (!GetCursorPos(out var pt))
            {
                return;
            }

            SetForegroundWindow(_hwnd);

            var selectedCmd = TrackPopupMenuEx(
                menu,
                TpmReturnCmd | TpmRightButton | TpmNoNotify,
                pt.X,
                pt.Y,
                _hwnd,
                IntPtr.Zero);

            PostMessageW(_hwnd, WmNull, IntPtr.Zero, IntPtr.Zero);

            if (selectedCmd == CmdToggleConnection)
            {
                ToggleConnectionRequested?.Invoke();
            }
            else if (selectedCmd == CmdOpenWindow)
            {
                OpenWindowRequested?.Invoke();
            }
            else if (selectedCmd == CmdExit)
            {
                ExitRequested?.Invoke();
            }
            else if (selectedCmd >= CmdRecentServerBase)
            {
                var idx = (int)(selectedCmd - CmdRecentServerBase);
                if (idx >= 0 && idx < recentSnapshot.Count)
                {
                    SelectServerRequested?.Invoke(recentSnapshot[idx].Id);
                }
            }
        }
        finally
        {
            DestroyMenu(menu);
        }
    }

    private void AddOrUpdateTrayIcon(bool add)
    {
        var nid = CreateBaseNotifyIconData();
        nid.uFlags = NifMessage | NifIcon | NifTip;
        nid.uCallbackMessage = WmTrayCallback;
        nid.hIcon = SelectCurrentIcon();
        nid.szTip = Truncate(BuildTooltipText(), 127);

        if (Shell_NotifyIconW(add ? NimAdd : NimModify, ref nid))
        {
            _iconAdded = true;
        }
        else if (!add && Shell_NotifyIconW(NimAdd, ref nid))
        {
            _iconAdded = true;
        }
    }

    private IntPtr SelectCurrentIcon()
    {
        return _state switch
        {
            SingBoxState.Running => _iconConnected,
            SingBoxState.Starting or SingBoxState.Stopping => _iconConnecting,
            SingBoxState.Faulted => _iconFaulted,
            _ => _iconDisconnected
        };
    }

    private string BuildTooltipText()
    {
        return _state switch
        {
            SingBoxState.Running when !string.IsNullOrWhiteSpace(_activeServerName) =>
                $"SplitBox — Подключено ({_activeServerName})",
            SingBoxState.Running => "SplitBox — Подключено",
            SingBoxState.Starting => "SplitBox — Подключение...",
            SingBoxState.Stopping => "SplitBox — Отключение...",
            SingBoxState.Faulted => "SplitBox — Ошибка ядра",
            _ => "SplitBox — Отключено"
        };
    }

    private NOTIFYICONDATAW CreateBaseNotifyIconData()
    {
        return new NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
            hWnd = _hwnd,
            uID = TrayIconId,
            szTip = string.Empty,
            szInfo = string.Empty,
            szInfoTitle = string.Empty
        };
    }

    private static IntPtr CreateStatusIcon(
        byte fillR, byte fillG, byte fillB,
        byte ringR, byte ringG, byte ringB,
        bool filledCore)
    {
        const int size = 32;
        const float center = (size - 1) / 2.0f;
        const float outerRadius = 13.5f;
        const float ringInnerRadius = 9.5f;
        const float coreRadius = 6.2f;

        var pixels = new byte[size * size * 4];

        for (var y = 0; y < size; y++)
        {
            for (var x = 0; x < size; x++)
            {
                var dx = x - center;
                var dy = y - center;
                var dist = MathF.Sqrt(dx * dx + dy * dy);

                byte r = 0, g = 0, b = 0, a = 0;

                if (dist <= outerRadius + 0.75f)
                {
                    var outerAlpha = Clamp01(outerRadius + 0.5f - dist);

                    if (filledCore)
                    {
                        var isRing = dist >= ringInnerRadius;
                        if (isRing)
                        {
                            r = ringR;
                            g = ringG;
                            b = ringB;
                        }
                        else
                        {
                            r = fillR;
                            g = fillG;
                            b = fillB;
                        }

                        if (dist <= coreRadius && dx > -1.0f && dx < 1.0f)
                        {
                            r = 255;
                            g = 255;
                            b = 255;
                        }

                        a = (byte)(outerAlpha * 255f);
                    }
                    else
                    {
                        var innerCut = Clamp01(dist - (ringInnerRadius - 1.5f));
                        var alpha = outerAlpha * innerCut;
                        r = fillR;
                        g = fillG;
                        b = fillB;
                        a = (byte)(alpha * 235f);
                    }
                }

                var offset = (y * size + x) * 4;
                pixels[offset + 0] = b;
                pixels[offset + 1] = g;
                pixels[offset + 2] = r;
                pixels[offset + 3] = a;
            }
        }

        var bmi = new BITMAPINFOHEADER
        {
            biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(),
            biWidth = size,
            biHeight = -size,
            biPlanes = 1,
            biBitCount = 32,
            biCompression = 0
        };

        var hbmColor = CreateDIBSection(IntPtr.Zero, ref bmi, dibUsage: 0, out var bitsPtr, IntPtr.Zero, 0);
        if (hbmColor == IntPtr.Zero || bitsPtr == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        var hbmMask = CreateBitmap(size, size, 1, 1, IntPtr.Zero);
        if (hbmMask == IntPtr.Zero)
        {
            DeleteObject(hbmColor);
            return IntPtr.Zero;
        }

        try
        {
            Marshal.Copy(pixels, 0, bitsPtr, pixels.Length);

            var iconInfo = new ICONINFO
            {
                fIcon = true,
                hbmColor = hbmColor,
                hbmMask = hbmMask
            };

            return CreateIconIndirect(ref iconInfo);
        }
        finally
        {
            DeleteObject(hbmColor);
            DeleteObject(hbmMask);
        }
    }

    private static float Clamp01(float value) => value < 0f ? 0f : (value > 1f ? 1f : value);

    private static string Truncate(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Length <= maxLen ? value : value[..(maxLen - 1)] + "…";
    }

    private static void DestroyIconSafe(IntPtr hIcon)
    {
        if (hIcon != IntPtr.Zero)
        {
            DestroyIcon(hIcon);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ICONINFO
    {
        [MarshalAs(UnmanagedType.Bool)]
        public bool fIcon;
        public int xHotspot;
        public int yHotspot;
        public IntPtr hbmMask;
        public IntPtr hbmColor;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetMenuDefaultItem(IntPtr hMenu, uint uItem, [MarshalAs(UnmanagedType.Bool)] bool fByPos);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint TrackPopupMenuEx(IntPtr hMenu, uint uFlags, int x, int y, IntPtr hwnd, IntPtr lptpm);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreateIconIndirect(ref ICONINFO piconinfo);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateDIBSection(
        IntPtr hdc,
        ref BITMAPINFOHEADER pbmi,
        uint dibUsage,
        out IntPtr ppvBits,
        IntPtr hSection,
        uint dwOffset);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateBitmap(int nWidth, int nHeight, uint nPlanes, uint nBitCount, IntPtr lpBits);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(IntPtr hObject);
}
