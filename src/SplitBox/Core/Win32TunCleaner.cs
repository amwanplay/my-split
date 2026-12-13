using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SplitBox.Core;

/// <summary>
/// Результат очистки зависших Wintun-адаптеров Windows через SetupAPI.
/// </summary>
public sealed record TunCleanupResult(int RemovedCount, IReadOnlyList<string> Messages);

/// <summary>
/// Безопасная очистка зависших Wintun-адаптеров Windows на чистом Win32 SetupAPI (setupapi.dll).
/// Удаляет строго устройства драйвера Wintun, чьё имя сетевого подключения совпадает с заданным (например, "SplitBox"),
/// включая фантомные (non-present) устройства, оставшиеся после аварийного завершения процесса.
/// </summary>
public static class Win32TunCleaner
{
    private const uint SpdrpDeviceDesc = 0x00000000;
    private const uint SpdrpHardwareId = 0x00000001;
    private const uint SpdrpFriendlyName = 0x0000000C;

    private const uint DicsFlagGlobal = 0x00000001;
    private const uint DiregDrv = 0x00000002;
    private const uint KeyRead = 0x00020019;

    private const uint DifRemove = 0x00000005;
    private const uint DiRemoveDeviceGlobal = 0x00000001;

    private static readonly IntPtr InvalidHandleValue = new(-1);
    private static readonly Guid GuidDevClassNet = new("4d36e972-e325-11ce-bfc1-08002be10318");

    /// <summary>
    /// Находит и удаляет все активные и фантомные Wintun-адаптеры с указанным именем интерфейса.
    /// Не затрагивает физические сетевые карты и адаптеры сторонних VPN-клиентов.
    /// </summary>
    public static TunCleanupResult RemoveStaleAdapters(string adapterName)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
        {
            return new TunCleanupResult(0, Array.Empty<string>());
        }

        var targetName = adapterName.Trim();
        var messages = new List<string>();
        var removedCount = 0;

        var classGuid = GuidDevClassNet;
        // flags = 0 (без DIGCF_PRESENT), чтобы видеть и зависшие фантомные адаптеры Windows PnP.
        var devInfoSet = SetupDiGetClassDevsW(ref classGuid, enumerator: null, hwndParent: IntPtr.Zero, flags: 0);
        if (devInfoSet == IntPtr.Zero || devInfoSet == InvalidHandleValue)
        {
            var err = Marshal.GetLastWin32Error();
            messages.Add($"SetupDiGetClassDevsW завершилась с ошибкой Win32 {err}.");
            return new TunCleanupResult(0, messages);
        }

        try
        {
            for (uint index = 0; ; index++)
            {
                var devInfoData = new SP_DEVINFO_DATA
                {
                    cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>()
                };

                if (!SetupDiEnumDeviceInfo(devInfoSet, index, ref devInfoData))
                {
                    break;
                }

                if (!IsWintunDevice(devInfoSet, ref devInfoData))
                {
                    continue;
                }

                if (!MatchesTargetAdapter(devInfoSet, ref devInfoData, targetName, out var matchedLabel))
                {
                    continue;
                }

                if (TryRemoveDevice(devInfoSet, ref devInfoData, out var removeError))
                {
                    removedCount++;
                    messages.Add($"Удалён зависший Wintun-адаптер «{matchedLabel}».");
                }
                else
                {
                    messages.Add($"Не удалось удалить Wintun-адаптер «{matchedLabel}» (Win32 код {removeError}).");
                }
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(devInfoSet);
        }

        return new TunCleanupResult(removedCount, messages);
    }

    private static bool IsWintunDevice(IntPtr devInfoSet, ref SP_DEVINFO_DATA devInfoData)
    {
        var hardwareIds = ReadMultiStringProperty(devInfoSet, ref devInfoData, SpdrpHardwareId);
        foreach (var id in hardwareIds)
        {
            if (id.Equals("Wintun", StringComparison.OrdinalIgnoreCase) ||
                id.StartsWith("Wintun\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        var deviceDesc = ReadStringProperty(devInfoSet, ref devInfoData, SpdrpDeviceDesc);
        return !string.IsNullOrEmpty(deviceDesc) &&
               deviceDesc.Contains("Wintun", StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesTargetAdapter(
        IntPtr devInfoSet,
        ref SP_DEVINFO_DATA devInfoData,
        string targetName,
        out string matchedLabel)
    {
        var expectedTunnelLabel = $"{targetName} Tunnel";

        var connectionName = TryReadNetworkConnectionName(devInfoSet, ref devInfoData);
        if (!string.IsNullOrWhiteSpace(connectionName) &&
            connectionName.Equals(targetName, StringComparison.OrdinalIgnoreCase))
        {
            matchedLabel = connectionName;
            return true;
        }

        var friendlyName = ReadStringProperty(devInfoSet, ref devInfoData, SpdrpFriendlyName);
        if (!string.IsNullOrWhiteSpace(friendlyName) &&
            (friendlyName.Equals(targetName, StringComparison.OrdinalIgnoreCase) ||
             friendlyName.Equals(expectedTunnelLabel, StringComparison.OrdinalIgnoreCase)))
        {
            matchedLabel = friendlyName;
            return true;
        }

        matchedLabel = string.Empty;
        return false;
    }

    private static string? TryReadNetworkConnectionName(IntPtr devInfoSet, ref SP_DEVINFO_DATA devInfoData)
    {
        var hKey = SetupDiOpenDevRegKey(
            devInfoSet,
            ref devInfoData,
            DicsFlagGlobal,
            hwProfile: 0,
            DiregDrv,
            KeyRead);

        if (hKey == IntPtr.Zero || hKey == InvalidHandleValue)
        {
            return null;
        }

        string? netCfgInstanceId;
        try
        {
            using var safeHandle = new SafeRegistryHandle(hKey, ownsHandle: true);
            using var drvKey = RegistryKey.FromHandle(safeHandle);
            netCfgInstanceId = drvKey.GetValue("NetCfgInstanceId") as string;
        }
        catch
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(netCfgInstanceId))
        {
            return null;
        }

        try
        {
            var connectionKeyPath =
                $@"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{netCfgInstanceId.Trim()}\Connection";

            using var connKey = Registry.LocalMachine.OpenSubKey(connectionKeyPath, writable: false);
            return connKey?.GetValue("Name") as string;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryRemoveDevice(IntPtr devInfoSet, ref SP_DEVINFO_DATA devInfoData, out int win32Error)
    {
        var removeParams = new SP_REMOVEDEVICE_PARAMS
        {
            ClassInstallHeader = new SP_CLASSINSTALL_HEADER
            {
                cbSize = (uint)Marshal.SizeOf<SP_CLASSINSTALL_HEADER>(),
                InstallFunction = DifRemove
            },
            Scope = DiRemoveDeviceGlobal,
            HwProfile = 0
        };

        if (!SetupDiSetClassInstallParamsW(
                devInfoSet,
                ref devInfoData,
                ref removeParams,
                (uint)Marshal.SizeOf<SP_REMOVEDEVICE_PARAMS>()))
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }

        if (!SetupDiCallClassInstaller(DifRemove, devInfoSet, ref devInfoData))
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }

        win32Error = 0;
        return true;
    }

    private static string? ReadStringProperty(IntPtr devInfoSet, ref SP_DEVINFO_DATA devInfoData, uint property)
    {
        var parts = ReadMultiStringProperty(devInfoSet, ref devInfoData, property);
        return parts.Length > 0 ? parts[0] : null;
    }

    private static string[] ReadMultiStringProperty(IntPtr devInfoSet, ref SP_DEVINFO_DATA devInfoData, uint property)
    {
        SetupDiGetDeviceRegistryPropertyW(
            devInfoSet,
            ref devInfoData,
            property,
            out _,
            propertyBuffer: null,
            propertyBufferSize: 0,
            out var requiredSize);

        if (requiredSize == 0)
        {
            return Array.Empty<string>();
        }

        var buffer = new byte[requiredSize];
        if (!SetupDiGetDeviceRegistryPropertyW(
                devInfoSet,
                ref devInfoData,
                property,
                out _,
                buffer,
                requiredSize,
                out _))
        {
            return Array.Empty<string>();
        }

        var decoded = Encoding.Unicode.GetString(buffer);
        return decoded.Split('\0', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_CLASSINSTALL_HEADER
    {
        public uint cbSize;
        public uint InstallFunction;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_REMOVEDEVICE_PARAMS
    {
        public SP_CLASSINSTALL_HEADER ClassInstallHeader;
        public uint Scope;
        public uint HwProfile;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(
        ref Guid classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDeviceInfo(
        IntPtr deviceInfoSet,
        uint memberIndex,
        ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint property,
        out uint propertyRegDataType,
        byte[]? propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern IntPtr SetupDiOpenDevRegKey(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint scope,
        uint hwProfile,
        uint keyType,
        uint samDesired);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiSetClassInstallParamsW(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        ref SP_REMOVEDEVICE_PARAMS classInstallParams,
        uint classInstallParamsSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiCallClassInstaller(
        uint installFunction,
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);
}
