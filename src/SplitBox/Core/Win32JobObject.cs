using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SplitBox.Core;

/// <summary>
/// Управляемая обёртка над Win32 Job Object с флагом JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
/// Гарантирует мгновенное завершение дочернего процесса sing-box.exe средствами ядра Windows
/// при закрытии объекта, необработанном падении или принудительном завершении SplitBox.exe.
/// </summary>
public sealed class Win32JobObject : IDisposable
{
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;

    private readonly SafeJobHandle _handle;
    private int _disposed;

    public Win32JobObject(string? name = null)
    {
        _handle = CreateJobObjectW(IntPtr.Zero, name);
        if (_handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            _handle.Dispose();
            throw new Win32Exception(error, "Не удалось создать Win32 Job Object.");
        }

        var limitInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JobObjectLimitKillOnJobClose
            }
        };

        var length = (uint)Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        if (!SetInformationJobObject(_handle, JobObjectInfoType.ExtendedLimitInformation, ref limitInfo, length))
        {
            var error = Marshal.GetLastWin32Error();
            _handle.Dispose();
            throw new Win32Exception(error, "Не удалось установить флаг JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE для Win32 Job Object.");
        }
    }

    /// <summary>
    /// Привязывает запущенный процесс к Job Object.
    /// </summary>
    public void AssignProcess(Process process)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(process);

        if (!AssignProcessToJobObjectSafe(_handle, process.SafeHandle))
        {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, $"Не удалось привязать процесс PID {process.Id} к Win32 Job Object.");
        }
    }

    /// <summary>
    /// Привязывает процесс к Job Object по нативному дескриптору процесса.
    /// </summary>
    public void AssignProcessHandle(IntPtr processHandle)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (processHandle == IntPtr.Zero)
        {
            throw new ArgumentException("Дескриптор процесса не может быть нулевым.", nameof(processHandle));
        }

        if (!AssignProcessToJobObjectRaw(_handle, processHandle))
        {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, "Не удалось привязать дескриптор процесса к Win32 Job Object.");
        }
    }

    /// <summary>
    /// Принудительно завершает все процессы, привязанные к этому Job Object.
    /// </summary>
    public void Terminate(uint exitCode = 0)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!TerminateJobObject(_handle, exitCode))
        {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, "Не удалось завершить процессы в Win32 Job Object.");
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _handle.Dispose();
        GC.SuppressFinalize(this);
    }

    private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeJobHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            return CloseHandle(handle);
        }
    }

    private enum JobObjectInfoType
    {
        ExtendedLimitInformation = 9
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeJobHandle CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        SafeJobHandle hJob,
        JobObjectInfoType infoType,
        ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", EntryPoint = "AssignProcessToJobObject", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObjectSafe(SafeJobHandle hJob, SafeProcessHandle hProcess);

    [DllImport("kernel32.dll", EntryPoint = "AssignProcessToJobObject", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObjectRaw(SafeJobHandle hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateJobObject(SafeJobHandle hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);
}
