// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Runtime.InteropServices;
using TotalDrop.WinUI.Services;

namespace TotalDrop.WinUI.Interop;

/// <summary>
/// Native AOT-safe Windows 11 taskbar progress (<c>ITaskbarList3</c>) and
/// background attention flash (<c>FlashWindowEx</c>) helper using explicit COM
/// vtable function pointers and blittable <see cref="LibraryImportAttribute"/>
/// bindings (<c>ole32.dll</c> + <c>user32.dll</c>, zero <c>[ComImport]</c>).
/// </summary>
internal sealed unsafe partial class WindowsTaskbar : IDisposable
{
    private const uint ClsctxInprocServer = 0x1;
    private const uint FlashwStop = 0x00000000;
    private const uint FlashwTray = 0x00000002;
    private const uint FlashwTimerNoFg = 0x0000000C;

    // ShObjIdl_core.h: CLSID_TaskbarList & IID_ITaskbarList3.
    private static readonly Guid ClsidTaskbarList =
        new("56FDF344-FD6D-11D0-958A-006097C9A090");

    private static readonly Guid IidTaskbarList3 =
        new("EA1AFB91-9E28-4B86-90E9-9E9F8A5EEFAF");

    [StructLayout(LayoutKind.Sequential)]
    private struct FlashWInfo
    {
        public uint CbSize;
        public nint Hwnd;
        public uint DwFlags;
        public uint UCount;
        public uint DwTimeout;
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(
        Guid* rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        Guid* riid,
        nint* ppv);

    [LibraryImport("user32.dll")]
    private static partial int FlashWindowEx(FlashWInfo* pwfi);

    private nint _taskbarPtr;
    private bool _initAttempted;
    private bool _disposed;
    private TaskbarProgressSnapshot _lastSnapshot = TaskbarProgressSnapshot.None;
    private bool _hasAppliedSnapshot;

    /// <summary>
    /// Applies <paramref name="snapshot"/> to the Windows 11 taskbar button for
    /// <paramref name="hwnd"/>. No-ops gracefully when running without Explorer or
    /// outside Windows.
    /// </summary>
    public void ApplyProgress(nint hwnd, TaskbarProgressSnapshot snapshot)
    {
        if (_disposed || hwnd == 0 || !OperatingSystem.IsWindows())
        {
            return;
        }

        if (_hasAppliedSnapshot && snapshot == _lastSnapshot)
        {
            return;
        }

        nint ptr = EnsureTaskbarList();
        if (ptr == 0)
        {
            return;
        }

        try
        {
            // ShObjIdl_core.h ITaskbarList3 vtable layout:
            //   0..2 IUnknown, 3..7 ITaskbarList, 8 ITaskbarList2,
            //   9: SetProgressValue(HWND, ULONGLONG, ULONGLONG),
            //   10: SetProgressState(HWND, TBPFLAG).
            void** vtbl = *(void***)ptr;
            if (vtbl == null)
            {
                return;
            }

            delegate* unmanaged[Stdcall]<nint, nint, uint, int> setState =
                (delegate* unmanaged[Stdcall]<nint, nint, uint, int>)vtbl[10];
            delegate* unmanaged[Stdcall]<nint, nint, ulong, ulong, int> setValue =
                (delegate* unmanaged[Stdcall]<nint, nint, ulong, ulong, int>)vtbl[9];

            if (snapshot.Mode is TaskbarProgressMode.Normal or TaskbarProgressMode.Paused or TaskbarProgressMode.Error)
            {
                _ = setValue(ptr, hwnd, snapshot.Completed, snapshot.Total);
            }

            int hr = setState(ptr, hwnd, (uint)snapshot.Mode);
            if (hr >= 0)
            {
                _lastSnapshot = snapshot;
                _hasAppliedSnapshot = true;
            }
        }
        catch (Exception)
        {
            // Ignore transient shell/Explorer restart errors.
        }
    }

    /// <summary>
    /// Gently flashes the taskbar button until the window comes to the foreground.
    /// </summary>
    public void FlashAttention(nint hwnd)
    {
        if (_disposed || hwnd == 0 || !OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            FlashWInfo info = new()
            {
                CbSize = (uint)sizeof(FlashWInfo),
                Hwnd = hwnd,
                DwFlags = FlashwTray | FlashwTimerNoFg,
                UCount = 3,
                DwTimeout = 0,
            };
            _ = FlashWindowEx(&info);
        }
        catch (Exception)
        {
            // Ignore non-fatal taskbar flash errors.
        }
    }

    /// <summary>
    /// Stops any active taskbar flash once the window regains foreground focus.
    /// </summary>
    public void ClearAttentionFlash(nint hwnd)
    {
        if (_disposed || hwnd == 0 || !OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            FlashWInfo info = new()
            {
                CbSize = (uint)sizeof(FlashWInfo),
                Hwnd = hwnd,
                DwFlags = FlashwStop,
                UCount = 0,
                DwTimeout = 0,
            };
            _ = FlashWindowEx(&info);
        }
        catch (Exception)
        {
            // Ignore non-fatal taskbar flash errors.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        nint ptr = _taskbarPtr;
        _taskbarPtr = 0;
        if (ptr != 0)
        {
            try
            {
                Marshal.Release(ptr);
            }
            catch (Exception)
            {
                // Ignore COM teardown errors during window shutdown.
            }
        }
    }

    private nint EnsureTaskbarList()
    {
        if (_taskbarPtr != 0 || _initAttempted)
        {
            return _taskbarPtr;
        }

        _initAttempted = true;
        nint instance = 0;
        try
        {
            Guid clsid = ClsidTaskbarList;
            Guid iid = IidTaskbarList3;
            int hr = CoCreateInstance(&clsid, 0, ClsctxInprocServer, &iid, &instance);
            if (hr < 0 || instance == 0)
            {
                return 0;
            }

            // Slot 3: ITaskbarList::HrInit().
            void** vtbl = *(void***)instance;
            if (vtbl == null)
            {
                Marshal.Release(instance);
                return 0;
            }

            delegate* unmanaged[Stdcall]<nint, int> hrInit =
                (delegate* unmanaged[Stdcall]<nint, int>)vtbl[3];
            hr = hrInit(instance);
            if (hr < 0)
            {
                Marshal.Release(instance);
                return 0;
            }

            _taskbarPtr = instance;
            return _taskbarPtr;
        }
        catch (Exception)
        {
            if (instance != 0)
            {
                Marshal.Release(instance);
            }

            return 0;
        }
    }
}
