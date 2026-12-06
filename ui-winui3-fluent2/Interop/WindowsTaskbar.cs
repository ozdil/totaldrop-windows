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

    /// <summary>Delay before retrying a failed <c>CoCreateInstance</c>/<c>HrInit</c> (Explorer restart).</summary>
    private const long InitRetryCooldownMilliseconds = 5_000;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(
        Guid* rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        Guid* riid,
        nint* ppv);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("user32.dll")]
    private static partial int FlashWindowEx(FlashWInfo* pwfi);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("user32.dll", EntryPoint = "FindWindowW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint FindWindowW(string? lpClassName, string? lpWindowName);

    private nint _taskbarPtr;
    private nint _lastTrayHwnd;
    private long _nextInitAttemptTick;
    private int _ownerThreadId;
    private bool _disposed;
    private TaskbarProgressSnapshot _lastSnapshot = TaskbarProgressSnapshot.None;
    private bool _hasAppliedSnapshot;
    private bool _forceNextApply;

    /// <summary>Native <c>FLASHWINFO</c> size; must be 32 bytes on 64-bit Windows.</summary>
    internal static int FlashWInfoSizeBytes() => sizeof(FlashWInfo);

    /// <summary>
    /// Forgets the last applied snapshot so the next <see cref="ApplyProgress"/>
    /// re-sends state (for example after Explorer restarts and recreates the
    /// taskbar button, or when the window is re-activated).
    /// </summary>
    public void InvalidateCache()
    {
        _forceNextApply = true;
    }

    /// <summary>
    /// Applies <paramref name="snapshot"/> to the Windows 11 taskbar button for
    /// <paramref name="hwnd"/>. No-ops gracefully when running without Explorer or
    /// outside Windows. The COM pointer is apartment-bound, so calls from any
    /// thread other than the first (UI) caller are ignored.
    /// </summary>
    public void ApplyProgress(nint hwnd, TaskbarProgressSnapshot snapshot)
    {
        if (_disposed || hwnd == 0 || !OperatingSystem.IsWindows() || !IsOwnerThread())
        {
            return;
        }

        if (!_hasAppliedSnapshot && snapshot == TaskbarProgressSnapshot.None)
        {
            // Nothing applied yet and nothing to show: avoid creating COM objects at startup
            // (even after InvalidateCache() during initial window activation).
            _forceNextApply = false;
            return;
        }

        // Detect Explorer restart (`Shell_TrayWnd` gets a new HWND when explorer.exe
        // recreates the taskbar) so progress re-attaches without waiting for focus.
        nint trayHwnd = FindWindowW("Shell_TrayWnd", null);
        if (trayHwnd == 0)
        {
            // Explorer is currently absent or restarting; retry once the shell is back.
            return;
        }

        if (_lastTrayHwnd != 0 && trayHwnd != _lastTrayHwnd)
        {
            ReleaseTaskbarList();
            _hasAppliedSnapshot = false;
            _forceNextApply = true;
            _nextInitAttemptTick = 0;
            _lastTrayHwnd = 0;
            if (snapshot == TaskbarProgressSnapshot.None)
            {
                _forceNextApply = false;
                return;
            }
        }

        if (!_forceNextApply && _hasAppliedSnapshot && snapshot == _lastSnapshot)
        {
            return;
        }

        nint ptr = EnsureTaskbarList();
        if (ptr == 0)
        {
            return;
        }

        bool succeeded = false;
        try
        {
            // ShObjIdl_core.h ITaskbarList3 vtable layout:
            //   0..2 IUnknown, 3..7 ITaskbarList, 8 ITaskbarList2,
            //   9: SetProgressValue(HWND, ULONGLONG, ULONGLONG),
            //   10: SetProgressState(HWND, TBPFLAG).
            void** vtbl = *(void***)ptr;
            if (vtbl == null)
            {
                succeeded = false;
            }
            else
            {
                delegate* unmanaged[Stdcall]<nint, nint, uint, int> setState =
                    (delegate* unmanaged[Stdcall]<nint, nint, uint, int>)vtbl[10];
                delegate* unmanaged[Stdcall]<nint, nint, ulong, ulong, int> setValue =
                    (delegate* unmanaged[Stdcall]<nint, nint, ulong, ulong, int>)vtbl[9];

                int hrState;
                int hrValue = 0;
                if (snapshot.Mode is TaskbarProgressMode.Paused or TaskbarProgressMode.Error)
                {
                    // SetProgressValue switches NoProgress/Indeterminate to Normal, so
                    // set the paused/error state first to avoid a green flash.
                    hrState = setState(ptr, hwnd, (uint)snapshot.Mode);
                    hrValue = setValue(ptr, hwnd, snapshot.Completed, snapshot.Total);
                }
                else if (snapshot.Mode == TaskbarProgressMode.Normal)
                {
                    hrValue = setValue(ptr, hwnd, snapshot.Completed, snapshot.Total);
                    hrState = setState(ptr, hwnd, (uint)snapshot.Mode);
                }
                else
                {
                    hrState = setState(ptr, hwnd, (uint)snapshot.Mode);
                }

                succeeded = hrState >= 0 && hrValue >= 0;
            }
        }
        catch (Exception)
        {
            // Ignore transient shell/Explorer restart errors.
        }

        if (succeeded)
        {
            _lastSnapshot = snapshot;
            _hasAppliedSnapshot = true;
            _forceNextApply = false;
            _lastTrayHwnd = trayHwnd;
        }
        else
        {
            // Explorer likely restarted: drop the stale COM object and retry later.
            ReleaseTaskbarList();
            _hasAppliedSnapshot = false;
            _lastTrayHwnd = 0;
            InvalidateCache();
            _nextInitAttemptTick = Environment.TickCount64 + InitRetryCooldownMilliseconds;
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
        ReleaseTaskbarList();
    }

    private bool IsOwnerThread()
    {
        int current = Environment.CurrentManagedThreadId;
        if (_ownerThreadId == 0)
        {
            _ownerThreadId = current;
            return true;
        }

        return _ownerThreadId == current;
    }

    private void ReleaseTaskbarList()
    {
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
        if (_taskbarPtr != 0)
        {
            return _taskbarPtr;
        }

        if (Environment.TickCount64 < _nextInitAttemptTick)
        {
            return 0;
        }

        nint instance = 0;
        bool adopted = false;
        try
        {
            Guid clsid = ClsidTaskbarList;
            Guid iid = IidTaskbarList3;
            int hr = CoCreateInstance(&clsid, 0, ClsctxInprocServer, &iid, &instance);
            if (hr >= 0 && instance != 0)
            {
                // Slot 3: ITaskbarList::HrInit().
                void** vtbl = *(void***)instance;
                if (vtbl != null)
                {
                    delegate* unmanaged[Stdcall]<nint, int> hrInit =
                        (delegate* unmanaged[Stdcall]<nint, int>)vtbl[3];
                    if (hrInit(instance) >= 0)
                    {
                        _taskbarPtr = instance;
                        adopted = true;
                    }
                }
            }
        }
        catch (Exception)
        {
            // Fall through to cooldown below.
        }
        finally
        {
            if (!adopted && instance != 0)
            {
                try
                {
                    Marshal.Release(instance);
                }
                catch (Exception)
                {
                    // Ignore COM teardown errors.
                }
            }
        }

        if (!adopted)
        {
            _nextInitAttemptTick = Environment.TickCount64 + InitRetryCooldownMilliseconds;
            return 0;
        }

        return _taskbarPtr;
    }
}
