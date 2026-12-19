// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Handle-based reparse-point inspection used by shell reveal path confinement.
/// On Windows every component is opened with
/// <c>CreateFileW(..., FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)</c>
/// (never following links) and classified via
/// <c>GetFileInformationByHandleEx(FileAttributeTagInfo)</c>: name surrogates
/// (symlinks, junctions, mount points) and unknown tags (e.g. <c>APPEXECLINK</c>)
/// are rejected while Windows 11 Cloud Files (OneDrive placeholders) and
/// CompactOS/WOF/Dedup data tags are accepted. <see cref="TryPinValidatedChainHandles"/>
/// requests <c>FILE_LIST_DIRECTORY</c>/<c>FILE_READ_DATA</c> (with
/// <c>FILE_FLAG_OPEN_NO_RECALL</c> so cloud placeholders are not hydrated) and
/// omits <c>FILE_SHARE_DELETE</c> so NTFS enforces the share-mode lock across
/// <c>SHOpenFolderAndSelectItems</c> (falling back to metadata-only inspection
/// if an existing caller holds an incompatible share lock or denies read data).
/// Any residual post-IPC <c>explorer.exe</c> window under Medium IL
/// <c>runFullTrust</c> is bounded to same-user folder selection (never file
/// execution). Non-Windows hosts (unit tests) reject any symlink via
/// <see cref="FileSystemInfo.LinkTarget"/>.
/// </summary>
internal static partial class ReparsePointInspector
{
    internal const uint IoReparseTagNameSurrogateBit = 0x20000000;
    internal const uint IoReparseTagCloudMask = 0xFFFF0FFF;
    internal const uint IoReparseTagCloud = 0x9000001A;
    internal const uint IoReparseTagWof = 0x80000017;
    internal const uint IoReparseTagDedup = 0x80000013;
    internal const uint IoReparseTagSymlink = 0xA000000C;
    internal const uint IoReparseTagMountPoint = 0xA0000003;
    internal const uint IoReparseTagAppExecLink = 0x8000001B;

    private const uint FileReadData = 0x00000001; // Also FILE_LIST_DIRECTORY for directories.
    private const uint FileShareReadWrite = 0x00000001 | 0x00000002;
    private const uint FileShareReadWriteDelete = FileShareReadWrite | 0x00000004;
    private const int ErrorAccessDenied = 5;
    private const int ErrorSharingViolation = 32;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagOpenNoRecall = 0x00100000;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const int FileAttributeTagInfoClass = 9;
    private const uint FileAttributeTagInfoSizeBytes = 8;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(
        nint hFile,
        int fileInformationClass,
        out FileAttributeTagInfo lpFileInformation,
        uint dwBufferSize);

    /// <summary>
    /// Returns <see langword="true"/> for reparse tags that only alter how file
    /// data is stored (never redirect name resolution): Cloud Files
    /// (<c>IO_REPARSE_TAG_CLOUD_*</c>), CompactOS/WOF, and Data Deduplication.
    /// </summary>
    public static bool IsBenignReparseTag(uint tag) =>
        (tag & IoReparseTagNameSurrogateBit) == 0
        && (tag == IoReparseTagWof
            || tag == IoReparseTagDedup
            || (tag & IoReparseTagCloudMask) == IoReparseTagCloud);

    /// <summary>
    /// Inspects a single existing path component without following links.
    /// Returns <see langword="false"/> if it is missing, inaccessible, or a
    /// disallowed reparse point.
    /// </summary>
    public static bool TryInspectComponent(string fullPath, out bool isDirectory)
    {
        isDirectory = false;
        if (string.IsNullOrEmpty(fullPath))
        {
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            return TryInspectPortable(fullPath, out isDirectory);
        }

        if (!TryOpenAndInspectWindowsHandle(
                fullPath,
                desiredAccess: 0,
                shareMode: FileShareReadWriteDelete,
                out SafeFileHandle? handle,
                out isDirectory))
        {
            return false;
        }

        handle?.Dispose();
        return true;
    }

    /// <summary>
    /// Walks every component below the root of <paramref name="fullPath"/>,
    /// verifies none is a disallowed reparse point (and that ancestors, plus the
    /// leaf when <paramref name="requireDirectory"/> is set, are directories),
    /// and appends open <see cref="SafeFileHandle"/> pins to
    /// <paramref name="pinnedHandles"/> on Windows so NTFS enforces the
    /// no-<c>FILE_SHARE_DELETE</c> share lock while the shell consumes the path.
    /// Callers own and must dispose every handle added to <paramref name="pinnedHandles"/>.
    /// Drive roots (<c>C:\</c> / <c>/</c>) succeed immediately when
    /// <paramref name="requireDirectory"/> is set.
    /// </summary>
    internal static bool TryPinValidatedChainHandles(
        string fullPath,
        bool requireDirectory,
        List<SafeFileHandle> pinnedHandles,
        HashSet<string> pinnedPaths)
    {
        int rootLength = OperatingSystem.IsWindows() ? 3 : 1;
        if (string.IsNullOrEmpty(fullPath) || fullPath.Length < rootLength)
        {
            return false;
        }

        if (fullPath.Length == rootLength)
        {
            return requireDirectory && Directory.Exists(fullPath);
        }

        char sep = OperatingSystem.IsWindows() ? '\\' : '/';
        int initialHandleCount = pinnedHandles.Count;
        List<string> addedPaths = [];
        int index = rootLength;

        while (true)
        {
            int next = fullPath.IndexOf(sep, index);
            bool isLeaf = next < 0;
            string component = isLeaf ? fullPath : fullPath[..next];
            bool mustBeDirectory = !isLeaf || requireDirectory;

            if (!pinnedPaths.Contains(component))
            {
                if (!OperatingSystem.IsWindows())
                {
                    if (!TryInspectPortable(component, out bool isDir)
                        || (mustBeDirectory && !isDir))
                    {
                        RollbackPinned();
                        return false;
                    }
                }
                else
                {
                    if (!TryOpenAndInspectWindowsHandle(
                            component,
                            desiredAccess: FileReadData,
                            shareMode: FileShareReadWrite,
                            out SafeFileHandle? handle,
                            out bool isDir,
                            fallbackMetadataOnlyOnLockOrDeny: true)
                        || handle is null
                        || (mustBeDirectory && !isDir))
                    {
                        handle?.Dispose();
                        RollbackPinned();
                        return false;
                    }

                    pinnedHandles.Add(handle);
                }

                pinnedPaths.Add(component);
                addedPaths.Add(component);
            }

            if (isLeaf)
            {
                return true;
            }

            index = next + 1;
        }

        void RollbackPinned()
        {
            for (int i = pinnedHandles.Count - 1; i >= initialHandleCount; i--)
            {
                pinnedHandles[i].Dispose();
                pinnedHandles.RemoveAt(i);
            }

            foreach (string added in addedPaths)
            {
                pinnedPaths.Remove(added);
            }
        }
    }

    private static bool TryOpenAndInspectWindowsHandle(
        string fullPath,
        uint desiredAccess,
        uint shareMode,
        out SafeFileHandle? pinnedHandle,
        out bool isDirectory,
        bool fallbackMetadataOnlyOnLockOrDeny = false)
    {
        pinnedHandle = null;
        isDirectory = false;
        SafeFileHandle? localHandle = null;
        string win32Path = fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            ? fullPath
            : @"\\?\" + fullPath;
        uint flags = FileFlagBackupSemantics | FileFlagOpenReparsePoint | FileFlagOpenNoRecall;
        try
        {
            nint raw = CreateFileW(
                win32Path,
                desiredAccess,
                shareMode,
                0,
                OpenExisting,
                flags,
                0);
            if ((raw == 0 || raw == -1) && fallbackMetadataOnlyOnLockOrDeny)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err is ErrorSharingViolation or ErrorAccessDenied)
                {
                    raw = CreateFileW(
                        win32Path,
                        0,
                        FileShareReadWriteDelete,
                        0,
                        OpenExisting,
                        flags,
                        0);
                }
            }

            if (raw == 0 || raw == -1)
            {
                return false;
            }

            localHandle = new SafeFileHandle(raw, ownsHandle: true);
            if (!GetFileInformationByHandleEx(
                    raw,
                    FileAttributeTagInfoClass,
                    out FileAttributeTagInfo info,
                    FileAttributeTagInfoSizeBytes))
            {
                localHandle.Dispose();
                return false;
            }

            if ((info.FileAttributes & FileAttributeReparsePoint) != 0
                && !IsBenignReparseTag(info.ReparseTag))
            {
                localHandle.Dispose();
                return false;
            }

            isDirectory = (info.FileAttributes & FileAttributeDirectory) != 0;
            pinnedHandle = localHandle;
            localHandle = null;
            return true;
        }
        catch (Exception)
        {
            localHandle?.Dispose();
            pinnedHandle?.Dispose();
            pinnedHandle = null;
            return false;
        }
    }

    private static bool TryInspectPortable(string fullPath, out bool isDirectory)
    {
        isDirectory = false;
        try
        {
            FileSystemInfo info = Directory.Exists(fullPath)
                ? new DirectoryInfo(fullPath)
                : new FileInfo(fullPath);
            if (!info.Exists && info.LinkTarget is null)
            {
                return false;
            }

            if (info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            isDirectory = info is DirectoryInfo;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
