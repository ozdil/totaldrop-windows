// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Handle-based reparse-point inspection used by shell reveal path confinement.
/// On Windows every component is opened with
/// <c>CreateFileW(dwDesiredAccess = 0, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)</c>
/// (never following links) and classified via
/// <c>GetFileInformationByHandleEx(FileAttributeTagInfo)</c>: name surrogates
/// (symlinks, junctions, mount points) and unknown tags (e.g. <c>APPEXECLINK</c>)
/// are rejected while Windows 11 Cloud Files (OneDrive placeholders) and
/// CompactOS/WOF/Dedup data tags are accepted. Non-Windows hosts (unit tests)
/// reject any symlink via <see cref="FileSystemInfo.LinkTarget"/>.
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

    private const uint FileShareReadWriteDelete = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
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

        return OperatingSystem.IsWindows()
            ? TryInspectWindows(fullPath, out isDirectory)
            : TryInspectPortable(fullPath, out isDirectory);
    }

    private static bool TryInspectWindows(string fullPath, out bool isDirectory)
    {
        isDirectory = false;
        string win32Path = fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            ? fullPath
            : @"\\?\" + fullPath;
        try
        {
            nint raw = CreateFileW(
                win32Path,
                0,
                FileShareReadWriteDelete,
                0,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                0);
            if (raw == 0 || raw == -1)
            {
                return false;
            }

            using SafeFileHandle handle = new(raw, ownsHandle: true);
            if (!GetFileInformationByHandleEx(
                    raw,
                    FileAttributeTagInfoClass,
                    out FileAttributeTagInfo info,
                    FileAttributeTagInfoSizeBytes))
            {
                return false;
            }

            if ((info.FileAttributes & FileAttributeReparsePoint) != 0
                && !IsBenignReparseTag(info.ReparseTag))
            {
                return false;
            }

            isDirectory = (info.FileAttributes & FileAttributeDirectory) != 0;
            return true;
        }
        catch (Exception)
        {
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
