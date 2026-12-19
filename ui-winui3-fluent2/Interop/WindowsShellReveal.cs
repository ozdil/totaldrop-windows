// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using TotalDrop.WinUI.Services;

namespace TotalDrop.WinUI.Interop;

/// <summary>
/// Native AOT-safe Windows File Explorer item reveal helper using
/// <c>shell32.dll</c> <c>SHParseDisplayName</c> + <c>SHOpenFolderAndSelectItems</c>.
/// Opens File Explorer with received or selected files highlighted directly
/// inside their containing folder, strictly path-confined via
/// <see cref="ShellRevealPlanner"/>. Returns a structured
/// <see cref="ShellRevealOutcome"/> so callers only fall back to opening a
/// folder that passed confinement (never a rejected one).
/// </summary>
internal static unsafe partial class WindowsShellReveal
{
    private const uint SfgaoFilesystem = 0x40000000;

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHParseDisplayName(
        string pszName,
        nint pbc,
        out nint ppidl,
        uint sfgaoIn,
        out uint psfgaoOut);

    [LibraryImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint ILFindLastID(nint pidl);

    [LibraryImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ILIsParent(
        nint pidlParent,
        nint pidlBelow,
        [MarshalAs(UnmanagedType.Bool)] bool fImmediate);

    [LibraryImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void ILFree(nint pidl);

    [LibraryImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHOpenFolderAndSelectItems(
        nint pidlFolder,
        uint cidl,
        nint* apidl,
        uint dwFlags);

    /// <summary>
    /// Opens File Explorer at <paramref name="savedToFolder"/> with validated
    /// received <paramref name="placedItems"/> highlighted.
    /// <paramref name="validatedFolder"/> is non-null only when the folder passed
    /// confinement (outcomes <see cref="ShellRevealOutcome.Revealed"/> and
    /// <see cref="ShellRevealOutcome.FallbackFolderSafe"/>).
    /// </summary>
    public static ShellRevealOutcome TryRevealItemsInFolder(
        string? savedToFolder,
        IReadOnlyList<string>? placedItems,
        out string? validatedFolder)
    {
        ShellRevealPlan? plan;
        try
        {
            plan = ShellRevealPlanner.ResolveReceivedItems(savedToFolder, placedItems);
        }
        catch (Exception)
        {
            plan = null;
        }

        return ExecutePlan(plan, out validatedFolder);
    }

    /// <summary>
    /// Opens File Explorer at the parent directory of <paramref name="itemPath"/>
    /// with the file or folder highlighted.
    /// </summary>
    public static ShellRevealOutcome TryRevealItemInParent(string? itemPath, out string? validatedFolder)
    {
        ShellRevealPlan? plan;
        try
        {
            plan = ShellRevealPlanner.ResolveSingleItemInParent(itemPath);
        }
        catch (Exception)
        {
            plan = null;
        }

        return ExecutePlan(plan, out validatedFolder);
    }

    private static ShellRevealOutcome ExecutePlan(ShellRevealPlan? plan, out string? validatedFolder)
    {
        validatedFolder = null;
        if (plan is null)
        {
            return ShellRevealOutcome.Rejected;
        }

        string? safeFolder = ShellRevealPlanner.NearestShellAddressableFolder(plan.FolderPath);
        if (safeFolder is null)
        {
            return ShellRevealOutcome.Rejected;
        }

        validatedFolder = safeFolder;
        if (!OperatingSystem.IsWindows()
            || plan.ChildPaths.Count == 0
            || plan.FolderPath.Length >= ShellRevealPlanner.ShellMaxPath)
        {
            return ShellRevealOutcome.FallbackFolderSafe;
        }

        if (TrySelectInShell(plan, out bool folderRejected))
        {
            return ShellRevealOutcome.Revealed;
        }

        if (folderRejected)
        {
            validatedFolder = null;
            return ShellRevealOutcome.Rejected;
        }

        return ShellRevealOutcome.FallbackFolderSafe;
    }

    private static bool TrySelectInShell(ShellRevealPlan plan, out bool folderRejected)
    {
        folderRejected = false;
        nint folderPidl = 0;
        List<SafeFileHandle> pinnedHandles = [];
        HashSet<string> pinnedPaths = new(StringComparer.OrdinalIgnoreCase);
        List<nint> childAbsPidls = new(plan.ChildPaths.Count);
        List<nint> childRelPidls = new(plan.ChildPaths.Count);
        try
        {
            // Re-validate and pin every folder component (requesting read/list
            // access with FILE_FLAG_OPEN_NO_RECALL and omitting FILE_SHARE_DELETE
            // where sharing permits) across SHParseDisplayName and
            // SHOpenFolderAndSelectItems to close the same-user junction-swap window.
            if (!ReparsePointInspector.TryPinValidatedChainHandles(
                    plan.FolderPath,
                    requireDirectory: true,
                    pinnedHandles,
                    pinnedPaths))
            {
                folderRejected = true;
                return false;
            }

            if (!TryParseFileSystemPidl(plan.FolderPath, out folderPidl))
            {
                return false;
            }

            foreach (string child in plan.ChildPaths)
            {
                // SHParseDisplayName rejects `\\?\` and paths beyond MAX_PATH.
                if (child.Length >= ShellRevealPlanner.ShellMaxPath
                    || !ReparsePointInspector.TryPinValidatedChainHandles(
                        child,
                        requireDirectory: false,
                        pinnedHandles,
                        pinnedPaths)
                    || !TryParseFileSystemPidl(child, out nint childAbsPidl))
                {
                    continue;
                }

                childAbsPidls.Add(childAbsPidl);
                if (!ILIsParent(folderPidl, childAbsPidl, fImmediate: true))
                {
                    continue;
                }

                nint relPidl = ILFindLastID(childAbsPidl);
                if (relPidl != 0 && *(ushort*)relPidl != 0)
                {
                    childRelPidls.Add(relPidl);
                }
            }

            if (childRelPidls.Count == 0)
            {
                return false;
            }

            nint[] pidlArray = [.. childRelPidls];
            fixed (nint* pChildren = pidlArray)
            {
                int hr = SHOpenFolderAndSelectItems(folderPidl, (uint)pidlArray.Length, pChildren, 0);
                return hr >= 0;
            }
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            foreach (nint childAbsPidl in childAbsPidls)
            {
                if (childAbsPidl != 0)
                {
                    ILFree(childAbsPidl);
                }
            }

            if (folderPidl != 0)
            {
                ILFree(folderPidl);
            }

            foreach (SafeFileHandle handle in pinnedHandles)
            {
                handle.Dispose();
            }
        }
    }

    private static bool TryParseFileSystemPidl(string path, out nint pidl)
    {
        pidl = 0;
        int hr = SHParseDisplayName(path, 0, out nint parsed, SfgaoFilesystem, out uint attrs);
        if (hr < 0 || parsed == 0)
        {
            return false;
        }

        if ((attrs & SfgaoFilesystem) == 0)
        {
            ILFree(parsed);
            return false;
        }

        pidl = parsed;
        return true;
    }
}
