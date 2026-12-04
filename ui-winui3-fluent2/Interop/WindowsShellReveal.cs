// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Runtime.InteropServices;
using TotalDrop.WinUI.Services;

namespace TotalDrop.WinUI.Interop;

/// <summary>
/// Native AOT-safe Windows File Explorer item reveal helper using
/// <c>shell32.dll</c> <c>SHOpenFolderAndSelectItems</c>. Opens File Explorer with
/// received or selected files highlighted directly inside their containing folder,
/// strictly path-confined via <see cref="ShellRevealPlanner"/>.
/// </summary>
internal static unsafe partial class WindowsShellReveal
{
    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint ILCreateFromPathW(string pszPath);

    [LibraryImport("shell32.dll")]
    private static partial nint ILFindLastID(nint pidl);

    [LibraryImport("shell32.dll")]
    private static partial void ILFree(nint pidl);

    [LibraryImport("shell32.dll")]
    private static partial int SHOpenFolderAndSelectItems(
        nint pidlFolder,
        uint cidl,
        nint* apidl,
        uint dwFlags);

    /// <summary>
    /// Opens File Explorer at <paramref name="savedToFolder"/> with validated
    /// received <paramref name="placedItems"/> highlighted. Returns
    /// <see langword="false"/> if shell reveal is unavailable or no direct child
    /// items were resolved so the caller can fall back to
    /// <c>Launcher.LaunchFolderPathAsync</c>.
    /// </summary>
    public static bool TryRevealItemsInFolder(
        string? savedToFolder,
        IReadOnlyList<string>? placedItems)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        ShellRevealPlan? plan = ShellRevealPlanner.ResolveReceivedItems(savedToFolder, placedItems);
        return plan is not null && plan.ChildPaths.Count > 0 && TryExecutePlan(plan);
    }

    /// <summary>
    /// Opens File Explorer at the parent directory of <paramref name="itemPath"/>
    /// with the file or folder highlighted.
    /// </summary>
    public static bool TryRevealItemInParent(string? itemPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        ShellRevealPlan? plan = ShellRevealPlanner.ResolveSingleItemInParent(itemPath);
        return plan is not null && plan.ChildPaths.Count > 0 && TryExecutePlan(plan);
    }

    private static bool TryExecutePlan(ShellRevealPlan plan)
    {
        nint folderPidl = 0;
        List<nint> childAbsPidls = new(plan.ChildPaths.Count);
        List<nint> childRelPidls = new(plan.ChildPaths.Count);
        try
        {
            folderPidl = ILCreateFromPathW(plan.FolderPath);
            if (folderPidl == 0)
            {
                return false;
            }

            foreach (string child in plan.ChildPaths)
            {
                nint childAbsPidl = ILCreateFromPathW(child);
                if (childAbsPidl != 0)
                {
                    childAbsPidls.Add(childAbsPidl);
                    nint relPidl = ILFindLastID(childAbsPidl);
                    if (relPidl != 0)
                    {
                        childRelPidls.Add(relPidl);
                    }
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
        }
    }
}
