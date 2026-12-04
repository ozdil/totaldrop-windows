// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using TotalDrop.WinUI.Interop;
using Windows.UI.StartScreen;

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Updates the Windows 11 Taskbar &amp; Start Menu JumpList with localized quick
/// tasks (Send, Send from clipboard, Receive) while explicitly disabling Windows
/// Recent/Frequent file history (<see cref="JumpListSystemGroupKind.None"/>) so
/// transferred filenames never leak into OS JumpList telemetry.
/// </summary>
internal static class WindowsJumpListService
{
    private static readonly Uri TaskLogoUri = new("ms-appx:///Assets/Square44x44Logo.png");

    /// <summary>
    /// Populates the packaged MSIX JumpList from <paramref name="bundle"/>.
    /// Fails silently when unpackaged or when the Shell JumpList service is unavailable.
    /// </summary>
    public static async Task TryUpdateAsync(BridgeUiBundleDto bundle)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            if (!JumpList.IsSupported())
            {
                return;
            }

            JumpList jumpList = await JumpList.LoadCurrentAsync();
            jumpList.SystemGroupKind = JumpListSystemGroupKind.None;
            jumpList.Items.Clear();

            foreach (JumpListTaskDescriptor task in JumpListPlanner.BuildTasks(bundle))
            {
                JumpListItem item = JumpListItem.CreateWithArguments(task.Arguments, task.DisplayName);
                item.Description = task.Description;
                item.Logo = TaskLogoUri;
                jumpList.Items.Add(item);
            }

            await jumpList.SaveAsync();
        }
        catch (Exception)
        {
            // Ignore unpackaged/headless JumpList errors.
        }
    }
}
