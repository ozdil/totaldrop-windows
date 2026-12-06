// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Win32 <c>TBPFLAG</c> values passed to <c>ITaskbarList3::SetProgressState</c>.
/// </summary>
public enum TaskbarProgressMode : uint
{
    NoProgress = 0x00000000,
    Indeterminate = 0x00000001,
    Normal = 0x00000002,
    Error = 0x00000004,
    Paused = 0x00000008,
}

/// <summary>
/// Immutable snapshot describing the desired Windows 11 taskbar icon progress state.
/// </summary>
public readonly record struct TaskbarProgressSnapshot(
    TaskbarProgressMode Mode,
    ulong Completed,
    ulong Total)
{
    public static TaskbarProgressSnapshot None { get; } = new(TaskbarProgressMode.NoProgress, 0, 0);
}

/// <summary>
/// Pure, testable planner mapping TotalDrop Send/Receive transfer lifecycle stages
/// into Windows 11 taskbar progress indicators (<c>ITaskbarList3</c>) and background
/// attention flashes (<c>FlashWindowEx</c>).
/// </summary>
public static class TaskbarProgressPlanner
{
    /// <summary>
    /// Computes the taskbar progress indicator for the current Send and Receive
    /// lifecycle stages. Active byte transfers take priority, followed by pending
    /// incoming offers (amber <see cref="TaskbarProgressMode.Paused"/>), connecting
    /// or waiting states (<see cref="TaskbarProgressMode.Indeterminate"/>), and
    /// background failures (red <see cref="TaskbarProgressMode.Error"/>). The error
    /// state is shown only for a failure that happened while the window was in the
    /// background (<paramref name="hasUnseenBackgroundFailure"/>) and is cleared once
    /// the window regains focus; merely deactivating the window after the user has
    /// already seen a failure never turns the taskbar button red.
    /// </summary>
    public static TaskbarProgressSnapshot Compute(
        TransferLifecycleStage sendStage,
        ulong sendDoneBytes,
        ulong sendTotalBytes,
        TransferLifecycleStage recvStage,
        ulong recvDoneBytes,
        ulong recvTotalBytes,
        bool windowActive,
        bool hasUnseenBackgroundFailure)
    {
        if (sendStage == TransferLifecycleStage.Transferring)
        {
            return BuildTransferring(sendDoneBytes, sendTotalBytes);
        }

        if (recvStage == TransferLifecycleStage.Transferring)
        {
            return BuildTransferring(recvDoneBytes, recvTotalBytes);
        }

        // Pending receive offer awaits user Accept/Decline: highlight in amber.
        if (recvStage == TransferLifecycleStage.Offer)
        {
            return new TaskbarProgressSnapshot(TaskbarProgressMode.Paused, 1, 1);
        }

        if (sendStage is TransferLifecycleStage.Preparing or TransferLifecycleStage.Waiting or TransferLifecycleStage.Connected
            || recvStage == TransferLifecycleStage.Connecting)
        {
            return new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0);
        }

        if (!windowActive
            && hasUnseenBackgroundFailure
            && (sendStage == TransferLifecycleStage.Failed || recvStage == TransferLifecycleStage.Failed))
        {
            return new TaskbarProgressSnapshot(TaskbarProgressMode.Error, 1, 1);
        }

        return TaskbarProgressSnapshot.None;
    }

    /// <summary>
    /// Returns <see langword="true"/> when a background transfer event warrants a
    /// gentle Windows 11 taskbar attention flash (<c>FLASHW_TRAY | FLASHW_TIMERNOFG</c>).
    /// Never flashes when the TotalDrop window is already active in the foreground.
    /// </summary>
    public static bool ShouldFlashAttention(NotificationEventInput input) =>
        !input.WindowActive
        && input.Stage is TransferLifecycleStage.Offer
            or TransferLifecycleStage.Done
            or TransferLifecycleStage.Failed;

    private static TaskbarProgressSnapshot BuildTransferring(ulong doneBytes, ulong totalBytes)
    {
        if (totalBytes == 0)
        {
            return new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0);
        }

        ulong clampedDone = doneBytes > totalBytes ? totalBytes : doneBytes;
        return new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, clampedDone, totalBytes);
    }
}
