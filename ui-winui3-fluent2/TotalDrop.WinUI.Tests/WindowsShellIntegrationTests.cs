// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Text.Json;
using TotalDrop.WinUI.Interop;
using TotalDrop.WinUI.Services;
using Xunit;

namespace TotalDrop.WinUI.Tests;

[Collection("FfiShutdown")]
public sealed class WindowsShellIntegrationTests
{
    private sealed class TempDir : IDisposable
    {
        public string Path { get; }

        public TempDir(string tag)
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                $"totaldrop-win11-tests-{tag}-{Environment.ProcessId}-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    Directory.Delete(Path, recursive: true);
                }
            }
            catch (IOException)
            {
                // Ignore transient cleanup errors.
            }
        }
    }

    [Fact]
    public void TaskbarProgressPlanner_MapsTransferLifecyclesAndBackgroundError()
    {
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true));

        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Waiting, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true));

        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Paused, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Offer, 0, 4096,
                windowActive: false));

        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, 512, 1024),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Transferring, 512, 1024,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: false));

        // Done bytes exceeding total are clamped cleanly; zero total uses indeterminate.
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, 100, 100),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Transferring, 150, 100,
                windowActive: true));
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Transferring, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true));

        // Background failure shows red taskbar state until the window regains focus.
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Error, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Failed, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: false));
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Failed, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true));
    }

    [Fact]
    public void TaskbarProgressPlanner_FlashesOnlyForBackgroundAttentionStages()
    {
        Assert.True(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Receive, TransferLifecycleStage.Offer, WindowActive: false)));
        Assert.True(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Send, TransferLifecycleStage.Done, WindowActive: false)));
        Assert.True(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Receive, TransferLifecycleStage.Failed, WindowActive: false)));

        Assert.False(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Receive, TransferLifecycleStage.Offer, WindowActive: true)));
        Assert.False(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Send, TransferLifecycleStage.Done, WindowActive: true)));
        Assert.False(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Receive, TransferLifecycleStage.Transferring, WindowActive: false)));
        Assert.False(TaskbarProgressPlanner.ShouldFlashAttention(
            new NotificationEventInput(TransferRole.Receive, TransferLifecycleStage.Declined, WindowActive: false)));
    }

    [Fact]
    public void JumpListPlanner_BuildsLocalizedTasksAndClassifiesCleanlyAcrossLocales()
    {
        BridgeUiBundleDto? enBundle = NativeBridge.TryResolveUiBundle("en-US", "en-US", "0.1.0-beta.1");
        BridgeUiBundleDto? trBundle = NativeBridge.TryResolveUiBundle("tr-TR", "tr-TR", "0.1.0-beta.1");
        BridgeUiBundleDto? arBundle = NativeBridge.TryResolveUiBundle("ar-EG", "ar-EG", "0.1.0-beta.1");

        Assert.NotNull(enBundle);
        Assert.NotNull(trBundle);
        Assert.NotNull(arBundle);

        IReadOnlyList<JumpListTaskDescriptor> enTasks = JumpListPlanner.BuildTasks(enBundle);
        IReadOnlyList<JumpListTaskDescriptor> trTasks = JumpListPlanner.BuildTasks(trBundle);
        IReadOnlyList<JumpListTaskDescriptor> arTasks = JumpListPlanner.BuildTasks(arBundle);

        Assert.Equal(3, enTasks.Count);
        Assert.Equal(3, trTasks.Count);
        Assert.Equal(3, arTasks.Count);

        Assert.Equal(JumpListPlanner.SendScreenArg, enTasks[0].Arguments);
        Assert.Equal(JumpListPlanner.ClipboardScreenArg, enTasks[1].Arguments);
        Assert.Equal(JumpListPlanner.ReceiveScreenArg, enTasks[2].Arguments);

        Assert.NotEqual(enTasks[0].DisplayName, trTasks[0].DisplayName);
        Assert.NotEqual(enTasks[0].DisplayName, arTasks[0].DisplayName);

        foreach (JumpListTaskDescriptor task in enTasks.Concat(trTasks).Concat(arTasks))
        {
            Assert.False(string.IsNullOrWhiteSpace(task.DisplayName));
            Assert.False(string.IsNullOrWhiteSpace(task.Description));
            LaunchAction action = WindowActivationCoordinator.ClassifyLaunchArguments([task.Arguments]);
            Assert.Equal(LaunchActionKind.OpenScreen, action.Kind);
            Assert.False(string.IsNullOrWhiteSpace(action.Target));
        }
    }

    [Fact]
    public void JumpListPlanner_SanitizeLabel_StripsControlAndBidiCharacters()
    {
        string sanitized = JumpListPlanner.SanitizeLabel("Send\u202E\u0007\u200B\r\n now\uFEFF", "Fallback");
        Assert.Equal("Send now", sanitized);

        string fallback = JumpListPlanner.SanitizeLabel("\u202E\u0000\u200B", "SafeLabel");
        Assert.Equal("SafeLabel", fallback);
    }

    [Fact]
    public void ShellRevealPlanner_ConfinesItemsPromotesNestedAndRejectsTraversalAndSymlinks()
    {
        using TempDir root = new("reveal");
        string savedFolder = Path.Combine(root.Path, "downloads");
        string outsideFile = Path.Combine(root.Path, "outside.txt");
        Directory.CreateDirectory(savedFolder);
        File.WriteAllText(outsideFile, "outside");

        string directFile = Path.Combine(savedFolder, "report.pdf");
        File.WriteAllText(directFile, "pdf");

        string nestedDir = Path.Combine(savedFolder, "album", "day1");
        Directory.CreateDirectory(nestedDir);
        string nestedPhoto1 = Path.Combine(nestedDir, "p1.jpg");
        string nestedPhoto2 = Path.Combine(nestedDir, "p2.jpg");
        File.WriteAllText(nestedPhoto1, "1");
        File.WriteAllText(nestedPhoto2, "2");

        string symlinkChild = Path.Combine(savedFolder, "link.txt");
        bool createdSymlink = false;
        try
        {
            File.CreateSymbolicLink(symlinkChild, outsideFile);
            createdSymlink = true;
        }
        catch (Exception)
        {
            // Environments without symlink creation permission skip symlink assertion below.
        }

        List<string> candidates =
        [
            "report.pdf",
            Path.Combine("album", "day1", "p1.jpg"),
            Path.Combine("album", "day1", "p2.jpg"),
            "../outside.txt",
            outsideFile,
            "missing.bin",
            "bad\0name.txt",
        ];
        if (createdSymlink)
        {
            candidates.Add("link.txt");
        }

        ShellRevealPlan? plan = ShellRevealPlanner.ResolveReceivedItems(savedFolder, candidates);
        Assert.NotNull(plan);
        Assert.Equal(Path.GetFullPath(savedFolder), plan.FolderPath);
        Assert.Equal(2, plan.ChildPaths.Count);
        Assert.Contains(Path.GetFullPath(directFile), plan.ChildPaths);
        Assert.Contains(Path.GetFullPath(Path.Combine(savedFolder, "album")), plan.ChildPaths);

        // Cap enforcement.
        ShellRevealPlan? capped = ShellRevealPlanner.ResolveReceivedItems(savedFolder, candidates, maxItems: 1);
        Assert.NotNull(capped);
        Assert.Single(capped.ChildPaths);

        // Single-item reveal resolves parent folder + target child.
        ShellRevealPlan? single = ShellRevealPlanner.ResolveSingleItemInParent(directFile);
        Assert.NotNull(single);
        Assert.Equal(Path.GetFullPath(savedFolder), single.FolderPath);
        Assert.Equal([Path.GetFullPath(directFile)], single.ChildPaths);

        if (createdSymlink)
        {
            Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(symlinkChild));
        }

        Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(Path.Combine(savedFolder, "missing.bin")));
    }

    [Fact]
    public void WindowBoundsPlanner_ValidatesClampsAndHandlesDpiAndDisconnectedMonitors()
    {
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(100, 120, 800, 700)));
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(-1200, 50, 800, 700)));

        // Reject Win32 minimized sentinel (-32000) and implausible sizes.
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(-32000, -32000, 800, 700)));
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(0, 0, 100, 100)));
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(0, 0, 8000, 5000)));

        Assert.Equal((1080, 960), WindowBoundsPlanner.ComputeDefaultSize(1.5));
        Assert.Equal((720, 640), WindowBoundsPlanner.ComputeDefaultSize(double.NaN));

        // Disconnected monitor off to the far right gets clamped strictly inside primary 1920x1040 work area.
        WindowRect primaryWorkArea = new(0, 0, 1920, 1040);
        WindowBounds stranded = new(3500, 1800, 900, 720);
        WindowBounds clamped = WindowBoundsPlanner.ClampToWorkArea(stranded, primaryWorkArea, dpiScale: 1.0);
        Assert.Equal(1020, clamped.X);
        Assert.Equal(320, clamped.Y);
        Assert.Equal(900, clamped.Width);
        Assert.Equal(720, clamped.Height);

        // Oversized saved window shrinks to fit compact display.
        WindowRect smallWorkArea = new(0, 0, 1024, 600);
        WindowBounds oversized = new(50, 50, 1800, 1200);
        WindowBounds shrunk = WindowBoundsPlanner.ClampToWorkArea(oversized, smallWorkArea, dpiScale: 1.0);
        Assert.Equal(1024, shrunk.Width);
        Assert.Equal(600, shrunk.Height);
        Assert.Equal(0, shrunk.X);
        Assert.Equal(0, shrunk.Y);

        // Minimum window size scales with DPI and clamps to compact display work area.
        Assert.Equal((480, 440), WindowBoundsPlanner.ComputeMinimumSize(1.0));
        Assert.Equal((720, 660), WindowBoundsPlanner.ComputeMinimumSize(1.5));
        Assert.Equal((480, 440), WindowBoundsPlanner.ComputeMinimumSize(double.NaN));
        Assert.Equal((400, 360), WindowBoundsPlanner.ComputeMinimumSize(1.5, new WindowRect(0, 0, 400, 360)));
    }

    [Fact]
    public void SettingsStore_PersistsWindowBoundsAtomicallyAndRemainsBackwardsCompatible()
    {
        using TempDir tmp = new("bounds");

        // Legacy settings.json without window_* fields loads cleanly with null bounds.
        string settingsPath = Path.Combine(tmp.Path, "settings.json");
        File.WriteAllText(
            settingsPath,
            """{"rendezvous_server":"ws://127.0.0.1:4400","relay_server":"ws://127.0.0.1:4401","stun_server":"127.0.0.1:3478","privacy_relay_only":false,"stronger_three_word_code":false}""");

        SettingsStore store = new(tmp.Path);
        Assert.Null(store.CurrentWindowBounds);

        // Reject minimized sentinel bounds without altering disk.
        Assert.False(store.TrySaveWindowBounds(new WindowBounds(-32000, -32000, 800, 640)));
        Assert.Null(store.CurrentWindowBounds);

        // Save valid bounds, then toggle privacy mode and verify bounds survive untouched.
        WindowBounds saved = new(180, 96, 860, 740);
        Assert.True(store.TrySaveWindowBounds(saved));
        Assert.Equal(saved, store.CurrentWindowBounds);
        Assert.True(store.TrySetPrivacyMode(true));

        string rawJson = File.ReadAllText(settingsPath);
        using (JsonDocument doc = JsonDocument.Parse(rawJson))
        {
            Assert.Equal(180, doc.RootElement.GetProperty("window_x").GetInt32());
            Assert.Equal(96, doc.RootElement.GetProperty("window_y").GetInt32());
            Assert.Equal(860, doc.RootElement.GetProperty("window_width").GetInt32());
            Assert.Equal(740, doc.RootElement.GetProperty("window_height").GetInt32());
            Assert.True(doc.RootElement.GetProperty("privacy_relay_only").GetBoolean());
        }

        SettingsStore reloaded = new(tmp.Path);
        Assert.Equal(saved, reloaded.CurrentWindowBounds);
        Assert.True(reloaded.Current.PrivacyRelayOnly);
    }
}
