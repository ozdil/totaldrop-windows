// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Text;
using System.Text.Json;
using TotalDrop.WinUI.Interop;
using TotalDrop.WinUI.Services;
using Xunit;

namespace TotalDrop.WinUI.Tests;

[Collection("FfiShutdown")]
public sealed class WindowsShellIntegrationTests
{
    private static readonly string[] Canonical35Locales =
    [
        "ar", "bn", "cs", "da", "de", "el", "en", "es", "fa", "fi",
        "fr", "he", "hi", "hu", "id", "it", "ja", "ko", "ms", "nb",
        "nl", "pl", "pt-BR", "pt-PT", "ro", "ru", "sv", "sw", "th", "tr",
        "uk", "ur", "vi", "zh-Hans", "zh-Hant",
    ];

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

    private static bool TryCreateSymlink(Action createAction)
    {
        try
        {
            createAction();
            return true;
        }
        catch (Exception ex) when (
            OperatingSystem.IsWindows()
            && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CI"))
            && ex is UnauthorizedAccessException or IOException)
        {
            // Unprivileged local Windows shells without Developer Mode lack SeCreateSymbolicLinkPrivilege.
            // Linux and Windows CI runners strictly enforce these symlink assertions.
            return false;
        }
    }

    [Fact]
    public void TaskbarProgressPlanner_MapsTransferLifecyclesPrioritiesAndOneShotBackgroundError()
    {
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true,
                hasUnseenBackgroundFailure: false));

        // Preparing, Waiting, Connected, and Connecting all map to Indeterminate.
        foreach (TransferLifecycleStage sendIndet in new[]
        {
            TransferLifecycleStage.Preparing,
            TransferLifecycleStage.Waiting,
            TransferLifecycleStage.Connected,
        })
        {
            Assert.Equal(
                new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0),
                TaskbarProgressPlanner.Compute(
                    sendIndet, 0, 0,
                    TransferLifecycleStage.Idle, 0, 0,
                    windowActive: true,
                    hasUnseenBackgroundFailure: false));
        }

        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Connecting, 0, 0,
                windowActive: true,
                hasUnseenBackgroundFailure: false));

        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Paused, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Offer, 0, 4096,
                windowActive: false,
                hasUnseenBackgroundFailure: false));

        // Priority ordering: active Transferring beats Offer; Offer beats Waiting.
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, 512, 1024),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Transferring, 512, 1024,
                TransferLifecycleStage.Offer, 0, 4096,
                windowActive: false,
                hasUnseenBackgroundFailure: false));
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Paused, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Waiting, 0, 0,
                TransferLifecycleStage.Offer, 0, 4096,
                windowActive: false,
                hasUnseenBackgroundFailure: false));

        // Done bytes exceeding total are clamped cleanly; zero total uses indeterminate.
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, 100, 100),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Transferring, 150, 100,
                windowActive: true,
                hasUnseenBackgroundFailure: false));
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Indeterminate, 0, 0),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Transferring, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true,
                hasUnseenBackgroundFailure: false));

        // Done and Declined clear the taskbar indicator.
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Done, 100, 100,
                TransferLifecycleStage.Declined, 0, 0,
                windowActive: false,
                hasUnseenBackgroundFailure: false));

        // Unseen background failure shows red taskbar state for both Send and Receive.
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Error, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Failed, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: false,
                hasUnseenBackgroundFailure: true));
        Assert.Equal(
            new TaskbarProgressSnapshot(TaskbarProgressMode.Error, 1, 1),
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Failed, 0, 0,
                windowActive: false,
                hasUnseenBackgroundFailure: true));

        // Focusing the window or Alt-Tabbing away after seeing a failure never resurrects Error (BUG-13).
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Failed, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: true,
                hasUnseenBackgroundFailure: true));
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Failed, 0, 0,
                TransferLifecycleStage.Idle, 0, 0,
                windowActive: false,
                hasUnseenBackgroundFailure: false));
        Assert.Equal(
            TaskbarProgressSnapshot.None,
            TaskbarProgressPlanner.Compute(
                TransferLifecycleStage.Idle, 0, 0,
                TransferLifecycleStage.Failed, 0, 0,
                windowActive: false,
                hasUnseenBackgroundFailure: false));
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
    public void WindowsTaskbar_FlashWInfoSizeMatches64BitAbiAndLifecycleIsSafe()
    {
        if (nint.Size == 8)
        {
            // WinUser.h FLASHWINFO on x64 and ARM64: uint(4) + pad(4) + HWND(8) + 3*uint(12) + pad(4) = 32 bytes.
            Assert.Equal(32, WindowsTaskbar.FlashWInfoSizeBytes());
        }

        using WindowsTaskbar taskbar = new();
        // Idle None before any progress has been applied must safely no-op (even after InvalidateCache).
        taskbar.InvalidateCache();
        taskbar.ApplyProgress(0, TaskbarProgressSnapshot.None);
        taskbar.ApplyProgress(1, TaskbarProgressSnapshot.None);

        if (!OperatingSystem.IsWindows())
        {
            taskbar.ApplyProgress(1, new TaskbarProgressSnapshot(TaskbarProgressMode.Normal, 50, 100));
            taskbar.FlashAttention(1);
            taskbar.ClearAttentionFlash(1);
        }

        // Dispose must be idempotent and subsequent calls must no-op.
        taskbar.Dispose();
        taskbar.Dispose();
        taskbar.ApplyProgress(1, new TaskbarProgressSnapshot(TaskbarProgressMode.Error, 1, 1));
        taskbar.FlashAttention(1);
        taskbar.ClearAttentionFlash(1);
    }

    [Fact]
    public void JumpListPlanner_BuildsLocalizedTasksAcrossAll35LocalesAndPreservesPersianZwnj()
    {
        Assert.Equal(35, Canonical35Locales.Length);

        IReadOnlyList<JumpListTaskDescriptor>? enTasks = null;
        IReadOnlyList<JumpListTaskDescriptor>? trTasks = null;
        IReadOnlyList<JumpListTaskDescriptor>? arTasks = null;

        foreach (string locale in Canonical35Locales)
        {
            BridgeUiBundleDto? bundle = NativeBridge.TryResolveUiBundle(locale, locale, "0.1.0-beta.1");
            Assert.NotNull(bundle);

            IReadOnlyList<JumpListTaskDescriptor> tasks = JumpListPlanner.BuildTasks(bundle);
            Assert.Equal(3, tasks.Count);
            Assert.Equal(JumpListPlanner.SendScreenArg, tasks[0].Arguments);
            Assert.Equal(JumpListPlanner.ClipboardScreenArg, tasks[1].Arguments);
            Assert.Equal(JumpListPlanner.ReceiveScreenArg, tasks[2].Arguments);

            foreach (JumpListTaskDescriptor task in tasks)
            {
                Assert.False(string.IsNullOrWhiteSpace(task.DisplayName), $"Empty DisplayName for {locale}");
                Assert.False(string.IsNullOrWhiteSpace(task.Description), $"Empty Description for {locale}");
                Assert.DoesNotContain('\uFFFD', task.DisplayName);
                Assert.DoesNotContain('\uFFFD', task.Description);

                LaunchAction action = WindowActivationCoordinator.ClassifyLaunchArguments([task.Arguments]);
                Assert.Equal(LaunchActionKind.OpenScreen, action.Kind);
                Assert.False(string.IsNullOrWhiteSpace(action.Target));
            }

            if (locale == "en")
            {
                enTasks = tasks;
            }
            else if (locale == "tr")
            {
                trTasks = tasks;
            }
            else if (locale == "ar")
            {
                arTasks = tasks;
            }
            else if (locale == "fa")
            {
                // BUG-04: Persian (fa) requires U+200C (ZWNJ) in 4 JumpList strings (6 occurrences).
                Assert.Contains("فایل\u200cها", tasks[0].Description);
                Assert.Contains("هم\u200cرسانی", tasks[0].Description);
                Assert.Contains("کلیپ\u200cبورد", tasks[1].DisplayName);
                Assert.Contains("می\u200cخواهید", tasks[1].Description);
                Assert.Contains("جای\u200cگذاری", tasks[1].Description);
                Assert.Contains("فایل\u200cها", tasks[2].Description);
            }
        }

        Assert.NotNull(enTasks);
        Assert.NotNull(trTasks);
        Assert.NotNull(arTasks);
        Assert.NotEqual(enTasks[0].DisplayName, trTasks[0].DisplayName);
        Assert.NotEqual(enTasks[0].DisplayName, arTasks[0].DisplayName);

        // Null bundle falls back cleanly to canonical English app_en.arb labels.
        IReadOnlyList<JumpListTaskDescriptor> fallbackTasks = JumpListPlanner.BuildTasks(null);
        Assert.Equal(3, fallbackTasks.Count);
        Assert.Equal("Send files", fallbackTasks[0].DisplayName);
        Assert.Equal("Send clipboard", fallbackTasks[1].DisplayName);
        Assert.Equal("Receive files", fallbackTasks[2].DisplayName);
    }

    [Fact]
    public void JumpListPlanner_SanitizeLabel_StripsControlFormatSurrogatesAndNormalizesWhitespace()
    {
        // Control + Bidi + BOM stripped; CRLF collapsed into a single space (never glued).
        Assert.Equal("Send now", JumpListPlanner.SanitizeLabel("Send\u202E\u0007\u200B\r\nnow\uFEFF", "Fallback"));
        Assert.Equal("Send now", JumpListPlanner.SanitizeLabel("Send\r\nnow", "Fallback"));
        Assert.Equal("Send now", JumpListPlanner.SanitizeLabel("  Send\t\tnow  ", "Fallback"));

        // ZWNJ (U+200C) and ZWJ (U+200D) preserved for Persian/Arabic/Indic shaping.
        Assert.Equal("کلیپ\u200cبورد", JumpListPlanner.SanitizeLabel("کلیپ\u200cبورد", "Fallback"));
        Assert.Equal("a\u200db", JumpListPlanner.SanitizeLabel("a\u200db", "Fallback"));

        // Unicode Cf format characters (including astral plane Cf), noncharacters, and Tags plane stripped.
        string hostileCf =
            "A\u0600\u06DD\u070F\u0890\u08E2\U000110BD\U00013430\U0001BCA0\U0001D173\uFDD0\uFFFF\U000E0041B";
        Assert.Equal("AB", JumpListPlanner.SanitizeLabel(hostileCf, "Fallback"));

        // Unpaired UTF-16 surrogates are dropped silently (never converted to U+FFFD).
        string loneHigh = JumpListPlanner.SanitizeLabel("Send\uD800Now", "Fallback");
        Assert.Equal("SendNow", loneHigh);
        Assert.DoesNotContain('\uFFFD', loneHigh);

        string loneLow = JumpListPlanner.SanitizeLabel("Send\uDC00Now", "Fallback");
        Assert.Equal("SendNow", loneLow);
        Assert.DoesNotContain('\uFFFD', loneLow);

        // Fallback chain: control-only raw uses sanitized fallback; empty fallback uses "TotalDrop".
        Assert.Equal("SafeLabel", JumpListPlanner.SanitizeLabel("\u202E\u0000\u200B", "SafeLabel"));
        Assert.Equal("TotalDrop", JumpListPlanner.SanitizeLabel("\u202E\u0000", "\u0007\u200B"));
        Assert.Equal("TotalDrop", JumpListPlanner.SanitizeLabel(null, null));
    }

    [Fact]
    public void ShellRevealPlanner_ConfinesItemsPromotesNestedAndRejectsSymlinksAndAncestors()
    {
        using TempDir root = new("reveal");
        string savedFolder = Path.Combine(root.Path, "downloads");
        string siblingEvil = Path.Combine(root.Path, "downloads_evil");
        string outsideFile = Path.Combine(root.Path, "outside.txt");
        Directory.CreateDirectory(savedFolder);
        Directory.CreateDirectory(siblingEvil);
        File.WriteAllText(outsideFile, "outside");

        string evilFile = Path.Combine(siblingEvil, "trap.txt");
        File.WriteAllText(evilFile, "trap");

        string directFile = Path.Combine(savedFolder, "report.pdf");
        File.WriteAllText(directFile, "pdf");

        // Leading-space filename must be preserved verbatim (never trimmed onto sibling "lead.txt").
        string leadSibling = Path.Combine(savedFolder, "lead.txt");
        string leadingSpaceFile = Path.Combine(savedFolder, " lead.txt");
        File.WriteAllText(leadSibling, "sibling");
        File.WriteAllText(leadingSpaceFile, "leading");

        string nestedDir = Path.Combine(savedFolder, "album", "day1");
        Directory.CreateDirectory(nestedDir);
        string nestedPhoto1 = Path.Combine(nestedDir, "p1.jpg");
        string nestedPhoto2 = Path.Combine(nestedDir, "p2.jpg");
        File.WriteAllText(nestedPhoto1, "1");
        File.WriteAllText(nestedPhoto2, "2");

        string symlinkChild = Path.Combine(savedFolder, "link.txt");
        bool createdSymlink = TryCreateSymlink(() => File.CreateSymbolicLink(symlinkChild, outsideFile));

        List<string> candidates =
        [
            "report.pdf",
            Path.Combine("album", "day1", "p1.jpg"),
            Path.Combine("album", "day1", "p2.jpg"),
            "../outside.txt",
            outsideFile,
            evilFile,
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

        // Leading-space relative and absolute paths resolve to the exact leading-space file.
        ShellRevealPlan? leadRelative = ShellRevealPlanner.ResolveReceivedItems(savedFolder, [" lead.txt"]);
        Assert.NotNull(leadRelative);
        Assert.Equal([Path.GetFullPath(leadingSpaceFile)], leadRelative.ChildPaths);

        ShellRevealPlan? leadSingle = ShellRevealPlanner.ResolveSingleItemInParent(leadingSpaceFile);
        Assert.NotNull(leadSingle);
        Assert.Equal([Path.GetFullPath(leadingSpaceFile)], leadSingle.ChildPaths);

        // Null / empty / maxItems <= 0 return a validated folder with empty child list.
        ShellRevealPlan? nullItems = ShellRevealPlanner.ResolveReceivedItems(savedFolder, null);
        Assert.NotNull(nullItems);
        Assert.Empty(nullItems.ChildPaths);

        ShellRevealPlan? emptyItems = ShellRevealPlanner.ResolveReceivedItems(savedFolder, []);
        Assert.NotNull(emptyItems);
        Assert.Empty(emptyItems.ChildPaths);

        ShellRevealPlan? zeroCap = ShellRevealPlanner.ResolveReceivedItems(savedFolder, candidates, maxItems: 0);
        Assert.NotNull(zeroCap);
        Assert.Empty(zeroCap.ChildPaths);

        // Positive cap enforcement.
        ShellRevealPlan? capped = ShellRevealPlanner.ResolveReceivedItems(savedFolder, candidates, maxItems: 1);
        Assert.NotNull(capped);
        Assert.Single(capped.ChildPaths);

        // Single-item reveal resolves parent folder + target child.
        ShellRevealPlan? single = ShellRevealPlanner.ResolveSingleItemInParent(directFile);
        Assert.NotNull(single);
        Assert.Equal(Path.GetFullPath(savedFolder), single.FolderPath);
        Assert.Equal([Path.GetFullPath(directFile)], single.ChildPaths);

        Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(Path.Combine(savedFolder, "missing.bin")));

        // SEC-01 structured outcome: clean folder with 0 placed items -> FallbackFolderSafe with validated folder.
        ShellRevealOutcome cleanFallback = WindowsShellReveal.TryRevealItemsInFolder(
            savedFolder,
            [],
            out string? validatedCleanFolder);
        Assert.Equal(ShellRevealOutcome.FallbackFolderSafe, cleanFallback);
        Assert.Equal(Path.GetFullPath(savedFolder), validatedCleanFolder);

        // Symlinked child, symlinked savedToFolder, and symlinked ancestor MUST all be rejected (SEC-01 + SEC-04).
        if (createdSymlink)
        {
            Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(symlinkChild));
            Assert.Equal(
                ShellRevealOutcome.Rejected,
                WindowsShellReveal.TryRevealItemInParent(symlinkChild, out string? rejectedChildFolder));
            Assert.Null(rejectedChildFolder);
        }

        string symlinkFolder = Path.Combine(root.Path, "linked_downloads");
        if (TryCreateSymlink(() => Directory.CreateSymbolicLink(symlinkFolder, savedFolder)))
        {
            Assert.Null(ShellRevealPlanner.ResolveReceivedItems(symlinkFolder, ["report.pdf"]));
            Assert.Equal(
                ShellRevealOutcome.Rejected,
                WindowsShellReveal.TryRevealItemsInFolder(symlinkFolder, ["report.pdf"], out string? rejectedFolder));
            Assert.Null(rejectedFolder);

            // Ancestor symlink escape (SEC-04): symlinkFolder/album/day1/p1.jpg has a real leaf
            // under a symlinked ancestor and MUST be rejected.
            string nestedThroughAncestor = Path.Combine(symlinkFolder, "album");
            Assert.Null(ShellRevealPlanner.ResolveReceivedItems(nestedThroughAncestor, [Path.Combine("day1", "p1.jpg")]));
            Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(Path.Combine(nestedThroughAncestor, "day1", "p1.jpg")));
            Assert.Equal(
                ShellRevealOutcome.Rejected,
                WindowsShellReveal.TryRevealItemsInFolder(nestedThroughAncestor, [], out string? rejectedAncestorFolder));
            Assert.Null(rejectedAncestorFolder);
        }

        // BUG-03: Benign data-storage reparse tags vs disallowed name-surrogate / unknown tags.
        Assert.True(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagCloud));
        Assert.True(ReparsePointInspector.IsBenignReparseTag(0x9000101A));
        Assert.True(ReparsePointInspector.IsBenignReparseTag(0x9000F01A));
        Assert.True(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagWof));
        Assert.True(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagDedup));
        Assert.False(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagSymlink));
        Assert.False(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagMountPoint));
        Assert.False(ReparsePointInspector.IsBenignReparseTag(ReparsePointInspector.IoReparseTagAppExecLink));
        Assert.False(ReparsePointInspector.IsBenignReparseTag(0x20000001));
        Assert.False(ReparsePointInspector.IsBenignReparseTag(0x80000099));

        // BUG-03: NearestShellAddressableFolder walks up beyond MAX_PATH (260).
        Assert.Equal(savedFolder, ShellRevealPlanner.NearestShellAddressableFolder(savedFolder));
        char sep = OperatingSystem.IsWindows() ? '\\' : '/';
        string longPrefix = OperatingSystem.IsWindows() ? @"C:\a" : "/tmp";
        string longPath = longPrefix + string.Concat(Enumerable.Repeat(sep + new string('x', 40), 8));
        Assert.True(longPath.Length >= ShellRevealPlanner.ShellMaxPath);
        string? nearest = ShellRevealPlanner.NearestShellAddressableFolder(longPath);
        Assert.NotNull(nearest);
        Assert.True(nearest.Length < ShellRevealPlanner.ShellMaxPath);
        Assert.StartsWith(longPrefix, nearest);
    }

    [Fact]
    public void ShellRevealPlanner_RejectsHostileDeviceVerbatimRelativeAdsDosAndRootPaths()
    {
        using TempDir root = new("reveal-hostile");
        string savedFolder = Path.Combine(root.Path, "safe");
        Directory.CreateDirectory(savedFolder);
        string okFile = Path.Combine(savedFolder, "ok.txt");
        File.WriteAllText(okFile, "ok");

        string[] hostileAbsolutePaths =
        [
            "",
            "   ",
            @"\\.\C:\Windows\notepad.exe",
            "//./C:/Windows/notepad.exe",
            @"\??\C:\Windows\notepad.exe",
            @"\\?\GLOBALROOT\Device\HarddiskVolume1\a.txt",
            @"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\a.txt",
            @"\\?\PIPE\totaldrop",
            @"\\?\UNC\",
            @"\\?\UNC\server\share\a.txt",
            @"\\?\unc\server\share\a.txt",
            @"\\server\share\a.txt",
            "//server/share/a.txt",
            "relative.txt",
            "./relative.txt",
            "../outside.txt",
            "C:rel.txt",
            @"C:\",
            @"\\?\C:\",
            "/",
            Path.Combine(savedFolder, "sub", "..", "ok.txt"),
            Path.Combine(savedFolder, "ok.txt:ads"),
            Path.Combine(savedFolder, "ok\x01.txt"),
            Path.Combine(savedFolder, "ok\x7F.txt"),
            Path.Combine(savedFolder, "ok\u0085.txt"),
            Path.Combine(savedFolder, "CON.txt"),
            Path.Combine(savedFolder, "NUL"),
            Path.Combine(savedFolder, "COM\u00B9"),
            Path.Combine(savedFolder, "LPT\u00B3.log"),
            Path.Combine(savedFolder, "trailing "),
            Path.Combine(savedFolder, "trailing."),
        ];

        foreach (string hostile in hostileAbsolutePaths)
        {
            Assert.False(
                ShellRevealPlanner.CanRevealItemPath(hostile),
                $"Expected CanRevealItemPath to reject '{hostile}'");
            Assert.Null(ShellRevealPlanner.ResolveSingleItemInParent(hostile));
            Assert.Null(ShellRevealPlanner.ResolveReceivedItems(hostile, ["ok.txt"]));
        }

        // Relative placedItems must also reject ADS `:`, DOS device names, controls, and `\\?\GLOBALROOT`.
        string[] hostileRelativePlaced =
        [
            "file.txt:stream",
            "foo:bar",
            "CON.txt",
            "NUL",
            "AUX",
            "PRN.doc",
            "COM1",
            "COM\u00B9",
            "LPT\u00B3.txt",
            "bad\nname.txt",
            "bad\u0085name.txt",
            @"\\?\GLOBALROOT\subfile.txt",
            @"\\?\UNC\server\share\file.txt",
            @"\\.\pipe\test",
            "C:rel.txt",
            "trailing ",
            "trailing.",
        ];
        ShellRevealPlan? plan = ShellRevealPlanner.ResolveReceivedItems(savedFolder, hostileRelativePlaced);
        Assert.NotNull(plan);
        Assert.Empty(plan.ChildPaths);
    }

    [Fact]
    public void WindowBoundsPlanner_ValidatesClampsAndHandlesDpiOverflowPortraitUltrawideAndSnap()
    {
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(100, 120, 800, 700)));
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(-1200, 50, 800, 700)));
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(
            new WindowBounds(
                WindowBoundsPlanner.MinValidCoordinate,
                WindowBoundsPlanner.MaxValidCoordinate,
                WindowBoundsPlanner.MinSavedDimension,
                WindowBoundsPlanner.MaxPhysicalHeight)));

        // Reject Win32 minimized sentinel (-32000) and out-of-range sizes/coordinates.
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(-32000, -32000, 800, 700)));
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(0, 0, 100, 100)));
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(0, 0, 20000, 20000)));
        Assert.False(WindowBoundsPlanner.IsValidSavedBounds(new WindowBounds(40000, 0, 800, 700)));

        Assert.Equal((1080, 960), WindowBoundsPlanner.ComputeDefaultSize(1.5));
        Assert.Equal((720, 640), WindowBoundsPlanner.ComputeDefaultSize(double.NaN));
        Assert.Equal((3600, 3200), WindowBoundsPlanner.ComputeDefaultSize(5.0));

        // Minimum window size scales with DPI and clamps to compact display work area.
        Assert.Equal((480, 440), WindowBoundsPlanner.ComputeMinimumSize(1.0));
        Assert.Equal((720, 660), WindowBoundsPlanner.ComputeMinimumSize(1.5));
        Assert.Equal((480, 440), WindowBoundsPlanner.ComputeMinimumSize(double.NaN));
        Assert.Equal((400, 360), WindowBoundsPlanner.ComputeMinimumSize(1.5, new WindowRect(0, 0, 400, 360)));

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

        // Default centering when saved is null (including negative left monitor).
        WindowRect leftMonitor = new(-1920, 0, 1920, 1040);
        WindowBounds centeredLeft = WindowBoundsPlanner.ClampToWorkArea(null, leftMonitor, dpiScale: 1.0);
        Assert.Equal(-1320, centeredLeft.X);
        Assert.Equal(200, centeredLeft.Y);
        Assert.Equal(720, centeredLeft.Width);
        Assert.Equal(640, centeredLeft.Height);
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(centeredLeft));

        WindowBounds savedOnLeft = new(-1800, 60, 820, 700);
        Assert.Equal(savedOnLeft, WindowBoundsPlanner.ClampToWorkArea(savedOnLeft, leftMonitor, dpiScale: 1.0));

        // BUG-10: Snap-Assist 7 px invisible DWM border overhang stays flush without nudging.
        WindowBounds leftSnapped = new(-7, 0, 974, 1047);
        WindowBounds rightSnapped = new(953, 0, 974, 1047);
        Assert.Equal(leftSnapped, WindowBoundsPlanner.ClampToWorkArea(leftSnapped, primaryWorkArea, dpiScale: 1.0));
        Assert.Equal(rightSnapped, WindowBoundsPlanner.ClampToWorkArea(rightSnapped, primaryWorkArea, dpiScale: 1.0));

        // BUG-10: Portrait-4K (2160x3840) and 5K2K ultrawide (5120x1440) placements survive intact.
        WindowRect portrait4K = new(0, 0, 2160, 3840);
        WindowBounds tallSaved = new(100, 200, 1080, 2400);
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(tallSaved));
        Assert.Equal(tallSaved, WindowBoundsPlanner.ClampToWorkArea(tallSaved, portrait4K, dpiScale: 1.5));

        WindowRect ultrawide5K2K = new(0, 0, 5120, 1440);
        WindowBounds wideSaved = new(200, 100, 4400, 1200);
        Assert.True(WindowBoundsPlanner.IsValidSavedBounds(wideSaved));
        Assert.Equal(wideSaved, WindowBoundsPlanner.ClampToWorkArea(wideSaved, ultrawide5K2K, dpiScale: 1.0));

        // BUG-10: High-DPI (4.92x and 5.0x) on 5K and 8K displays always yield valid bounds.
        foreach (WindowRect hiRes in new[] { new WindowRect(0, 0, 5120, 2880), new WindowRect(0, 0, 7680, 4320) })
        {
            foreach (double scale in new[] { 4.92, 5.0 })
            {
                WindowBounds defBounds = WindowBoundsPlanner.ClampToWorkArea(null, hiRes, scale);
                Assert.True(WindowBoundsPlanner.IsValidSavedBounds(defBounds));
                WindowBounds savedBounds = WindowBoundsPlanner.ClampToWorkArea(
                    new WindowBounds(100, 100, 3000, 2200),
                    hiRes,
                    scale);
                Assert.True(WindowBoundsPlanner.IsValidSavedBounds(savedBounds));
            }
        }

        // BUG-10: Extreme Int32 work areas and zero/negative workArea dimensions never throw or wrap.
        WindowRect[] extremeAreas =
        [
            new(int.MaxValue, 0, 1920, 1080),
            new(int.MaxValue, int.MaxValue, 0, 0),
            new(2_000_000_000, 2_000_000_000, 2_000_000_000, 1040),
            new(int.MinValue, int.MinValue, -100, -100),
            new(0, 0, 0, 0),
        ];
        foreach (WindowRect extreme in extremeAreas)
        {
            WindowBounds fromNull = WindowBoundsPlanner.ClampToWorkArea(null, extreme, dpiScale: 1.0);
            Assert.True(WindowBoundsPlanner.IsValidSavedBounds(fromNull));
            WindowBounds fromSaved = WindowBoundsPlanner.ClampToWorkArea(
                new WindowBounds(100, 100, 800, 700),
                extreme,
                dpiScale: 1.0);
            Assert.True(WindowBoundsPlanner.IsValidSavedBounds(fromSaved));
        }
    }

    [Fact]
    public void SettingsStore_PersistsWindowBoundsAtomicallyAndSurvivesMalformedGeometryAndIoErrors()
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

        // Save valid bounds, then mutate privacy, 3-word code, and server URL — bounds survive every save.
        WindowBounds saved = new(180, 96, 860, 740);
        Assert.True(store.TrySaveWindowBounds(saved));
        Assert.Equal(saved, store.CurrentWindowBounds);
        Assert.True(store.TrySetPrivacyMode(true));
        Assert.True(store.TrySetStrongerThreeWordCode(true));
        Assert.True(store.TrySaveServerUrl("ws://127.0.0.1:4499", out _));
        Assert.True(store.TryResetServerUrl());

        string rawJson = File.ReadAllText(settingsPath);
        using (JsonDocument doc = JsonDocument.Parse(rawJson))
        {
            Assert.Equal(180, doc.RootElement.GetProperty("window_x").GetInt32());
            Assert.Equal(96, doc.RootElement.GetProperty("window_y").GetInt32());
            Assert.Equal(860, doc.RootElement.GetProperty("window_width").GetInt32());
            Assert.Equal(740, doc.RootElement.GetProperty("window_height").GetInt32());
            Assert.True(doc.RootElement.GetProperty("privacy_relay_only").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("stronger_three_word_code").GetBoolean());
        }

        SettingsStore reloaded = new(tmp.Path);
        Assert.Equal(saved, reloaded.CurrentWindowBounds);
        Assert.True(reloaded.Current.PrivacyRelayOnly);
        Assert.True(reloaded.Current.StrongerThreeWordCode);

        // SEC-05: Transient Load() I/O failure must preserve previously loaded CurrentWindowBounds.
        if (OperatingSystem.IsWindows())
        {
            using FileStream exclusive = new(settingsPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            _ = reloaded.Load();
            Assert.Equal(saved, reloaded.CurrentWindowBounds);
        }
        else if (!string.Equals(Environment.UserName, "root", StringComparison.Ordinal))
        {
            UnixFileMode originalMode = File.GetUnixFileMode(settingsPath);
            try
            {
                File.SetUnixFileMode(settingsPath, UnixFileMode.None);
                _ = reloaded.Load();
                Assert.Equal(saved, reloaded.CurrentWindowBounds);
            }
            finally
            {
                File.SetUnixFileMode(settingsPath, originalMode);
            }
        }

        // SEC-05: Malformed window_* JSON types and Int32 overflows MUST NOT reset PrivacyRelayOnly to false.
        string[] malformedGeometryPayloads =
        [
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":12.5,"window_y":100,"window_width":800,"window_height":700}""",
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":100,"window_y":"bad","window_width":800,"window_height":700}""",
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":100,"window_y":100,"window_width":99999999999,"window_height":700}""",
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":100,"window_y":100,"window_width":800,"window_height":true}""",
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":{},"window_y":100,"window_width":800,"window_height":700}""",
            """{"privacy_relay_only":true,"stronger_three_word_code":true,"window_x":100,"window_y":100}""",
        ];

        foreach (string payload in malformedGeometryPayloads)
        {
            Assert.True(
                SettingsStore.TryParseSettingsDocument(Encoding.UTF8.GetBytes(payload), out AppSettingsFileDto? parsedDto));
            Assert.NotNull(parsedDto);
            Assert.True(parsedDto.PrivacyRelayOnly);
            Assert.True(parsedDto.StrongerThreeWordCode);

            using TempDir caseDir = new("malformed-bounds");
            File.WriteAllText(Path.Combine(caseDir.Path, "settings.json"), payload);
            SettingsStore caseStore = new(caseDir.Path);
            Assert.True(caseStore.Current.PrivacyRelayOnly);
            Assert.True(caseStore.Current.StrongerThreeWordCode);
            Assert.Null(caseStore.CurrentWindowBounds);
        }

        // Symlinked settings.json must be rejected by TrySaveWindowBounds.
        using TempDir symDir = new("bounds-symlink");
        string outsideTarget = Path.Combine(symDir.Path, "outside.json");
        File.WriteAllText(outsideTarget, "{}");
        if (TryCreateSymlink(() => File.CreateSymbolicLink(Path.Combine(symDir.Path, "settings.json"), outsideTarget)))
        {
            SettingsStore symStore = new(symDir.Path);
            Assert.False(symStore.TrySaveWindowBounds(saved));
            Assert.Equal("{}", File.ReadAllText(outsideTarget));
        }
    }

    [Fact]
    public void WindowActivationCoordinator_SplitsWin32ArgsAndResolvesRelativeCliPathsSafely()
    {
        // Bare alias and WindowsApps executable paths are stripped as argv[0].
        Assert.Equal(
            ["--screen=send"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs("totaldrop.exe --screen=send"));
        Assert.Equal(
            ["--screen=receive"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs("totaldrop --screen=receive"));
        Assert.Equal(
            ["--screen=clipboard"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(
                @"""C:\Users\alice\AppData\Local\Microsoft\WindowsApps\totaldrop.exe"" --screen=clipboard"));
        Assert.Equal(
            [@"C:\Users\alice\report final.pdf"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(
                @"""C:\Program Files\WindowsApps\TotalDrop_0.1.1.0_x64__abc\totaldrop-winui.exe"" ""C:\Users\alice\report final.pdf"""));
        Assert.Equal(
            [@"C:\Users\alice\doc.txt"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(
                @"""C:\Custom\bin\totaldrop-winui.exe"" ""C:\Users\alice\doc.txt""",
                currentExecutablePath: @"C:\Custom\bin\totaldrop-winui.exe"));

        // BUG-08: Real user files literally named totaldrop.exe or totaldrop are NOT stripped!
        Assert.Equal(
            [@"C:\Users\alice\Downloads\totaldrop.exe"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(@"""C:\Users\alice\Downloads\totaldrop.exe"""));
        Assert.Equal(
            [@".\totaldrop.exe"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(@".\totaldrop.exe"));
        Assert.Equal(
            [@"C:\Users\alice\Desktop\totaldrop"],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(@"C:\Users\alice\Desktop\totaldrop"));

        // Quoting, escaped backslashes, embedded "" inside quotes, and `--` option terminator.
        Assert.Equal(
            ["--", @"C:\Dir With Spaces\", @"say ""hi"""],
            WindowActivationCoordinator.SplitWin32CommandLineArgs(@"totaldrop.exe -- ""C:\Dir With Spaces\\"" ""say """"hi"""""""));

        // Malformed command lines (unclosed quotes or embedded NUL) return empty (Rust parity).
        Assert.Empty(WindowActivationCoordinator.SplitWin32CommandLineArgs(@"--screen=send ""unclosed"));
        Assert.Empty(WindowActivationCoordinator.SplitWin32CommandLineArgs("totaldrop.exe C:\\a\0b.txt"));
        Assert.Empty(WindowActivationCoordinator.SplitWin32CommandLineArgs("   "));

        // Relative CLI path resolution resolves positional relative paths against CWD while
        // preserving switches, URIs, device/verbatim/UNC namespaces, and drive/rooted paths.
        using TempDir cwd = new("cli-cwd");
        string[] rawArgs =
        [
            "--explorer-send",
            "--screen=send",
            "report.pdf",
            Path.Combine(".", "sub", "doc.txt"),
            "totaldrop://r/7-guitar-sunset",
            "\u200Btotaldrop://r/7-guitar-sunset",
            "https://example.test/r/7-guitar-sunset",
            @"\\.\C:\Windows\notepad.exe",
            @"\\?\C:\Users\alice\a.txt",
            @"\\?\GLOBALROOT\Device\HarddiskVolume1\a.txt",
            @"\??\C:\Windows\notepad.exe",
            @"\\server\share\a.txt",
            "C:rel.txt",
            @"C:\Already\Abs.txt",
            "--",
            "--literal-file.txt",
        ];

        string[] resolved = WindowActivationCoordinator.ResolveRelativeCliPaths(rawArgs, cwd.Path);
        Assert.Equal("--explorer-send", resolved[0]);
        Assert.Equal("--screen=send", resolved[1]);
        Assert.Equal(Path.GetFullPath(Path.Combine(cwd.Path, "report.pdf")), resolved[2]);
        Assert.Equal(Path.GetFullPath(Path.Combine(cwd.Path, "sub", "doc.txt")), resolved[3]);
        Assert.Equal("totaldrop://r/7-guitar-sunset", resolved[4]);
        Assert.Equal("\u200Btotaldrop://r/7-guitar-sunset", resolved[5]);
        Assert.Equal("https://example.test/r/7-guitar-sunset", resolved[6]);
        Assert.Equal(@"\\.\C:\Windows\notepad.exe", resolved[7]);
        Assert.Equal(@"\\?\C:\Users\alice\a.txt", resolved[8]);
        Assert.Equal(@"\\?\GLOBALROOT\Device\HarddiskVolume1\a.txt", resolved[9]);
        Assert.Equal(@"\??\C:\Windows\notepad.exe", resolved[10]);
        Assert.Equal(@"\\server\share\a.txt", resolved[11]);
        Assert.Equal("C:rel.txt", resolved[12]);
        Assert.Equal(@"C:\Already\Abs.txt", resolved[13]);
        Assert.Equal("--", resolved[14]);
        // After `--`, switch-like names are treated as positional filenames and resolved.
        Assert.Equal(Path.GetFullPath(Path.Combine(cwd.Path, "--literal-file.txt")), resolved[15]);

        // Special Windows App SDK / IPC sentinel arguments are never mutated.
        string[] notifArgs = ["----AppNotificationActivated:payload"];
        Assert.Equal(notifArgs, WindowActivationCoordinator.ResolveRelativeCliPaths(notifArgs, cwd.Path));
        string[] ipcArgs = ["--ipc-await"];
        Assert.Equal(ipcArgs, WindowActivationCoordinator.ResolveRelativeCliPaths(ipcArgs, cwd.Path));
    }

    [Fact(DisplayName = "Dual-theme icon lookup: AppsUseLightTheme=1 -> ID 101, AppsUseLightTheme=0 -> ID 102")]
    public void WindowsSendToService_DualThemeIconLookup_MatchesWindows11Specification()
    {
        // AppsUseLightTheme == 1 -> Light mode -> ID 101
        Assert.Equal(101, WindowsSendToService.ResolveThemeIconResourceId(1));

        // AppsUseLightTheme == 0 -> Dark mode -> ID 102
        Assert.Equal(102, WindowsSendToService.ResolveThemeIconResourceId(0));

        // Missing or null -> Default 101
        Assert.Equal(101, WindowsSendToService.ResolveThemeIconResourceId(null));
        Assert.Equal(101, WindowsSendToService.ResolveThemeIconResourceId(2));
    }

    [Fact(DisplayName = "SendTo integration: Creates and deletes shortcut cleanly without throwing")]
    public void WindowsSendToService_CreatesAndDeletesShortcutCleanly()
    {
        using TempDir tmp = new("sendto-crud");
        string testTarget = Path.Combine(tmp.Path, "totaldrop.exe");
        File.WriteAllText(testTarget, "mock exe");

        // Enable: creates localized shortcut targeting totaldrop.exe with --explorer-send --
        bool created = WindowsSendToService.Sync(
            enabled: true,
            localizedVerbName: "Send with TotalDrop",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget);
        Assert.True(created);

        string expectedShortcut = Path.Combine(tmp.Path, "Send with TotalDrop.lnk");
        Assert.True(File.Exists(expectedShortcut));

        Assert.True(WindowsSendToService.TryReadShortcutTarget(expectedShortcut, out string? readTarget));
        Assert.NotNull(readTarget);
        StringComparer pathComparer = OperatingSystem.IsWindows()
            ? StringComparer.OrdinalIgnoreCase
            : StringComparer.Ordinal;
        Assert.Equal(Path.GetFullPath(testTarget), Path.GetFullPath(readTarget), pathComparer);

        // Disable: deletes shortcut cleanly
        bool disabled = WindowsSendToService.Sync(
            enabled: false,
            localizedVerbName: "Send with TotalDrop",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget);
        Assert.True(disabled);
        Assert.False(File.Exists(expectedShortcut));
        Assert.Empty(Directory.GetFiles(tmp.Path, "*.lnk"));
    }

    [Fact(DisplayName = "SendTo integration: Multi-locale sweep cleans all 35 language variants without touching foreign shortcuts")]
    public void WindowsSendToService_MultiLocaleSweepAndCleanupAcross35Languages()
    {
        using TempDir tmp = new("sendto-sweep");
        string totalDropTarget = Path.Combine(tmp.Path, "totaldrop.exe");
        File.WriteAllText(totalDropTarget, "mock exe");

        // Populate multiple localized shortcut names targeting totaldrop.exe.
        string[] sampleShortcuts =
        [
            "Send with TotalDrop.lnk",
            "TotalDrop ile gönder.lnk",
            "Mit TotalDrop senden.lnk",
            "用 TotalDrop 傳送.lnk",
            "إرسال باستخدام TotalDrop.lnk",
            "TotalDrop で送信.lnk",
            "StaleTotalDrop.lnk",
        ];

        foreach (string name in sampleShortcuts)
        {
            Assert.True(WindowsSendToService.CreateShortcut(
                Path.Combine(tmp.Path, name),
                totalDropTarget,
                WindowsSendToService.DefaultArguments,
                "TotalDrop"));
        }

        // An unrelated application shortcut must be preserved intact.
        string foreignLnk = Path.Combine(tmp.Path, "Bluetooth Device.lnk");
        File.WriteAllText(foreignLnk, "keep this file");

        // User-created shortcuts whose names contain "TotalDrop" but target a folder
        // or another executable must NEVER be deleted during sweep or disable.
        string backupsDir = Path.Combine(tmp.Path, "TotalDrop Backups");
        Directory.CreateDirectory(backupsDir);
        string userFolderLnk = Path.Combine(tmp.Path, "TotalDrop backups.lnk");
        Assert.True(WindowsSendToService.CreateShortcut(userFolderLnk, backupsDir, string.Empty, "User backups"));

        string foreignExeTarget = OperatingSystem.IsWindows()
            ? @"C:\Windows\notepad.exe"
            : "/usr/bin/env";
        string userAppLnk = Path.Combine(tmp.Path, "TotalDrop Notes.lnk");
        Assert.True(WindowsSendToService.CreateShortcut(userAppLnk, foreignExeTarget, string.Empty, "User notes"));

        // Dummy/unparseable shortcut even with "TotalDrop" in its name must be preserved.
        string unreadableLnk = Path.Combine(tmp.Path, "TotalDrop custom raw.lnk");
        File.WriteAllText(unreadableLnk, "not a shortcut");

        int deleted = WindowsSendToService.SweepAndCleanSendToFolder(
            tmp.Path,
            excludeFileName: null,
            out int failedDeletes,
            expectedTargetExecutable: totalDropTarget);
        Assert.Equal(sampleShortcuts.Length, deleted);
        Assert.Equal(0, failedDeletes);

        // Verify all TotalDrop-targeting shortcuts were deleted while foreign/user shortcuts remain.
        Assert.True(File.Exists(foreignLnk));
        Assert.True(File.Exists(userFolderLnk));
        Assert.True(File.Exists(userAppLnk));
        Assert.True(File.Exists(unreadableLnk));
        Assert.Equal(4, Directory.GetFiles(tmp.Path, "*.lnk").Length);

        // Language transition: switching language creates new locale name and sweeps previous.
        SendToSyncResult transitioned = WindowsSendToService.SyncWithResult(
            enabled: true,
            localizedVerbName: "TotalDrop ile gönder",
            sendToDirectory: tmp.Path,
            targetExecutable: totalDropTarget);
        Assert.True(transitioned.Succeeded);
        Assert.Equal(0, transitioned.DeletedCount);
        Assert.Equal(0, transitioned.FailedDeletes);

        Assert.True(File.Exists(Path.Combine(tmp.Path, "TotalDrop ile gönder.lnk")));
        Assert.True(File.Exists(foreignLnk));
        Assert.True(File.Exists(userFolderLnk));
        Assert.True(File.Exists(userAppLnk));
        Assert.True(File.Exists(unreadableLnk));
        Assert.Equal(5, Directory.GetFiles(tmp.Path, "*.lnk").Length);

        // Switch to German: Turkish shortcut is swept, German shortcut is created, user shortcuts survive.
        SendToSyncResult switchedToDe = WindowsSendToService.SyncWithResult(
            enabled: true,
            localizedVerbName: "Mit TotalDrop senden",
            sendToDirectory: tmp.Path,
            targetExecutable: totalDropTarget);
        Assert.True(switchedToDe.Succeeded);
        Assert.Equal(1, switchedToDe.DeletedCount);
        Assert.Equal(0, switchedToDe.FailedDeletes);

        Assert.True(File.Exists(Path.Combine(tmp.Path, "Mit TotalDrop senden.lnk")));
        Assert.False(File.Exists(Path.Combine(tmp.Path, "TotalDrop ile gönder.lnk")));
        Assert.True(File.Exists(foreignLnk));
        Assert.True(File.Exists(userFolderLnk));
        Assert.True(File.Exists(userAppLnk));
        Assert.True(File.Exists(unreadableLnk));
        Assert.Equal(5, Directory.GetFiles(tmp.Path, "*.lnk").Length);

        // Disable removes only the German TotalDrop shortcut, reporting DeletedCount == 1.
        SendToSyncResult disabled = WindowsSendToService.SyncWithResult(
            enabled: false,
            localizedVerbName: "Mit TotalDrop senden",
            sendToDirectory: tmp.Path,
            targetExecutable: totalDropTarget);
        Assert.True(disabled.Succeeded);
        Assert.Equal(1, disabled.DeletedCount);
        Assert.Equal(0, disabled.FailedDeletes);
        Assert.False(File.Exists(Path.Combine(tmp.Path, "Mit TotalDrop senden.lnk")));
        Assert.True(File.Exists(foreignLnk));
        Assert.True(File.Exists(userFolderLnk));
        Assert.True(File.Exists(userAppLnk));
        Assert.True(File.Exists(unreadableLnk));
        Assert.Equal(4, Directory.GetFiles(tmp.Path, "*.lnk").Length);

        // UNC, relative, trailing-slash, and empty targets must be rejected directly
        // by IsTotalDropShortcutTarget (never passed to COM IShellLinkW::SetPath,
        // which rejects relative/empty targets with E_INVALIDARG and probes UNC paths over SMB).
        string[] unsafeTargets =
        [
            @"\\server\share\totaldrop.exe",
            "//server/share/totaldrop.exe",
            "totaldrop.exe",
            @"..\totaldrop.exe",
            backupsDir + Path.DirectorySeparatorChar,
            string.Empty,
        ];
        foreach (string unsafeTarget in unsafeTargets)
        {
            Assert.False(WindowsSendToService.IsTotalDropShortcutTarget(unsafeTarget, totalDropTarget));
        }
        Assert.True(WindowsSendToService.IsTotalDropShortcutTarget(totalDropTarget, totalDropTarget));

        // Valid local directory shortcut named "TotalDrop..." must be preserved by the sweep.
        string localDirShortcut = Path.Combine(tmp.Path, "TotalDrop local dir.lnk");
        Assert.True(WindowsSendToService.CreateShortcut(localDirShortcut, backupsDir, string.Empty, "Local dir"));
        Assert.Equal(0, WindowsSendToService.SweepAndCleanSendToFolder(tmp.Path, excludeFileName: null, out int unsafeFailed, totalDropTarget));
        Assert.Equal(0, unsafeFailed);
        Assert.True(File.Exists(localDirShortcut));

        // Explicit expectedTargetExecutable fallback matches custom executable leaf names cleanly.
        string customExe = Path.Combine(tmp.Path, "custom-drop-client.bin");
        File.WriteAllText(customExe, "mock custom exe");
        string customLnk = Path.Combine(tmp.Path, "TotalDrop custom.lnk");
        Assert.True(WindowsSendToService.CreateShortcut(customLnk, customExe, string.Empty, "Custom"));
        Assert.Equal(0, WindowsSendToService.SweepAndCleanSendToFolder(tmp.Path, excludeFileName: null, out _, expectedTargetExecutable: totalDropTarget));
        Assert.True(File.Exists(customLnk));
        Assert.Equal(1, WindowsSendToService.SweepAndCleanSendToFolder(tmp.Path, excludeFileName: null, out int customFailed, expectedTargetExecutable: customExe));
        Assert.Equal(0, customFailed);
        Assert.False(File.Exists(customLnk));

        // On non-Windows hosts running as non-root, a read-only SendTo directory causes
        // File.Delete to fail so FailedDeletes > 0 and disable returns Succeeded == false.
        if ((OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && Environment.UserName != "root")
        {
            using TempDir roDir = new("sendto-ro");
            string roExe = Path.Combine(roDir.Path, "totaldrop.exe");
            File.WriteAllText(roExe, "mock exe");
            string roLnk = Path.Combine(roDir.Path, "Send with TotalDrop.lnk");
            Assert.True(WindowsSendToService.CreateShortcut(roLnk, roExe, WindowsSendToService.DefaultArguments, "TotalDrop"));
            File.SetUnixFileMode(
                roDir.Path,
                UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                SendToSyncResult roDisable = WindowsSendToService.SyncWithResult(
                    enabled: false,
                    localizedVerbName: "Send with TotalDrop",
                    sendToDirectory: roDir.Path,
                    targetExecutable: roExe);
                Assert.False(roDisable.Succeeded);
                Assert.Equal(0, roDisable.DeletedCount);
                Assert.Equal(1, roDisable.FailedDeletes);
            }
            finally
            {
                File.SetUnixFileMode(
                    roDir.Path,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
    }

    [Fact(DisplayName = "SendTo integration: GetAll35LocalizedShortcutNames returns non-empty names across all 35 locales")]
    public void WindowsSendToService_GetAll35LocalizedShortcutNames_ContainsAllExpectedLocales()
    {
        HashSet<string> names = WindowsSendToService.GetAll35LocalizedShortcutNames();
        Assert.True(names.Count >= 35);
        Assert.Contains("Send with TotalDrop.lnk", names);
        Assert.Contains("TotalDrop.lnk", names);

        foreach (string name in names)
        {
            Assert.False(string.IsNullOrWhiteSpace(name));
            Assert.DoesNotContain('\uFFFD', name);
        }

        // Mutating the returned set must not corrupt the internal static cache.
        names.Add("InjectedTransientTestEntry.lnk");
        HashSet<string> cachedAgain = WindowsSendToService.GetAll35LocalizedShortcutNames();
        Assert.DoesNotContain("InjectedTransientTestEntry.lnk", cachedAgain);
        Assert.Contains("Send with TotalDrop.lnk", cachedAgain);

        // App version resolves dynamically from native FFI / assembly metadata.
        string version = WindowsSendToService.ResolveAppVersion();
        Assert.False(string.IsNullOrWhiteSpace(version));
        VersionInfoDto? ffiInfo = NativeBridge.TryGetVersionInfo();
        if (ffiInfo is not null)
        {
            Assert.Equal(ffiInfo.AppVersion, version);
        }
    }

    [Fact(DisplayName = "SendTo sanitization: rejects DOS device stems with extensions and strips Unicode Bidi/format chars")]
    public void WindowsSendToService_SanitizeShortcutVerb_RejectsDosDeviceStemsAndStripsBidiFormatChars()
    {
        string[] dosDeviceInputs =
        [
            "CON",
            "CON.foo",
            "con.txt",
            "NUL.bar",
            "aux.txt",
            "PRN.doc",
            "COM1.lnk",
            "COM1 .foo",
            "COM9.test",
            "COM\u00B9.foo",
            "LPT1.lnk",
            "LPT9.test",
            "LPT\u00B3.log",
            "\u202ECON\u2066.foo",
        ];

        foreach (string hostile in dosDeviceInputs)
        {
            Assert.Equal(
                WindowsSendToService.FallbackVerbName,
                WindowsSendToService.SanitizeShortcutVerb(hostile));
        }

        // Unicode Bidi override/isolate/directional/BOM/tag characters must be stripped.
        Assert.Equal(
            "Send with TotalDrop",
            WindowsSendToService.SanitizeShortcutVerb(
                "Send\u202E with\u2066\u2067\u2068 TotalDrop\u2069\u200E\u200F\uFEFF"));
        Assert.Equal(
            "Send with TotalDrop",
            WindowsSendToService.SanitizeShortcutVerb("Send\u0007\U000E0041 with\uD800 TotalDrop.lnk\u202E"));
        Assert.Equal(
            WindowsSendToService.FallbackVerbName,
            WindowsSendToService.SanitizeShortcutVerb("\u202E\u2066\u2069\u200E\u200F"));

        // Trailing dots/spaces after .lnk must be stripped before/during suffix stripping
        // so double-extension .lnk.lnk shortcuts cannot be produced.
        string[] trailingDotLnkInputs =
        [
            "Send with TotalDrop.lnk.",
            "Send with TotalDrop.lnk .",
            "Send with TotalDrop.lnk..lnk.",
            "Send with TotalDrop.lnk\u202E.",
        ];
        foreach (string trailingDotInput in trailingDotLnkInputs)
        {
            Assert.Equal(
                "Send with TotalDrop",
                WindowsSendToService.SanitizeShortcutVerb(trailingDotInput));
        }

        Assert.Equal(
            WindowsSendToService.FallbackVerbName,
            WindowsSendToService.SanitizeShortcutVerb(".lnk."));

        // Every canonical 35-locale desktopSendWith string survives sanitization intact.
        string appVersion = WindowsSendToService.ResolveAppVersion();
        foreach (string locale in Canonical35Locales)
        {
            BridgeUiBundleDto? bundle = NativeBridge.TryResolveUiBundle(locale, locale, appVersion);
            Assert.NotNull(bundle);
            string expected = bundle.ExplorerSendWith.Trim();
            Assert.Equal(expected, WindowsSendToService.SanitizeShortcutVerb(expected));
        }
    }

    [Fact(DisplayName = "SendTo integration: failed creation preserves pre-existing shortcut (create-before-sweep)")]
    public void WindowsSendToService_Sync_PreservesExistingShortcutWhenCreationFails()
    {
        using TempDir tmp = new("sendto-create-before-sweep");
        string testTarget = Path.Combine(tmp.Path, "totaldrop.exe");
        File.WriteAllText(testTarget, "mock exe");

        // Create initial Turkish shortcut.
        Assert.True(WindowsSendToService.Sync(
            enabled: true,
            localizedVerbName: "TotalDrop ile gönder",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget));

        string existingShortcut = Path.Combine(tmp.Path, "TotalDrop ile gönder.lnk");
        Assert.True(File.Exists(existingShortcut));
        byte[] originalBytes = File.ReadAllBytes(existingShortcut);

        // Block target path with a directory so creating the German shortcut fails deterministically.
        string blockedTarget = Path.Combine(tmp.Path, "Mit TotalDrop senden.lnk");
        Directory.CreateDirectory(blockedTarget);

        bool switchSucceeded = WindowsSendToService.Sync(
            enabled: true,
            localizedVerbName: "Mit TotalDrop senden",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget);

        Assert.False(switchSucceeded);
        Assert.True(File.Exists(existingShortcut));
        Assert.Equal(originalBytes, File.ReadAllBytes(existingShortcut));
    }

    [Fact(DisplayName = "SendTo integration: ResolveIconLocation stages non-versioned icon copy and falls back safely")]
    public void WindowsSendToService_ResolveIconLocation_StagesStableCopyAndFallsBackSafely()
    {
        using TempDir tmp = new("sendto-stable-icon");
        string packagedDir = Path.Combine(tmp.Path, "WindowsApps_0.1.1.0");
        string stableDir = Path.Combine(tmp.Path, "StableIcons");
        Directory.CreateDirectory(packagedDir);

        string packagedIcon = Path.Combine(packagedDir, "TotalDrop.ico");
        byte[] v1Bytes = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x42, 0x43];
        File.WriteAllBytes(packagedIcon, v1Bytes);

        // First call stages v1 icon into the non-versioned directory.
        string resolvedV1 = WindowsSendToService.ResolveIconLocation(
            targetPath: Path.Combine(tmp.Path, "totaldrop.exe"),
            packagedIconPathOverride: packagedIcon,
            stableIconDirectoryOverride: stableDir);
        string expectedStable = Path.Combine(stableDir, "TotalDrop.ico");
        Assert.Equal(expectedStable, resolvedV1);
        Assert.True(File.Exists(expectedStable));
        Assert.Equal(v1Bytes, File.ReadAllBytes(expectedStable));

        // Updating packaged icon bytes refreshes the staged copy cleanly.
        byte[] v2Bytes = [0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x20, 0x20, 0x99, 0x88, 0x77];
        File.WriteAllBytes(packagedIcon, v2Bytes);
        string resolvedV2 = WindowsSendToService.ResolveIconLocation(
            targetPath: Path.Combine(tmp.Path, "totaldrop.exe"),
            packagedIconPathOverride: packagedIcon,
            stableIconDirectoryOverride: stableDir);
        Assert.Equal(expectedStable, resolvedV2);
        Assert.Equal(v2Bytes, File.ReadAllBytes(expectedStable));
        Assert.Empty(Directory.GetFiles(stableDir, "*.tmp"));

        // Unwritable stable dir (occupied by a regular file) falls back cleanly to packaged icon.
        string blockedStableDir = Path.Combine(tmp.Path, "BlockedStableDir");
        File.WriteAllText(blockedStableDir, "not a directory");
        string fallbackIcon = WindowsSendToService.ResolveIconLocation(
            targetPath: Path.Combine(tmp.Path, "totaldrop.exe"),
            packagedIconPathOverride: packagedIcon,
            stableIconDirectoryOverride: blockedStableDir);
        Assert.Equal(packagedIcon, fallbackIcon);
    }

    [Fact(DisplayName = "SendTo integration: ResolveIconLocation refuses parent directory symlink and directory/dangling icon symlink")]
    public void WindowsSendToService_ResolveIconLocation_RefusesParentAndTargetSymlinks()
    {
        using TempDir tmp = new("sendto-stable-icon-symlinks");
        string packagedDir = Path.Combine(tmp.Path, "WindowsApps_0.1.1.0");
        Directory.CreateDirectory(packagedDir);

        string packagedIcon = Path.Combine(packagedDir, "TotalDrop.ico");
        byte[] iconBytes = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x42, 0x43];
        File.WriteAllBytes(packagedIcon, iconBytes);
        string targetExe = Path.Combine(tmp.Path, "totaldrop.exe");

        // C1-1: Pre-placed symlink at parent TotalDrop directory must be refused before creating Icons/.
        string parentVictimDir = Path.Combine(tmp.Path, "parent-victim");
        Directory.CreateDirectory(parentVictimDir);
        string totalDropLink = Path.Combine(tmp.Path, "TotalDrop");
        if (TryCreateSymlink(() => Directory.CreateSymbolicLink(totalDropLink, parentVictimDir)))
        {
            string nestedStableDir = Path.Combine(totalDropLink, "Icons");
            string resolved = WindowsSendToService.ResolveIconLocation(
                targetPath: targetExe,
                packagedIconPathOverride: packagedIcon,
                stableIconDirectoryOverride: nestedStableDir);
            Assert.Equal(packagedIcon, resolved);
            Assert.Empty(Directory.GetFileSystemEntries(parentVictimDir));
        }

        // C1-2: Pre-placed directory symlink at TotalDrop.ico must be refused and preserved untouched.
        string stableDirForDirLink = Path.Combine(tmp.Path, "StableWithDirLink");
        Directory.CreateDirectory(stableDirForDirLink);
        string dirLinkVictim = Path.Combine(tmp.Path, "dir-link-victim");
        Directory.CreateDirectory(dirLinkVictim);
        string stableIconDirLink = Path.Combine(stableDirForDirLink, "TotalDrop.ico");
        if (TryCreateSymlink(() => Directory.CreateSymbolicLink(stableIconDirLink, dirLinkVictim)))
        {
            string resolved = WindowsSendToService.ResolveIconLocation(
                targetPath: targetExe,
                packagedIconPathOverride: packagedIcon,
                stableIconDirectoryOverride: stableDirForDirLink);
            Assert.Equal(packagedIcon, resolved);
            Assert.NotNull(new DirectoryInfo(stableIconDirLink).LinkTarget);
            Assert.Empty(Directory.GetFileSystemEntries(dirLinkVictim));
            Assert.Empty(Directory.GetFiles(stableDirForDirLink, "*.tmp"));
        }

        // C1-2 (dangling file symlink): Dangling symlink at TotalDrop.ico must also be refused untouched.
        string stableDirForDanglingLink = Path.Combine(tmp.Path, "StableWithDanglingLink");
        Directory.CreateDirectory(stableDirForDanglingLink);
        string danglingTarget = Path.Combine(tmp.Path, "nonexistent-target.ico");
        string stableIconDanglingLink = Path.Combine(stableDirForDanglingLink, "TotalDrop.ico");
        if (TryCreateSymlink(() => File.CreateSymbolicLink(stableIconDanglingLink, danglingTarget)))
        {
            string resolved = WindowsSendToService.ResolveIconLocation(
                targetPath: targetExe,
                packagedIconPathOverride: packagedIcon,
                stableIconDirectoryOverride: stableDirForDanglingLink);
            Assert.Equal(packagedIcon, resolved);
            Assert.NotNull(new FileInfo(stableIconDanglingLink).LinkTarget);
            Assert.False(File.Exists(danglingTarget));
            Assert.Empty(Directory.GetFiles(stableDirForDanglingLink, "*.tmp"));
        }
    }

    [Fact(DisplayName = "SendTo integration: SyncAsync executes off caller thread cleanly")]
    public async Task WindowsSendToService_SyncAsync_CreatesAndCleansShortcutCleanly()
    {
        using TempDir tmp = new("sendto-async");
        string testTarget = Path.Combine(tmp.Path, "totaldrop.exe");
        File.WriteAllText(testTarget, "mock exe");

        Assert.True(await WindowsSendToService.SyncAsync(
            enabled: true,
            localizedVerbName: "Send with TotalDrop",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget));
        Assert.True(File.Exists(Path.Combine(tmp.Path, "Send with TotalDrop.lnk")));

        Assert.True(await WindowsSendToService.SyncAsync(
            enabled: false,
            localizedVerbName: "Send with TotalDrop",
            sendToDirectory: tmp.Path,
            targetExecutable: testTarget));
        Assert.Empty(Directory.GetFiles(tmp.Path, "*.lnk"));
    }
}
