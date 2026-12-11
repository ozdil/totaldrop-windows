// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Security;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using TotalDrop.WinUI.Interop;
using TotalDrop.WinUI.Services;
using TotalDrop.WinUI.ViewModels;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;
using Windows.UI.ViewManagement;
using WinRT.Interop;

namespace TotalDrop.WinUI.Views;

/// <summary>
/// Fluent 2 Send screen code-behind handling Files/Folders pickers, Explorer
/// drag-and-drop (all routed through Rust <c>totaldrop_win_validate_paths_json</c>),
/// plain-text sending (<c>MAX_TEXT = 1 MiB</c>), live async FFI polling,
/// reduced-motion Kose animation gating, and cancel confirmation dialogs.
/// </summary>
public sealed partial class SendPage : Page
{
    private readonly UISettings _uiSettings = new();
    private readonly HashSet<TransferItemModel> _measuringDirectories = [];
    private CancellationTokenSource? _measureCts;
    private bool _koseAnimating;
    private ContentDialog? _activeCancelDialog;

    public SendViewModel ViewModel { get; private set; } = SendViewModel.CreateDesignPlaceholder();

    public SendPage()
    {
        NavigationCacheMode = NavigationCacheMode.Required;
        InitializeComponent();
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        // Re-attach the selection list detached in OnPageUnloaded
        // (microsoft-ui-xaml#12488: mutating an ItemsRepeater source while the
        // repeater is out of the live tree can throw COMException 0x80004005).
        if (!ReferenceEquals(SelectedItemsRepeater.ItemsSource, ViewModel.SelectedItems))
        {
            SelectedItemsRepeater.ItemsSource = ViewModel.SelectedItems;
        }
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is SendViewModel vm)
        {
            ViewModel = vm;
            Bindings.Update();
            RefreshKoseAnimation();
            if (ViewModel.ActiveSessionId != 0)
            {
                ViewModel.SessionPollingRequested?.Invoke();
            }

            TriggerPendingDirectoryMeasurement();
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        StopKoseAnimation();
        DismissActiveDialog();
    }

    public void TriggerPendingDirectoryMeasurement() => _ = MeasurePendingDirectoriesAsync();

    public void ShutdownSession()
    {
        CancelDirectoryMeasurement();
        DismissActiveDialog();
        ulong sid = ViewModel.ActiveSessionId;
        if (sid != 0)
        {
            try
            {
                _ = NativeBridge.SessionCancel(sid);
                _ = NativeBridge.SessionDestroy(sid);
            }
            catch (DllNotFoundException)
            {
                // Design-time preview fallback.
            }

            ViewModel.ActiveSessionId = 0;
        }

        StopKoseAnimation();
    }

    public void StopTrackingBindings()
    {
        CancelDirectoryMeasurement();
        StopKoseAnimation();
        DismissActiveDialog();
        Bindings.StopTracking();
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        // Active-session FFI polling is owned by MainWindow so tab switches never stall transfers.
        SelectedItemsRepeater.ItemsSource = null;
        CancelDirectoryMeasurement();
        StopKoseAnimation();
        DismissActiveDialog();
    }

    private void CancelDirectoryMeasurement()
    {
        CancellationTokenSource? cts = _measureCts;
        _measureCts = null;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Ignore if already disposed.
            }

            cts.Dispose();
        }
    }

    private void OnPagePreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape && ViewModel.HasUnsentInput)
        {
            // Keep unsent files/text intact on Escape (Linux SendPage.qml parity).
            e.Handled = true;
        }
    }

    private void OnSwitchToFilesModeClick(object sender, RoutedEventArgs e)
    {
        ViewModel.Mode = SendInputMode.Files;
    }

    private void OnSwitchToTextModeClick(object sender, RoutedEventArgs e)
    {
        ViewModel.Mode = SendInputMode.Text;
    }

    private static bool s_isPickerOpen;
    private bool _isRevealingItem;

    /// <summary>
    /// <see langword="true"/> while any Send file/folder picker (page buttons or
    /// <c>Ctrl+O</c>/<c>Ctrl+Shift+O</c>) is open, so pickers never stack.
    /// </summary>
    internal static bool IsPickerOpen => s_isPickerOpen;

    /// <summary>
    /// Opens a file (multi-select) or folder picker owned by
    /// <paramref name="ownerHwnd"/> and returns raw selected paths without
    /// mutating any view model. Returns <see langword="null"/> when a picker is
    /// already open, the owner is unknown, or the picker failed; returns an
    /// empty list when the user cancelled. Callers validate the returned paths
    /// through Rust (<c>TryAddRawPaths</c>) before touching Send state.
    /// </summary>
    internal static async Task<IReadOnlyList<string>?> PickRawPathsAsync(nint ownerHwnd, bool pickFolder)
    {
        if (s_isPickerOpen || ownerHwnd == 0)
        {
            return null;
        }

        s_isPickerOpen = true;
        try
        {
            List<string> rawPaths = [];
            if (pickFolder)
            {
                FolderPicker picker = new();
                picker.FileTypeFilter.Add("*");
                InitializeWithWindow.Initialize(picker, ownerHwnd);
                StorageFolder? folder = await picker.PickSingleFolderAsync();
                if (folder is not null && !string.IsNullOrWhiteSpace(folder.Path))
                {
                    rawPaths.Add(folder.Path);
                }
            }
            else
            {
                FileOpenPicker picker = new();
                picker.FileTypeFilter.Add("*");
                InitializeWithWindow.Initialize(picker, ownerHwnd);
                IReadOnlyList<StorageFile> picked = await picker.PickMultipleFilesAsync();
                if (picked is { Count: > 0 })
                {
                    foreach (StorageFile file in picked)
                    {
                        if (!string.IsNullOrWhiteSpace(file.Path))
                        {
                            rawPaths.Add(file.Path);
                        }
                    }
                }
            }

            return rawPaths;
        }
        catch (Exception)
        {
            // Ignore transient WinRT picker failures.
            return null;
        }
        finally
        {
            s_isPickerOpen = false;
        }
    }

    private async void OnAddFilesClick(object sender, RoutedEventArgs e)
    {
        await AddFromPickerAsync(pickFolder: false);
    }

    private async void OnAddFolderClick(object sender, RoutedEventArgs e)
    {
        await AddFromPickerAsync(pickFolder: true);
    }

    private async Task AddFromPickerAsync(bool pickFolder)
    {
        if (s_isPickerOpen || ViewModel.Phase != SendPhase.Idle)
        {
            return;
        }

        try
        {
            IReadOnlyList<string>? rawPaths = await PickRawPathsAsync(ResolveOwnerHwnd(), pickFolder);
            if (rawPaths is not { Count: > 0 } || ViewModel.Phase != SendPhase.Idle)
            {
                return;
            }

            if (ViewModel.TryAddRawPaths(rawPaths))
            {
                _ = MeasurePendingDirectoriesAsync();
            }
        }
        catch (Exception)
        {
            // Ignore transient picker or validation failures.
        }
    }

    private async void OnRevealItemInFolderClick(object sender, RoutedEventArgs e)
    {
        if (_isRevealingItem || sender is not FrameworkElement { Tag: TransferItemModel item })
        {
            return;
        }

        _isRevealingItem = true;
        try
        {
            ShellRevealOutcome outcome = WindowsShellReveal.TryRevealItemInParent(
                item.UnprefixedPath,
                out string? validatedFolder);
            if (outcome == ShellRevealOutcome.FallbackFolderSafe && !string.IsNullOrEmpty(validatedFolder))
            {
                // Long-path or shell-parse fallback: open only the validated parent.
                _ = await Launcher.LaunchFolderPathAsync(validatedFolder);
            }
        }
        catch (Exception)
        {
            // Ignore shell launch errors if the item was moved or deleted.
        }
        finally
        {
            _isRevealingItem = false;
        }
    }

    private void OnRemoveItemClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: TransferItemModel item })
        {
            ViewModel.RemoveItem(item);
        }
    }

    private async void OnPasteSendTextClick(object sender, RoutedEventArgs e)
    {
        try
        {
            DataPackageView content = Clipboard.GetContent();
            if (content.Contains(StandardDataFormats.Text))
            {
                string pasted = await content.GetTextAsync();
                ViewModel.ApplyPastedText(pasted, fromClipboardShortcut: false);
            }
            else
            {
                ViewModel.TextClipboardNotice = ViewModel.Strings.SendClipboardEmpty;
            }
        }
        catch (Exception)
        {
            // Ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN) or WinRT clipboard failures.
            ViewModel.TextClipboardNotice = ViewModel.Strings.SendClipboardEmpty;
        }
    }

    private void OnClearTextClick(object sender, RoutedEventArgs e)
    {
        ViewModel.ClearTextInput();
    }

    private void OnCreateCodeClick(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.CanCreateCode)
        {
            return;
        }

        DestroyCurrentSession();
        ViewModel.BeginPreparing();

        BridgeNetworkConfigDto config = ViewModel.Settings.Current with
        {
            StrongerThreeWordCode = ViewModel.UseStrongerThreeWordCode,
        };

        try
        {
            ulong sid;
            if (ViewModel.Mode == SendInputMode.Text)
            {
                sid = NativeBridge.StartSendText(
                    config,
                    ViewModel.OutgoingText,
                    ViewModel.Strings.PreferredLanguageTags,
                    ViewModel.Strings.RegionTag);
            }
            else
            {
                string[] paths = new string[ViewModel.SelectedItems.Count];
                for (int i = 0; i < ViewModel.SelectedItems.Count; i++)
                {
                    paths[i] = ViewModel.SelectedItems[i].ExtendedPath;
                }

                sid = NativeBridge.StartSendFiles(
                    config,
                    paths,
                    ViewModel.Strings.PreferredLanguageTags,
                    ViewModel.Strings.RegionTag);
            }

            if (sid == 0)
            {
                ViewModel.ApplySessionEvent(new SessionEventDto(
                    Event: "failed",
                    Summary: ViewModel.Strings.ErrorOther,
                    TechnicalEnglish: "failed to start transfer session"));
                RefreshKoseAnimation();
                return;
            }

            ViewModel.ActiveSessionId = sid;
            ViewModel.SessionPollingRequested?.Invoke();
            RefreshKoseAnimation();
        }
        catch (DllNotFoundException)
        {
            ViewModel.ApplySessionEvent(new SessionEventDto(
                Event: "failed",
                Summary: ViewModel.Strings.ErrorOther,
                TechnicalEnglish: "totaldrop_windows_ffi.dll not available"));
            RefreshKoseAnimation();
        }
    }

    private void OnCopyCodeClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(ViewModel.TransferCode))
        {
            return;
        }

        try
        {
            DataPackage pkg = new();
            pkg.SetText(ViewModel.TransferCode);
            Clipboard.SetContent(pkg);
            ViewModel.CopiedFeedbackVisible = true;
        }
        catch (Exception)
        {
            // Ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN).
        }
    }

    private void OnShareCodeClick(object sender, RoutedEventArgs e)
    {
        string shareText = !string.IsNullOrEmpty(ViewModel.ShareText)
            ? ViewModel.ShareText
            : (!string.IsNullOrEmpty(ViewModel.TransferWebUri)
                ? ViewModel.TransferWebUri
                : ViewModel.TransferCode);
        if (string.IsNullOrEmpty(shareText))
        {
            return;
        }

        nint hwnd = XamlRoot?.ContentIslandEnvironment is not null
            ? Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId)
            : 0;
        if (WindowsShareSheet.TryShowShareSheet(hwnd, "TotalDrop", shareText, ViewModel.TransferWebUri))
        {
            return;
        }

        // Safe fallback when Windows Share Broker is unavailable (e.g., unpackaged/headless sessions).
        string clipboardFallback = !string.IsNullOrEmpty(ViewModel.TransferWebUri)
            ? ViewModel.TransferWebUri
            : ViewModel.TransferCode;
        try
        {
            DataPackage pkg = new();
            pkg.SetText(clipboardFallback);
            Clipboard.SetContent(pkg);
            ViewModel.CopiedFeedbackVisible = true;
        }
        catch (Exception)
        {
            // Ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN).
        }
    }

    private async void OnCancelSendClick(object sender, RoutedEventArgs e)
    {
        if (_activeCancelDialog is not null || !ViewModel.IsTransferRunning || ViewModel.ActiveSessionId == 0)
        {
            return;
        }

        if (XamlRoot is null)
        {
            CancelActiveSession();
            return;
        }

        ContentDialog dialog = new()
        {
            XamlRoot = XamlRoot,
            FlowDirection = FlowDirection,
            Title = ViewModel.Strings.CancelTransferTitle,
            Content = ViewModel.Strings.CancelTransferBody,
            PrimaryButtonText = ViewModel.Strings.Stop,
            CloseButtonText = ViewModel.Strings.KeepGoing,
            DefaultButton = ContentDialogButton.Close,
        };
        _activeCancelDialog = dialog;
        try
        {
            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary && ViewModel.IsTransferRunning)
            {
                CancelActiveSession();
            }
        }
        catch (Exception)
        {
            // Ignore dialog cancellation when another modal or window close raced.
        }
        finally
        {
            if (ReferenceEquals(_activeCancelDialog, dialog))
            {
                _activeCancelDialog = null;
            }
        }
    }

    private void OnToggleErrorDetailsClick(object sender, RoutedEventArgs e)
    {
        ViewModel.ShowErrorDetails = !ViewModel.ShowErrorDetails;
    }

    private void OnTryAgainClick(object sender, RoutedEventArgs e)
    {
        DestroyCurrentSession();
        ViewModel.ResetToIdle(clearSelection: false);
        RefreshKoseAnimation();
    }

    private void OnDoneResetClick(object sender, RoutedEventArgs e)
    {
        DestroyCurrentSession();
        ViewModel.ResetToIdle(clearSelection: true);
        RefreshKoseAnimation();
    }

    private void CancelActiveSession()
    {
        ulong sid = ViewModel.ActiveSessionId;
        if (sid != 0)
        {
            try
            {
                _ = NativeBridge.SessionCancel(sid);
            }
            catch (DllNotFoundException)
            {
                // Design-time preview fallback.
            }
        }
    }

    private void DestroyCurrentSession()
    {
        ulong sid = ViewModel.ActiveSessionId;
        if (sid != 0)
        {
            try
            {
                _ = NativeBridge.SessionDestroy(sid);
            }
            catch (DllNotFoundException)
            {
                // Design-time preview fallback.
            }

            ViewModel.ActiveSessionId = 0;
        }
    }

    public void DismissCancelDialog() => DismissActiveDialog();

    public async Task DismissCancelDialogAsync()
    {
        ContentDialog? dialog = _activeCancelDialog;
        if (dialog is null)
        {
            return;
        }

        TaskCompletionSource closedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnClosed(ContentDialog sender, ContentDialogClosedEventArgs args) => closedTcs.TrySetResult();
        dialog.Closed += OnClosed;
        try
        {
            _activeCancelDialog = null;
            dialog.Hide();
            await Task.WhenAny(closedTcs.Task, Task.Delay(250));
        }
        catch (Exception)
        {
            // Ignore transient WinUI dialog teardown errors.
        }
        finally
        {
            dialog.Closed -= OnClosed;
        }
    }

    private void DismissActiveDialog()
    {
        _activeCancelDialog?.Hide();
        _activeCancelDialog = null;
    }

    private void StopKoseAnimation()
    {
        if (_koseAnimating)
        {
            SendBeamPulseStoryboard.Stop();
            _koseAnimating = false;
        }

        SendBeamUpperTranslate.X = 0;
        SendBeamUpperTranslate.Y = 0;
        SendBeamLowerTranslate.X = 0;
        SendBeamLowerTranslate.Y = 0;
    }

    public void RefreshKoseAnimation()
    {
        bool shouldAnimate = ViewModel.IsTransferRunning && _uiSettings.AnimationsEnabled;
        if (shouldAnimate && !_koseAnimating)
        {
            SendBeamPulseStoryboard.Begin();
            _koseAnimating = true;
        }
        else if (!shouldAnimate)
        {
            StopKoseAnimation();
        }
    }

    private nint ResolveOwnerHwnd()
    {
        if (XamlRoot?.ContentIslandEnvironment is null)
        {
            return 0;
        }

        return Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
    }

    private async Task MeasurePendingDirectoriesAsync()
    {
        List<TransferItemModel> dirs = [];
        foreach (TransferItemModel item in ViewModel.SelectedItems)
        {
            if (item.IsDirectory
                && item.IsCounting
                && _measuringDirectories.Add(item))
            {
                dirs.Add(item);
            }
        }

        if (dirs.Count == 0)
        {
            return;
        }

        _measureCts ??= new CancellationTokenSource();
        CancellationToken ct = _measureCts.Token;

        try
        {
            foreach (TransferItemModel dirItem in dirs)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                if (!ViewModel.SelectedItems.Contains(dirItem))
                {
                    // A removed directory must not stop measuring the remaining ones.
                    continue;
                }

                ulong bytes = await Task.Run(() => ComputeDirectoryBytes(dirItem.ExtendedPath, ct), ct);
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                dirItem.ByteSize = bytes;
                dirItem.IsCounting = false;
                dirItem.FormattedSize = ViewModel.Strings.FormatBytes(bytes);
            }

            if (!ct.IsCancellationRequested)
            {
                ViewModel.UpdateSelectionSummaryFromItems();
            }
        }
        catch (OperationCanceledException)
        {
            // Page unloaded or session shut down during background preview size scan.
        }
        finally
        {
            foreach (TransferItemModel dirItem in dirs)
            {
                _measuringDirectories.Remove(dirItem);
            }
        }
    }

    private static ulong ComputeDirectoryBytes(string rootPath, CancellationToken ct)
    {
        ulong total = 0;
        try
        {
            DirectoryInfo rootInfo = new(rootPath);
            if (!rootInfo.Exists
                || (rootInfo.Attributes & System.IO.FileAttributes.ReparsePoint) != 0
                || rootInfo.LinkTarget is not null)
            {
                return 0;
            }

            EnumerationOptions opts = new()
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = System.IO.FileAttributes.ReparsePoint,
            };
            foreach (FileInfo file in rootInfo.EnumerateFiles("*", opts))
            {
                if (ct.IsCancellationRequested)
                {
                    return total;
                }

                total += (ulong)Math.Max(0, file.Length);
            }
        }
        catch (IOException)
        {
            // Ignore unreadable entries during preview size scan.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore unreadable entries during preview size scan.
        }
        catch (SecurityException)
        {
            // Ignore security-restricted entries during preview size scan.
        }

        return total;
    }
}
