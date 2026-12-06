// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Security;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using TotalDrop.WinUI.Interop;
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
        Unloaded += OnPageUnloaded;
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

    private bool _isPickerOpen;

    private void OnCardDragOver(object sender, DragEventArgs e)
    {
        if (ViewModel.Phase != SendPhase.Idle
            || ViewModel.IsWindowBusyQuery?.Invoke() == true
            || !e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        e.AcceptedOperation = DataPackageOperation.Copy;
        if (e.DragUIOverride is not null && !string.IsNullOrEmpty(ViewModel.Strings.ExplorerSendWith))
        {
            e.DragUIOverride.Caption = ViewModel.Strings.ExplorerSendWith;
            e.DragUIOverride.IsCaptionVisible = true;
        }

        e.Handled = true;
    }

    private async void OnCardDrop(object sender, DragEventArgs e)
    {
        if (ViewModel.Phase != SendPhase.Idle
            || ViewModel.IsWindowBusyQuery?.Invoke() == true
            || !e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        e.Handled = true;
        DragOperationDeferral deferral = e.GetDeferral();
        try
        {
            IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
            if (ViewModel.Phase != SendPhase.Idle || ViewModel.IsWindowBusyQuery?.Invoke() == true)
            {
                return;
            }

            List<string> rawPaths = new(items.Count);
            foreach (IStorageItem item in items)
            {
                if (!string.IsNullOrWhiteSpace(item.Path))
                {
                    rawPaths.Add(item.Path);
                }
            }

            if (rawPaths.Count > 0 && ViewModel.TryAddRawPaths(rawPaths))
            {
                _ = MeasurePendingDirectoriesAsync();
            }
        }
        catch (Exception)
        {
            // Ignore transient WinRT drag-and-drop shell failures.
        }
        finally
        {
            deferral.Complete();
        }
    }

    private async void OnAddFilesClick(object sender, RoutedEventArgs e)
    {
        if (_isPickerOpen || ViewModel.Phase != SendPhase.Idle)
        {
            return;
        }

        _isPickerOpen = true;
        try
        {
            FileOpenPicker picker = new();
            picker.FileTypeFilter.Add("*");
            InitializePickerWindow(picker);

            IReadOnlyList<StorageFile> picked = await picker.PickMultipleFilesAsync();
            if (ViewModel.Phase != SendPhase.Idle)
            {
                return;
            }

            if (picked is { Count: > 0 })
            {
                List<string> rawPaths = new(picked.Count);
                foreach (StorageFile file in picked)
                {
                    if (!string.IsNullOrWhiteSpace(file.Path))
                    {
                        rawPaths.Add(file.Path);
                    }
                }

                if (rawPaths.Count > 0 && ViewModel.TryAddRawPaths(rawPaths))
                {
                    _ = MeasurePendingDirectoriesAsync();
                }
            }
        }
        catch (Exception)
        {
            // Ignore transient WinRT file picker failures.
        }
        finally
        {
            _isPickerOpen = false;
        }
    }

    private async void OnAddFolderClick(object sender, RoutedEventArgs e)
    {
        if (_isPickerOpen || ViewModel.Phase != SendPhase.Idle)
        {
            return;
        }

        _isPickerOpen = true;
        try
        {
            FolderPicker picker = new();
            picker.FileTypeFilter.Add("*");
            InitializePickerWindow(picker);

            StorageFolder? folder = await picker.PickSingleFolderAsync();
            if (ViewModel.Phase != SendPhase.Idle)
            {
                return;
            }

            if (folder is not null && !string.IsNullOrWhiteSpace(folder.Path))
            {
                if (ViewModel.TryAddRawPaths(new[] { folder.Path }))
                {
                    _ = MeasurePendingDirectoriesAsync();
                }
            }
        }
        catch (Exception)
        {
            // Ignore transient WinRT folder picker failures.
        }
        finally
        {
            _isPickerOpen = false;
        }
    }

    internal void TriggerAddFilesPicker()
    {
        if (ViewModel.Phase == SendPhase.Idle && ViewModel.Mode == SendInputMode.Files)
        {
            OnAddFilesClick(this, new RoutedEventArgs());
        }
    }

    internal void TriggerAddFolderPicker()
    {
        if (ViewModel.Phase == SendPhase.Idle && ViewModel.Mode == SendInputMode.Files)
        {
            OnAddFolderClick(this, new RoutedEventArgs());
        }
    }

    private void OnRevealItemInFolderClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: TransferItemModel item })
        {
            _ = WindowsShellReveal.TryRevealItemInParent(item.UnprefixedPath);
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
            SendKoseStoryboard.Stop();
            _koseAnimating = false;
        }

        SendKoseRotate.Angle = 0;
    }

    public void RefreshKoseAnimation()
    {
        bool shouldAnimate = ViewModel.IsTransferRunning && _uiSettings.AnimationsEnabled;
        if (shouldAnimate && !_koseAnimating)
        {
            SendKoseStoryboard.Begin();
            _koseAnimating = true;
        }
        else if (!shouldAnimate)
        {
            StopKoseAnimation();
        }
    }

    private void InitializePickerWindow(object picker)
    {
        if (XamlRoot?.ContentIslandEnvironment is not null)
        {
            nint hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
            InitializeWithWindow.Initialize(picker, hwnd);
        }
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
                if (ct.IsCancellationRequested || !ViewModel.SelectedItems.Contains(dirItem))
                {
                    break;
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
