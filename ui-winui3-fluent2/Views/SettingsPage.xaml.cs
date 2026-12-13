// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using TotalDrop.WinUI.ViewModels;
using Windows.System;

namespace TotalDrop.WinUI.Views;

/// <summary>
/// Fluent 2 Settings screen code-behind validating the rendezvous server URL
/// via Rust FFI, confirming Privacy Mode activation via modal
/// <see cref="ContentDialog"/>, and implementing 2-step Escape revert parity
/// with TotalDrop Linux (<c>SettingsPage.qml:26-37</c>).
/// </summary>
public sealed partial class SettingsPage : Page
{
    private bool _suppressPrivacyToggle;
    private bool _suppressSendToToggle;
    private ContentDialog? _activePrivacyDialog;

    public SettingsViewModel ViewModel { get; private set; } = SettingsViewModel.CreateDesignPlaceholder();

    public SettingsPage()
    {
        NavigationCacheMode = NavigationCacheMode.Required;
        InitializeComponent();
        Unloaded += OnPageUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is SettingsViewModel vm)
        {
            ViewModel = vm;
            Bindings.Update();
            SyncPrivacyToggleFromViewModel();
            SyncSendToToggleFromViewModel();
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        DismissPrivacyDialog();
    }

    public void DismissPrivacyDialog()
    {
        _activePrivacyDialog?.Hide();
        _activePrivacyDialog = null;
    }

    public async Task DismissPrivacyDialogAsync()
    {
        ContentDialog? dialog = _activePrivacyDialog;
        if (dialog is null)
        {
            return;
        }

        TaskCompletionSource closedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnClosed(ContentDialog sender, ContentDialogClosedEventArgs args) => closedTcs.TrySetResult();
        dialog.Closed += OnClosed;
        try
        {
            _activePrivacyDialog = null;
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

    public void StopTrackingBindings()
    {
        DismissPrivacyDialog();
        Bindings.StopTracking();
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        DismissPrivacyDialog();
    }

    private void SyncPrivacyToggleFromViewModel()
    {
        _suppressPrivacyToggle = true;
        try
        {
            PrivacyModeToggle.IsOn = ViewModel.PrivacyModeEnabled;
        }
        finally
        {
            _suppressPrivacyToggle = false;
        }
    }

    private void SyncSendToToggleFromViewModel()
    {
        _suppressSendToToggle = true;
        try
        {
            SendToIntegrationToggle.IsOn = ViewModel.SendToIntegrationEnabled;
        }
        finally
        {
            _suppressSendToToggle = false;
        }
    }

    private void OnSendToIntegrationToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressSendToToggle)
        {
            return;
        }

        bool requestedOn = SendToIntegrationToggle.IsOn;
        if (requestedOn == ViewModel.SendToIntegrationEnabled)
        {
            return;
        }

        if (!ViewModel.TrySetSendToIntegration(requestedOn))
        {
            SyncSendToToggleFromViewModel();
        }
    }

    private void OnPagePreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Escape)
        {
            return;
        }

        // First Escape reverts unsaved server URL edit without leaving Settings;
        // second Escape returns to the active primary page (Linux parity).
        if (ViewModel.HasUnsavedServerEdit)
        {
            ViewModel.RevertServerUrlEdit();
            e.Handled = true;
            return;
        }

        e.Handled = true;
        ViewModel.RequestNavigateBack?.Invoke();
    }

    private void OnServerUrlKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && ViewModel.CanSaveServer)
        {
            _ = ViewModel.TrySaveServerUrl();
            e.Handled = true;
        }
    }

    private void OnSaveServerClick(object sender, RoutedEventArgs e)
    {
        _ = ViewModel.TrySaveServerUrl();
    }

    private void OnResetServerClick(object sender, RoutedEventArgs e)
    {
        _ = ViewModel.TryResetServerUrl();
    }

    private async void OnPrivacyModeToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressPrivacyToggle)
        {
            return;
        }

        if (_activePrivacyDialog is not null)
        {
            SyncPrivacyToggleFromViewModel();
            return;
        }

        bool requestedOn = PrivacyModeToggle.IsOn;
        if (!requestedOn)
        {
            // Turning OFF saves immediately with no confirmation dialog.
            if (!ViewModel.TrySetPrivacyMode(false))
            {
                SyncPrivacyToggleFromViewModel();
            }

            return;
        }

        if (XamlRoot is null)
        {
            // Fail closed: never persist Privacy Mode without showing the required
            // confirmation dialog.
            SyncPrivacyToggleFromViewModel();
            return;
        }

        // Turning ON requires explicit modal confirmation before persisting (Linux parity).
        ContentDialog dialog = new()
        {
            XamlRoot = XamlRoot,
            FlowDirection = FlowDirection,
            Title = ViewModel.Strings.PrivacyModeConfirmTitle,
            Content = ViewModel.Strings.PrivacyModeConfirmBody,
            PrimaryButtonText = ViewModel.Strings.PrivacyModeTurnOn,
            CloseButtonText = ViewModel.Strings.Cancel,
            DefaultButton = ContentDialogButton.Close,
        };
        _activePrivacyDialog = dialog;
        try
        {
            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                if (!ViewModel.TrySetPrivacyMode(true))
                {
                    SyncPrivacyToggleFromViewModel();
                }
            }
            else
            {
                SyncPrivacyToggleFromViewModel();
            }
        }
        catch (Exception)
        {
            // Ignore dialog cancellation when another modal or window close raced.
            SyncPrivacyToggleFromViewModel();
        }
        finally
        {
            if (ReferenceEquals(_activePrivacyDialog, dialog))
            {
                _activePrivacyDialog = null;
            }
        }
    }
}
