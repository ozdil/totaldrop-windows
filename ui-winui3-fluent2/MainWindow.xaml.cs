// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.ComponentModel;
using Microsoft.UI;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Input;
using Microsoft.UI.System;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using TotalDrop.WinUI.Interop;
using TotalDrop.WinUI.Services;
using TotalDrop.WinUI.ViewModels;
using TotalDrop.WinUI.Views;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage;
using Windows.System;
using Windows.System.UserProfile;
using Windows.UI;
using Windows.UI.ViewManagement;
using WinRT.Interop;

namespace TotalDrop.WinUI;

/// <summary>
/// Primary Windows 11 Fluent 2 window.
/// Configures <see cref="MicaBackdrop"/> with <see cref="DesktopAcrylicBackdrop"/>
/// fallback, custom <c>TitleBar</c>, live Windows System Accent Color and High
/// Contrast adaptation, and reduced-motion gating (<c>UISettings.AnimationsEnabled</c>)
/// per ADR 0016 and <c>totaldrop-core/docs/design.md</c>.
/// </summary>
public sealed partial class MainWindow : Window, INotifyPropertyChanged
{
    private readonly UISettings _uiSettings = new();
    private readonly AccessibilitySettings _accessibilitySettings = new();
    private readonly Microsoft.UI.Dispatching.DispatcherQueue _dispatcherQueue;
    private ThemeSettings? _themeSettings;
    private bool _subscribedColorValues;
    private bool _subscribedAdvancedEffects;
    private bool _subscribedAnimations;
    private bool _subscribedThemeSettings;
    private int _themeRefreshQueued;
    private readonly SettingsStore _settingsStore = new();
    private string _lastPrimaryTag = "send";
    private bool _sendMarkRunning;
    private bool _sendMarkDone;
    private bool _recvMarkRunning;
    private bool _recvMarkDone;
    private bool _brandMarkAnimating;
    private readonly object _routerLock = new();
    private readonly SemaphoreSlim _routerStreamGate = new(1, 1);
    private readonly WakeLockService _wakeLockService = new();
    private readonly WindowsTaskbar _taskbar = new();
    private readonly NotificationService _notificationService;
    private AppWindow? _appWindow;
    private WindowBounds? _lastRestoredBounds;
    private nint _hwnd;
    private uint _lastWindowDpi;
    private ContentDialog? _activeCloseDialog;
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _sessionPollTimer;
    private ulong _routerId;
    private uint _sessionId;
    private bool _isWindowActive = true;
    private bool _hasUnseenBackgroundFailure;
    private bool _lastLifecycleHadFailure;
    private bool _isClosed;
    private bool _closingConfirmed;
    private bool _isBusyNoticeOpen;
    private string _busyNoticeMessage = string.Empty;

    /// <summary>
    /// Upper bound for a single incoming shell selection (drag-and-drop, clipboard,
    /// Ctrl+O, Explorer fallback). Mirrors the Rust activation router limit so an
    /// oversized hostile selection is rejected before any per-item file stat work.
    /// </summary>
    private const int MaxIncomingSelectionItems = 10_000;

    private bool _isPastingClipboard;
    private bool _isOpeningShortcutPicker;
    private bool _isOpeningReceivedFolder;

    public UiStringsViewModel Strings { get; } = new();

    public SendViewModel SendVm { get; }

    public ReceiveViewModel ReceiveVm { get; }

    public SettingsViewModel SettingsVm { get; }

    public string SendTabTitle => Strings.SendTitle;

    public string ReceiveTabTitle => Strings.ReceiveTitle;

    public bool AnimationsAllowed => _uiSettings.AnimationsEnabled;

    public uint SessionId => _sessionId;

    public bool IsClosed => _isClosed;

    public bool HasActiveTransfer => SendVm.IsTransferRunning || ReceiveVm.IsTransferRunning;

    public bool IsBusyNoticeOpen
    {
        get => _isBusyNoticeOpen;
        set
        {
            if (_isBusyNoticeOpen != value)
            {
                _isBusyNoticeOpen = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsBusyNoticeOpen)));
            }
        }
    }

    public string BusyNoticeMessage
    {
        get => _busyNoticeMessage;
        private set
        {
            if (_busyNoticeMessage != value)
            {
                _busyNoticeMessage = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(BusyNoticeMessage)));
            }
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public MainWindow()
    {
        _dispatcherQueue = DispatcherQueue;
        _notificationService = new NotificationService(argument =>
        {
            if (_isClosed)
            {
                return;
            }

            try
            {
                _dispatcherQueue.TryEnqueue(() =>
                {
                    if (!_isClosed)
                    {
                        HandleNotificationActivation(argument);
                    }
                });
            }
            catch (Exception)
            {
                // Ignore shutdown races if the DispatcherQueue has already closed.
            }
        });

        SendVm = new SendViewModel(Strings, _settingsStore);
        ReceiveVm = new ReceiveViewModel(Strings, _settingsStore);
        SettingsVm = new SettingsViewModel(Strings, _settingsStore);

        SendVm.BrandMarkStateChanged = UpdateSendBrandMarkState;
        ReceiveVm.BrandMarkStateChanged = UpdateReceiveBrandMarkState;
        SendVm.TransferLifecycleChanged = OnTransferLifecycleChanged;
        ReceiveVm.TransferLifecycleChanged = OnTransferLifecycleChanged;
        SendVm.TransferProgressUpdated = RefreshTaskbarProgress;
        ReceiveVm.TransferProgressUpdated = RefreshTaskbarProgress;
        SendVm.BackgroundNotificationReady = OnBackgroundNotificationReady;
        ReceiveVm.BackgroundNotificationReady = OnBackgroundNotificationReady;
        SendVm.SessionPollingRequested = EnsureSessionPollingStarted;
        ReceiveVm.SessionPollingRequested = EnsureSessionPollingStarted;
        SettingsVm.RequestNavigateBack = NavigateBackFromSettings;

        InitializeComponent();

        ConfigureCustomTitleBar();
        ConfigureFluentBackdrop();
        InitializeSessionAndRouter();
        ApplyLocalizationAndFlowDirection();
        UpdateTitleBarCaptionColors();
        _notificationService.Register();

        // Live theme, Accent Color, High Contrast, and OS motion/effects listeners without restart (ADR 0016).
        // Use WinAppSDK ThemeSettings.Changed instead of UWP AccessibilitySettings.HighContrastChanged,
        // which requires CoreWindow and throws COMException in WinUI 3 desktop apps.
        SubscribeSystemSettingEvents();
        Activated += OnWindowActivated;
        RootShellGrid.ActualThemeChanged += OnRootActualThemeChanged;
        ShellNavigation.Loaded += OnShellNavigationLoaded;

        NavigateToSend();
    }

    private bool IsHighContrast
    {
        get
        {
            if (_themeSettings is not null)
            {
                try
                {
                    return _themeSettings.HighContrast;
                }
                catch (Exception)
                {
                    // Fall back to AccessibilitySettings.HighContrast if ThemeSettings is unavailable.
                }
            }

            try
            {
                return _accessibilitySettings.HighContrast;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }

    private void SubscribeSystemSettingEvents()
    {
        try
        {
            _uiSettings.ColorValuesChanged += OnSystemColorsChanged;
            _subscribedColorValues = true;
        }
        catch (Exception)
        {
            // Ignore shell environments that do not expose UISettings events.
        }

        try
        {
            _uiSettings.AdvancedEffectsEnabledChanged += OnSystemEffectsChanged;
            _subscribedAdvancedEffects = true;
        }
        catch (Exception)
        {
            // Ignore shell environments that do not expose UISettings events.
        }

        try
        {
            _uiSettings.AnimationsEnabledChanged += OnSystemAnimationsEnabledChanged;
            _subscribedAnimations = true;
        }
        catch (Exception)
        {
            // Ignore shell environments that do not expose UISettings events.
        }

        if (_themeSettings is not null)
        {
            try
            {
                _themeSettings.Changed += OnThemeSettingsChanged;
                _subscribedThemeSettings = true;
            }
            catch (Exception)
            {
                // Ignore if window-bound ThemeSettings notifications are unavailable.
            }
        }
    }

    private void ConfigureCustomTitleBar()
    {
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        nint hwnd = WindowNative.GetWindowHandle(this);
        _hwnd = hwnd;
        Microsoft.UI.WindowId windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        try
        {
            _themeSettings = ThemeSettings.CreateForWindowId(windowId);
        }
        catch (Exception)
        {
            _themeSettings = null;
        }

        AppWindow appWindow = AppWindow.GetFromWindowId(windowId);
        _appWindow = appWindow;
        appWindow.Closing += OnAppWindowClosing;
        appWindow.Changed += OnAppWindowChanged;

        string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "TotalDrop.ico");
        if (File.Exists(iconPath))
        {
            try
            {
                appWindow.SetIcon(iconPath);
            }
            catch (Exception)
            {
                // Ignore non-fatal shell icon errors in headless/unpackaged environments.
            }
        }

        uint initialDpi = QueryWindowDpi(hwnd);
        ApplyInitialWindowBounds(appWindow, windowId, initialDpi / 96.0);

        uint settledDpi = QueryWindowDpi(hwnd);
        _lastWindowDpi = settledDpi;
        ApplyMinimumWindowSize(appWindow, windowId, settledDpi / 96.0);

        if (AppWindowTitleBar.IsCustomizationSupported())
        {
            appWindow.TitleBar.ExtendsContentIntoTitleBar = true;
            appWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        }

        UpdateTitleBarInsets();
    }

    private static uint QueryWindowDpi(nint hwnd)
    {
        if (hwnd != 0 && OperatingSystem.IsWindows())
        {
            try
            {
                uint dpi = NativeBridge.GetDpiForWindow(hwnd);
                if (dpi >= 96)
                {
                    return dpi;
                }
            }
            catch (Exception)
            {
                // Fall back to standard 96 DPI (1.0x).
            }
        }

        return 96;
    }

    private static double QueryDpiScale(nint hwnd, double fallback)
    {
        if (!OperatingSystem.IsWindows() || hwnd == 0)
        {
            return fallback;
        }

        try
        {
            uint dpi = NativeBridge.GetDpiForWindow(hwnd);
            return dpi >= 96 ? dpi / 96.0 : fallback;
        }
        catch (Exception)
        {
            return fallback;
        }
    }

    private void ApplyMinimumWindowSize(AppWindow appWindow, Microsoft.UI.WindowId windowId, double dpiScale)
    {
        try
        {
            if (appWindow.Presenter is not OverlappedPresenter presenter)
            {
                return;
            }

            WindowRect? workArea = null;
            DisplayArea? displayArea = DisplayArea.GetFromWindowId(windowId, DisplayAreaFallback.Primary);
            if (displayArea is not null)
            {
                RectInt32 wa = displayArea.WorkArea;
                workArea = new WindowRect(wa.X, wa.Y, wa.Width, wa.Height);
            }

            (int minW, int minH) = WindowBoundsPlanner.ComputeMinimumSize(dpiScale, workArea);
            presenter.PreferredMinimumWidth = minW;
            presenter.PreferredMinimumHeight = minH;
        }
        catch (Exception)
        {
            // Ignore non-fatal presenter constraint errors.
        }
    }

    /// <summary>
    /// Refreshes DPI-scaled minimum window constraints on monitor switches and
    /// caches the latest restored placement so closing while maximized or
    /// minimized still persists the user's normal window rectangle.
    /// </summary>
    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (_isClosed || !(args.DidPositionChange || args.DidSizeChange || args.DidPresenterChange))
        {
            return;
        }

        if (args.DidPositionChange || args.DidSizeChange)
        {
            uint dpi = QueryWindowDpi(_hwnd);
            if (dpi != _lastWindowDpi)
            {
                _lastWindowDpi = dpi;
                ApplyMinimumWindowSize(sender, sender.Id, dpi / 96.0);
            }

            UpdateTitleBarInsets();
        }

        try
        {
            if (sender.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Restored })
            {
                PointInt32 pos = sender.Position;
                SizeInt32 size = sender.Size;
                WindowBounds current = new(pos.X, pos.Y, size.Width, size.Height);
                if (WindowBoundsPlanner.IsValidSavedBounds(current))
                {
                    _lastRestoredBounds = current;
                }
            }
        }
        catch (Exception)
        {
            // Ignore transient presenter queries during teardown.
        }
    }

    private void ApplyInitialWindowBounds(AppWindow appWindow, Microsoft.UI.WindowId windowId, double dpiScale)
    {
        WindowBounds? saved = _settingsStore.CurrentWindowBounds;
        try
        {
            DisplayArea? displayArea = saved is WindowBounds sb
                ? DisplayArea.GetFromRect(new RectInt32(sb.X, sb.Y, sb.Width, sb.Height), DisplayAreaFallback.Primary)
                : DisplayArea.GetFromWindowId(windowId, DisplayAreaFallback.Primary);

            if (displayArea is not null)
            {
                RectInt32 wa = displayArea.WorkArea;
                WindowRect workArea = new(wa.X, wa.Y, wa.Width, wa.Height);
                WindowBounds clamped = WindowBoundsPlanner.ClampToWorkArea(saved, workArea, dpiScale);
                if (saved.HasValue)
                {
                    // Mixed-DPI restore: move onto the target monitor first so the
                    // window adopts that monitor's DPI, then re-clamp with the new
                    // scale and Resize (avoiding MoveAndResize cross-DPI rescaling).
                    appWindow.Move(new PointInt32(clamped.X, clamped.Y));
                    double targetScale = QueryDpiScale(_hwnd, dpiScale);
                    if (Math.Abs(targetScale - dpiScale) > 0.001)
                    {
                        WindowBounds reClamped = WindowBoundsPlanner.ClampToWorkArea(saved, workArea, targetScale);
                        if (reClamped.X != clamped.X || reClamped.Y != clamped.Y)
                        {
                            appWindow.Move(new PointInt32(reClamped.X, reClamped.Y));
                        }

                        clamped = reClamped;
                    }

                    appWindow.Resize(new SizeInt32(clamped.Width, clamped.Height));
                    _lastRestoredBounds = clamped;
                }
                else
                {
                    appWindow.Resize(new SizeInt32(clamped.Width, clamped.Height));
                }

                return;
            }
        }
        catch (Exception)
        {
            // Fall back to default DPI-scaled size if DisplayArea enumeration is unavailable.
        }

        (int width, int height) = WindowBoundsPlanner.ComputeDefaultSize(dpiScale);
        appWindow.Resize(new SizeInt32(width, height));
    }

    private void InitializeSessionAndRouter()
    {
        uint pid = (uint)Environment.ProcessId;
        uint sessionId = 0;
        if (OperatingSystem.IsWindows() && !NativeBridge.ProcessIdToSessionId(pid, out sessionId))
        {
            sessionId = 0;
        }

        _sessionId = sessionId;

        IReadOnlyList<string> preferredLanguages = GlobalizationPreferences.Languages;
        string joinedTags = string.Join(',', preferredLanguages);
        string regionTag = System.Globalization.CultureInfo.CurrentCulture.Name;

        try
        {
            string appVersion = NativeBridge.TryGetVersionInfo()?.AppVersion ?? FallbackAppVersion;
            lock (_routerLock)
            {
                _routerId = NativeBridge.TryCreateRouter(
                    _sessionId,
                    joinedTags,
                    regionTag,
                    appVersion,
                    _uiSettings.AnimationsEnabled);
                DrainRouterOutboxLocked();
            }
        }
        catch (DllNotFoundException)
        {
            // Design-time XAML preview fallback before Rust DLL is staged.
        }
    }

    /// <summary>
    /// Updates the custom title bar padding dynamically from AppWindow.TitleBar insets
    /// taking DPI scaling and LTR / RTL layout direction into account.
    /// </summary>
    private void UpdateTitleBarInsets()
    {
        if (_isClosed || _appWindow is null || !AppWindowTitleBar.IsCustomizationSupported())
        {
            return;
        }

        double scale = QueryDpiScale(_hwnd, 1.0);
        double leftInset = _appWindow.TitleBar.LeftInset / scale;
        double rightInset = _appWindow.TitleBar.RightInset / scale;

        bool isRtl = RootShellGrid.FlowDirection == FlowDirection.RightToLeft;
        double leadingPadding = Math.Max(isRtl ? rightInset : leftInset, 16);
        double trailingPadding = Math.Max(isRtl ? leftInset : rightInset, 16);

        AppTitleBar.Padding = new Thickness(leadingPadding, 0, trailingPadding, 0);
    }

    /// <summary>
    /// Selects <see cref="MicaBackdrop"/> on Windows 11, falls back to
    /// <see cref="DesktopAcrylicBackdrop"/> when Mica is unavailable, and clears
    /// translucent backdrops when effects are disabled or High Contrast is active
    /// so solid surfaces take precedence.
    /// </summary>
    private void ConfigureFluentBackdrop()
    {
        if (IsHighContrast || !_uiSettings.AdvancedEffectsEnabled)
        {
            if (SystemBackdrop is not null)
                SystemBackdrop = null;
            ApplySolidFallbackBackground(useSolidFallback: true);
            return;
        }

        if (MicaController.IsSupported())
        {
            if (SystemBackdrop is not MicaBackdrop)
            {
                SystemBackdrop = new MicaBackdrop { Kind = MicaKind.Base };
            }

            ApplySolidFallbackBackground(useSolidFallback: false);
        }
        else if (DesktopAcrylicController.IsSupported())
        {
            if (SystemBackdrop is not DesktopAcrylicBackdrop)
            {
                SystemBackdrop = new DesktopAcrylicBackdrop();
            }

            ApplySolidFallbackBackground(useSolidFallback: false);
        }
        else
        {
            if (SystemBackdrop is not null)
            {
                SystemBackdrop = null;
            }

            ApplySolidFallbackBackground(useSolidFallback: true);
        }
    }

    private void ApplySolidFallbackBackground(bool useSolidFallback)
    {
        string styleKey = useSolidFallback ? "SolidFallbackShellStyle" : "TransparentShellStyle";
        if (Application.Current?.Resources.TryGetValue(styleKey, out object? styleObj) == true
            && styleObj is Style targetStyle)
        {
            RootShellGrid.ClearValue(Panel.BackgroundProperty);
            if (!ReferenceEquals(RootShellGrid.Style, targetStyle))
            {
                RootShellGrid.Style = targetStyle;
            }

            return;
        }

        if (!useSolidFallback)
        {
            if (RootShellGrid.Background is not SolidColorBrush existing || existing.Color != Colors.Transparent)
            {
                RootShellGrid.Background = new SolidColorBrush(Colors.Transparent);
            }

            return;
        }

        if (TryResolveLiveThemeBrush("SolidBackgroundFillColorBaseBrush", out Brush? solidBrush)
            && solidBrush is not null)
        {
            RootShellGrid.Background = solidBrush;
        }
        else if (TryResolveLiveThemeBrush("ApplicationPageBackgroundThemeBrush", out Brush? pageBrush)
                 && pageBrush is not null)
        {
            RootShellGrid.Background = pageBrush;
        }
    }

    private bool TryResolveLiveThemeBrush(string resourceKey, out Brush? brush)
    {
        brush = null;
        string themeKey = IsHighContrast
            ? "HighContrast"
            : RootShellGrid.ActualTheme == ElementTheme.Dark
                ? "Dark"
                : "Light";

        return TryResolveThemeBrushFromDictionary(RootShellGrid.Resources, themeKey, resourceKey, out brush)
            || (Application.Current is not null
                && TryResolveThemeBrushFromDictionary(Application.Current.Resources, themeKey, resourceKey, out brush));
    }

    private static bool TryResolveThemeBrushFromDictionary(
        ResourceDictionary dictionary,
        string themeKey,
        string resourceKey,
        out Brush? brush)
    {
        brush = null;
        if (dictionary.ThemeDictionaries.TryGetValue(themeKey, out object? themeDictObj)
            && themeDictObj is ResourceDictionary themeDict
            && themeDict.TryGetValue(resourceKey, out object? themedVal)
            && themedVal is Brush themedBrush)
        {
            brush = themedBrush;
            return true;
        }

        if (dictionary.ThemeDictionaries.TryGetValue("Default", out object? defaultDictObj)
            && defaultDictObj is ResourceDictionary defaultDict
            && defaultDict.TryGetValue(resourceKey, out object? defaultVal)
            && defaultVal is Brush defaultBrush)
        {
            brush = defaultBrush;
            return true;
        }

        foreach (ResourceDictionary merged in dictionary.MergedDictionaries)
        {
            if (TryResolveThemeBrushFromDictionary(merged, themeKey, resourceKey, out brush))
            {
                return true;
            }
        }

        return false;
    }

    private const string FallbackAppVersion = "0.1.0-beta.1";

    private void ApplyLocalizationAndFlowDirection()
    {
        IReadOnlyList<string> preferredLanguages = GlobalizationPreferences.Languages;
        string joinedTags = string.Join(',', preferredLanguages);
        string regionTag = System.Globalization.CultureInfo.CurrentCulture.Name;

        try
        {
            string appVersion = NativeBridge.TryGetVersionInfo()?.AppVersion ?? FallbackAppVersion;
            BridgeUiBundleDto? bundle = null;
            lock (_routerLock)
            {
                if (_routerId != 0
                    && NativeBridge.TryUpdateRouterLocale(_routerId, joinedTags, regionTag, out BridgeUiBundleDto? routerBundle, out _))
                {
                    bundle = routerBundle;
                }

                DrainRouterOutboxLocked();
            }

            bundle ??= NativeBridge.TryResolveUiBundle(joinedTags, regionTag, appVersion);
            if (bundle is not null)
            {
                Strings.ApplyBundle(bundle, joinedTags);
                RootShellGrid.FlowDirection = bundle.FlowDirection == "RightToLeft"
                    ? FlowDirection.RightToLeft
                    : FlowDirection.LeftToRight;

                ApplySettingsItemLocalization();
                UpdateTitleBarInsets();

                SendVm.RefreshLocalizedDefaults();
                ReceiveVm.RefreshLocalizedDefaults();
                SettingsVm.RefreshDraftBanner();

                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(SendTabTitle)));
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ReceiveTabTitle)));
                _ = WindowsJumpListService.TryUpdateAsync(bundle);
                if (_settingsStore.SendToIntegrationEnabled)
                {
                    _ = WindowsSendToService.SyncAsync(enabled: true, localizedVerbName: bundle.ExplorerSendWith);
                }
            }
        }
        catch (DllNotFoundException)
        {
            // Design-time XAML preview fallback before Rust DLL is staged.
        }
    }

    private void OnShellNavigationLoaded(object sender, RoutedEventArgs e)
    {
        ApplySettingsItemLocalization();
        if (ContentFrame.CurrentSourcePageType == typeof(SettingsPage)
            && ShellNavigation.SettingsItem is not null)
        {
            ShellNavigation.SelectedItem = ShellNavigation.SettingsItem;
        }
    }

    private void ApplySettingsItemLocalization()
    {
        if (ShellNavigation.SettingsItem is NavigationViewItem settingsItem
            && !string.IsNullOrEmpty(Strings.SettingsTitle))
        {
            settingsItem.Content = Strings.SettingsTitle;
            AutomationProperties.SetName(settingsItem, Strings.SettingsTitle);
        }
    }

    public void UpdateBrandMarkState(bool isRunning, bool isDone)
    {
        _sendMarkRunning = isRunning;
        _sendMarkDone = isDone;
        _recvMarkRunning = isRunning;
        _recvMarkDone = isDone;
        RefreshBrandMarkVisual();
    }

    private void UpdateSendBrandMarkState(bool isRunning, bool isDone)
    {
        _sendMarkRunning = isRunning;
        _sendMarkDone = isDone;
        RefreshBrandMarkVisual();
    }

    private void UpdateReceiveBrandMarkState(bool isRunning, bool isDone)
    {
        _recvMarkRunning = isRunning;
        _recvMarkDone = isDone;
        RefreshBrandMarkVisual();
    }

    public void RefreshBrandMarkVisual()
    {
        bool anyRunning = _sendMarkRunning || _recvMarkRunning;
        bool anyDone = !anyRunning && (_sendMarkDone || _recvMarkDone);
        bool shouldAnimate = anyRunning && _uiSettings.AnimationsEnabled;
        if (shouldAnimate && !_brandMarkAnimating)
        {
            BrandMarkDoneDropletPath.Visibility = Visibility.Collapsed;
            BrandMarkDoneCheckPath.Visibility = Visibility.Collapsed;
            BrandMarkUpperPath.Visibility = Visibility.Visible;
            BrandMarkLowerPath.Visibility = Visibility.Visible;
            BeamPulseStoryboard.Begin();
            _brandMarkAnimating = true;
        }
        else if (!shouldAnimate)
        {
            if (_brandMarkAnimating)
            {
                BeamPulseStoryboard.Stop();
                _brandMarkAnimating = false;
            }

            BrandMarkUpperTranslate.X = 0;
            BrandMarkUpperTranslate.Y = 0;
            BrandMarkLowerTranslate.X = 0;
            BrandMarkLowerTranslate.Y = 0;

            if (anyDone)
            {
                BrandMarkUpperPath.Visibility = Visibility.Collapsed;
                BrandMarkLowerPath.Visibility = Visibility.Collapsed;
                BrandMarkDoneDropletPath.Visibility = Visibility.Visible;
                BrandMarkDoneCheckPath.Visibility = Visibility.Visible;
            }
            else
            {
                BrandMarkUpperPath.Visibility = Visibility.Visible;
                BrandMarkLowerPath.Visibility = Visibility.Visible;
                BrandMarkDoneDropletPath.Visibility = Visibility.Collapsed;
                BrandMarkDoneCheckPath.Visibility = Visibility.Collapsed;
            }
        }
    }

    public void EnsureSessionPollingStarted()
    {
        if (SendVm.ActiveSessionId == 0 && ReceiveVm.ActiveSessionId == 0)
        {
            StopSessionPolling();
            return;
        }

        if (_sessionPollTimer is null)
        {
            _sessionPollTimer = DispatcherQueue.CreateTimer();
            _sessionPollTimer.Interval = TimeSpan.FromMilliseconds(80);
            _sessionPollTimer.Tick += OnSessionPollTimerTick;
        }

        if (!_sessionPollTimer.IsRunning)
        {
            _sessionPollTimer.Start();
        }
    }

    private void StopSessionPolling()
    {
        _sessionPollTimer?.Stop();
    }

    private void OnSessionPollTimerTick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
    {
        PollActiveSessionsOnce();
    }

    private void FailSendSessionOnPollError(ulong sendSid, string technicalEnglish)
    {
        if (ContentFrame.Content is SendPage loadedSend)
        {
            loadedSend.DismissCancelDialog();
        }

        ShutdownSessionHandle(sendSid);
        SendVm.ActiveSessionId = 0;
        if (SendVm.IsTransferRunning)
        {
            SendVm.ApplySessionEvent(new SessionEventDto(
                Event: "failed",
                Summary: Strings.ErrorOther,
                TechnicalEnglish: technicalEnglish));
        }
    }

    private void FailReceiveSessionOnPollError(ulong recvSid, string technicalEnglish)
    {
        if (ContentFrame.Content is ReceivePage loadedRecv)
        {
            loadedRecv.DismissCancelDialog();
        }

        ShutdownSessionHandle(recvSid);
        ReceiveVm.ActiveSessionId = 0;
        if (ReceiveVm.IsTransferRunning)
        {
            ReceiveVm.ApplySessionEvent(new SessionEventDto(
                Event: "failed",
                Summary: Strings.ErrorOther,
                TechnicalEnglish: technicalEnglish));
        }
    }

    private void PollActiveSessionsOnce()
    {
        if (_isClosed)
        {
            StopSessionPolling();
            return;
        }

        try
        {
            ulong sendSid = SendVm.ActiveSessionId;
            if (sendSid != 0)
            {
                if (!NativeBridge.TryPollSessionEvents(sendSid, out List<SessionEventDto> sendEvents, out BridgeErrorDto? sendErr))
                {
                    FailSendSessionOnPollError(sendSid, sendErr?.Message ?? "send session poll failed");
                }
                else
                {
                    foreach (SessionEventDto ev in sendEvents)
                    {
                        SendVm.ApplySessionEvent(ev);
                        if (ev.Event is "done" or "failed")
                        {
                            if (ContentFrame.Content is SendPage loadedSend)
                            {
                                loadedSend.DismissCancelDialog();
                            }

                            DestroySessionHandleOnly(sendSid);
                            SendVm.ActiveSessionId = 0;
                            break;
                        }
                    }
                }
            }

            ulong recvSid = ReceiveVm.ActiveSessionId;
            if (recvSid != 0)
            {
                if (!NativeBridge.TryPollSessionEvents(recvSid, out List<SessionEventDto> recvEvents, out BridgeErrorDto? recvErr))
                {
                    FailReceiveSessionOnPollError(recvSid, recvErr?.Message ?? "receive session poll failed");
                }
                else
                {
                    foreach (SessionEventDto ev in recvEvents)
                    {
                        ReceiveVm.ApplySessionEvent(ev);
                        if (ev.Event is "done" or "declined" or "failed")
                        {
                            if (ContentFrame.Content is ReceivePage loadedRecv)
                            {
                                loadedRecv.DismissCancelDialog();
                            }

                            DestroySessionHandleOnly(recvSid);
                            ReceiveVm.ActiveSessionId = 0;
                            break;
                        }
                    }
                }
            }

            NotifyActivePageKoseAnimation();
            RefreshTaskbarProgress();

            if (SendVm.ActiveSessionId == 0 && ReceiveVm.ActiveSessionId == 0)
            {
                StopSessionPolling();
            }
        }
        catch (DllNotFoundException)
        {
            if (SendVm.ActiveSessionId != 0 || SendVm.IsTransferRunning)
            {
                FailSendSessionOnPollError(SendVm.ActiveSessionId, "totaldrop_windows_ffi.dll not available");
            }

            if (ReceiveVm.ActiveSessionId != 0 || ReceiveVm.IsTransferRunning)
            {
                FailReceiveSessionOnPollError(ReceiveVm.ActiveSessionId, "totaldrop_windows_ffi.dll not available");
            }

            OnTransferLifecycleChanged();
            NotifyActivePageKoseAnimation();
            StopSessionPolling();
        }
        catch (Exception ex)
        {
            string reason = string.IsNullOrWhiteSpace(ex.Message)
                ? ex.GetType().Name
                : $"{ex.GetType().Name}: {ex.Message}";
            if (SendVm.ActiveSessionId != 0 || SendVm.IsTransferRunning)
            {
                FailSendSessionOnPollError(SendVm.ActiveSessionId, reason);
            }

            if (ReceiveVm.ActiveSessionId != 0 || ReceiveVm.IsTransferRunning)
            {
                FailReceiveSessionOnPollError(ReceiveVm.ActiveSessionId, reason);
            }

            OnTransferLifecycleChanged();
            NotifyActivePageKoseAnimation();
            StopSessionPolling();
        }
    }

    private void NotifyActivePageKoseAnimation()
    {
        if (ContentFrame.Content is SendPage sendPage)
        {
            sendPage.RefreshKoseAnimation();
        }
        else if (ContentFrame.Content is ReceivePage receivePage)
        {
            receivePage.RefreshKoseAnimation();
        }
    }

    public void ShutdownActiveSessions()
    {
        StopSessionPolling();
        DismissActiveCloseDialog();

        if (ContentFrame.Content is SendPage sendPage)
        {
            sendPage.ShutdownSession();
        }
        else if (ContentFrame.Content is ReceivePage receivePage)
        {
            receivePage.ShutdownSession();
        }
        else if (ContentFrame.Content is SettingsPage settingsPage)
        {
            settingsPage.DismissPrivacyDialog();
        }

        ShutdownSessionHandle(SendVm.ActiveSessionId);
        SendVm.ActiveSessionId = 0;

        ShutdownSessionHandle(ReceiveVm.ActiveSessionId);
        ReceiveVm.ActiveSessionId = 0;

        UpdateBrandMarkState(isRunning: false, isDone: false);
        _taskbar.ApplyProgress(_hwnd, TaskbarProgressSnapshot.None);
    }

    public void DisposeSystemIntegrations()
    {
        _isClosed = true;

        if (_subscribedColorValues)
        {
            _subscribedColorValues = false;
            try
            {
                _uiSettings.ColorValuesChanged -= OnSystemColorsChanged;
            }
            catch (Exception)
            {
                // Ignore teardown errors if the shell settings broker already exited.
            }
        }

        if (_subscribedAdvancedEffects)
        {
            _subscribedAdvancedEffects = false;
            try
            {
                _uiSettings.AdvancedEffectsEnabledChanged -= OnSystemEffectsChanged;
            }
            catch (Exception)
            {
                // Ignore teardown errors if the shell settings broker already exited.
            }
        }

        if (_subscribedAnimations)
        {
            _subscribedAnimations = false;
            try
            {
                _uiSettings.AnimationsEnabledChanged -= OnSystemAnimationsEnabledChanged;
            }
            catch (Exception)
            {
                // Ignore teardown errors if the shell settings broker already exited.
            }
        }

        if (_themeSettings is not null)
        {
            if (_subscribedThemeSettings)
            {
                _subscribedThemeSettings = false;
                try
                {
                    _themeSettings.Changed -= OnThemeSettingsChanged;
                }
                catch (Exception)
                {
                    // Ignore teardown errors if the window is already being destroyed.
                }
            }

            _themeSettings = null;
        }

        Activated -= OnWindowActivated;
        RootShellGrid.ActualThemeChanged -= OnRootActualThemeChanged;
        ShellNavigation.Loaded -= OnShellNavigationLoaded;

        if (_brandMarkAnimating)
        {
            BeamPulseStoryboard.Stop();
            _brandMarkAnimating = false;
        }

        if (ContentFrame.Content is SendPage sendPage)
        {
            sendPage.StopTrackingBindings();
        }
        else if (ContentFrame.Content is ReceivePage receivePage)
        {
            receivePage.StopTrackingBindings();
        }
        else if (ContentFrame.Content is SettingsPage settingsPage)
        {
            settingsPage.StopTrackingBindings();
        }

        if (_sessionPollTimer is not null)
        {
            _sessionPollTimer.Stop();
            _sessionPollTimer.Tick -= OnSessionPollTimerTick;
            _sessionPollTimer = null;
        }

        if (_appWindow is not null)
        {
            _appWindow.Closing -= OnAppWindowClosing;
            _appWindow.Changed -= OnAppWindowChanged;
            _appWindow = null;
        }

        DismissActiveCloseDialog();
        _taskbar.ApplyProgress(_hwnd, TaskbarProgressSnapshot.None);
        _taskbar.Dispose();
        _wakeLockService.Dispose();
        WindowsShareSheet.Detach();
        DestroyRouterHandle();
        _notificationService.Dispose();
        _routerStreamGate.Dispose();
    }

    private void DestroyRouterHandle()
    {
        ulong idToDestroy;
        lock (_routerLock)
        {
            idToDestroy = _routerId;
            _routerId = 0;
        }

        if (idToDestroy != 0)
        {
            try
            {
                _ = NativeBridge.TryDestroyRouter(idToDestroy);
            }
            catch (DllNotFoundException)
            {
                // Design-time preview fallback.
            }
        }
    }

    private static void DestroySessionHandleOnly(ulong sessionId)
    {
        if (sessionId == 0)
        {
            return;
        }

        try
        {
            _ = NativeBridge.SessionDestroy(sessionId);
        }
        catch (DllNotFoundException)
        {
            // Design-time preview fallback.
        }
    }

    private static void ShutdownSessionHandle(ulong sessionId)
    {
        if (sessionId == 0)
        {
            return;
        }

        try
        {
            _ = NativeBridge.SessionCancel(sessionId);
            _ = NativeBridge.SessionDestroy(sessionId);
        }
        catch (DllNotFoundException)
        {
            // Design-time preview fallback.
        }
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_closingConfirmed || !HasActiveTransfer)
        {
            TryPersistWindowBounds(sender);
            return;
        }

        args.Cancel = true;
        _ = ShowCloseConfirmationDialogAsync();
    }

    private void TryPersistWindowBounds(AppWindow appWindow)
    {
        try
        {
            WindowBounds? toSave = _lastRestoredBounds;
            if (appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Restored })
            {
                PointInt32 pos = appWindow.Position;
                SizeInt32 size = appWindow.Size;
                toSave = new WindowBounds(pos.X, pos.Y, size.Width, size.Height);
            }

            if (toSave is WindowBounds bounds)
            {
                _ = _settingsStore.TrySaveWindowBounds(bounds);
            }
        }
        catch (Exception)
        {
            // Ignore non-fatal window bounds query/storage errors during shutdown.
        }
    }

    /// <summary>
    /// Programmatic <see cref="Window.Close"/> does not raise
    /// <see cref="AppWindow.Closing"/>, so persist placement explicitly first.
    /// </summary>
    private void CloseAfterConfirmation()
    {
        _closingConfirmed = true;
        if (_appWindow is not null)
        {
            TryPersistWindowBounds(_appWindow);
        }

        Close();
    }

    private async Task ShowCloseConfirmationDialogAsync()
    {
        if (_activeCloseDialog is not null || _isClosed)
        {
            return;
        }

        if (ContentFrame.Content is SendPage sendPage)
        {
            await sendPage.DismissCancelDialogAsync();
        }
        else if (ContentFrame.Content is ReceivePage receivePage)
        {
            await receivePage.DismissCancelDialogAsync();
        }
        else if (ContentFrame.Content is SettingsPage settingsPage)
        {
            await settingsPage.DismissPrivacyDialogAsync();
        }

        if (_isClosed)
        {
            return;
        }

        if (!HasActiveTransfer)
        {
            CloseAfterConfirmation();
            return;
        }

        if (RootShellGrid.XamlRoot is null)
        {
            CloseAfterConfirmation();
            return;
        }

        ContentDialog dialog = new()
        {
            XamlRoot = RootShellGrid.XamlRoot,
            FlowDirection = RootShellGrid.FlowDirection,
            Title = Strings.CancelTransferTitle,
            Content = Strings.CancelTransferBody,
            PrimaryButtonText = Strings.Stop,
            CloseButtonText = Strings.KeepGoing,
            DefaultButton = ContentDialogButton.Close,
        };
        _activeCloseDialog = dialog;
        try
        {
            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary && HasActiveTransfer)
            {
                CloseAfterConfirmation();
            }
        }
        catch (Exception)
        {
            // Ignore dialog cancellation when another system modal or close raced.
        }
        finally
        {
            if (ReferenceEquals(_activeCloseDialog, dialog))
            {
                _activeCloseDialog = null;
            }
        }
    }

    private void DismissActiveCloseDialog()
    {
        _activeCloseDialog?.Hide();
        _activeCloseDialog = null;
    }

    private void OnTransferLifecycleChanged()
    {
        _wakeLockService.UpdateStages(
            SendVm.ToLifecycleStage(),
            ReceiveVm.ToLifecycleStage(),
            Strings.KeepAwakeReason);

        SyncRouterActivityState();
        TrackBackgroundFailure();
        RefreshTaskbarProgress();

        // Linux Main.qml:201 parity: auto-dismiss close dialog if transfer reached terminal state.
        if (!HasActiveTransfer && _activeCloseDialog is not null)
        {
            DismissActiveCloseDialog();
        }
    }

    /// <summary>
    /// Latches a failure that occurred while TotalDrop was in the background so
    /// the taskbar shows red only for failures the user has not seen yet.
    /// </summary>
    private void TrackBackgroundFailure()
    {
        bool anyFailed = SendVm.ToLifecycleStage() == TransferLifecycleStage.Failed
            || ReceiveVm.ToLifecycleStage() == TransferLifecycleStage.Failed;
        if (!anyFailed)
        {
            _hasUnseenBackgroundFailure = false;
        }
        else if (!_lastLifecycleHadFailure && !_isWindowActive)
        {
            _hasUnseenBackgroundFailure = true;
        }

        _lastLifecycleHadFailure = anyFailed;
    }

    private void RefreshTaskbarProgress()
    {
        if (_isClosed || _hwnd == 0)
        {
            return;
        }

        TaskbarProgressSnapshot snapshot = TaskbarProgressPlanner.Compute(
            SendVm.ToLifecycleStage(),
            SendVm.DoneBytes,
            SendVm.TotalBytes,
            ReceiveVm.ToLifecycleStage(),
            ReceiveVm.DoneBytes,
            ReceiveVm.TotalBytes,
            _isWindowActive,
            _hasUnseenBackgroundFailure);
        _taskbar.ApplyProgress(_hwnd, snapshot);
    }

    private void OnBackgroundNotificationReady(NotificationEventInput input)
    {
        NotificationEventInput resolved = input with { WindowActive = _isWindowActive };
        _notificationService.Notify(resolved, Strings);
        if (!_isClosed && _hwnd != 0 && TaskbarProgressPlanner.ShouldFlashAttention(resolved))
        {
            _taskbar.FlashAttention(_hwnd);
        }
    }

    private WindowsActivityStateDto ComputeWindowActivityState()
    {
        if (SendVm.Phase == SendPhase.Transferring)
        {
            return WindowsActivityStateDto.Transferring(SendVm.DoneBytes, SendVm.TotalBytes);
        }

        if (ReceiveVm.Phase == ReceivePhase.Transferring)
        {
            return WindowsActivityStateDto.Transferring(ReceiveVm.DoneBytes, ReceiveVm.TotalBytes);
        }

        if (ReceiveVm.Phase == ReceivePhase.Offer)
        {
            return WindowsActivityStateDto.OfferPromptPending;
        }

        if (ReceiveVm.Phase == ReceivePhase.Connecting)
        {
            return WindowsActivityStateDto.ConnectingReceive(ReceiveVm.ConnectingCode);
        }

        if (SendVm.Phase == SendPhase.Preparing)
        {
            return WindowsActivityStateDto.PreparingSend;
        }

        if (SendVm.Phase is SendPhase.Waiting or SendPhase.Connected)
        {
            return WindowsActivityStateDto.WaitingForPeer(SendVm.TransferCode);
        }

        if (ReceiveVm.IsReceivedTextVisible)
        {
            return WindowsActivityStateDto.ShowingTextNote;
        }

        return WindowsActivityStateDto.Idle;
    }

    private void SyncRouterActivityState()
    {
        WindowsActivityStateDto state = ComputeWindowActivityState();
        try
        {
            lock (_routerLock)
            {
                if (_routerId != 0)
                {
                    _ = NativeBridge.TrySetRouterActivity(_routerId, state, out _, out _);
                    DrainRouterOutboxLocked();
                }
            }
        }
        catch (DllNotFoundException)
        {
            // Design-time preview fallback.
        }
    }

    private void SyncRouterAnimationsEnabled()
    {
        bool enabled = _uiSettings.AnimationsEnabled;
        try
        {
            lock (_routerLock)
            {
                if (_routerId != 0)
                {
                    _ = NativeBridge.TrySetRouterAnimations(_routerId, enabled, out _, out _);
                    DrainRouterOutboxLocked();
                }
            }
        }
        catch (DllNotFoundException)
        {
            // Design-time preview fallback.
        }
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (_isClosed)
        {
            return;
        }

        _isWindowActive = args.WindowActivationState != WindowActivationState.Deactivated;
        WindowTitleText.Opacity = _isWindowActive ? 1.0 : 0.5;
        UpdateTitleBarInsets();
        if (_isWindowActive)
        {
            _hasUnseenBackgroundFailure = false;
            _taskbar.ClearAttentionFlash(_hwnd);

            // Re-send state in case Explorer restarted while we were in the background.
            _taskbar.InvalidateCache();
        }

        SyncRouterAnimationsEnabled();
        RefreshBrandMarkVisual();
        NotifyActivePageKoseAnimation();
        RefreshTaskbarProgress();
    }

    private void ScheduleThemeVisualRefresh()
    {
        if (_isClosed)
        {
            return;
        }

        if (Interlocked.Exchange(ref _themeRefreshQueued, 1) != 0)
        {
            return;
        }

        try
        {
            if (!_dispatcherQueue.TryEnqueue(() =>
            {
                Interlocked.Exchange(ref _themeRefreshQueued, 0);
                if (_isClosed)
                {
                    return;
                }

                try
                {
                    ConfigureFluentBackdrop();
                    UpdateTitleBarCaptionColors();
                    RefreshBrandMarkVisual();
                }
                catch (Exception)
                {
                    // Ignore transient WinUI/DWM errors during live OS theme transitions.
                }
            }))
            {
                Interlocked.Exchange(ref _themeRefreshQueued, 0);
            }
        }
        catch (Exception)
        {
            Interlocked.Exchange(ref _themeRefreshQueued, 0);
        }
    }

    private void OnRootActualThemeChanged(FrameworkElement sender, object args)
    {
        // Defer backdrop & caption updates off the synchronous ActualThemeChanged walk:
        // replacing Window.SystemBackdrop synchronously inside Microsoft.UI.Xaml.dll's
        // theme-change broadcast triggers a use-after-free (0xc0000005).
        ScheduleThemeVisualRefresh();
    }

    private void OnSystemColorsChanged(UISettings sender, object args)
    {
        ScheduleThemeVisualRefresh();
    }

    private void OnSystemEffectsChanged(UISettings sender, object args)
    {
        if (_isClosed)
        {
            return;
        }

        try
        {
            _dispatcherQueue.TryEnqueue(() =>
            {
                if (_isClosed)
                {
                    return;
                }

                try
                {
                    ConfigureFluentBackdrop();
                    SyncRouterAnimationsEnabled();
                    RefreshBrandMarkVisual();
                    NotifyActivePageKoseAnimation();
                }
                catch (Exception)
                {
                    // Ignore transient WinUI/DWM errors during live OS effects transitions.
                }
            });
        }
        catch (Exception)
        {
            // Ignore shutdown races if the DispatcherQueue has already closed.
        }
    }

    private void OnSystemAnimationsEnabledChanged(
        UISettings sender,
        UISettingsAnimationsEnabledChangedEventArgs args)
    {
        OnSystemEffectsChanged(sender, args);
    }

    private void OnThemeSettingsChanged(ThemeSettings sender, object args)
    {
        ScheduleThemeVisualRefresh();
    }

    /// <summary>
    /// Synchronizes WinUI 3 caption buttons (Minimize / Maximize / Close) with
    /// the live Windows Light, Dark, or High Contrast palette and system Accent
    /// Color (ADR 0016).
    /// </summary>
    private void UpdateTitleBarCaptionColors()
    {
        if (_isClosed || !AppWindowTitleBar.IsCustomizationSupported())
        {
            return;
        }

        try
        {
            AppWindow appWindow = _appWindow
                ?? AppWindow.GetFromWindowId(Win32Interop.GetWindowIdFromWindow(WindowNative.GetWindowHandle(this)));
            AppWindowTitleBar titleBar = appWindow.TitleBar;

            titleBar.ButtonBackgroundColor = Colors.Transparent;
            titleBar.ButtonInactiveBackgroundColor = Colors.Transparent;

            if (IsHighContrast)
            {
                Color windowText = _uiSettings.UIElementColor(UIElementType.WindowText);
                Color highlight = _uiSettings.UIElementColor(UIElementType.Highlight);
                Color highlightText = _uiSettings.UIElementColor(UIElementType.HighlightText);
                Color grayText = _uiSettings.UIElementColor(UIElementType.GrayText);
                titleBar.ButtonForegroundColor = windowText;
                titleBar.ButtonInactiveForegroundColor = grayText;
                titleBar.ButtonHoverForegroundColor = highlightText;
                titleBar.ButtonHoverBackgroundColor = highlight;
                titleBar.ButtonPressedForegroundColor = highlightText;
                titleBar.ButtonPressedBackgroundColor = highlight;
                return;
            }

            bool isDark = RootShellGrid.ActualTheme == ElementTheme.Dark;
            Color fg = isDark ? Colors.White : Colors.Black;
            titleBar.ButtonForegroundColor = fg;
            titleBar.ButtonInactiveForegroundColor = isDark
                ? Color.FromArgb(0x99, 0xFF, 0xFF, 0xFF)
                : Color.FromArgb(0x99, 0x00, 0x00, 0x00);
            titleBar.ButtonHoverForegroundColor = fg;
            titleBar.ButtonHoverBackgroundColor = isDark
                ? Color.FromArgb(0x14, 0xFF, 0xFF, 0xFF)
                : Color.FromArgb(0x0B, 0x00, 0x00, 0x00);
            titleBar.ButtonPressedForegroundColor = fg;
            titleBar.ButtonPressedBackgroundColor = isDark
                ? Color.FromArgb(0x1E, 0xFF, 0xFF, 0xFF)
                : Color.FromArgb(0x14, 0x00, 0x00, 0x00);
        }
        catch (Exception)
        {
            // Ignore transient DWM caption color errors during theme switches or teardown.
        }
    }

    private void NavigateContentFrame(Type pageType, object parameter)
    {
        if (ContentFrame.CurrentSourcePageType != pageType)
        {
            ContentFrame.Navigate(pageType, parameter);
            if (ContentFrame.BackStack.Count > 0)
            {
                ContentFrame.BackStack.Clear();
            }
        }
    }

    private void NavigateToSend()
    {
        _lastPrimaryTag = "send";
        ShellNavigation.SelectedItem = NavSendItem;
        NavigateContentFrame(typeof(SendPage), SendVm);
    }

    private void NavigateToReceive()
    {
        _lastPrimaryTag = "receive";
        ShellNavigation.SelectedItem = NavReceiveItem;
        NavigateContentFrame(typeof(ReceivePage), ReceiveVm);
    }

    private void NavigateToSettings()
    {
        if (ShellNavigation.SettingsItem is not null)
        {
            ShellNavigation.SelectedItem = ShellNavigation.SettingsItem;
        }

        NavigateContentFrame(typeof(SettingsPage), SettingsVm);
    }

    private void OnNavigationSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
        {
            NavigateContentFrame(typeof(SettingsPage), SettingsVm);
            return;
        }

        if (args.SelectedItem is NavigationViewItem { Tag: string tag })
        {
            _lastPrimaryTag = tag;
            switch (tag)
            {
                case "send":
                    NavigateContentFrame(typeof(SendPage), SendVm);
                    break;
                case "receive":
                    NavigateContentFrame(typeof(ReceivePage), ReceiveVm);
                    break;
            }
        }
    }

    private void NavigateBackFromSettings()
    {
        if (_lastPrimaryTag == "receive")
        {
            NavigateToReceive();
        }
        else
        {
            NavigateToSend();
        }
    }

    public void BringToForeground()
    {
        if (_appWindow?.Presenter is OverlappedPresenter presenter
            && presenter.State == OverlappedPresenterState.Minimized)
        {
            presenter.Restore();
        }

        Activate();
    }

    public void HandleNotificationActivation(string? argument)
    {
        if (_isClosed)
        {
            return;
        }

        BringToForeground();
        if (NotificationPlanner.IsOpenFolderAction(argument))
        {
            _ = OpenLastReceivedFolderAsync();
        }
    }

    private async Task OpenLastReceivedFolderAsync()
    {
        if (_isClosed
            || _isOpeningReceivedFolder
            || ReceiveVm.Phase != ReceivePhase.Done
            || ReceiveVm.IsTextOffer
            || string.IsNullOrWhiteSpace(ReceiveVm.SavedToFolder))
        {
            return;
        }

        _isOpeningReceivedFolder = true;
        try
        {
            ShellRevealOutcome outcome = WindowsShellReveal.TryRevealItemsInFolder(
                ReceiveVm.SavedToFolder,
                ReceiveVm.PlacedItems,
                out string? validatedFolder);
            if (outcome == ShellRevealOutcome.FallbackFolderSafe && !string.IsNullOrEmpty(validatedFolder))
            {
                // Only folders that passed full path confinement are ever launched (SEC-01).
                _ = await Launcher.LaunchFolderPathAsync(validatedFolder);
            }
        }
        catch (Exception)
        {
            // Ignore shell launch errors if the folder was moved after transfer.
        }
        finally
        {
            _isOpeningReceivedFolder = false;
        }
    }

    public Task AcquireRouterStreamGateAsync(CancellationToken cancellationToken) =>
        _routerStreamGate.WaitAsync(cancellationToken);

    public void ReleaseRouterStreamGate()
    {
        try
        {
            _routerStreamGate.Release();
        }
        catch (ObjectDisposedException)
        {
            // Shutdown disposed the gate while background IPC loop exited.
        }
    }

    private static readonly TimeSpan LocalRouterGateTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Feeds raw Named Pipe bytes (or <see cref="ReadOnlySpan{T}.Empty"/> for
    /// 0-byte EOF flush) directly into Rust <c>WinUiWindowRouter</c>.
    /// </summary>
    public bool TryIngestNamedPipeChunk(ReadOnlySpan<byte> chunk, out RouterDecisionDto[] decisions)
    {
        decisions = [];
        try
        {
            lock (_routerLock)
            {
                if (_routerId == 0)
                {
                    return false;
                }

                try
                {
                    return NativeBridge.TryIngestRouterIpcBytes(_routerId, chunk, out decisions, out _);
                }
                finally
                {
                    DrainRouterOutboxLocked();
                }
            }
        }
        catch (DllNotFoundException)
        {
            return false;
        }
    }

    public async Task RouteShareTargetAsync(
        Func<Task<ShareTargetInput>> extractPayloadAsync,
        IShareOperationLifecycle lifecycle)
    {
        ShareTargetRouteResult result = await ShareTargetRouter.RouteAsync(
            extractPayloadAsync,
            lifecycle,
            ingestFrameAsync: IngestShareTargetFrameAsync,
            initiatorPid: (uint)Environment.ProcessId);

        if (result.Succeeded && result.Decisions.Length > 0)
        {
            ApplyRouterDecisions(result.Decisions);
        }
    }

    private async Task<ShareTargetRouteResult> IngestShareTargetFrameAsync(byte[] frame)
    {
        bool acquired = false;
        try
        {
            if (!await _routerStreamGate.WaitAsync(LocalRouterGateTimeout).ConfigureAwait(false))
            {
                return new ShareTargetRouteResult(
                    Succeeded: false,
                    Decisions: [],
                    Error: new BridgeErrorDto("router_gate_timeout", "errorOther", null, "router stream gate timed out"));
            }

            acquired = true;
            lock (_routerLock)
            {
                if (_routerId == 0)
                {
                    return new ShareTargetRouteResult(
                        Succeeded: false,
                        Decisions: [],
                        Error: new BridgeErrorDto("invalid_handle", "errorOther", null, "router handle is not initialized"));
                }

                return ShareTargetRouter.IngestFrameAndFlushLocked(_routerId, frame);
            }
        }
        catch (DllNotFoundException)
        {
            return new ShareTargetRouteResult(
                Succeeded: false,
                Decisions: [],
                Error: new BridgeErrorDto("bridge_unavailable", "errorOther", null, "native bridge DLL unavailable"));
        }
        catch (ObjectDisposedException)
        {
            return new ShareTargetRouteResult(
                Succeeded: false,
                Decisions: [],
                Error: new BridgeErrorDto("router_disposed", "errorOther", null, "router stream gate disposed"));
        }
        finally
        {
            if (acquired)
            {
                ReleaseRouterStreamGate();
            }
        }
    }

    public async Task RouteProtocolUriAsync(string rawUri)
    {
        try
        {
            if (NativeBridge.TryValidateUri(rawUri, out ValidatedCodeDto? validated, out BridgeErrorDto? error)
                && validated is not null)
            {
                byte[] frame = NativeBridge.BuildFramedProtocolUriEnvelope(
                    validated,
                    initiatorPid: (uint)Environment.ProcessId);
                (LocalRouteOutcome outcome, RouterDecisionDto[] decisions) = await TryRouteLocalFrameAsync(frame);
                if (outcome == LocalRouteOutcome.Routed)
                {
                    ApplyRouterDecisions(decisions);
                    return;
                }

                if (outcome == LocalRouteOutcome.Rejected)
                {
                    return;
                }

                if (!IsWindowBusy())
                {
                    PrepareReceiveForIncomingActivation();
                    NavigateToReceive();
                    ReceiveVm.ApplyActivatedCode(validated.DisplayEnglish);
                }

                return;
            }

            // Invalid URI MUST NOT disturb an active transfer or received text note.
            if (IsWindowBusy())
            {
                return;
            }

            PrepareReceiveForIncomingActivation();
            NavigateToReceive();
            string errKey = string.IsNullOrEmpty(error?.L10nKey) ? "errorInvalidCode" : error.L10nKey;
            string formatted = Strings.FormatMessage(errKey);
            ReceiveVm.ValidationMessage = string.IsNullOrEmpty(formatted) ? Strings.ErrorInvalidCode : formatted;
        }
        catch (DllNotFoundException)
        {
            if (!IsWindowBusy())
            {
                PrepareReceiveForIncomingActivation();
                NavigateToReceive();
                ReceiveVm.ValidationMessage = Strings.ErrorInvalidCode;
            }
        }
    }

    public async Task RouteExplorerSendAsync(IReadOnlyList<string> rawPaths)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        byte[] frame = NativeBridge.BuildFramedExplorerSendEnvelope(
            rawPaths,
            initiatorPid: (uint)Environment.ProcessId);
        (LocalRouteOutcome outcome, RouterDecisionDto[] decisions) = await TryRouteLocalFrameAsync(frame);
        if (outcome == LocalRouteOutcome.Routed)
        {
            ApplyRouterDecisions(decisions);
            return;
        }

        if (outcome == LocalRouteOutcome.Rejected)
        {
            // Live Rust router rejected invalid/hostile paths or >10,000 items;
            // never mutate SendVm or navigate away from the current screen.
            return;
        }

        if (_isClosed)
        {
            return;
        }

        if (!IsWindowBusy())
        {
            _ = TryApplyIncomingSendPaths(rawPaths);
        }
    }

    public async Task RouteOpenScreenAsync(string screen)
    {
        byte[] frame = NativeBridge.BuildFramedOpenScreenEnvelope(
            screen,
            initiatorPid: (uint)Environment.ProcessId);
        (LocalRouteOutcome outcome, RouterDecisionDto[] decisions) = await TryRouteLocalFrameAsync(frame);
        if (outcome == LocalRouteOutcome.Routed)
        {
            ApplyRouterDecisions(decisions);
            return;
        }

        if (outcome == LocalRouteOutcome.Rejected)
        {
            return;
        }

        if (!IsWindowBusy())
        {
            ApplyScreenSwitch(screen);
        }
    }

    public async Task HandleLaunchArgumentsAsync(string[] args)
    {
        if (args.Length == 0)
        {
            return;
        }

        foreach (string arg in args)
        {
            if (arg.StartsWith("----AppNotificationActivated:", StringComparison.OrdinalIgnoreCase))
            {
                // Toast notification click activation: foreground-only, never pass to file validation.
                return;
            }
        }

        LaunchAction action = WindowActivationCoordinator.ClassifyLaunchArguments(args);
        switch (action.Kind)
        {
            case LaunchActionKind.ProtocolUri when !string.IsNullOrEmpty(action.Target):
                await RouteProtocolUriAsync(action.Target);
                break;

            case LaunchActionKind.OpenScreen when !string.IsNullOrEmpty(action.Target):
                await RouteOpenScreenAsync(action.Target);
                break;

            case LaunchActionKind.ExplorerSend when action.Paths is { Count: > 0 } paths:
                await RouteExplorerSendAsync(paths);
                break;
        }
    }

    public void ApplyRouterDecisions(IEnumerable<RouterDecisionDto> decisions)
    {
        foreach (RouterDecisionDto decision in decisions)
        {
            ApplyRouterDecision(decision);
        }
    }

    public void ApplyRouterDecision(RouterDecisionDto decision)
    {
        switch (decision.Decision)
        {
            case "navigate_send_files" when decision.Paths is { Length: > 0 } paths:
                if (IsWindowBusy())
                {
                    BusyNoticeMessage = Strings.ShareBusy;
                    IsBusyNoticeOpen = true;
                    break;
                }

                _ = TryApplyIncomingSendPaths(paths);
                break;

            case "navigate_send_text" when !string.IsNullOrEmpty(decision.RawText):
                if (IsWindowBusy())
                {
                    BusyNoticeMessage = Strings.ShareBusy;
                    IsBusyNoticeOpen = true;
                    break;
                }

                IsBusyNoticeOpen = false;
                PrepareSendForIncomingActivation();
                SendVm.ApplyPastedText(decision.RawText, fromClipboardShortcut: false);
                NavigateToSend();
                break;

            case "navigate_receive_code" when decision.Code is not null:
                if (IsWindowBusy())
                {
                    BusyNoticeMessage = string.IsNullOrEmpty(Strings.LinkBusy) ? Strings.ShareBusy : Strings.LinkBusy;
                    IsBusyNoticeOpen = true;
                    break;
                }

                IsBusyNoticeOpen = false;
                PrepareReceiveForIncomingActivation();
                NavigateToReceive();
                ReceiveVm.ApplyActivatedCode(decision.Code.DisplayEnglish);
                break;

            case "switch_screen" when !string.IsNullOrEmpty(decision.Screen):
                if (IsWindowBusy())
                {
                    BusyNoticeMessage = Strings.ShareBusy;
                    IsBusyNoticeOpen = true;
                    break;
                }

                IsBusyNoticeOpen = false;
                ApplyScreenSwitch(decision.Screen);
                break;

            case "reject_busy":
                // Non-destructive localized banner: never navigate or clobber active transfer state.
                BusyNoticeMessage = string.IsNullOrEmpty(decision.LocalizedBanner)
                    ? Strings.ShareBusy
                    : decision.LocalizedBanner;
                IsBusyNoticeOpen = true;
                break;
        }
    }

    private void PrepareSendForIncomingActivation()
    {
        _ = WindowActivationCoordinator.PrepareSendForIncomingActivation(
            SendVm.ToLifecycleStage(),
            clearSelection =>
            {
                DestroySessionHandleOnly(SendVm.ActiveSessionId);
                SendVm.ResetToIdle(clearSelection);
                NotifyActivePageKoseAnimation();
            });
    }

    private void PrepareReceiveForIncomingActivation()
    {
        _ = WindowActivationCoordinator.PrepareReceiveForIncomingActivation(
            ReceiveVm.ToLifecycleStage(),
            ReceiveVm.IsReceivedTextVisible,
            () =>
            {
                DestroySessionHandleOnly(ReceiveVm.ActiveSessionId);
                ReceiveVm.ResetToIdle(clearCode: false);
                NotifyActivePageKoseAnimation();
            });
    }

    private void TriggerSendPageDirectoryMeasurement()
    {
        if (ContentFrame.Content is SendPage sendPage)
        {
            sendPage.TriggerPendingDirectoryMeasurement();
        }
    }

    private void ApplyScreenSwitch(string screen)
    {
        switch (screen)
        {
            case "send":
                NavigateToSend();
                break;
            case "clipboard":
                NavigateToSend();
                _ = PasteClipboardForShortcutAsync();
                break;
            case "receive":
                NavigateToReceive();
                break;
            case "settings":
                NavigateToSettings();
                break;
        }
    }

    private enum IncomingSendResult
    {
        Added,
        Rejected,
    }

    private enum ClipboardStoragePasteResult
    {
        NoStorageItems,
        Added,
        FailedValidation,
    }

    /// <summary>
    /// Validates an incoming shell selection through the Rust path validator
    /// <em>before</em> any destructive Send reset, so a hostile or stale selection
    /// can never wipe a completed/failed Send session the user has not seen yet.
    /// </summary>
    private static bool TryPreValidateIncomingPaths(IReadOnlyList<string> rawPaths)
    {
        if (rawPaths.Count == 0 || rawPaths.Count > MaxIncomingSelectionItems)
        {
            return false;
        }

        try
        {
            return NativeBridge.TryValidatePaths(rawPaths, out _, out _);
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
    }

    private void ReportRejectedIncomingSelection()
    {
        if (_isClosed || IsWindowBusy() || SendVm.Phase != SendPhase.Idle)
        {
            return;
        }

        SendVm.SelectionError = Strings.SendAddFailed;
        NavigateToSend();
    }

    /// <summary>
    /// Shared validate-then-reset pipeline for every incoming file selection
    /// (Explorer fallback, router decisions, drag-and-drop, clipboard, Ctrl+O).
    /// </summary>
    private IncomingSendResult TryApplyIncomingSendPaths(IReadOnlyList<string> rawPaths, bool forceFilesMode = false)
    {
        if (_isClosed || IsWindowBusy())
        {
            return IncomingSendResult.Rejected;
        }

        if (!TryPreValidateIncomingPaths(rawPaths))
        {
            ReportRejectedIncomingSelection();
            return IncomingSendResult.Rejected;
        }

        IsBusyNoticeOpen = false;
        PrepareSendForIncomingActivation();
        if (forceFilesMode)
        {
            SendVm.Mode = SendInputMode.Files;
        }

        NavigateToSend();
        if (!SendVm.TryAddRawPaths(rawPaths))
        {
            return IncomingSendResult.Rejected;
        }

        TriggerSendPageDirectoryMeasurement();
        return IncomingSendResult.Added;
    }

    /// <summary>
    /// Collects non-empty storage item paths. Returns <c>null</c> when the
    /// selection exceeds <see cref="MaxIncomingSelectionItems"/>.
    /// </summary>
    private static List<string>? CollectStoragePaths(IReadOnlyList<IStorageItem> items)
    {
        if (items.Count > MaxIncomingSelectionItems)
        {
            return null;
        }

        List<string> rawPaths = new(items.Count);
        foreach (IStorageItem item in items)
        {
            if (!string.IsNullOrWhiteSpace(item.Path))
            {
                rawPaths.Add(item.Path);
            }
        }

        return rawPaths;
    }

    private static bool TryDataViewHasStorageItems(DataPackageView view)
    {
        try
        {
            return view.Contains(StandardDataFormats.StorageItems);
        }
        catch (Exception)
        {
            // A disconnected or hostile drag source can fail format queries.
            return false;
        }
    }

    private void OnShellDragOver(object sender, DragEventArgs e)
    {
        if (e.Handled || _isClosed || !TryDataViewHasStorageItems(e.DataView))
        {
            return;
        }

        if (IsWindowBusy())
        {
            e.AcceptedOperation = DataPackageOperation.None;
            return;
        }

        e.AcceptedOperation = DataPackageOperation.Copy;
        if (e.DragUIOverride is not null && !string.IsNullOrEmpty(Strings.ExplorerSendWith))
        {
            e.DragUIOverride.Caption = Strings.ExplorerSendWith;
            e.DragUIOverride.IsCaptionVisible = true;
        }
    }

    private async void OnShellDrop(object sender, DragEventArgs e)
    {
        if (e.Handled || _isClosed || !TryDataViewHasStorageItems(e.DataView))
        {
            return;
        }

        e.Handled = true;
        if (_isClosed)
        {
            return;
        }

        if (IsWindowBusy())
        {
            BusyNoticeMessage = Strings.ShareBusy;
            IsBusyNoticeOpen = true;
            return;
        }

        DragOperationDeferral? deferral = null;
        try
        {
            // Keep the drag source alive until storage items are materialized.
            deferral = e.GetDeferral();
            IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
            if (_isClosed)
            {
                return;
            }

            if (IsWindowBusy())
            {
                // A transfer may have started while the shell was materializing items.
                BusyNoticeMessage = Strings.ShareBusy;
                IsBusyNoticeOpen = true;
                return;
            }

            List<string>? rawPaths = CollectStoragePaths(items);
            if (rawPaths is null)
            {
                ReportRejectedIncomingSelection();
                return;
            }

            if (rawPaths.Count > 0)
            {
                _ = TryApplyIncomingSendPaths(rawPaths);
            }
        }
        catch (Exception)
        {
            // Ignore transient WinRT drag-and-drop shell failures.
        }
        finally
        {
            deferral?.Complete();
        }
    }

    private void OnRootShellPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (_isClosed || _activeCloseDialog is not null || e.KeyStatus.WasKeyDown)
        {
            // Ignore auto-repeat and modal close dialogs so shortcuts never stack pickers or paste storms.
            return;
        }

        // Guard against AltGr (Ctrl+Alt on international keyboards) and Win-key chords.
        bool ctrlDown = IsKeyDown(VirtualKey.Control);
        bool altDown = IsKeyDown(VirtualKey.Menu);
        bool winDown = IsKeyDown(VirtualKey.LeftWindows) || IsKeyDown(VirtualKey.RightWindows);
        if (!ctrlDown || altDown || winDown)
        {
            return;
        }

        bool shiftDown = IsKeyDown(VirtualKey.Shift);
        const VirtualKey OemComma = (VirtualKey)188;

        switch (e.Key)
        {
            case VirtualKey.Number1 or VirtualKey.NumberPad1 when !shiftDown:
                NavigateToSend();
                e.Handled = true;
                break;

            case VirtualKey.Number2 or VirtualKey.NumberPad2 when !shiftDown:
                NavigateToReceive();
                e.Handled = true;
                break;

            case OemComma when !shiftDown:
                NavigateToSettings();
                e.Handled = true;
                break;

            case VirtualKey.O when !IsWindowBusy() && !SendPage.IsPickerOpen && !_isOpeningShortcutPicker:
                e.Handled = true;
                _ = OpenSendPickerFromShortcutAsync(pickFolder: shiftDown);
                break;

            case VirtualKey.V when !shiftDown && !IsTextEditingElementFocused() && !IsWindowBusy() && !_isPastingClipboard:
                if (SendVm.Phase == SendPhase.Idle
                    && SendVm.Mode == SendInputMode.Text
                    && !string.IsNullOrEmpty(SendVm.OutgoingText))
                {
                    // Never replace unsent typed text with a clipboard file selection.
                    break;
                }

                if (TryClipboardHasStorageItems())
                {
                    e.Handled = true;
                    _ = PasteExplorerStorageItemsAsync();
                }

                break;
        }
    }

    /// <summary>
    /// Ctrl+O / Ctrl+Shift+O: show the picker first and only reset/mutate the
    /// Send session once the user actually picked at least one item.
    /// </summary>
    private async Task OpenSendPickerFromShortcutAsync(bool pickFolder)
    {
        _isOpeningShortcutPicker = true;
        try
        {
            IReadOnlyList<string>? picked = await SendPage.PickRawPathsAsync(_hwnd, pickFolder);
            if (picked is null || picked.Count == 0 || _isClosed || IsWindowBusy())
            {
                return;
            }

            _ = TryApplyIncomingSendPaths(picked, forceFilesMode: true);
        }
        catch (Exception)
        {
            // Picker COM failures are non-fatal; leave the current Send state untouched.
        }
        finally
        {
            _isOpeningShortcutPicker = false;
        }
    }

    private static bool IsKeyDown(VirtualKey key) =>
        (InputKeyboardSource.GetKeyStateForCurrentThread(key) & Windows.UI.Core.CoreVirtualKeyStates.Down)
        == Windows.UI.Core.CoreVirtualKeyStates.Down;

    private bool IsTextEditingElementFocused()
    {
        object? focused = RootShellGrid.XamlRoot is not null
            ? FocusManager.GetFocusedElement(RootShellGrid.XamlRoot)
            : null;
        return focused is TextBox or PasswordBox or RichEditBox or AutoSuggestBox;
    }

    private static bool TryClipboardHasStorageItems()
    {
        try
        {
            return Clipboard.GetContent().Contains(StandardDataFormats.StorageItems);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async Task PasteExplorerStorageItemsAsync()
    {
        if (_isClosed || _isPastingClipboard || IsWindowBusy())
        {
            return;
        }

        _isPastingClipboard = true;
        try
        {
            DataPackageView content = Clipboard.GetContent();
            _ = await TryPasteStorageItemsFromContentAsync(content);
        }
        catch (Exception)
        {
            // Ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN) or WinRT clipboard failures.
        }
        finally
        {
            _isPastingClipboard = false;
        }
    }

    private async Task<ClipboardStoragePasteResult> TryPasteStorageItemsFromContentAsync(DataPackageView content)
    {
        if (_isClosed || IsWindowBusy() || !content.Contains(StandardDataFormats.StorageItems))
        {
            return ClipboardStoragePasteResult.NoStorageItems;
        }

        IReadOnlyList<IStorageItem> items = await content.GetStorageItemsAsync();
        if (_isClosed || IsWindowBusy())
        {
            // State changed while the clipboard was materializing; do not fall back to text.
            return ClipboardStoragePasteResult.FailedValidation;
        }

        List<string>? rawPaths = CollectStoragePaths(items);
        if (rawPaths is null)
        {
            ReportRejectedIncomingSelection();
            return ClipboardStoragePasteResult.FailedValidation;
        }

        if (rawPaths.Count == 0)
        {
            return ClipboardStoragePasteResult.NoStorageItems;
        }

        return TryApplyIncomingSendPaths(rawPaths) == IncomingSendResult.Added
            ? ClipboardStoragePasteResult.Added
            : ClipboardStoragePasteResult.FailedValidation;
    }

    private async Task PasteClipboardForShortcutAsync()
    {
        if (_isClosed || _isPastingClipboard || IsWindowBusy())
        {
            return;
        }

        _isPastingClipboard = true;
        try
        {
            try
            {
                DataPackageView content = Clipboard.GetContent();
                bool hasUnsentText = SendVm.Phase == SendPhase.Idle
                    && SendVm.Mode == SendInputMode.Text
                    && !string.IsNullOrEmpty(SendVm.OutgoingText);
                if (!hasUnsentText)
                {
                    ClipboardStoragePasteResult storageResult = await TryPasteStorageItemsFromContentAsync(content);
                    if (storageResult != ClipboardStoragePasteResult.NoStorageItems)
                    {
                        // Added, or rejected with a localized SelectionError that must stay visible.
                        return;
                    }
                }

                if (content.Contains(StandardDataFormats.Text))
                {
                    string pasted = await content.GetTextAsync();
                    if (_isClosed || IsWindowBusy())
                    {
                        return;
                    }

                    PrepareSendForIncomingActivation();
                    if (SendVm.Phase != SendPhase.Idle)
                    {
                        return;
                    }

                    SendVm.ApplyPastedText(pasted, fromClipboardShortcut: true);
                    return;
                }
            }
            catch (Exception)
            {
                // Ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN) or WinRT clipboard failures.
            }

            if (_isClosed || IsWindowBusy())
            {
                return;
            }

            PrepareSendForIncomingActivation();
            if (SendVm.Phase != SendPhase.Idle)
            {
                return;
            }

            SendVm.ApplyPastedText(string.Empty, fromClipboardShortcut: true);
        }
        finally
        {
            _isPastingClipboard = false;
        }
    }

    private bool IsWindowBusy() => HasActiveTransfer || ReceiveVm.IsReceivedTextVisible;

    private void DrainRouterOutboxLocked()
    {
        if (_routerId != 0)
        {
            _ = NativeBridge.TryDrainRouterNdjson(_routerId, out _, out _);
        }
    }

    private async Task<(LocalRouteOutcome Outcome, RouterDecisionDto[] Decisions)> TryRouteLocalFrameAsync(byte[] frame)
    {
        bool acquired = false;
        try
        {
            if (!await _routerStreamGate.WaitAsync(LocalRouterGateTimeout).ConfigureAwait(false))
            {
                return (LocalRouteOutcome.Unavailable, []);
            }

            acquired = true;
            lock (_routerLock)
            {
                if (_routerId == 0)
                {
                    return (LocalRouteOutcome.Unavailable, []);
                }

                try
                {
                    if (!NativeBridge.TryIngestRouterIpcBytes(
                            _routerId,
                            frame,
                            out RouterDecisionDto[] decisions,
                            out BridgeErrorDto? ingestError))
                    {
                        return (
                            string.Equals(ingestError?.Kind, "invalid_handle", StringComparison.Ordinal)
                                ? LocalRouteOutcome.Unavailable
                                : LocalRouteOutcome.Rejected,
                            []);
                    }

                    if (!NativeBridge.TryIngestRouterIpcBytes(
                            _routerId,
                            ReadOnlySpan<byte>.Empty,
                            out _,
                            out BridgeErrorDto? eofError))
                    {
                        return (
                            string.Equals(eofError?.Kind, "invalid_handle", StringComparison.Ordinal)
                                ? LocalRouteOutcome.Unavailable
                                : LocalRouteOutcome.Rejected,
                            []);
                    }

                    return (LocalRouteOutcome.Routed, decisions);
                }
                finally
                {
                    DrainRouterOutboxLocked();
                }
            }
        }
        catch (DllNotFoundException)
        {
            return (LocalRouteOutcome.Unavailable, []);
        }
        catch (ObjectDisposedException)
        {
            return (LocalRouteOutcome.Unavailable, []);
        }
        finally
        {
            if (acquired)
            {
                ReleaseRouterStreamGate();
            }
        }
    }
}
