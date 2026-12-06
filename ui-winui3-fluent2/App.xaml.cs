// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Diagnostics;
using System.IO.Pipes;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using Microsoft.Windows.AppNotifications;
using TotalDrop.WinUI.Interop;
using TotalDrop.WinUI.Services;
using Windows.ApplicationModel.Activation;
using Windows.ApplicationModel.DataTransfer;
using Windows.ApplicationModel.DataTransfer.ShareTarget;
using Windows.Storage;

namespace TotalDrop.WinUI;

/// <summary>
/// Single-window Windows 11 application entry point (ADR 0016).
/// Handles:
/// <list type="bullet">
///   <item><description><c>totaldrop://r/&lt;code&gt;</c> protocol activation</description></item>
///   <item><description>Windows Share Target (<see cref="ShareOperation"/>) activation via Rust <c>WinUiWindowRouter</c></description></item>
///   <item><description>File Explorer <c>IExplorerCommand</c> raw byte streaming over <see cref="PipeOptions.CurrentUserOnly"/> Named Pipe IPC</description></item>
///   <item><description>Windows App Notification (<c>----AppNotificationActivated:</c>) foreground activation</description></item>
///   <item><description>Single-instance redirection via <see cref="AppInstance"/></description></item>
/// </list>
/// </summary>
public partial class App : Application
{
    private const string SingleInstanceKey = "app.totaldrop.TotalDrop.Main";
    private const int NamedPipeChunkBytes = 16 * 1024;
    private const int MaxFirstPipeRetryAttempts = 5;
    private static readonly TimeSpan NamedPipeReadTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan NamedPipeForwardTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Mirrors the Rust activation router's maximum selection size.</summary>
    private const int MaxShareTargetItems = 10_000;

    private readonly object _pendingActivationsLock = new();
    private List<AppActivationArguments>? _pendingRedirectedActivations = [];
    private AppInstance? _mainInstance;
    private MainWindow? _mainWindow;
    private CancellationTokenSource? _ipcCts;
    private Task? _ipcListenerTask;

    public App()
    {
        InitializeComponent();
    }

    protected override async void OnLaunched(Microsoft.UI.Xaml.LaunchActivatedEventArgs args)
    {
        AppInstance current = AppInstance.GetCurrent();
        AppActivationArguments activated = current.GetActivatedEventArgs();

        AppInstance mainInstance = AppInstance.FindOrRegisterForKey(SingleInstanceKey);
        if (!mainInstance.IsCurrent)
        {
            // Single-window rule (ADR 0016):
            // 1. ShareTarget WinRT ShareOperation objects cannot be redirected across
            //    processes, so extract locally and stream over our CurrentUserOnly pipe.
            // 2. Warm CLI launches (`totaldrop .\file.txt`) carry a working directory
            //    that RedirectActivationToAsync does not transfer, so resolve relative
            //    paths here and stream ExplorerSend frames over the same pipe, falling
            //    back to RedirectActivationToAsync if the pipe is unavailable.
            if (activated.Kind == ExtendedActivationKind.ShareTarget
                && activated.Data is IShareTargetActivatedEventArgs shareArgs)
            {
                await ForwardShareTargetToRunningInstanceAsync(shareArgs.ShareOperation);
            }
            else if (activated.Kind == ExtendedActivationKind.Launch
                && await TryForwardCliExplorerSendToRunningInstanceAsync(activated))
            {
                // Forwarded resolved absolute paths cleanly over the CurrentUserOnly Named Pipe.
            }
            else
            {
                try
                {
                    await mainInstance.RedirectActivationToAsync(activated);
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"Single-instance redirection failed: {ex.Message}");
                }
            }

            Environment.Exit(0);
            return;
        }

        _mainInstance = mainInstance;
        mainInstance.Activated += OnRedirectedActivation;

        MainWindow window = new();
        window.Closed += OnMainWindowClosed;
        window.Activate();

        List<AppActivationArguments>? bufferedActivations;
        lock (_pendingActivationsLock)
        {
            _mainWindow = window;
            bufferedActivations = _pendingRedirectedActivations;
            _pendingRedirectedActivations = null;
        }

        StartExplorerNamedPipeListener(window.SessionId);
        try
        {
            await DispatchActivationAsync(activated, isRedirected: false);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Initial activation dispatch failed: {ex.Message}");
        }

        if (bufferedActivations is { Count: > 0 } && !window.IsClosed)
        {
            foreach (AppActivationArguments pending in bufferedActivations)
            {
                if (window.IsClosed)
                {
                    break;
                }

                try
                {
                    window.BringToForeground();
                    await DispatchActivationAsync(pending, isRedirected: true);
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"Buffered redirected activation dispatch failed: {ex.Message}");
                }
            }
        }
    }

    private static async Task<bool> TrySendNamedPipeFrameAsync(byte[] frame)
    {
        try
        {
            uint sessionId = 0;
            if (OperatingSystem.IsWindows()
                && !NativeBridge.ProcessIdToSessionId((uint)Environment.ProcessId, out sessionId))
            {
                sessionId = 0;
            }

            string pipeName = $@"LOCAL\app.totaldrop.TotalDrop.v1.{sessionId}";
            using CancellationTokenSource cts = new(NamedPipeForwardTimeout);
            await using NamedPipeClientStream client = new(
                ".",
                pipeName,
                PipeDirection.Out,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(cts.Token).ConfigureAwait(false);
            await client.WriteAsync(frame, cts.Token).ConfigureAwait(false);
            await client.FlushAsync(cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Named pipe forwarding failed: {ex.Message}");
            return false;
        }
    }

    private static async Task<bool> TryForwardCliExplorerSendToRunningInstanceAsync(AppActivationArguments activated)
    {
        try
        {
            string[] rawArgs = ExtractLaunchArguments(activated, isRedirected: false);
            if (rawArgs.Length == 0)
            {
                return false;
            }

            LaunchAction action = WindowActivationCoordinator.ClassifyLaunchArguments(rawArgs);
            if (action.Kind != LaunchActionKind.ExplorerSend || action.Paths is not { Count: > 0 })
            {
                return false;
            }

            byte[] frame = NativeBridge.BuildFramedExplorerSendEnvelope(
                action.Paths,
                (uint)Environment.ProcessId);
            return await TrySendNamedPipeFrameAsync(frame).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Warm CLI ExplorerSend forwarding failed: {ex.Message}");
            return false;
        }
    }

    private static async Task ForwardShareTargetToRunningInstanceAsync(ShareOperation shareOperation)
    {
        bool dataRetrieved = false;
        try
        {
            shareOperation.ReportStarted();
            ShareTargetInput input = await ExtractShareTargetInputAsync(shareOperation.Data);
            shareOperation.ReportDataRetrieved();
            dataRetrieved = true;

            byte[] frame = ShareTargetRouter.BuildEnvelopeFrame(input, (uint)Environment.ProcessId);
            _ = await TrySendNamedPipeFrameAsync(frame);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Warm ShareTarget IPC forwarding failed: {ex.Message}");
        }
        finally
        {
            if (!dataRetrieved)
            {
                try
                {
                    shareOperation.ReportDataRetrieved();
                }
                catch (Exception)
                {
                    // Ignore WinRT share-broker teardown errors during exit.
                }
            }

            try
            {
                shareOperation.ReportCompleted();
            }
            catch (Exception)
            {
                // Ignore WinRT share-broker teardown errors during exit.
            }
        }
    }

    private void OnRedirectedActivation(object? sender, AppActivationArguments e)
    {
        MainWindow? window;
        lock (_pendingActivationsLock)
        {
            window = _mainWindow;
            if (window is null)
            {
                _pendingRedirectedActivations?.Add(e);
                return;
            }
        }

        if (window.IsClosed)
        {
            return;
        }

        try
        {
            window.DispatcherQueue.TryEnqueue(async () =>
            {
                if (window.IsClosed)
                {
                    return;
                }

                try
                {
                    window.BringToForeground();
                    await DispatchActivationAsync(e, isRedirected: true);
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"Redirected activation dispatch failed: {ex.Message}");
                }
            });
        }
        catch (Exception)
        {
            // Ignore shutdown races if the DispatcherQueue has already closed.
        }
    }

    private async Task DispatchActivationAsync(AppActivationArguments activation, bool isRedirected)
    {
        if (activation.Kind == ExtendedActivationKind.ShareTarget
            && activation.Data is IShareTargetActivatedEventArgs shareArgs)
        {
            await HandleShareTargetAsync(shareArgs.ShareOperation);
            return;
        }

        if (_mainWindow is null)
        {
            return;
        }

        switch (activation.Kind)
        {
            case ExtendedActivationKind.AppNotification:
            {
                string? argument = activation.Data is AppNotificationActivatedEventArgs toastArgs
                    ? toastArgs.Argument
                    : null;
                _mainWindow.HandleNotificationActivation(argument);
                break;
            }

            case ExtendedActivationKind.Protocol
                when activation.Data is IProtocolActivatedEventArgs protocolArgs
                    && protocolArgs.Uri is not null:
            {
                string rawUri = protocolArgs.Uri.AbsoluteUri;
                await _mainWindow.RouteProtocolUriAsync(rawUri);
                break;
            }

            case ExtendedActivationKind.Launch:
            {
                string[] rawArgs = ExtractLaunchArguments(activation, isRedirected);
                foreach (string arg in rawArgs)
                {
                    if (arg.StartsWith("----AppNotificationActivated:", StringComparison.OrdinalIgnoreCase))
                    {
                        _mainWindow.BringToForeground();
                        return;
                    }
                }

                if (rawArgs.Length > 0)
                {
                    await _mainWindow.HandleLaunchArgumentsAsync(rawArgs);
                }

                break;
            }
        }
    }

    private static string[] ExtractLaunchArguments(AppActivationArguments activation, bool isRedirected)
    {
        if (!isRedirected)
        {
            string[] cliArgs = Environment.GetCommandLineArgs();
            string[] rawArgs;
            if (cliArgs.Length > 1)
            {
                rawArgs = cliArgs.AsSpan(1).ToArray();
            }
            else if (activation.Data is ILaunchActivatedEventArgs coldLaunchArgs
                && !string.IsNullOrWhiteSpace(coldLaunchArgs.Arguments))
            {
                rawArgs = WindowActivationCoordinator.SplitWin32CommandLineArgs(
                    coldLaunchArgs.Arguments,
                    Environment.ProcessPath);
            }
            else
            {
                return [];
            }

            return WindowActivationCoordinator.ResolveRelativeCliPaths(
                rawArgs,
                Environment.CurrentDirectory);
        }

        if (activation.Data is ILaunchActivatedEventArgs launchArgs
            && !string.IsNullOrWhiteSpace(launchArgs.Arguments))
        {
            return WindowActivationCoordinator.SplitWin32CommandLineArgs(
                launchArgs.Arguments,
                Environment.ProcessPath);
        }

        return [];
    }

    private async Task HandleShareTargetAsync(ShareOperation shareOperation)
    {
        WinRtShareOperationAdapter lifecycle = new(shareOperation);
        if (_mainWindow is null)
        {
            // Complete ShareOperation cleanly even if window failed to initialize.
            _ = ShareTargetRouter.Route(
                routerId: 0,
                extractPayload: static () => new ShareTargetInput(),
                lifecycle: lifecycle);
            return;
        }

        await _mainWindow.RouteShareTargetAsync(
            extractPayloadAsync: () => ExtractShareTargetInputAsync(shareOperation.Data),
            lifecycle: lifecycle);
    }

    private static async Task<ShareTargetInput> ExtractShareTargetInputAsync(DataPackageView data)
    {
        if (data.Contains(StandardDataFormats.StorageItems))
        {
            IReadOnlyList<IStorageItem> items = await data.GetStorageItemsAsync();
            int limit = Math.Min(items.Count, MaxShareTargetItems + 1);
            List<string> paths = new(limit);
            for (int index = 0; index < items.Count && paths.Count <= MaxShareTargetItems; index++)
            {
                string? path = items[index].Path;
                if (!string.IsNullOrWhiteSpace(path))
                {
                    paths.Add(path);
                }
            }

            if (paths.Count > 0)
            {
                return new ShareTargetInput(StorageItemPaths: paths);
            }
        }

        if (data.Contains(StandardDataFormats.WebLink))
        {
            Uri? webLink = await data.GetWebLinkAsync();
            if (webLink is not null)
            {
                return new ShareTargetInput(WebLink: webLink.AbsoluteUri);
            }
        }

        if (data.Contains(StandardDataFormats.Text))
        {
            string sharedText = await data.GetTextAsync();
            return new ShareTargetInput(Text: sharedText);
        }

        return new ShareTargetInput();
    }

    /// <summary>
    /// Listens on <c>\\.\pipe\LOCAL\app.totaldrop.TotalDrop.v1.&lt;SessionId&gt;</c>
    /// restricted strictly to the current Windows user (<see cref="PipeOptions.CurrentUserOnly"/>)
    /// and exclusive first-instance creation (<see cref="PipeOptions.FirstPipeInstance"/>,
    /// <c>maxNumberOfServerInstances: 1</c>), streaming raw byte chunks + 0-byte EOF flush
    /// directly into Rust <c>totaldrop_win_router_ingest_ipc_bytes_json</c> (zero C# JSON/framing parsing).
    /// </summary>
    private void StartExplorerNamedPipeListener(uint sessionId)
    {
        _ipcCts = new CancellationTokenSource();
        CancellationToken token = _ipcCts.Token;

        string pipeName = $@"LOCAL\app.totaldrop.TotalDrop.v1.{sessionId}";

        _ipcListenerTask = Task.Run(async () =>
        {
            byte[] buffer = new byte[NamedPipeChunkBytes];
            int firstPipeFailures = 0;

            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    // Enforce FILE_FLAG_FIRST_PIPE_INSTANCE with maxNumberOfServerInstances = 1 so
                    // TotalDrop strictly owns the pipe's CurrentUserOnly DACL and fails closed if
                    // another process pre-created (squatted) the pipe name.
                    server = new NamedPipeServerStream(
                        pipeName,
                        PipeDirection.In,
                        1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
                    firstPipeFailures = 0;

                    while (!token.IsCancellationRequested)
                    {
                        await server.WaitForConnectionAsync(token).ConfigureAwait(false);
                        try
                        {
                            MainWindow? window = _mainWindow;
                            if (window is null || window.IsClosed)
                            {
                                continue;
                            }

                            await window.AcquireRouterStreamGateAsync(token).ConfigureAwait(false);
                            bool needsEofFlush = false;
                            try
                            {
                                using CancellationTokenSource connCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                                connCts.CancelAfter(NamedPipeReadTimeout);

                                while (!token.IsCancellationRequested)
                                {
                                    int bytesRead = await server
                                        .ReadAsync(buffer.AsMemory(0, buffer.Length), connCts.Token)
                                        .ConfigureAwait(false);
                                    if (bytesRead == 0)
                                    {
                                        // Clean EOF flush: validates no truncated header or partial frame remains.
                                        needsEofFlush = false;
                                        _ = DispatchNamedPipeChunk(window, ReadOnlySpan<byte>.Empty);
                                        break;
                                    }

                                    needsEofFlush = true;
                                    if (!DispatchNamedPipeChunk(window, buffer.AsSpan(0, bytesRead)))
                                    {
                                        // Rust rejected oversized (>4 MiB) or malformed frame and reset its decoder.
                                        needsEofFlush = false;
                                        break;
                                    }
                                }
                            }
                            catch (OperationCanceledException) when (!token.IsCancellationRequested)
                            {
                                Debug.WriteLine("Explorer IPC listener connection timed out.");
                            }
                            catch (IOException ex)
                            {
                                Debug.WriteLine($"Explorer IPC connection warning: {ex.Message}");
                            }
                            finally
                            {
                                try
                                {
                                    if (needsEofFlush)
                                    {
                                        // Abrupt IOException, timeout, or cancellation mid-frame: flush 0-byte EOF
                                        // before releasing the gate so Rust resets IpcFrameDecoder cleanly (F-01).
                                        _ = window.TryIngestNamedPipeChunk(ReadOnlySpan<byte>.Empty, out _);
                                    }
                                }
                                finally
                                {
                                    window.ReleaseRouterStreamGate();
                                }
                            }
                        }
                        finally
                        {
                            // Always call Disconnect() after WaitForConnectionAsync succeeds — even when
                            // ReadAsync returned 0 (PipeState.Broken sets IsConnected to false) — so Win32
                            // DisconnectNamedPipe resets the persistent FirstPipeInstance handle back to
                            // Disconnected for the next WaitForConnectionAsync().
                            try
                            {
                                server.Disconnect();
                            }
                            catch (InvalidOperationException)
                            {
                                // Pipe was already in the Disconnected state.
                            }
                            catch (IOException)
                            {
                                // Underlying pipe handle faulted; outer loop will dispose and recreate.
                            }
                        }
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (UnauthorizedAccessException ex)
                {
                    // FirstPipeInstance denied: either a previous instance is still exiting or
                    // another process squatted the pipe name. Retry briefly, then fail closed
                    // without ever dropping FirstPipeInstance or CurrentUserOnly.
                    firstPipeFailures++;
                    Debug.WriteLine(
                        $"Explorer IPC listener FirstPipeInstance denied (attempt {firstPipeFailures}/{MaxFirstPipeRetryAttempts}): {ex.Message}");
                    if (firstPipeFailures >= MaxFirstPipeRetryAttempts)
                    {
                        break;
                    }

                    try
                    {
                        await Task.Delay(200, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"Explorer IPC listener warning: {ex.Message}");
                    try
                    {
                        await Task.Delay(250, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
                finally
                {
                    if (server is not null)
                    {
                        await server.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }, token);
    }

    private static bool DispatchNamedPipeChunk(MainWindow window, ReadOnlySpan<byte> chunk)
    {
        if (window.IsClosed || !window.TryIngestNamedPipeChunk(chunk, out RouterDecisionDto[] decisions))
        {
            return false;
        }

        if (decisions.Length > 0)
        {
            try
            {
                window.DispatcherQueue.TryEnqueue(() =>
                {
                    if (window.IsClosed)
                    {
                        return;
                    }

                    try
                    {
                        window.BringToForeground();
                        window.ApplyRouterDecisions(decisions);
                    }
                    catch (Exception ex)
                    {
                        Debug.WriteLine($"Named pipe decision dispatch failed: {ex.Message}");
                    }
                });
            }
            catch (Exception)
            {
                // Ignore shutdown races if the DispatcherQueue has already closed.
            }
        }

        return true;
    }

    private void OnMainWindowClosed(object sender, WindowEventArgs args)
    {
        if (_mainInstance is not null)
        {
            _mainInstance.Activated -= OnRedirectedActivation;
            _mainInstance = null;
        }

        CancellationTokenSource? ipcCts = _ipcCts;
        _ipcCts = null;
        if (ipcCts is not null)
        {
            try
            {
                ipcCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Ignore if already disposed.
            }
        }

        Task? listenerTask = _ipcListenerTask;
        _ipcListenerTask = null;
        if (listenerTask is not null)
        {
            try
            {
                _ = listenerTask.Wait(TimeSpan.FromMilliseconds(300));
            }
            catch (Exception)
            {
                // Ignore cancellation or background task shutdown exceptions.
            }
        }

        ipcCts?.Dispose();

        MainWindow? window;
        lock (_pendingActivationsLock)
        {
            window = _mainWindow;
            _mainWindow = null;
            _pendingRedirectedActivations = null;
        }

        if (window is not null)
        {
            window.Closed -= OnMainWindowClosed;
            window.ShutdownActiveSessions();
            window.DisposeSystemIntegrations();
        }

        try
        {
            _ = NativeBridge.Shutdown(1500);
        }
        catch (DllNotFoundException)
        {
            // Design-time preview without staged native DLL.
        }
    }

    private sealed class WinRtShareOperationAdapter(ShareOperation shareOperation) : IShareOperationLifecycle
    {
        public void ReportStarted() => shareOperation.ReportStarted();

        public void ReportDataRetrieved() => shareOperation.ReportDataRetrieved();

        public void ReportCompleted() => shareOperation.ReportCompleted();
    }
}
