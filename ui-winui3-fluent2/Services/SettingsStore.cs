// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using TotalDrop.WinUI.Interop;

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Persists user settings locally to <c>%LOCALAPPDATA%\TotalDrop\settings.json</c>
/// using atomic temp-file flush + replace (never cloud-synced via Windows
/// roaming storage, ADR 0016).
/// </summary>
public sealed partial class SettingsStore
{
    public const string DefaultRendezvousServer = "wss://rendezvous.totaldrop.app";
    public const string DefaultRelayServer = "wss://relay.totaldrop.app/v0/relay";
    public const string DefaultStunServer = "stun.cloudflare.com:3478";

    public const int MaxSettingsFileBytes = 65_536;

    private const uint GenericRead = 0x80000000;
    private const uint FileShareReadDelete = 0x00000001 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagSequentialScan = 0x08000000;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;

    private const int MoveRetryAttempts = 3;
    private const int MoveRetryDelayMilliseconds = 25;
    private const int Win32ErrorAccessDenied = 5;
    private const int Win32ErrorSharingViolation = 32;
    private const int Win32ErrorLockViolation = 33;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly TimeSpan StaleTempFileAge = TimeSpan.FromMinutes(10);

    private readonly object _sync = new();
    private readonly string _directoryPath;
    private BridgeNetworkConfigDto _current;
    private WindowBounds? _windowBounds;
    private bool _sendToIntegrationEnabled;
    private bool _staleTempCleanupDone;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow;
        public uint CreationTimeHigh;
        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;
        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(
        nint hFile,
        out ByHandleFileInformation lpFileInformation);

    public string SettingsPath { get; }

    public BridgeNetworkConfigDto Current
    {
        get
        {
            lock (_sync)
            {
                return _current;
            }
        }
    }

    public WindowBounds? CurrentWindowBounds
    {
        get
        {
            lock (_sync)
            {
                return _windowBounds;
            }
        }
    }

    public bool SendToIntegrationEnabled
    {
        get
        {
            lock (_sync)
            {
                return _sendToIntegrationEnabled;
            }
        }
    }

    public bool CanResetServer =>
        !string.Equals(Current.RendezvousServer, DefaultRendezvousServer, StringComparison.Ordinal);

    public SettingsStore(string? directoryOverride = null)
        : this(directoryOverride, loadFromDisk: true)
    {
    }

    /// <summary>
    /// Creates a lightweight in-memory placeholder store without touching disk
    /// or native FFI (used for XAML page field initializers before navigation
    /// supplies the shared <see cref="SettingsStore"/>).
    /// </summary>
    internal static SettingsStore CreateDesignPlaceholder() =>
        new(directoryOverride: null, loadFromDisk: false);

    private SettingsStore(string? directoryOverride, bool loadFromDisk)
    {
        _directoryPath = string.IsNullOrWhiteSpace(directoryOverride)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "TotalDrop")
            : directoryOverride;
        SettingsPath = Path.Combine(_directoryPath, "settings.json");
        _current = loadFromDisk ? LoadLocked() : CreateDefaultConfig();
    }

    public static BridgeNetworkConfigDto CreateDefaultConfig() =>
        new(
            RendezvousServer: DefaultRendezvousServer,
            RelayServer: DefaultRelayServer,
            StunServer: DefaultStunServer,
            PrivacyRelayOnly: false,
            StrongerThreeWordCode: false);

    /// <summary>
    /// Reads <see cref="SettingsPath"/> safely, falling back to
    /// <see cref="CreateDefaultConfig"/> on missing, symlinked, oversized
    /// (&gt; 64 KiB), empty, or corrupt JSON without throwing. Preserves explicit
    /// empty strings (<c>""</c>) for relay/STUN overrides while defaulting
    /// omitted (<see langword="null"/>) or invalid fields.
    /// </summary>
    public BridgeNetworkConfigDto Load()
    {
        lock (_sync)
        {
            return LoadLocked();
        }
    }

    private BridgeNetworkConfigDto LoadLocked()
    {
        BridgeNetworkConfigDto defaults = CreateDefaultConfig();
        if (!File.Exists(SettingsPath))
        {
            _windowBounds = null;
            _sendToIntegrationEnabled = false;
            return defaults;
        }

        try
        {
            if (IsDirectorySymlinkOrReparsePoint(_directoryPath)
                || IsSymlinkOrReparsePoint(SettingsPath))
            {
                _windowBounds = null;
                _sendToIntegrationEnabled = false;
                return defaults;
            }

            byte[]? bytes = ReadBoundedSettingsBytes(SettingsPath);
            if (bytes is null || bytes.Length == 0)
            {
                _windowBounds = null;
                _sendToIntegrationEnabled = false;
                return defaults;
            }

            if (!TryParseSettingsDocument(bytes, out AppSettingsFileDto? parsed) || parsed is null)
            {
                _windowBounds = null;
                _sendToIntegrationEnabled = false;
                return defaults;
            }

            _windowBounds = null;
            _sendToIntegrationEnabled = parsed.SendToIntegrationEnabled ?? false;
            if (parsed.WindowX.HasValue
                && parsed.WindowY.HasValue
                && parsed.WindowWidth.HasValue
                && parsed.WindowHeight.HasValue)
            {
                WindowBounds loadedBounds = new(
                    parsed.WindowX.Value,
                    parsed.WindowY.Value,
                    parsed.WindowWidth.Value,
                    parsed.WindowHeight.Value);
                if (WindowBoundsPlanner.IsValidSavedBounds(loadedBounds))
                {
                    _windowBounds = loadedBounds;
                }
            }

            string rendezvousCandidate = string.IsNullOrEmpty(parsed.RendezvousServer)
                ? defaults.RendezvousServer
                : parsed.RendezvousServer.Trim(' ');
            string rendezvous = !string.IsNullOrEmpty(rendezvousCandidate)
                && IsValidLoadedServerUrl(rendezvousCandidate)
                ? rendezvousCandidate
                : defaults.RendezvousServer;

            string relay;
            if (parsed.RelayServer is null)
            {
                relay = defaults.RelayServer;
            }
            else
            {
                string relayTrimmed = parsed.RelayServer.Trim(' ');
                relay = relayTrimmed.Length == 0 || IsValidLoadedServerUrl(relayTrimmed)
                    ? relayTrimmed
                    : defaults.RelayServer;
            }

            string stun;
            if (parsed.StunServer is null)
            {
                stun = defaults.StunServer;
            }
            else
            {
                string stunTrimmed = parsed.StunServer.Trim(' ');
                stun = !ContainsDisallowedControlOrBidi(stunTrimmed)
                    ? stunTrimmed
                    : defaults.StunServer;
            }

            return new BridgeNetworkConfigDto(
                RendezvousServer: rendezvous,
                RelayServer: relay,
                StunServer: stun,
                PrivacyRelayOnly: parsed.PrivacyRelayOnly ?? defaults.PrivacyRelayOnly,
                StrongerThreeWordCode: parsed.StrongerThreeWordCode ?? defaults.StrongerThreeWordCode);
        }
        catch (IOException)
        {
            // Transient sharing violation (AV/indexer/backup): keep the last
            // known-good window bounds instead of forgetting the user's layout.
            return defaults;
        }
        catch (UnauthorizedAccessException)
        {
            return defaults;
        }
        catch (NotSupportedException)
        {
            _windowBounds = null;
            return defaults;
        }
        catch (ArgumentException)
        {
            _windowBounds = null;
            return defaults;
        }
    }

    /// <summary>
    /// Parses <c>settings.json</c> field-by-field with <see cref="JsonDocument"/>
    /// (Native AOT safe, no reflection). A wrong type or out-of-range value in one
    /// field (for example <c>"window_x": 12.5</c> or <c>"window_width": "bad"</c>)
    /// only drops that field, so a hand-edited or partially corrupted window
    /// geometry never resets privacy or server preferences.
    /// </summary>
    internal static bool TryParseSettingsDocument(ReadOnlyMemory<byte> utf8Json, out AppSettingsFileDto? parsed)
    {
        parsed = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                utf8Json,
                new JsonDocumentOptions { MaxDepth = 16 });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            parsed = new AppSettingsFileDto(
                RendezvousServer: ReadOptionalString(root, "rendezvous_server"),
                RelayServer: ReadOptionalString(root, "relay_server"),
                StunServer: ReadOptionalString(root, "stun_server"),
                PrivacyRelayOnly: ReadOptionalBool(root, "privacy_relay_only"),
                StrongerThreeWordCode: ReadOptionalBool(root, "stronger_three_word_code"),
                WindowX: ReadOptionalInt32(root, "window_x"),
                WindowY: ReadOptionalInt32(root, "window_y"),
                WindowWidth: ReadOptionalInt32(root, "window_width"),
                WindowHeight: ReadOptionalInt32(root, "window_height"),
                SendToIntegrationEnabled: ReadOptionalBool(root, "send_to_integration_enabled"));
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string? ReadOptionalString(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static bool? ReadOptionalBool(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out JsonElement value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        };
    }

    private static int? ReadOptionalInt32(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt32(out int result)
            ? result
            : null;

    /// <summary>
    /// Atomically writes <paramref name="config"/> to <see cref="SettingsPath"/>
    /// via a sibling temp file, disk flush, and overwrite move. On failure,
    /// cleans up the temp file and leaves any existing <c>settings.json</c>
    /// untouched.
    /// </summary>
    public bool TrySaveAtomic(BridgeNetworkConfigDto config)
    {
        lock (_sync)
        {
            return TrySaveAtomicLocked(config, _windowBounds);
        }
    }

    /// <summary>
    /// Atomically persists validated restored <paramref name="bounds"/> into
    /// local <c>settings.json</c> without altering network settings. Rejects
    /// minimized sentinel coordinates or out-of-range dimensions.
    /// </summary>
    public bool TrySaveWindowBounds(WindowBounds bounds)
    {
        if (!WindowBoundsPlanner.IsValidSavedBounds(bounds))
        {
            return false;
        }

        lock (_sync)
        {
            return TrySaveAtomicLocked(_current, bounds);
        }
    }

    /// <summary>
    /// Validates <paramref name="rawUrl"/> strictly via Rust
    /// <c>totaldrop_win_validate_server_url_json</c> before atomically saving.
    /// Invalid URLs are rejected with <c>"settingsServerInvalid"</c> without
    /// touching <c>settings.json</c>.
    /// </summary>
    public bool TrySaveServerUrl(string rawUrl, out string? errorL10nKey)
    {
        errorL10nKey = null;
        string raw = rawUrl ?? string.Empty;
        bool valid;
        try
        {
            valid = NativeBridge.TryValidateServerUrl(raw, out _);
        }
        catch (DllNotFoundException)
        {
            string trimmedFallback = raw.Trim(' ');
            valid = !ContainsDisallowedControlOrBidi(raw) && HasBasicWebSocketScheme(trimmedFallback);
        }

        if (!valid)
        {
            errorL10nKey = "settingsServerInvalid";
            return false;
        }

        string trimmed = raw.Trim(' ');
        lock (_sync)
        {
            BridgeNetworkConfigDto updated = _current with { RendezvousServer = trimmed };
            if (!TrySaveAtomicLocked(updated, _windowBounds))
            {
                errorL10nKey = "errorStorage";
                return false;
            }
        }

        return true;
    }

    public bool TryResetServerUrl()
    {
        lock (_sync)
        {
            BridgeNetworkConfigDto updated = _current with { RendezvousServer = DefaultRendezvousServer };
            return TrySaveAtomicLocked(updated, _windowBounds);
        }
    }

    public bool TrySetPrivacyMode(bool enabled)
    {
        lock (_sync)
        {
            BridgeNetworkConfigDto updated = _current with { PrivacyRelayOnly = enabled };
            return TrySaveAtomicLocked(updated, _windowBounds);
        }
    }

    public bool TrySetStrongerThreeWordCode(bool enabled)
    {
        lock (_sync)
        {
            BridgeNetworkConfigDto updated = _current with { StrongerThreeWordCode = enabled };
            return TrySaveAtomicLocked(updated, _windowBounds);
        }
    }

    public bool TrySetSendToIntegrationEnabled(bool enabled)
    {
        lock (_sync)
        {
            return TrySaveAtomicLocked(_current, _windowBounds, enabled);
        }
    }

    /// <summary>
    /// Synchronizes the classic File Explorer "Send to" shortcut before persisting
    /// <c>send_to_integration_enabled</c> to disk. If shortcut synchronization fails,
    /// <c>settings.json</c> is left untouched and <see langword="false"/> is returned.
    /// If persistence fails after shortcut synchronization succeeded, rolls back the
    /// shortcut to its previous state so persisted settings and shell state stay consistent.
    /// </summary>
    public bool TryApplySendToIntegration(bool enabled, Func<bool, bool> syncShortcut)
    {
        ArgumentNullException.ThrowIfNull(syncShortcut);
        bool previous = SendToIntegrationEnabled;
        if (!syncShortcut(enabled))
        {
            return false;
        }

        if (TrySetSendToIntegrationEnabled(enabled))
        {
            return true;
        }

        if (previous != enabled)
        {
            _ = syncShortcut(previous);
        }

        return false;
    }

    private bool TrySaveAtomicLocked(
        BridgeNetworkConfigDto config,
        WindowBounds? windowBounds,
        bool? sendToIntegrationEnabled = null)
    {
        string tempPath = Path.Combine(_directoryPath, $"settings.{Guid.NewGuid():N}.tmp");
        try
        {
            if (IsDirectorySymlinkOrReparsePoint(_directoryPath))
            {
                return false;
            }

            Directory.CreateDirectory(_directoryPath);
            if (IsDirectorySymlinkOrReparsePoint(_directoryPath)
                || (File.Exists(SettingsPath) && IsSymlinkOrReparsePoint(SettingsPath)))
            {
                return false;
            }

            AppSettingsFileDto fileDto = new(
                RendezvousServer: config.RendezvousServer,
                RelayServer: config.RelayServer,
                StunServer: config.StunServer,
                PrivacyRelayOnly: config.PrivacyRelayOnly,
                StrongerThreeWordCode: config.StrongerThreeWordCode,
                WindowX: windowBounds?.X,
                WindowY: windowBounds?.Y,
                WindowWidth: windowBounds?.Width,
                WindowHeight: windowBounds?.Height,
                SendToIntegrationEnabled: sendToIntegrationEnabled ?? _sendToIntegrationEnabled);

            string json = JsonSerializer.Serialize(
                fileDto,
                TotalDropJsonContext.Default.AppSettingsFileDto);

            using (FileStream fs = new(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.None))
            {
                byte[] utf8 = Utf8NoBom.GetBytes(json);
                fs.Write(utf8, 0, utf8.Length);
                fs.Flush(flushToDisk: true);
            }

            if (IsDirectorySymlinkOrReparsePoint(_directoryPath)
                || (File.Exists(SettingsPath) && IsSymlinkOrReparsePoint(SettingsPath)))
            {
                TryDeleteSilently(tempPath);
                return false;
            }

            MoveWithSharingRetry(tempPath, SettingsPath);
            _current = config;
            _windowBounds = windowBounds;
            _sendToIntegrationEnabled = sendToIntegrationEnabled ?? _sendToIntegrationEnabled;
            TryCleanupStaleTempFilesOnce();
            return true;
        }
        catch (IOException)
        {
            TryDeleteSilently(tempPath);
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            TryDeleteSilently(tempPath);
            return false;
        }
        catch (NotSupportedException)
        {
            TryDeleteSilently(tempPath);
            return false;
        }
        catch (ArgumentException)
        {
            TryDeleteSilently(tempPath);
            return false;
        }
    }

    /// <summary>
    /// Antivirus, Windows Search, and backup agents briefly hold
    /// <c>settings.json</c> open without delete sharing; retry the atomic
    /// replace a few times before reporting a storage failure.
    /// </summary>
    private static void MoveWithSharingRetry(string sourcePath, string destinationPath)
    {
        int attemptsRemaining = OperatingSystem.IsWindows() ? MoveRetryAttempts : 0;
        while (true)
        {
            try
            {
                File.Move(sourcePath, destinationPath, overwrite: true);
                return;
            }
            catch (IOException) when (attemptsRemaining > 0)
            {
                attemptsRemaining--;
                Thread.Sleep(MoveRetryDelayMilliseconds);
            }
            catch (UnauthorizedAccessException) when (attemptsRemaining > 0)
            {
                attemptsRemaining--;
                Thread.Sleep(MoveRetryDelayMilliseconds);
            }
        }
    }

    /// <summary>
    /// Best-effort removal of orphaned <c>settings.*.tmp</c> files left behind
    /// by a crash or power loss between temp write and replace. Runs at most
    /// once per store instance and never follows reparse points.
    /// </summary>
    private void TryCleanupStaleTempFilesOnce()
    {
        if (_staleTempCleanupDone)
        {
            return;
        }

        _staleTempCleanupDone = true;
        try
        {
            DateTime cutoffUtc = DateTime.UtcNow - StaleTempFileAge;
            foreach (string candidate in Directory.EnumerateFiles(_directoryPath, "settings.*.tmp", SearchOption.TopDirectoryOnly))
            {
                FileInfo info = new(candidate);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0
                    || info.LinkTarget is not null
                    || info.LastWriteTimeUtc > cutoffUtc)
                {
                    continue;
                }

                TryDeleteSilently(candidate);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup only.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup only.
        }
    }

    private static bool IsDirectorySymlinkOrReparsePoint(string directoryPath)
    {
        if (!Path.Exists(directoryPath))
        {
            return false;
        }

        FileAttributes attrs = File.GetAttributes(directoryPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            return true;
        }

        return new DirectoryInfo(directoryPath).LinkTarget is not null;
    }

    private static bool IsSymlinkOrReparsePoint(string path)
    {
        FileAttributes attrs = File.GetAttributes(path);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            return true;
        }

        return new FileInfo(path).LinkTarget is not null;
    }

    private static byte[]? ReadBoundedSettingsBytes(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            nint rawHandle = CreateFileW(
                path,
                GenericRead,
                FileShareReadDelete,
                0,
                OpenExisting,
                FileFlagOpenReparsePoint | FileFlagSequentialScan,
                0);
            if (rawHandle == 0 || rawHandle == -1)
            {
                int win32Error = Marshal.GetLastPInvokeError();
                if (win32Error is Win32ErrorAccessDenied or Win32ErrorSharingViolation or Win32ErrorLockViolation)
                {
                    throw new IOException($"Transient Win32 error {win32Error} while reading settings.");
                }

                return null;
            }

            using SafeFileHandle safeHandle = new(rawHandle, ownsHandle: true);
            if (!GetFileInformationByHandle(rawHandle, out ByHandleFileInformation info)
                || (info.FileAttributes & (FileAttributeReparsePoint | FileAttributeDirectory)) != 0)
            {
                return null;
            }

            ulong fileSize = ((ulong)info.FileSizeHigh << 32) | info.FileSizeLow;
            if (fileSize > MaxSettingsFileBytes)
            {
                return null;
            }

            using FileStream winFs = new(safeHandle, FileAccess.Read, bufferSize: 4096);
            return ReadBoundedStream(winFs);
        }

        using FileStream fs = new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            bufferSize: 4096,
            FileOptions.SequentialScan);

        if (fs.CanSeek && fs.Length > MaxSettingsFileBytes)
        {
            return null;
        }

        return ReadBoundedStream(fs);
    }

    private static byte[]? ReadBoundedStream(FileStream fs)
    {
        using MemoryStream ms = new();
        byte[] buffer = new byte[4096];
        int totalRead = 0;
        while (true)
        {
            int read = fs.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > MaxSettingsFileBytes)
            {
                return null;
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    private static bool IsValidLoadedServerUrl(string candidate)
    {
        if (string.IsNullOrEmpty(candidate) || ContainsDisallowedControlOrBidi(candidate))
        {
            return false;
        }

        try
        {
            return NativeBridge.TryValidateServerUrl(candidate, out _);
        }
        catch (DllNotFoundException)
        {
            // Design-time fallback when totaldrop_windows_ffi.dll is unavailable.
            return HasBasicWebSocketScheme(candidate);
        }
    }

    internal static bool HasBasicWebSocketScheme(string candidate)
    {
        if (string.IsNullOrEmpty(candidate))
        {
            return false;
        }

        foreach (char c in candidate)
        {
            if (c < 0x21 || c > 0x7E)
            {
                return false;
            }
        }

        bool isPlainWs;
        string rest;
        if (candidate.StartsWith("wss://", StringComparison.Ordinal))
        {
            isPlainWs = false;
            rest = candidate[6..];
        }
        else if (candidate.StartsWith("ws://", StringComparison.Ordinal))
        {
            isPlainWs = true;
            rest = candidate[5..];
        }
        else
        {
            return false;
        }

        if (rest.Length == 0 || rest.Contains('#'))
        {
            return false;
        }

        int slashIdx = rest.IndexOfAny(['/', '?']);
        string authority = slashIdx >= 0 ? rest[..slashIdx] : rest;
        if (authority.Length == 0 || authority.Contains('@'))
        {
            return false;
        }

        if (authority.StartsWith('['))
        {
            int endBracket = authority.IndexOf(']');
            if (endBracket <= 1)
            {
                return false;
            }

            string ipv6Text = authority[1..endBracket];
            if (ipv6Text.Contains('%')
                || !IPAddress.TryParse(ipv6Text, out IPAddress? addr)
                || addr.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            string afterBracket = authority[(endBracket + 1)..];
            if (afterBracket.Length > 0)
            {
                if (!afterBracket.StartsWith(':') || !IsValidPort(afterBracket[1..]))
                {
                    return false;
                }
            }

            return !isPlainWs || (IPAddress.IsLoopback(addr) && string.Equals(ipv6Text, "::1", StringComparison.Ordinal));
        }

        int colonIdx = authority.IndexOf(':');
        string host = colonIdx >= 0 ? authority[..colonIdx] : authority;
        string? portStr = colonIdx >= 0 ? authority[(colonIdx + 1)..] : null;
        if (host.Length == 0
            || host.Contains('[')
            || host.Contains(']')
            || host.Contains(':')
            || Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4))
        {
            return false;
        }

        if (portStr is not null && !IsValidPort(portStr))
        {
            return false;
        }

        if (isPlainWs)
        {
            return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || string.Equals(host, "127.0.0.1", StringComparison.Ordinal);
        }

        return true;
    }

    private static bool IsValidPort(string portStr)
    {
        if (portStr.Length == 0 || portStr.Length > 5)
        {
            return false;
        }

        foreach (char c in portStr)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return ushort.TryParse(portStr, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ushort port)
            && port >= 1;
    }

    private static bool ContainsDisallowedControlOrBidi(string value)
    {
        foreach (Rune rune in value.EnumerateRunes())
        {
            int cp = rune.Value;
            if (Rune.IsControl(rune)
                || cp == 0x00AD
                || (cp >= 0x0600 && cp <= 0x0605)
                || cp == 0x061C
                || cp == 0x06DD
                || cp == 0x070F
                || (cp >= 0x0890 && cp <= 0x0891)
                || cp == 0x08E2
                || cp == 0x180E
                || (cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0x2028 && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F)
                || (cp >= 0xFDD0 && cp <= 0xFDEF)
                || cp == 0xFEFF
                || (cp >= 0xFFF9 && cp <= 0xFFFB)
                || cp == 0x110BD
                || cp == 0x110CD
                || (cp >= 0x13430 && cp <= 0x1343F)
                || (cp >= 0x1BCA0 && cp <= 0x1BCA3)
                || (cp >= 0x1D173 && cp <= 0x1D17A)
                || (cp >= 0xE0000 && cp <= 0xE007F)
                || (cp & 0xFFFE) == 0xFFFE)
            {
                return true;
            }
        }

        return false;
    }

    private static void TryDeleteSilently(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Ignore cleanup errors on failing storage.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore cleanup errors on failing storage.
        }
        catch (NotSupportedException)
        {
            // Ignore cleanup errors on failing storage.
        }
        catch (ArgumentException)
        {
            // Ignore cleanup errors on failing storage.
        }
    }
}
