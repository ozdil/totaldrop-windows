// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Buffers;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace TotalDrop.WinUI.Interop;

/// <summary>
/// Result of synchronizing the classic File Explorer "Send to" shortcut,
/// exposing stale shortcut deletion counts and any deletion failures.
/// </summary>
public readonly record struct SendToSyncResult(
    bool Succeeded,
    int DeletedCount,
    int FailedDeletes);

/// <summary>
/// Native AOT-safe Windows 11 File Explorer classic "Send to" (<c>shell:sendto</c>)
/// shortcut manager using unmanaged COM function pointers (<c>IShellLinkW</c> and
/// <c>IPersistFile</c>) via <c>ole32.dll</c> (zero <c>[ComImport]</c>, zero reflection,
/// ADR 0016).
///
/// Creates/updates the localized shortcut safely before sweeping stale TotalDrop
/// shortcuts across all 35 supported localized names, and stages the shortcut icon
/// into a non-versioned <c>%LOCALAPPDATA%\TotalDrop\Icons</c> path so Microsoft Store
/// updates never break existing <c>.lnk</c> icons.
/// </summary>
public static unsafe partial class WindowsSendToService
{
    private const uint ClsctxInprocServer = 0x1;
    private const uint CoInitApartmentThreaded = 0x2;
    private const uint CoInitMultiThreaded = 0x0;
    private const uint SlgpRawPath = 0x4;
    private const int CoENotInitialized = unchecked((int)0x800401F0);
    private const long MaxIconFileBytes = 2 * 1024 * 1024;

    // ShObjIdl_core.h: CLSID_ShellLink & IID_IShellLinkW.
    private static readonly Guid ClsidShellLink = new("00021401-0000-0000-C000-000000000046");
    private static readonly Guid IidShellLinkW = new("000214F9-0000-0000-C000-000000000046");

    // ObjIdl.h: IID_IPersistFile.
    private static readonly Guid IidPersistFile = new("0000010b-0000-0000-C000-000000000046");

    private static readonly object SyncLock = new();
    private static readonly object CacheLock = new();
    private static volatile HashSet<string>? _cached35LocalizedShortcutNames;
    private static long _syncGeneration;

    public const string DefaultArguments = "--explorer-send --";
    public const string FallbackVerbName = "Send with TotalDrop";

    private static readonly string[] Canonical35Locales =
    [
        "ar", "bn", "cs", "da", "de", "el", "en", "es", "fa", "fi",
        "fr", "he", "hi", "hu", "id", "it", "ja", "ko", "ms", "nb",
        "nl", "pl", "pt-BR", "pt-PT", "ro", "ru", "sv", "sw", "th", "tr",
        "uk", "ur", "vi", "zh-Hans", "zh-Hant",
    ];

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(
        Guid* rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        Guid* riid,
        nint* ppv);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();

    private static int CoCreateInstanceWithInit(
        Guid* rclsid,
        Guid* riid,
        nint* ppv,
        out bool initializedCom)
    {
        initializedCom = false;
        int hr = CoCreateInstance(rclsid, 0, ClsctxInprocServer, riid, ppv);
        if (hr != CoENotInitialized)
        {
            return hr;
        }

        int initHr = CoInitializeEx(0, CoInitApartmentThreaded);
        if (initHr < 0)
        {
            initHr = CoInitializeEx(0, CoInitMultiThreaded);
        }

        if (initHr is 0 or 1)
        {
            initializedCom = true;
        }

        return CoCreateInstance(rclsid, 0, ClsctxInprocServer, riid, ppv);
    }

    public static string DefaultSendToDirectory
    {
        get
        {
            string sendTo = Environment.GetFolderPath(Environment.SpecialFolder.SendTo);
            if (!string.IsNullOrWhiteSpace(sendTo))
            {
                return sendTo;
            }

            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                @"Microsoft\Windows\SendTo");
        }
    }

    public static string DefaultTargetExecutable =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\WindowsApps\totaldrop.exe");

    /// <summary>
    /// Non-versioned per-user directory used to stage a stable copy of
    /// <c>TotalDrop.ico</c> so MSIX Store auto-updates that delete old
    /// <c>WindowsApps\&lt;pkg&gt;_&lt;ver&gt;_&lt;arch&gt;__&lt;pub&gt;</c> folders do not break
    /// existing <c>shell:sendto</c> shortcut icons.
    /// </summary>
    public static string DefaultStableIconDirectory =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "TotalDrop",
            "Icons");

    /// <summary>
    /// Resolves the icon path for the SendTo shortcut. App Execution Aliases under
    /// <c>WindowsApps\totaldrop.exe</c> are 0-byte reparse points that do not carry
    /// icon resources, and MSIX <c>AppContext.BaseDirectory</c> is versioned and
    /// removed on Store auto-update. Copies the packaged <c>Assets\TotalDrop.ico</c>
    /// into <c>%LOCALAPPDATA%\TotalDrop\Icons\TotalDrop.ico</c> when missing or
    /// updated, falling back safely to the packaged icon, running executable, or
    /// <paramref name="targetPath"/>.
    /// </summary>
    public static string ResolveIconLocation(
        string targetPath,
        string? packagedIconPathOverride = null,
        string? stableIconDirectoryOverride = null)
    {
        string packagedIcon = !string.IsNullOrWhiteSpace(packagedIconPathOverride)
            ? packagedIconPathOverride
            : Path.Combine(AppContext.BaseDirectory, "Assets", "TotalDrop.ico");
        if (File.Exists(packagedIcon))
        {
            string stableDir = !string.IsNullOrWhiteSpace(stableIconDirectoryOverride)
                ? stableIconDirectoryOverride
                : DefaultStableIconDirectory;
            if (TryStageStableIcon(packagedIcon, stableDir, out string stableIconPath))
            {
                return stableIconPath;
            }

            return packagedIcon;
        }

        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath) && File.Exists(processPath))
        {
            return processPath;
        }

        return targetPath;
    }

    private static bool TryStageStableIcon(
        string sourceIconPath,
        string stableIconDirectory,
        out string stableIconPath)
    {
        stableIconPath = string.Empty;
        string? tempPath = null;
        try
        {
            if (string.IsNullOrWhiteSpace(stableIconDirectory))
            {
                return false;
            }

            string normalizedStableDir = Path.TrimEndingDirectorySeparator(
                Path.GetFullPath(stableIconDirectory));
            string? parentDir = Path.GetDirectoryName(normalizedStableDir);
            stableIconPath = Path.Combine(normalizedStableDir, "TotalDrop.ico");

            if (IsPathReparsePoint(sourceIconPath)
                || (!string.IsNullOrEmpty(parentDir) && (IsPathReparsePoint(parentDir) || File.Exists(parentDir)))
                || IsPathReparsePoint(normalizedStableDir)
                || File.Exists(normalizedStableDir)
                || IsPathReparsePoint(stableIconPath)
                || Directory.Exists(stableIconPath))
            {
                return false;
            }

            FileInfo sourceInfo = new(sourceIconPath);
            if (!sourceInfo.Exists || sourceInfo.Length <= 0 || sourceInfo.Length > MaxIconFileBytes)
            {
                return false;
            }

            Directory.CreateDirectory(normalizedStableDir);
            if ((!string.IsNullOrEmpty(parentDir) && IsPathReparsePoint(parentDir))
                || IsPathReparsePoint(normalizedStableDir)
                || IsPathReparsePoint(stableIconPath)
                || Directory.Exists(stableIconPath))
            {
                return false;
            }

            byte[] sourceBytes = File.ReadAllBytes(sourceIconPath);
            if (File.Exists(stableIconPath))
            {
                FileInfo existingInfo = new(stableIconPath);
                if (existingInfo.Length == sourceBytes.Length
                    && sourceBytes.AsSpan().SequenceEqual(File.ReadAllBytes(stableIconPath)))
                {
                    return true;
                }
            }

            tempPath = Path.Combine(normalizedStableDir, $"TotalDrop.{Guid.NewGuid():N}.ico.tmp");
            using (FileStream fs = new(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.None))
            {
                fs.Write(sourceBytes, 0, sourceBytes.Length);
                fs.Flush(flushToDisk: true);
            }

            if ((!string.IsNullOrEmpty(parentDir) && IsPathReparsePoint(parentDir))
                || IsPathReparsePoint(normalizedStableDir)
                || IsPathReparsePoint(stableIconPath)
                || Directory.Exists(stableIconPath))
            {
                TryDeleteSilently(tempPath);
                return false;
            }

            File.Move(tempPath, stableIconPath, overwrite: true);
            return true;
        }
        catch (Exception)
        {
            if (tempPath is not null)
            {
                TryDeleteSilently(tempPath);
            }

            return false;
        }
    }

    private static bool IsPathReparsePoint(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(path);
        if (new FileInfo(trimmed).LinkTarget is not null
            || new DirectoryInfo(trimmed).LinkTarget is not null)
        {
            return true;
        }

        if (!Path.Exists(trimmed))
        {
            return false;
        }

        FileAttributes attrs = File.GetAttributes(trimmed);
        return (attrs & FileAttributes.ReparsePoint) != 0;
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
        catch (Exception)
        {
            // Ignore transient cleanup failures.
        }
    }

    private static readonly HashSet<string> ReservedWindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
    };

    /// <summary>
    /// Sanitizes a localized SendTo verb for use as a Windows <c>.lnk</c> filename,
    /// stripping illegal path characters, control characters, Unicode Bidi/format
    /// characters (<see cref="UnicodeCategory.Format"/>), unpaired surrogates, and
    /// reserved DOS device names (including dotted stems such as <c>CON.foo</c>).
    /// </summary>
    public static string SanitizeShortcutVerb(string? localizedVerbName)
    {
        if (string.IsNullOrWhiteSpace(localizedVerbName))
        {
            return FallbackVerbName;
        }

        const int maxChars = 128;
        StringBuilder sb = new(Math.Min(localizedVerbName.Length, maxChars));
        Span<char> encoded = stackalloc char[2];
        ReadOnlySpan<char> remaining = localizedVerbName.AsSpan();

        while (!remaining.IsEmpty && sb.Length < maxChars)
        {
            OperationStatus status = Rune.DecodeFromUtf16(remaining, out Rune rune, out int consumed);
            if (consumed <= 0)
            {
                break;
            }

            remaining = remaining[consumed..];
            if (status != OperationStatus.Done)
            {
                // Drop unpaired UTF-16 surrogates silently (never produce U+FFFD).
                continue;
            }

            int cp = rune.Value;
            UnicodeCategory category = Rune.GetUnicodeCategory(rune);
            if (category is UnicodeCategory.Control
                or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator
                or UnicodeCategory.Surrogate
                or UnicodeCategory.PrivateUse
                || (cp >= 0xFDD0 && cp <= 0xFDEF)
                || (cp & 0xFFFE) == 0xFFFE
                || (cp >= 0xE0000 && cp <= 0xE0FFF))
            {
                continue;
            }

            if (cp is '\\' or '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
            {
                continue;
            }

            int written = rune.EncodeToUtf16(encoded);
            if (sb.Length + written > maxChars)
            {
                break;
            }

            sb.Append(encoded[..written]);
        }

        string clean = sb.ToString().Trim().TrimEnd('.', ' ');
        while (clean.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            clean = clean[..^4].Trim().TrimEnd('.', ' ');
        }
        if (string.IsNullOrWhiteSpace(clean))
        {
            return FallbackVerbName;
        }

        // Win32 treats reserved DOS device names as devices regardless of extension
        // or spaces before the first dot (e.g., "CON.foo", "NUL.bar", "COM1 .lnk").
        int firstDot = clean.IndexOf('.');
        string stem = (firstDot >= 0 ? clean[..firstDot] : clean).Trim();
        if (string.IsNullOrWhiteSpace(stem) || ReservedWindowsDeviceNames.Contains(stem))
        {
            return FallbackVerbName;
        }

        return clean;
    }

    /// <summary>
    /// Resolves the canonical target executable path for the shortcut:
    /// prioritizes <c>%LOCALAPPDATA%\Microsoft\WindowsApps\totaldrop.exe</c>
    /// with running executable path as fallback.
    /// </summary>
    public static string ResolveTargetExecutable(string? overrideTarget = null)
    {
        if (!string.IsNullOrWhiteSpace(overrideTarget))
        {
            return overrideTarget;
        }

        string defaultTarget = DefaultTargetExecutable;
        if (File.Exists(defaultTarget))
        {
            return defaultTarget;
        }

        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath) && File.Exists(processPath))
        {
            return processPath;
        }

        return defaultTarget;
    }

    internal static string ResolveAppVersion()
    {
        try
        {
            string? ffiVersion = NativeBridge.TryGetVersionInfo()?.AppVersion;
            if (!string.IsNullOrWhiteSpace(ffiVersion))
            {
                return ffiVersion;
            }
        }
        catch (Exception)
        {
            // Fall back to assembly metadata when native FFI DLL is not staged.
        }

        string? informational = typeof(WindowsSendToService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            int plusIdx = informational.IndexOf('+');
            return plusIdx > 0 ? informational[..plusIdx] : informational;
        }

        return typeof(WindowsSendToService).Assembly.GetName().Version?.ToString() ?? "0.0.0";
    }

    private static HashSet<string> GetCachedLocalizedShortcutNames()
    {
        HashSet<string>? cached = _cached35LocalizedShortcutNames;
        if (cached is not null)
        {
            return cached;
        }

        lock (CacheLock)
        {
            cached = _cached35LocalizedShortcutNames;
            if (cached is not null)
            {
                return cached;
            }

            HashSet<string> names = new(StringComparer.OrdinalIgnoreCase)
            {
                "Send with TotalDrop.lnk",
                "Send with TotalDrop",
                "TotalDrop.lnk",
                "TotalDrop",
            };

            string appVersion = ResolveAppVersion();
            int resolvedLocales = 0;

            foreach (string locale in Canonical35Locales)
            {
                try
                {
                    BridgeUiBundleDto? bundle = NativeBridge.TryResolveUiBundle(locale, locale, appVersion);
                    if (bundle is not null && !string.IsNullOrWhiteSpace(bundle.ExplorerSendWith))
                    {
                        string title = bundle.ExplorerSendWith.Trim();
                        names.Add($"{title}.lnk");
                        names.Add(title);

                        string sanitized = SanitizeShortcutVerb(title);
                        names.Add($"{sanitized}.lnk");
                        names.Add(sanitized);
                        resolvedLocales++;
                    }
                }
                catch (Exception)
                {
                    // Ignore transient resolution errors during enumeration.
                }
            }

            // Only latch the static cache once the native catalog resolved successfully
            // so design-time preview without the FFI DLL does not poison subsequent calls.
            if (resolvedLocales == Canonical35Locales.Length)
            {
                _cached35LocalizedShortcutNames = names;
            }

            return names;
        }
    }

    /// <summary>
    /// Returns the set of all known localized shortcut file names (e.g. <c>Send with TotalDrop.lnk</c>)
    /// across all 35 supported languages. Backed by a one-time process-wide cache once
    /// the native FFI catalog is resolved.
    /// </summary>
    public static HashSet<string> GetAll35LocalizedShortcutNames() =>
        new(GetCachedLocalizedShortcutNames(), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Sweeps the SendTo folder and deletes any shortcut whose name matches a
    /// known localized TotalDrop title or contains <c>TotalDrop</c> <em>and</em>
    /// whose resolved target executable is <c>totaldrop.exe</c>,
    /// <c>totaldrop-winui.exe</c> (or <c>totaldrop</c> in non-Windows tests), or
    /// <paramref name="expectedTargetExecutable"/>, optionally preserving
    /// <paramref name="excludeFileName"/>.
    /// </summary>
    public static int SweepAndCleanSendToFolder(
        string? sendToDirectory = null,
        string? excludeFileName = null) =>
        SweepAndCleanSendToFolder(sendToDirectory, excludeFileName, out _);

    /// <summary>
    /// Sweeps the SendTo folder with the same target-verification requirement as
    /// <see cref="SweepAndCleanSendToFolder(string?, string?)"/> and reports the
    /// number of failed deletions via <paramref name="failedDeletes"/>.
    /// </summary>
    public static int SweepAndCleanSendToFolder(
        string? sendToDirectory,
        string? excludeFileName,
        out int failedDeletes,
        string? expectedTargetExecutable = null)
    {
        string directory = sendToDirectory ?? DefaultSendToDirectory;
        return SweepAndCleanSendToFolderCore(
            directory,
            excludeFileName,
            out failedDeletes,
            expectedTargetExecutable);
    }

    internal static bool IsTotalDropShortcutTarget(string? target, string? expectedTargetExecutable = null)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        string trimmed = target.Trim();
        if (trimmed.EndsWith('\\') || trimmed.EndsWith('/'))
        {
            return false;
        }

        // Reject UNC/device paths and relative targets before touching the filesystem
        // so Directory.Exists can never stall the UI or initiate SMB/NTLM probes.
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || !Path.IsPathFullyQualified(trimmed))
        {
            return false;
        }

        if (Directory.Exists(trimmed))
        {
            return false;
        }

        int lastSep = Math.Max(trimmed.LastIndexOf('\\'), trimmed.LastIndexOf('/'));
        string leaf = lastSep >= 0 ? trimmed[(lastSep + 1)..] : trimmed;
        if (string.Equals(leaf, "totaldrop.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(leaf, "totaldrop-winui.exe", StringComparison.OrdinalIgnoreCase)
            || (!OperatingSystem.IsWindows()
                && string.Equals(leaf, "totaldrop", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(expectedTargetExecutable))
        {
            string expectedTrimmed = expectedTargetExecutable.Trim();
            if (expectedTrimmed.StartsWith(@"\\", StringComparison.Ordinal)
                || expectedTrimmed.StartsWith("//", StringComparison.Ordinal)
                || !Path.IsPathFullyQualified(expectedTrimmed))
            {
                return false;
            }

            StringComparison pathComparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            try
            {
                return string.Equals(
                    Path.GetFullPath(trimmed),
                    Path.GetFullPath(expectedTrimmed),
                    pathComparison);
            }
            catch (Exception)
            {
                return false;
            }
        }

        return false;
    }

    private static int SweepAndCleanSendToFolderCore(
        string directory,
        string? excludeFileName,
        out int failedDeletes,
        string? expectedTargetExecutable = null)
    {
        failedDeletes = 0;
        if (!Directory.Exists(directory))
        {
            return 0;
        }

        HashSet<string> knownNames = GetCachedLocalizedShortcutNames();
        StringComparison nameComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        int deletedCount = 0;

        try
        {
            string[] files = Directory.GetFiles(directory, "*.lnk");
            foreach (string filePath in files)
            {
                string fileName = Path.GetFileName(filePath);
                if (!string.IsNullOrEmpty(excludeFileName)
                    && string.Equals(fileName, excludeFileName, nameComparison))
                {
                    continue;
                }

                string fileNameNoExt = Path.GetFileNameWithoutExtension(filePath);
                bool isNameCandidate = knownNames.Contains(fileName)
                    || knownNames.Contains(fileNameNoExt)
                    || fileName.Contains("TotalDrop", StringComparison.OrdinalIgnoreCase);
                if (!isNameCandidate)
                {
                    continue;
                }

                if (!TryReadShortcutTarget(filePath, out string? target)
                    || !IsTotalDropShortcutTarget(target, expectedTargetExecutable))
                {
                    continue;
                }

                try
                {
                    File.Delete(filePath);
                    deletedCount++;
                }
                catch (Exception)
                {
                    failedDeletes++;
                }
            }
        }
        catch (Exception)
        {
            failedDeletes++;
        }

        return deletedCount;
    }

    /// <summary>
    /// Synchronizes the classic File Explorer "Send to" shortcut state.
    /// When <paramref name="enabled"/> is true, creates the active localized shortcut
    /// first and sweeps other stale TotalDrop shortcuts only after creation succeeds
    /// so a failed write never removes the user's existing shortcut. When false,
    /// cleanly removes all TotalDrop shortcuts.
    /// </summary>
    public static bool Sync(
        bool enabled,
        string? localizedVerbName,
        string? sendToDirectory = null,
        string? targetExecutable = null) =>
        SyncWithResult(enabled, localizedVerbName, sendToDirectory, targetExecutable).Succeeded;

    /// <summary>
    /// Same as <see cref="Sync"/>, returning structured deletion counts including
    /// any stale shortcuts that could not be removed (<see cref="SendToSyncResult.FailedDeletes"/>).
    /// </summary>
    public static SendToSyncResult SyncWithResult(
        bool enabled,
        string? localizedVerbName,
        string? sendToDirectory = null,
        string? targetExecutable = null)
    {
        _ = Interlocked.Increment(ref _syncGeneration);
        lock (SyncLock)
        {
            _ = SyncCore(enabled, localizedVerbName, sendToDirectory, targetExecutable, out SendToSyncResult result);
            return result;
        }
    }

    /// <summary>
    /// Runs <see cref="Sync"/> off the UI thread with serialized re-entrancy
    /// protection and generation coalescing. On Windows, executes on a dedicated
    /// background STA thread so shell COM (<c>IShellLinkW</c>) runs with proper
    /// apartment threading without blocking the WinUI 3 dispatcher.
    /// </summary>
    public static Task<bool> SyncAsync(
        bool enabled,
        string? localizedVerbName,
        string? sendToDirectory = null,
        string? targetExecutable = null) =>
        SyncWithResultAsync(enabled, localizedVerbName, sendToDirectory, targetExecutable)
            .ContinueWith(
                static t => t.Result.Succeeded,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

    /// <summary>
    /// Runs <see cref="SyncWithResult"/> off the UI thread with serialized
    /// re-entrancy protection and generation coalescing.
    /// </summary>
    public static Task<SendToSyncResult> SyncWithResultAsync(
        bool enabled,
        string? localizedVerbName,
        string? sendToDirectory = null,
        string? targetExecutable = null)
    {
        long generation = Interlocked.Increment(ref _syncGeneration);

        SendToSyncResult Execute()
        {
            lock (SyncLock)
            {
                if (Volatile.Read(ref _syncGeneration) != generation)
                {
                    return new SendToSyncResult(Succeeded: true, DeletedCount: 0, FailedDeletes: 0);
                }

                _ = SyncCore(enabled, localizedVerbName, sendToDirectory, targetExecutable, out SendToSyncResult result);
                return result;
            }
        }

        if (!OperatingSystem.IsWindows())
        {
            return Task.Run(Execute);
        }

        TaskCompletionSource<SendToSyncResult> tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Thread staThread = new(() =>
        {
            try
            {
                tcs.TrySetResult(Execute());
            }
            catch (Exception)
            {
                tcs.TrySetResult(new SendToSyncResult(Succeeded: false, DeletedCount: 0, FailedDeletes: 0));
            }
        })
        {
            IsBackground = true,
            Name = "TotalDrop.SendToSync",
        };
        _ = staThread.TrySetApartmentState(ApartmentState.STA);
        staThread.Start();
        return tcs.Task;
    }

    private static bool SyncCore(
        bool enabled,
        string? localizedVerbName,
        string? sendToDirectory,
        string? targetExecutable,
        out SendToSyncResult result)
    {
        string dir = sendToDirectory ?? DefaultSendToDirectory;

        if (!enabled)
        {
            int deleted = SweepAndCleanSendToFolderCore(dir, excludeFileName: null, out int failedDeletes, targetExecutable);
            result = new SendToSyncResult(failedDeletes == 0, deleted, failedDeletes);
            return result.Succeeded;
        }

        string verb = SanitizeShortcutVerb(localizedVerbName);
        string shortcutName = $"{verb}.lnk";

        string targetPath = ResolveTargetExecutable(targetExecutable);
        string shortcutPath = Path.Combine(dir, shortcutName);

        if (!CreateShortcut(shortcutPath, targetPath, DefaultArguments, verb))
        {
            result = new SendToSyncResult(Succeeded: false, DeletedCount: 0, FailedDeletes: 0);
            return false;
        }

        int staleDeleted = SweepAndCleanSendToFolderCore(dir, excludeFileName: shortcutName, out int staleFailedDeletes, targetPath);
        result = new SendToSyncResult(Succeeded: true, staleDeleted, staleFailedDeletes);
        return true;
    }

    /// <summary>
    /// Creates a shortcut using Native AOT COM (<c>IShellLinkW</c> and <c>IPersistFile</c>)
    /// via direct function pointer calls (zero reflection, zero ComImport).
    /// </summary>
    public static bool CreateShortcut(
        string shortcutPath,
        string targetPath,
        string arguments,
        string description)
    {
        try
        {
            if (Directory.Exists(shortcutPath))
            {
                return false;
            }

            string? dir = Path.GetDirectoryName(shortcutPath);
            if (!string.IsNullOrWhiteSpace(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            if (!OperatingSystem.IsWindows())
            {
                // Linux / non-Windows test mock: create deterministic stub file.
                string content = $"[TotalDrop SendTo]\nTarget={targetPath}\nArgs={arguments}\nDesc={description}\n";
                File.WriteAllText(shortcutPath, content);
                return true;
            }

            return CreateShortcutNative(shortcutPath, targetPath, arguments, description);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool CreateShortcutNative(
        string shortcutPath,
        string targetPath,
        string arguments,
        string description)
    {
        nint shellLinkPtr = 0;
        nint persistFilePtr = 0;
        bool initializedCom = false;

        try
        {
            Guid clsid = ClsidShellLink;
            Guid iidLink = IidShellLinkW;
            int hr = CoCreateInstanceWithInit(&clsid, &iidLink, &shellLinkPtr, out initializedCom);
            if (hr < 0 || shellLinkPtr == 0)
            {
                return false;
            }

            void** linkVtbl = *(void***)shellLinkPtr;
            if (linkVtbl == null)
            {
                return false;
            }

            // Slot 20: IShellLinkW::SetPath(PCWSTR pszFile)
            delegate* unmanaged[Stdcall]<nint, char*, int> setPath =
                (delegate* unmanaged[Stdcall]<nint, char*, int>)linkVtbl[20];
            fixed (char* pTarget = targetPath)
            {
                if (setPath(shellLinkPtr, pTarget) < 0)
                {
                    return false;
                }
            }

            // Slot 11: IShellLinkW::SetArguments(PCWSTR pszArgs)
            delegate* unmanaged[Stdcall]<nint, char*, int> setArgs =
                (delegate* unmanaged[Stdcall]<nint, char*, int>)linkVtbl[11];
            fixed (char* pArgs = arguments)
            {
                if (setArgs(shellLinkPtr, pArgs) < 0)
                {
                    return false;
                }
            }

            // Slot 17: IShellLinkW::SetIconLocation(PCWSTR pszIconPath, int iIcon)
            string iconPath = ResolveIconLocation(targetPath);
            delegate* unmanaged[Stdcall]<nint, char*, int, int> setIcon =
                (delegate* unmanaged[Stdcall]<nint, char*, int, int>)linkVtbl[17];
            fixed (char* pIcon = iconPath)
            {
                _ = setIcon(shellLinkPtr, pIcon, 0);
            }

            // Slot 7: IShellLinkW::SetDescription(PCWSTR pszName)
            if (!string.IsNullOrWhiteSpace(description))
            {
                delegate* unmanaged[Stdcall]<nint, char*, int> setDesc =
                    (delegate* unmanaged[Stdcall]<nint, char*, int>)linkVtbl[7];
                fixed (char* pDesc = description)
                {
                    _ = setDesc(shellLinkPtr, pDesc);
                }
            }

            // Slot 0: IUnknown::QueryInterface for IPersistFile
            delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int> qi =
                (delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)linkVtbl[0];
            Guid iidPersist = IidPersistFile;
            hr = qi(shellLinkPtr, &iidPersist, &persistFilePtr);
            if (hr < 0 || persistFilePtr == 0)
            {
                return false;
            }

            void** persistVtbl = *(void***)persistFilePtr;
            if (persistVtbl == null)
            {
                return false;
            }

            // Slot 6: IPersistFile::Save(PCWSTR pszFileName, BOOL fRemember)
            delegate* unmanaged[Stdcall]<nint, char*, int, int> save =
                (delegate* unmanaged[Stdcall]<nint, char*, int, int>)persistVtbl[6];
            fixed (char* pShortcut = shortcutPath)
            {
                hr = save(persistFilePtr, pShortcut, 1);
                return hr >= 0;
            }
        }
        finally
        {
            ReleaseComObject(persistFilePtr);
            ReleaseComObject(shellLinkPtr);
            if (initializedCom)
            {
                CoUninitialize();
            }
        }
    }

    private static void ReleaseComObject(nint comPtr)
    {
        if (comPtr == 0)
        {
            return;
        }

        void** vtbl = *(void***)comPtr;
        if (vtbl != null)
        {
            // Slot 2: IUnknown::Release()
            delegate* unmanaged[Stdcall]<nint, uint> release =
                (delegate* unmanaged[Stdcall]<nint, uint>)vtbl[2];
            _ = release(comPtr);
        }
    }

    /// <summary>
    /// Reads the target path from an existing shortcut (.lnk) file.
    /// </summary>
    public static bool TryReadShortcutTarget(string shortcutPath, out string? targetPath)
    {
        targetPath = null;
        if (!File.Exists(shortcutPath))
        {
            return false;
        }

        try
        {
            if (!OperatingSystem.IsWindows())
            {
                // Non-Windows stub parser for tests.
                string[] lines = File.ReadAllLines(shortcutPath);
                foreach (string line in lines)
                {
                    if (line.StartsWith("Target=", StringComparison.OrdinalIgnoreCase))
                    {
                        targetPath = line["Target=".Length..].Trim();
                        return true;
                    }
                }
                return false;
            }

            return TryReadShortcutTargetNative(shortcutPath, out targetPath);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TryReadShortcutTargetNative(string shortcutPath, out string? targetPath)
    {
        targetPath = null;
        nint shellLinkPtr = 0;
        nint persistFilePtr = 0;
        bool initializedCom = false;

        try
        {
            Guid clsid = ClsidShellLink;
            Guid iidLink = IidShellLinkW;
            int hr = CoCreateInstanceWithInit(&clsid, &iidLink, &shellLinkPtr, out initializedCom);
            if (hr < 0 || shellLinkPtr == 0)
            {
                return false;
            }

            void** linkVtbl = *(void***)shellLinkPtr;
            if (linkVtbl == null)
            {
                return false;
            }

            // Slot 0: IUnknown::QueryInterface for IPersistFile
            delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int> qi =
                (delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)linkVtbl[0];
            Guid iidPersist = IidPersistFile;
            hr = qi(shellLinkPtr, &iidPersist, &persistFilePtr);
            if (hr < 0 || persistFilePtr == 0)
            {
                return false;
            }

            void** persistVtbl = *(void***)persistFilePtr;
            if (persistVtbl == null)
            {
                return false;
            }

            // Slot 5: IPersistFile::Load(PCWSTR pszFileName, uint dwMode) (STGM_READ = 0)
            delegate* unmanaged[Stdcall]<nint, char*, uint, int> load =
                (delegate* unmanaged[Stdcall]<nint, char*, uint, int>)persistVtbl[5];
            fixed (char* pShortcut = shortcutPath)
            {
                if (load(persistFilePtr, pShortcut, 0) < 0)
                {
                    return false;
                }
            }

            // Slot 3: IShellLinkW::GetPath(PWSTR pszFile, int cch, WIN32_FIND_DATAW* pfd, uint fFlags)
            const int maxPathChars = 2048;
            char* buf = stackalloc char[maxPathChars];
            buf[0] = '\0';
            delegate* unmanaged[Stdcall]<nint, char*, int, void*, uint, int> getPath =
                (delegate* unmanaged[Stdcall]<nint, char*, int, void*, uint, int>)linkVtbl[3];

            if (getPath(shellLinkPtr, buf, maxPathChars, null, SlgpRawPath) == 0)
            {
                targetPath = new string(buf);
                return !string.IsNullOrWhiteSpace(targetPath);
            }

            return false;
        }
        finally
        {
            ReleaseComObject(persistFilePtr);
            ReleaseComObject(shellLinkPtr);
            if (initializedCom)
            {
                CoUninitialize();
            }
        }
    }

    /// <summary>
    /// Dual-theme icon lookup logic matching Windows 11 registry query:
    /// <c>AppsUseLightTheme == 1</c> -> ID 101, <c>AppsUseLightTheme == 0</c> -> ID 102,
    /// missing or null -> default ID 101.
    /// </summary>
    public static int ResolveThemeIconResourceId(int? appsUseLightTheme) =>
        appsUseLightTheme == 0 ? 102 : 101;
}
