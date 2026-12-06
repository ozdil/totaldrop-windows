// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Resolved File Explorer reveal plan: a validated folder and zero or more direct
/// child paths inside that folder to highlight via <c>SHOpenFolderAndSelectItems</c>.
/// </summary>
public sealed record ShellRevealPlan(
    string FolderPath,
    IReadOnlyList<string> ChildPaths);

/// <summary>
/// Structured shell reveal result so callers never fall back to opening a
/// folder that path confinement rejected (<c>SEC-01</c>).
/// </summary>
public enum ShellRevealOutcome
{
    /// <summary>File Explorer opened with the validated items selected.</summary>
    Revealed,

    /// <summary>
    /// Selection was not possible (no children, long path, or shell failure),
    /// but the returned folder passed full path confinement and may be opened
    /// via <c>Launcher.LaunchFolderPathAsync</c>.
    /// </summary>
    FallbackFolderSafe,

    /// <summary>Path confinement rejected the request; open nothing.</summary>
    Rejected,
}

/// <summary>
/// Pure, testable path-confinement planner for revealing received or pending files
/// highlighted in Windows File Explorer (<c>SHOpenFolderAndSelectItems</c>).
/// Mirrors Rust <c>WindowsSelectionPath::parse</c> (device namespaces, verbatim
/// non-drive targets, relative/drive-relative paths, <c>.</c>/<c>..</c>
/// segments, NTFS ADS <c>:</c>, C0/C1 controls, trailing dots/spaces, reserved
/// DOS device names, and drive roots), additionally rejects UNC shares so an
/// automatic reveal never triggers SMB authentication or a UI-thread network
/// stall, and rejects symlink/junction reparse points on the leaf and on every
/// ancestor component.
/// </summary>
public static class ShellRevealPlanner
{
    public const int DefaultMaxSelectedItems = 32;

    /// <summary>Shell namespace parsing limit (<c>MAX_PATH</c>, including terminator).</summary>
    public const int ShellMaxPath = 260;

    private const int MaxWindowsPathUtf16 = 32_767;

    private static readonly string[] ReservedDosStems =
    [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
    ];

    private static readonly char[] ForbiddenSegmentChars = ['/', '\\', ':', '<', '>', '"', '|', '?', '*'];

    private static char Separator => OperatingSystem.IsWindows() ? '\\' : '/';

    private static StringComparison PathComparison => OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase
        : StringComparison.Ordinal;

    private static StringComparer PathComparer => OperatingSystem.IsWindows()
        ? StringComparer.OrdinalIgnoreCase
        : StringComparer.Ordinal;

    /// <summary>
    /// Resolves received <paramref name="placedItems"/> strictly inside
    /// <paramref name="savedToFolder"/>. Because <c>SHOpenFolderAndSelectItems</c>
    /// highlights direct children of <c>pidlFolder</c>, nested paths (e.g.
    /// <c>album\photo.jpg</c>) are promoted to their top-level child inside
    /// <paramref name="savedToFolder"/> (<c>album</c>). Returns
    /// <see langword="null"/> when the folder itself is rejected.
    /// </summary>
    public static ShellRevealPlan? ResolveReceivedItems(
        string? savedToFolder,
        IReadOnlyList<string>? placedItems,
        int maxItems = DefaultMaxSelectedItems)
    {
        if (!TryNormalizeAbsolutePath(savedToFolder, out string fullFolder))
        {
            return null;
        }

        HashSet<string> verified = new(PathComparer);
        if (!IsExistingSafeChain(fullFolder, requireDirectory: true, verified))
        {
            return null;
        }

        if (placedItems is null || placedItems.Count == 0 || maxItems <= 0)
        {
            return new ShellRevealPlan(fullFolder, []);
        }

        char sep = Separator;
        string folderPrefix = fullFolder + sep;
        HashSet<string> seen = new(PathComparer);
        List<string> children = [];

        foreach (string raw in placedItems)
        {
            if (children.Count >= maxItems)
            {
                break;
            }

            if (!TryResolvePlacedItem(raw, fullFolder, out string resolved))
            {
                continue;
            }

            if (!resolved.StartsWith(folderPrefix, PathComparison) || resolved.Length <= folderPrefix.Length)
            {
                continue;
            }

            string relative = resolved[folderPrefix.Length..];
            int firstSep = relative.IndexOf(sep);
            string topLevelName = firstSep >= 0 ? relative[..firstSep] : relative;
            if (!IsValidSegment(topLevelName))
            {
                continue;
            }

            string topLevelPath = folderPrefix + topLevelName;
            if (seen.Contains(topLevelPath) || !IsExistingSafeChain(topLevelPath, requireDirectory: false, verified))
            {
                continue;
            }

            seen.Add(topLevelPath);
            children.Add(topLevelPath);
        }

        return new ShellRevealPlan(fullFolder, children);
    }

    /// <summary>
    /// Resolves a single Send-list file or folder into its parent folder and child
    /// path so File Explorer can open the parent folder with the item selected.
    /// Returns <see langword="null"/> for missing items, symlinks/junctions
    /// (leaf or ancestor), UNC shares, device paths, or drive roots.
    /// </summary>
    public static ShellRevealPlan? ResolveSingleItemInParent(string? itemPath)
    {
        if (!TryNormalizeAbsolutePath(itemPath, out string fullPath))
        {
            return null;
        }

        int lastSep = fullPath.LastIndexOf(Separator);
        int rootLength = GetRootLength();
        if (lastSep < rootLength - 1)
        {
            return null;
        }

        string parent = lastSep == rootLength - 1 ? fullPath[..rootLength] : fullPath[..lastSep];
        HashSet<string> verified = new(PathComparer);
        if (!IsExistingSafeChain(fullPath, requireDirectory: false, verified))
        {
            return null;
        }

        return new ShellRevealPlan(parent, [fullPath]);
    }

    /// <summary>
    /// Returns the deepest ancestor of an already validated
    /// <paramref name="folder"/> (or the folder itself) that the Shell can parse
    /// (&lt; <see cref="ShellMaxPath"/> UTF-16 code units). Every ancestor was
    /// validated by <see cref="IsExistingSafeChain"/>, so the result is safe to
    /// open.
    /// </summary>
    public static string? NearestShellAddressableFolder(string? folder)
    {
        if (string.IsNullOrEmpty(folder))
        {
            return null;
        }

        string current = folder;
        int rootLength = GetRootLength();
        while (current.Length >= ShellMaxPath)
        {
            int lastSep = current.LastIndexOf(Separator);
            if (lastSep < rootLength)
            {
                return lastSep == rootLength - 1 ? current[..rootLength] : null;
            }

            current = current[..lastSep];
        }

        return current;
    }

    /// <summary>
    /// Fast lexical check (zero filesystem I/O) indicating whether
    /// <paramref name="itemPath"/> can be revealed inside a local parent folder
    /// (returns <see langword="false"/> for drive roots, UNC shares, and device paths).
    /// </summary>
    public static bool CanRevealItemPath(string? itemPath) =>
        TryNormalizeAbsolutePath(itemPath, out _);

    /// <summary>
    /// Strictly validates and canonicalizes an absolute local path without
    /// trimming (leading spaces are preserved and trailing separators dropped).
    /// </summary>
    internal static bool TryNormalizeAbsolutePath(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > MaxWindowsPathUtf16)
        {
            return false;
        }

        if (ContainsControl(raw))
        {
            return false;
        }

        if (raw.StartsWith(@"\\.\", StringComparison.Ordinal)
            || raw.StartsWith("//./", StringComparison.Ordinal)
            || raw.StartsWith(@"\??\", StringComparison.Ordinal)
            || raw.StartsWith("//?/", StringComparison.Ordinal)
            || raw is @"\\." or @"\\?")
        {
            return false;
        }

        string body;
        bool isVerbatim;
        if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            // Only `\\?\X:\…` is accepted. `\\?\UNC\…` (any case), `GLOBALROOT`,
            // `Volume{…}`, and `PIPE\…` are rejected.
            body = raw[4..];
            isVerbatim = true;
            if (!OperatingSystem.IsWindows() || !IsDriveAbsolute(body))
            {
                return false;
            }
        }
        else
        {
            // UNC shares (`\\server\share`, `//server/share`) are never revealed automatically.
            if (raw.StartsWith(@"\\", StringComparison.Ordinal) || raw.StartsWith("//", StringComparison.Ordinal))
            {
                return false;
            }

            body = OperatingSystem.IsWindows() ? raw.Replace('/', '\\') : raw;
            isVerbatim = false;
        }

        string prefix;
        string rest;
        char sep = Separator;
        if (OperatingSystem.IsWindows())
        {
            if (!IsDriveAbsolute(body))
            {
                return false;
            }

            prefix = string.Concat(char.ToUpperInvariant(body[0]).ToString(), @":\");
            rest = body[3..];
        }
        else
        {
            if (body.Length == 0 || body[0] != '/')
            {
                return false;
            }

            prefix = "/";
            rest = body[1..];
        }

        if (rest.EndsWith(sep))
        {
            rest = rest[..^1];
        }

        List<string> segments = [];
        if (rest.Length > 0)
        {
            foreach (string part in rest.Split(sep))
            {
                if (part.Length == 0)
                {
                    if (isVerbatim)
                    {
                        return false;
                    }

                    continue;
                }

                if (!IsValidSegment(part))
                {
                    return false;
                }

                segments.Add(part);
            }
        }

        // Drive / POSIX roots (`C:\`, `\\?\C:\`, `/`) are never revealed.
        if (segments.Count == 0)
        {
            return false;
        }

        string candidate = prefix + string.Join(sep, segments);
        if (!Path.IsPathFullyQualified(candidate))
        {
            return false;
        }

        normalized = candidate;
        return true;
    }

    /// <summary>
    /// Validates one path component exactly like Rust <c>validate_segment</c>
    /// plus whitespace-only rejection.
    /// </summary>
    internal static bool IsValidSegment(string segment)
    {
        if (string.IsNullOrWhiteSpace(segment) || segment is "." or "..")
        {
            return false;
        }

        if (segment.IndexOfAny(ForbiddenSegmentChars) >= 0 || ContainsControl(segment))
        {
            return false;
        }

        if (segment.EndsWith('.') || segment.EndsWith(' '))
        {
            return false;
        }

        return !IsReservedDosSegment(segment);
    }

    internal static bool IsReservedDosSegment(string segment)
    {
        int dot = segment.IndexOf('.');
        string stem = (dot >= 0 ? segment[..dot] : segment).TrimEnd(' ');
        foreach (string reserved in ReservedDosStems)
        {
            if (string.Equals(stem, reserved, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryResolvePlacedItem(string? raw, string fullFolder, out string resolved)
    {
        resolved = string.Empty;
        if (string.IsNullOrEmpty(raw))
        {
            return false;
        }

        bool looksAbsolute = raw.StartsWith('\\')
            || raw.StartsWith('/')
            || (raw.Length >= 2 && char.IsAsciiLetter(raw[0]) && raw[1] == ':');
        if (looksAbsolute)
        {
            return TryNormalizeAbsolutePath(raw, out resolved);
        }

        // Relative items: reject ADS / drive-relative `:` at every index, controls,
        // empty segments, `.`/`..`, trailing dots/spaces, and DOS device names.
        if (raw.Contains(':') || ContainsControl(raw))
        {
            return false;
        }

        string[] parts = raw.Split('/', '\\');
        List<string> segments = new(parts.Length);
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            if (part.Length == 0 && i == parts.Length - 1 && i > 0)
            {
                continue;
            }

            if (!IsValidSegment(part))
            {
                return false;
            }

            segments.Add(part);
        }

        if (segments.Count == 0)
        {
            return false;
        }

        char sep = Separator;
        resolved = fullFolder + sep + string.Join(sep, segments);
        return true;
    }

    /// <summary>
    /// Verifies every component below the root (each ancestor and the leaf)
    /// exists and is not a symlink/junction/unknown reparse point. Ancestors
    /// must be directories. Results are cached in <paramref name="verified"/>.
    /// </summary>
    private static bool IsExistingSafeChain(string fullPath, bool requireDirectory, HashSet<string> verified)
    {
        int rootLength = GetRootLength();
        if (fullPath.Length <= rootLength)
        {
            return false;
        }

        char sep = Separator;
        int index = rootLength;
        while (true)
        {
            int next = fullPath.IndexOf(sep, index);
            bool isLeaf = next < 0;
            string component = isLeaf ? fullPath : fullPath[..next];
            if (isLeaf || !verified.Contains(component))
            {
                bool mustBeDirectory = !isLeaf || requireDirectory;
                if (!ReparsePointInspector.TryInspectComponent(component, out bool isDirectory)
                    || (mustBeDirectory && !isDirectory))
                {
                    return false;
                }

                if (isDirectory)
                {
                    verified.Add(component);
                }
            }

            if (isLeaf)
            {
                return true;
            }

            index = next + 1;
        }
    }

    private static int GetRootLength() => OperatingSystem.IsWindows() ? 3 : 1;

    private static bool IsDriveAbsolute(string body) =>
        body.Length >= 3 && char.IsAsciiLetter(body[0]) && body[1] == ':' && body[2] == '\\';

    private static bool ContainsControl(string value)
    {
        foreach (char c in value)
        {
            if (c <= 0x1F || (c >= 0x7F && c <= 0x9F))
            {
                return true;
            }
        }

        return false;
    }
}
