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
/// Pure, testable path-confinement planner for revealing received or pending files
/// highlighted in Windows File Explorer (<c>SHOpenFolderAndSelectItems</c>).
/// Strictly enforces containment within the target folder and rejects traversal,
/// symlinks/reparse points, and missing items.
/// </summary>
public static class ShellRevealPlanner
{
    public const int DefaultMaxSelectedItems = 32;

    /// <summary>
    /// Resolves received <paramref name="placedItems"/> strictly inside
    /// <paramref name="savedToFolder"/>. Because <c>SHOpenFolderAndSelectItems</c>
    /// highlights direct children of <c>pidlFolder</c>, nested paths (e.g.
    /// <c>album\photo.jpg</c>) are promoted to their top-level child inside
    /// <paramref name="savedToFolder"/> (<c>album</c>).
    /// </summary>
    public static ShellRevealPlan? ResolveReceivedItems(
        string? savedToFolder,
        IReadOnlyList<string>? placedItems,
        int maxItems = DefaultMaxSelectedItems)
    {
        string normalizedFolder = NormalizeShellPath(savedToFolder);
        if (string.IsNullOrEmpty(normalizedFolder))
        {
            return null;
        }

        string fullFolder;
        try
        {
            fullFolder = Path.GetFullPath(normalizedFolder).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (fullFolder.Length == 2 && fullFolder[1] == ':')
            {
                fullFolder += Path.DirectorySeparatorChar;
            }
        }
        catch (Exception)
        {
            return null;
        }

        if (!Directory.Exists(fullFolder) || IsReparsePoint(fullFolder))
        {
            return null;
        }

        if (placedItems is null || placedItems.Count == 0 || maxItems <= 0)
        {
            return new ShellRevealPlan(fullFolder, []);
        }

        string folderPrefix = fullFolder.EndsWith(Path.DirectorySeparatorChar)
            ? fullFolder
            : fullFolder + Path.DirectorySeparatorChar;
        StringComparison pathComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        HashSet<string> seen = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        List<string> children = [];

        foreach (string raw in placedItems)
        {
            if (children.Count >= maxItems)
            {
                break;
            }

            string candidate = NormalizeShellPath(raw);
            if (string.IsNullOrEmpty(candidate) || candidate.Contains('\0'))
            {
                continue;
            }

            string resolved;
            try
            {
                string combined = Path.IsPathRooted(candidate)
                    ? candidate
                    : Path.Combine(fullFolder, candidate.Replace('/', Path.DirectorySeparatorChar));
                resolved = Path.GetFullPath(combined);
            }
            catch (Exception)
            {
                continue;
            }

            if (!resolved.StartsWith(folderPrefix, pathComparison) || resolved.Length <= folderPrefix.Length)
            {
                continue;
            }

            string relative = resolved[folderPrefix.Length..];
            int firstSep = relative.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]);
            string topLevelName = firstSep >= 0 ? relative[..firstSep] : relative;
            if (string.IsNullOrEmpty(topLevelName) || topLevelName is "." or "..")
            {
                continue;
            }

            string topLevelPath = Path.Combine(fullFolder, topLevelName);
            if ((!File.Exists(topLevelPath) && !Directory.Exists(topLevelPath)) || IsReparsePoint(topLevelPath))
            {
                continue;
            }

            if (seen.Add(topLevelPath))
            {
                children.Add(topLevelPath);
            }
        }

        return new ShellRevealPlan(fullFolder, children);
    }

    /// <summary>
    /// Resolves a single Send-list file or folder into its parent folder and child
    /// path so File Explorer can open the parent folder with the item selected.
    /// Returns <see langword="null"/> for missing items, symlinks, or drive roots.
    /// </summary>
    public static ShellRevealPlan? ResolveSingleItemInParent(string? itemPath)
    {
        string normalized = NormalizeShellPath(itemPath);
        if (string.IsNullOrEmpty(normalized) || normalized.Contains('\0'))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(normalized).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception)
        {
            return null;
        }

        if ((!File.Exists(fullPath) && !Directory.Exists(fullPath)) || IsReparsePoint(fullPath))
        {
            return null;
        }

        string? parent = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent) || IsReparsePoint(parent))
        {
            return null;
        }

        return new ShellRevealPlan(parent, [fullPath]);
    }

    internal static string NormalizeShellPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + trimmed[8..];
        }

        if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return trimmed[4..];
        }

        return trimmed;
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            FileAttributes attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return new FileInfo(path).LinkTarget is not null
                || new DirectoryInfo(path).LinkTarget is not null;
        }
        catch (Exception)
        {
            return true;
        }
    }
}
