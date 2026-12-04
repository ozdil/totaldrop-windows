// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Text;
using TotalDrop.WinUI.Interop;

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Localized Windows 11 Taskbar/Start Menu JumpList quick-action descriptor.
/// </summary>
public sealed record JumpListTaskDescriptor(
    string Arguments,
    string DisplayName,
    string Description);

/// <summary>
/// Pure, testable planner building localized Windows 11 JumpList tasks backed by
/// the 35-language <see cref="BridgeUiBundleDto"/> catalog and safe
/// <c>--screen=...</c> launch switches parsed by Rust <c>parse_launch_args</c>.
/// </summary>
public static class JumpListPlanner
{
    public const string SendScreenArg = "--screen=send";
    public const string ClipboardScreenArg = "--screen=clipboard";
    public const string ReceiveScreenArg = "--screen=receive";

    /// <summary>
    /// Builds the 3 canonical JumpList tasks (Send, Send from clipboard, Receive)
    /// from the active localized UI bundle, stripping any control or Bidi characters.
    /// </summary>
    public static IReadOnlyList<JumpListTaskDescriptor> BuildTasks(BridgeUiBundleDto bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        return
        [
            new JumpListTaskDescriptor(
                Arguments: SendScreenArg,
                DisplayName: SanitizeLabel(bundle.SendTitle, "Send"),
                Description: SanitizeLabel(bundle.HomeSendBody, bundle.SendTitle)),
            new JumpListTaskDescriptor(
                Arguments: ClipboardScreenArg,
                DisplayName: SanitizeLabel(bundle.SendClipboard, "Send from clipboard"),
                Description: SanitizeLabel(bundle.SendTextHint, bundle.SendClipboard)),
            new JumpListTaskDescriptor(
                Arguments: ReceiveScreenArg,
                DisplayName: SanitizeLabel(bundle.ReceiveTitle, "Receive"),
                Description: SanitizeLabel(bundle.HomeReceiveBody, bundle.ReceiveTitle)),
        ];
    }

    internal static string SanitizeLabel(string? raw, string fallback)
    {
        string cleaned = StripUnsafeChars(raw);
        if (!string.IsNullOrEmpty(cleaned))
        {
            return cleaned;
        }

        string cleanFallback = StripUnsafeChars(fallback);
        return string.IsNullOrEmpty(cleanFallback) ? "TotalDrop" : cleanFallback;
    }

    private static string StripUnsafeChars(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        StringBuilder sb = new(raw.Length);
        foreach (Rune rune in raw.EnumerateRunes())
        {
            int cp = rune.Value;
            if (Rune.IsControl(rune)
                || cp == 0x00AD
                || cp == 0x061C
                || cp == 0x180E
                || (cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0x2028 && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F)
                || (cp >= 0xFDD0 && cp <= 0xFDEF)
                || cp == 0xFEFF
                || (cp >= 0xFFF9 && cp <= 0xFFFB)
                || (cp >= 0xE0000 && cp <= 0xE0FFF)
                || (cp & 0xFFFE) == 0xFFFE)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString().Trim();
    }
}
