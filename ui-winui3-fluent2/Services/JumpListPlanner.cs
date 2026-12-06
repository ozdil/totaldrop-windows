// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

using System.Buffers;
using System.Globalization;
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

    /// <summary>English fallback labels (match <c>app_en.arb</c>) used when a bundle string is unusable.</summary>
    internal const string FallbackSendLabel = "Send files";
    internal const string FallbackClipboardLabel = "Send clipboard";
    internal const string FallbackReceiveLabel = "Receive files";
    internal const string FinalFallbackLabel = "TotalDrop";

    /// <summary>
    /// Builds the 3 canonical JumpList tasks (Send, Send from clipboard, Receive)
    /// from the active localized UI bundle, stripping control, format, Bidi,
    /// noncharacter, tag, and unpaired-surrogate code units. A <c>null</c> bundle
    /// yields the English fallback labels.
    /// </summary>
    public static IReadOnlyList<JumpListTaskDescriptor> BuildTasks(BridgeUiBundleDto? bundle)
    {
        string sendLabel = SanitizeLabel(bundle?.SendTitle, FallbackSendLabel);
        string clipboardLabel = SanitizeLabel(bundle?.SendClipboard, FallbackClipboardLabel);
        string receiveLabel = SanitizeLabel(bundle?.ReceiveTitle, FallbackReceiveLabel);

        return
        [
            new JumpListTaskDescriptor(
                Arguments: SendScreenArg,
                DisplayName: sendLabel,
                Description: SanitizeLabel(bundle?.HomeSendBody, sendLabel)),
            new JumpListTaskDescriptor(
                Arguments: ClipboardScreenArg,
                DisplayName: clipboardLabel,
                Description: SanitizeLabel(bundle?.SendTextHint, clipboardLabel)),
            new JumpListTaskDescriptor(
                Arguments: ReceiveScreenArg,
                DisplayName: receiveLabel,
                Description: SanitizeLabel(bundle?.HomeReceiveBody, receiveLabel)),
        ];
    }

    internal static string SanitizeLabel(string? raw, string? fallback)
    {
        string cleaned = StripUnsafeChars(raw);
        if (cleaned.Length > 0)
        {
            return cleaned;
        }

        string cleanFallback = StripUnsafeChars(fallback);
        return cleanFallback.Length > 0 ? cleanFallback : FinalFallbackLabel;
    }

    /// <summary>
    /// Walks UTF-16 explicitly so unpaired surrogates are dropped (never turned
    /// into U+FFFD), keeps ZWNJ/ZWJ required by Persian/Arabic/Indic shaping,
    /// maps CR/LF/TAB to spaces, strips every other Cc/Cf/Zl/Zp code point,
    /// noncharacters, and the U+E0000..U+E0FFF tag/variation plane, then
    /// collapses runs of whitespace.
    /// </summary>
    internal static string StripUnsafeChars(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        StringBuilder sb = new(raw.Length);
        bool pendingSpace = false;
        Span<char> buffer = stackalloc char[2];
        ReadOnlySpan<char> remaining = raw.AsSpan();
        while (!remaining.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf16(remaining, out Rune rune, out int consumed);
            if (consumed <= 0)
            {
                break;
            }

            remaining = remaining[consumed..];
            if (status != OperationStatus.Done)
            {
                // Unpaired surrogate or invalid sequence: drop silently.
                continue;
            }

            int cp = rune.Value;
            if (cp is '\r' or '\n' or '\t' || (Rune.IsWhiteSpace(rune) && !IsStrippedCategory(rune)))
            {
                pendingSpace = sb.Length > 0;
                continue;
            }

            if (cp is 0x200C or 0x200D)
            {
                AppendPendingSpace(sb, ref pendingSpace);
                sb.Append((char)cp);
                continue;
            }

            if (IsStrippedCategory(rune)
                || (cp >= 0xFDD0 && cp <= 0xFDEF)
                || (cp & 0xFFFE) == 0xFFFE
                || (cp >= 0xE0000 && cp <= 0xE0FFF))
            {
                continue;
            }

            AppendPendingSpace(sb, ref pendingSpace);
            int written = rune.EncodeToUtf16(buffer);
            sb.Append(buffer[..written]);
        }

        return sb.ToString();
    }

    private static void AppendPendingSpace(StringBuilder sb, ref bool pendingSpace)
    {
        if (pendingSpace && sb.Length > 0)
        {
            sb.Append(' ');
        }

        pendingSpace = false;
    }

    private static bool IsStrippedCategory(Rune rune)
    {
        UnicodeCategory category = Rune.GetUnicodeCategory(rune);
        return category is UnicodeCategory.Control
            or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.Surrogate
            or UnicodeCategory.PrivateUse;
    }
}
