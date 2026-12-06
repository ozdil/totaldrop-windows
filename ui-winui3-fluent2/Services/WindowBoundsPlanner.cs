// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

namespace TotalDrop.WinUI.Services;

/// <summary>
/// Monitor work-area rectangle in physical pixels.
/// </summary>
public readonly record struct WindowRect(int X, int Y, int Width, int Height);

/// <summary>
/// Restored top-level window placement in physical pixels.
/// </summary>
public readonly record struct WindowBounds(int X, int Y, int Width, int Height);

/// <summary>
/// Pure, testable planner validating and clamping persisted Windows 11 window
/// placement across DPI changes and disconnected multi-monitor setups.
/// </summary>
public static class WindowBoundsPlanner
{
    public const int DefaultDipWidth = 720;
    public const int DefaultDipHeight = 640;
    public const int MinDipWidth = 480;
    public const int MinDipHeight = 440;
    public const int MaxPhysicalWidth = 4096;
    public const int MaxPhysicalHeight = 2160;
    public const int MinValidCoordinate = -16384;
    public const int MaxValidCoordinate = 32768;

    /// <summary>
    /// Validates candidate persisted window bounds, rejecting Win32 minimized
    /// sentinel coordinates (e.g. <c>-32000</c>) or implausible sizes.
    /// </summary>
    public static bool IsValidSavedBounds(WindowBounds bounds) =>
        bounds.Width >= 320
        && bounds.Height >= 320
        && bounds.Width <= MaxPhysicalWidth
        && bounds.Height <= MaxPhysicalHeight
        && bounds.X >= MinValidCoordinate
        && bounds.X <= MaxValidCoordinate
        && bounds.Y >= MinValidCoordinate
        && bounds.Y <= MaxValidCoordinate;

    /// <summary>
    /// Computes default DPI-scaled window size when no saved placement exists.
    /// </summary>
    public static (int Width, int Height) ComputeDefaultSize(double dpiScale)
    {
        double scale = NormalizeDpiScale(dpiScale);
        int width = Math.Clamp((int)Math.Round(DefaultDipWidth * scale), MinDipWidth, MaxPhysicalWidth);
        int height = Math.Clamp((int)Math.Round(DefaultDipHeight * scale), MinDipHeight, MaxPhysicalHeight);
        return (width, height);
    }

    /// <summary>
    /// Computes the DPI-scaled preferred minimum window size in physical pixels
    /// for <c>OverlappedPresenter.PreferredMinimumWidth</c> /
    /// <c>PreferredMinimumHeight</c>, optionally clamped inside
    /// <paramref name="workArea"/> so compact displays never prevent resizing.
    /// </summary>
    public static (int Width, int Height) ComputeMinimumSize(double dpiScale, WindowRect? workArea = null)
    {
        double scale = NormalizeDpiScale(dpiScale);
        int width = Math.Clamp((int)Math.Round(MinDipWidth * scale), MinDipWidth, MaxPhysicalWidth);
        int height = Math.Clamp((int)Math.Round(MinDipHeight * scale), MinDipHeight, MaxPhysicalHeight);
        if (workArea is WindowRect wa && wa.Width > 0 && wa.Height > 0)
        {
            width = Math.Min(width, wa.Width);
            height = Math.Min(height, wa.Height);
        }

        return (width, height);
    }

    /// <summary>
    /// Clamps <paramref name="saved"/> bounds (or default centered placement when
    /// <see langword="null"/> or invalid) strictly inside <paramref name="workArea"/>
    /// so TotalDrop is never stranded off-screen after monitor topology changes.
    /// </summary>
    public static WindowBounds ClampToWorkArea(
        WindowBounds? saved,
        WindowRect workArea,
        double dpiScale)
    {
        double scale = NormalizeDpiScale(dpiScale);
        int safeAreaW = workArea.Width > 0 ? workArea.Width : 1280;
        int safeAreaH = workArea.Height > 0 ? workArea.Height : 800;

        int minW = Math.Min((int)Math.Round(MinDipWidth * scale), safeAreaW);
        int minH = Math.Min((int)Math.Round(MinDipHeight * scale), safeAreaH);
        int maxW = Math.Min(safeAreaW, MaxPhysicalWidth);
        int maxH = Math.Min(safeAreaH, MaxPhysicalHeight);

        if (saved is not WindowBounds b || !IsValidSavedBounds(b))
        {
            (int defW, int defH) = ComputeDefaultSize(scale);
            int width = Math.Clamp(defW, minW, Math.Max(minW, maxW));
            int height = Math.Clamp(defH, minH, Math.Max(minH, maxH));
            int x = workArea.X + Math.Max(0, (safeAreaW - width) / 2);
            int y = workArea.Y + Math.Max(0, (safeAreaH - height) / 2);
            return new WindowBounds(x, y, width, height);
        }

        int clampedW = Math.Clamp(b.Width, minW, Math.Max(minW, maxW));
        int clampedH = Math.Clamp(b.Height, minH, Math.Max(minH, maxH));
        int maxX = workArea.X + Math.Max(0, safeAreaW - clampedW);
        int maxY = workArea.Y + Math.Max(0, safeAreaH - clampedH);
        int clampedX = Math.Clamp(b.X, workArea.X, maxX);
        int clampedY = Math.Clamp(b.Y, workArea.Y, maxY);

        return new WindowBounds(clampedX, clampedY, clampedW, clampedH);
    }

    private static double NormalizeDpiScale(double dpiScale) =>
        double.IsFinite(dpiScale) && dpiScale >= 1.0 && dpiScale <= 5.0
            ? dpiScale
            : 1.0;
}
