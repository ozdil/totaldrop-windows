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
    public const int MinSavedDimension = 320;

    /// <summary>
    /// Upper bound for a single restored window dimension. Large enough for 8K
    /// (7680x4320), 5K2K ultrawide, and tall portrait panels at 500% scaling,
    /// while still rejecting corrupted or hostile <c>settings.json</c> values.
    /// </summary>
    public const int MaxPhysicalWidth = 16384;
    public const int MaxPhysicalHeight = 16384;
    public const int MinValidCoordinate = -16384;
    public const int MaxValidCoordinate = 32768;

    /// <summary>
    /// Windows 11 places snapped/maximized-looking windows a few pixels outside the
    /// work area to hide the invisible resize border (for example <c>X = -7</c>).
    /// Accept that slack instead of nudging the restored window every launch.
    /// </summary>
    public const int SnapTolerancePixels = 16;

    /// <summary>
    /// Validates candidate persisted window bounds, rejecting Win32 minimized
    /// sentinel coordinates (e.g. <c>-32000</c>) or implausible sizes.
    /// </summary>
    public static bool IsValidSavedBounds(WindowBounds bounds) =>
        bounds.Width >= MinSavedDimension
        && bounds.Height >= MinSavedDimension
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
    /// <see langword="null"/> or invalid) inside <paramref name="workArea"/> (plus
    /// <see cref="SnapTolerancePixels"/> of Snap Assist slack) so TotalDrop is
    /// never stranded off-screen after monitor topology changes. All arithmetic
    /// is 64-bit and the result always satisfies <see cref="IsValidSavedBounds"/>.
    /// </summary>
    public static WindowBounds ClampToWorkArea(
        WindowBounds? saved,
        WindowRect workArea,
        double dpiScale)
    {
        double scale = NormalizeDpiScale(dpiScale);
        long areaX = Math.Clamp((long)workArea.X, MinValidCoordinate, MaxValidCoordinate);
        long areaY = Math.Clamp((long)workArea.Y, MinValidCoordinate, MaxValidCoordinate);
        long areaW = workArea.Width > 0 ? Math.Min(workArea.Width, MaxPhysicalWidth) : 1280;
        long areaH = workArea.Height > 0 ? Math.Min(workArea.Height, MaxPhysicalHeight) : 800;

        long maxW = Math.Clamp(areaW, MinSavedDimension, MaxPhysicalWidth);
        long maxH = Math.Clamp(areaH, MinSavedDimension, MaxPhysicalHeight);
        long minW = Math.Clamp((long)Math.Round(MinDipWidth * scale), MinSavedDimension, maxW);
        long minH = Math.Clamp((long)Math.Round(MinDipHeight * scale), MinSavedDimension, maxH);

        if (saved is not WindowBounds b || !IsValidSavedBounds(b))
        {
            (int defW, int defH) = ComputeDefaultSize(scale);
            long width = Math.Clamp(defW, minW, maxW);
            long height = Math.Clamp(defH, minH, maxH);
            long x = areaX + Math.Max(0, (areaW - width) / 2);
            long y = areaY + Math.Max(0, (areaH - height) / 2);
            return CreateValidBounds(x, y, width, height);
        }

        long snapTolerance = Math.Clamp((long)Math.Ceiling(8.0 * scale), SnapTolerancePixels, 32);
        long slackMaxW = Math.Min(maxW + (2L * snapTolerance), MaxPhysicalWidth);
        long slackMaxH = Math.Min(maxH + (2L * snapTolerance), MaxPhysicalHeight);

        bool fitsWithinSnapSlack = b.Width >= minW
            && b.Width <= slackMaxW
            && b.Height >= minH
            && b.Height <= slackMaxH
            && b.X >= areaX - snapTolerance
            && b.Y >= areaY - snapTolerance
            && (long)b.X + b.Width <= areaX + areaW + snapTolerance
            && (long)b.Y + b.Height <= areaY + areaH + snapTolerance;
        if (fitsWithinSnapSlack)
        {
            return CreateValidBounds(b.X, b.Y, b.Width, b.Height);
        }

        long clampedW = Math.Clamp(b.Width, minW, maxW);
        long clampedH = Math.Clamp(b.Height, minH, maxH);
        long maxX = areaX + Math.Max(0, areaW - clampedW);
        long maxY = areaY + Math.Max(0, areaH - clampedH);
        long clampedX = Math.Clamp(b.X, areaX, maxX);
        long clampedY = Math.Clamp(b.Y, areaY, maxY);

        return CreateValidBounds(clampedX, clampedY, clampedW, clampedH);
    }

    private static WindowBounds CreateValidBounds(long x, long y, long width, long height) =>
        new(
            (int)Math.Clamp(x, MinValidCoordinate, MaxValidCoordinate),
            (int)Math.Clamp(y, MinValidCoordinate, MaxValidCoordinate),
            (int)Math.Clamp(width, MinSavedDimension, MaxPhysicalWidth),
            (int)Math.Clamp(height, MinSavedDimension, MaxPhysicalHeight));

    internal static double NormalizeDpiScale(double dpiScale) =>
        double.IsFinite(dpiScale) && dpiScale >= 1.0 && dpiScale <= 5.0
            ? dpiScale
            : 1.0;
}
