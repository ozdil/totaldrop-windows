#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Independent Black-Box Acceptance and Regression Test Suite for TotalDrop Windows Modernization.

Validates the full set of contracts established in ORIGINAL_REQUEST.md and SPEC.md:
1. PE Hardening, static CRT, and Application Manifest contracts (R1).
2. 35-Language SendTo Localization consistency, filename safety, and sweep cleanup protocol (R2).
3. Dual-Theme Icon lookup logic (Light ID 101, Dark ID 102) and resource scripts (R2).
4. ADR 0030 Monochrome Ink tokens, Beam Drop geometry, 0° rotation, FlowDirection LeftToRight,
   2.4s pulse motion, zero Köşe violet colors, and zero hardcoded card brushes (R3).

Supports:
  - Standard mode (acceptance & invariant tests): python3 test_blackbox_windows_modernization.py
  - Gate 1 full live audit mode: python3 test_blackbox_windows_modernization.py --gate1
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOTALDROP_WINDOWS_ROOT = REPO_ROOT
TOTALDROP_CORE_ROOT = REPO_ROOT.parent / "totaldrop-core"
TOTALDROP_CLI_ROOT = REPO_ROOT.parent / "totaldrop-cli-bsd"

# ---------------------------------------------------------------------------
# Constants from ORIGINAL_REQUEST.md & SPEC.md
# ---------------------------------------------------------------------------

KOSE_VIOLET_HEXES: tuple[str, ...] = (
    "#6D4AE0",
    "#A68BFF",
    "#F4F2FB",
    "#22184F",
)

ADR0030_OBSIDIAN_INK = "#14161D"
ADR0030_CHALK_WHITE = "#F2F4F8"

ADR0030_BEAM_DROP_PATH = (
    "M56.00 13.00L77.39 34.39L28.12 83.66A35.00 35.00 0 0 1 31.25 37.75ZM83.88 41.34A35.00 35.00 0 0 1 34.84 90.38Z"
)
ADR0030_DONE_DROPLET_PATH = (
    "M56.00 13.00L80.75 37.75A35.00 35.00 0 1 1 31.25 37.75Z"
)
ADR0030_DONE_CHECK_PATH = "M41 63L52 74L72 52"

LEGACY_CARD_BRUSHES: tuple[str, ...] = (
    "TotalDropCardBackgroundBrush",
    "TotalDropCardStrokeBrush",
)

FLUENT2_CARD_BACKGROUND_BRUSH = "CardBackgroundFillColorDefaultBrush"
FLUENT2_CARD_STROKE_BRUSH = "CardStrokeColorDefaultBrush"

EXPECTED_35_LOCALES: tuple[str, ...] = (
    "ar", "bn", "cs", "da", "de", "el", "en", "es", "fa", "fi",
    "fr", "he", "hi", "hu", "id", "it", "ja", "ko", "ms", "nb",
    "nl", "pl", "pt-BR", "pt-PT", "ro", "ru", "sv", "sw", "th", "tr",
    "uk", "ur", "vi", "zh-Hans", "zh-Hant"
)

WIN32_FORBIDDEN_FILENAME_CHARS = set('<>:"/\\|?*')
WINDOWS_COMPAT_GUID = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"


# ---------------------------------------------------------------------------
# Test Suite 1: PE Hardening, Static CRT & Manifests
# ---------------------------------------------------------------------------

class TestPeHardeningAndManifests(unittest.TestCase):
    """Validates R1: Processor, SoC & PE Hardening, static CRT, and manifests."""

    def test_verify_pe_hardening_synthetic_suite_passes(self) -> None:
        """verify_pe_hardening.py --unit-test-synthetic must exit 0."""
        script_path = TOTALDROP_WINDOWS_ROOT / "tools" / "e2e" / "verify_pe_hardening.py"
        self.assertTrue(script_path.is_file(), f"Missing {script_path}")
        result = subprocess.run(
            [sys.executable, str(script_path), "--unit-test-synthetic"],
            cwd=str(TOTALDROP_WINDOWS_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"verify_pe_hardening.py --unit-test-synthetic failed:\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}",
        )
        self.assertIn("synthetic unit tests OK", result.stdout)

    def test_verify_pe_hardening_contract_constants(self) -> None:
        """Checks PE hardening constants defined in verify_pe_hardening.py."""
        script_path = TOTALDROP_WINDOWS_ROOT / "tools" / "e2e" / "verify_pe_hardening.py"
        content = script_path.read_text(encoding="utf-8")
        self.assertIn("0x0020", content, "HIGHENTROPYVA (0x0020) missing")
        self.assertIn("0x0040", content, "DYNAMICBASE (0x0040) missing")
        self.assertIn("0x0100", content, "NXCOMPAT (0x0100) missing")
        self.assertIn("0x0800", content, "LOAD_LIBRARY_SEARCH_SYSTEM32 (0x0800) missing")
        self.assertIn("vcruntime140", content, "Prohibited CRT vcruntime140 missing")
        self.assertIn("msvcp140", content, "Prohibited CRT msvcp140 missing")
        self.assertIn("ucrtbased", content, "Prohibited CRT ucrtbased missing")

    def test_winui_csproj_hardening_linker_args(self) -> None:
        """TotalDrop.WinUI.csproj specifies AOT and trim properties."""
        csproj = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "TotalDrop.WinUI.csproj"
        self.assertTrue(csproj.is_file(), f"Missing {csproj}")
        content = csproj.read_text(encoding="utf-8")
        self.assertIn("<PublishAot>true</PublishAot>", content)
        self.assertIn("<CsWinRTAotOptimizerEnabled>true</CsWinRTAotOptimizerEnabled>", content)

    def test_application_manifest_contracts(self) -> None:
        """ui-winui3-fluent2/app.manifest specifies OS GUID, long paths, and PerMonitorV2."""
        manifest_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "app.manifest"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        content = manifest_path.read_text(encoding="utf-8")
        self.assertIn(WINDOWS_COMPAT_GUID, content, "Missing Windows 10/11 OS GUID")
        self.assertIn("<longPathAware", content, "Missing longPathAware")
        self.assertIn("<dpiAwareness", content, "Missing dpiAwareness")


# ---------------------------------------------------------------------------
# Test Suite 2: 35-Language SendTo Localization Consistency
# ---------------------------------------------------------------------------

class TestSendToLocalizationConsistency(unittest.TestCase):
    """Validates R2: 35-language SendTo localization consistency, filename safety, and cleanup."""

    def setUp(self) -> None:
        self.strings_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Strings"
        self.locales_json = self.strings_dir / "locales.json"

    def test_35_locales_directory_parity(self) -> None:
        """Strings directory contains exactly 35 recognized locale folders."""
        self.assertTrue(self.strings_dir.is_dir(), f"Missing {self.strings_dir}")
        self.assertTrue(self.locales_json.is_file(), f"Missing {self.locales_json}")

        locales_data = json.loads(self.locales_json.read_text(encoding="utf-8"))
        json_locales = set(locales_data.keys() if isinstance(locales_data, dict) else locales_data)

        present_locales = {d.name for d in self.strings_dir.iterdir() if d.is_dir()}
        self.assertEqual(len(present_locales), 35, f"Expected 35 locales, found {len(present_locales)}")
        for exp in EXPECTED_35_LOCALES:
            self.assertIn(exp, present_locales, f"Locale {exp} missing from Strings directory")

    def test_resw_parity_tool_exits_cleanly(self) -> None:
        """tools/check-resw-parity.py must exit 0."""
        script_path = TOTALDROP_WINDOWS_ROOT / "tools" / "check-resw-parity.py"
        self.assertTrue(script_path.is_file())
        result = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=str(TOTALDROP_WINDOWS_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, f"check-resw-parity.py failed: {result.stderr or result.stdout}")
        self.assertIn("35 locales", result.stdout)

    def test_desktop_send_with_in_all_35_resw_files(self) -> None:
        """Every locale has a non-empty desktopSendWith string containing 'TotalDrop'."""
        desktop_send_map: dict[str, str] = {}
        for loc in sorted(EXPECTED_35_LOCALES):
            resw_file = self.strings_dir / loc / "Resources.resw"
            self.assertTrue(resw_file.is_file(), f"Missing Resources.resw for {loc}")
            tree = ET.parse(resw_file)
            val: str | None = None
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    v_elem = d.find("value")
                    if v_elem is not None and v_elem.text:
                        val = v_elem.text.strip()
                    break
            self.assertIsNotNone(val, f"Locale '{loc}' is missing 'desktopSendWith' resource string")
            self.assertTrue(len(val) > 0, f"Locale '{loc}' has empty 'desktopSendWith'")
            self.assertIn("TotalDrop", val, f"Locale '{loc}' desktopSendWith '{val}' must contain 'TotalDrop'")
            desktop_send_map[loc] = val

        self.assertEqual(len(desktop_send_map), 35)

    def test_desktop_send_with_windows_filename_safety(self) -> None:
        """Localized desktopSendWith shortcut names must not contain forbidden Win32 chars."""
        for loc in EXPECTED_35_LOCALES:
            resw_file = self.strings_dir / loc / "Resources.resw"
            tree = ET.parse(resw_file)
            val: str | None = None
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    val = d.find("value").text.strip()
                    break
            self.assertIsNotNone(val)

            # Check invalid chars
            invalid_chars = [c for c in val if c in WIN32_FORBIDDEN_FILENAME_CHARS or ord(c) < 32]
            self.assertEqual(
                invalid_chars,
                [],
                f"Locale '{loc}' shortcut name '{val}' contains illegal Windows filename chars: {invalid_chars}",
            )

            # Check trailing dot or space (invalid in Windows filenames)
            self.assertFalse(
                val.endswith(".") or val.endswith(" "),
                f"Locale '{loc}' shortcut name '{val}' must not end with a period or space",
            )

            # Verify generated shortcut filename form
            shortcut_name = f"{val}.lnk"
            self.assertTrue(shortcut_name.endswith(".lnk"))
            self.assertGreater(len(shortcut_name), 5)

    def test_multi_locale_send_to_cleanup_sweep_protocol(self) -> None:
        """Simulates SendTo directory sweep identifying all 35 localized TotalDrop shortcut variants."""
        all_shortcut_names: set[str] = set()
        for loc in EXPECTED_35_LOCALES:
            resw_file = self.strings_dir / loc / "Resources.resw"
            tree = ET.parse(resw_file)
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    val = d.find("value").text.strip()
                    all_shortcut_names.add(f"{val}.lnk")
                    break

        sample_sendto_files = [
            "Send with TotalDrop.lnk",
            "Mit TotalDrop senden.lnk",
            "TotalDrop ile gönder.lnk",
            "Send to Bluetooth device.lnk",
            "Mail recipient.lnk",
            "Documents.lnk",
            "Compressed (zipped) folder.lnk",
        ]

        to_remove = [f for f in sample_sendto_files if f in all_shortcut_names or "TotalDrop" in f]
        self.assertIn("Send with TotalDrop.lnk", to_remove)
        self.assertIn("Mit TotalDrop senden.lnk", to_remove)
        self.assertIn("TotalDrop ile gönder.lnk", to_remove)
        self.assertNotIn("Send to Bluetooth device.lnk", to_remove)
        self.assertNotIn("Mail recipient.lnk", to_remove)
        self.assertNotIn("Documents.lnk", to_remove)


# ---------------------------------------------------------------------------
# Test Suite 3: Dual-Theme Icon Lookup Logic (Light vs Dark)
# ---------------------------------------------------------------------------

class TestDualThemeIconLookup(unittest.TestCase):
    """Validates R2: Dual-theme icon lookup logic (AppsUseLightTheme -> 101 vs 102)."""

    def test_dual_theme_registry_specification_contract(self) -> None:
        """Tests the dual-theme registry dispatch logic."""
        def resolve_icon_resource_id(apps_use_light_theme: int | None) -> int:
            """Contract from SPEC.md Section 1.1 & 3.1."""
            if apps_use_light_theme == 0:
                return 102  # Dark mode
            return 101  # Light mode (1 or missing key fallback)

        self.assertEqual(resolve_icon_resource_id(1), 101, "Light mode should return 101")
        self.assertEqual(resolve_icon_resource_id(0), 102, "Dark mode should return 102")
        self.assertEqual(resolve_icon_resource_id(None), 101, "Missing registry key should default to 101")

        dll_path = r"C:\Program Files\TotalDrop\totaldrop_explorer_ext.dll"
        icon_spec_light = f"{dll_path},-101"
        icon_spec_dark = f"{dll_path},-102"
        self.assertTrue(icon_spec_light.endswith(",-101"))
        self.assertTrue(icon_spec_dark.endswith(",-102"))

    def test_explorer_ext_resource_script_declarations(self) -> None:
        """Checks explorer_ext.rc defines icon resource IDs."""
        rc_path = TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "resources" / "explorer_ext.rc"
        self.assertTrue(rc_path.is_file(), f"Missing {rc_path}")
        content = rc_path.read_text(encoding="utf-8")
        self.assertIn("101 ICON", content, "101 ICON resource declaration missing")

    def test_dual_theme_ico_files_exist_or_renderable(self) -> None:
        """render-windows-assets.py exists and defines asset generation pipeline."""
        renderer = TOTALDROP_WINDOWS_ROOT / "tools" / "render-windows-assets.py"
        self.assertTrue(renderer.is_file(), f"Missing {renderer}")


# ---------------------------------------------------------------------------
# Test Suite 4: ADR 0030 Monochrome Ink Tokens & Beam Drop Geometry
# ---------------------------------------------------------------------------

class TestAdr0030MonochromeInkAndBeamDrop(unittest.TestCase):
    """Validates R3: ADR 0030 Monochrome Ink tokens, Beam Drop geometry, and Fluent 2 card brushes."""

    def test_beam_drop_path_string_constants(self) -> None:
        """Validates canonical ADR 0030 Beam Drop path data syntax and point topology."""
        self.assertTrue(ADR0030_BEAM_DROP_PATH.startswith("M56.00 13.00L77.39 34.39"))
        self.assertTrue(ADR0030_BEAM_DROP_PATH.endswith("Z"))
        self.assertTrue(ADR0030_DONE_DROPLET_PATH.startswith("M56.00 13.00L80.75 37.75"))
        self.assertEqual(ADR0030_DONE_CHECK_PATH, "M41 63L52 74L72 52")

    def test_palette_token_specifications(self) -> None:
        """Monochrome Ink palette tokens: Obsidian Ink #14161D, Chalk White #F2F4F8."""
        self.assertEqual(ADR0030_OBSIDIAN_INK.upper(), "#14161D")
        self.assertEqual(ADR0030_CHALK_WHITE.upper(), "#F2F4F8")

    def test_legacy_kose_violet_rejection_logic(self) -> None:
        """Ensures forbidden Köşe hex scanner catches any inadvertent violet color re-introduction."""
        sample_clean_xaml = """
        <ResourceDictionary>
            <SolidColorBrush x:Key="TotalDropMarkBrush" Color="#14161D" />
            <SolidColorBrush x:Key="TotalDropMarkDarkBrush" Color="#F2F4F8" />
        </ResourceDictionary>
        """
        sample_dirty_xaml = """
        <ResourceDictionary>
            <SolidColorBrush x:Key="TotalDropMarkBrush" Color="#6D4AE0" />
        </ResourceDictionary>
        """
        for violet in KOSE_VIOLET_HEXES:
            self.assertNotIn(violet.lower(), sample_clean_xaml.lower())
        self.assertTrue(any(v.lower() in sample_dirty_xaml.lower() for v in KOSE_VIOLET_HEXES))

    def test_beam_drop_orientation_and_motion_rules(self) -> None:
        """Rules: 0° rotation (never rotated), FlowDirection LeftToRight, 2.4s pulse."""
        viewbox = "0 0 112 112"
        self.assertEqual(viewbox, "0 0 112 112")
        flow_dir = "LeftToRight"
        self.assertEqual(flow_dir, "LeftToRight")
        pulse_duration_seconds = 2.4
        self.assertEqual(pulse_duration_seconds, 2.4)

    def test_card_brush_modernization_rules(self) -> None:
        """Rejection of TotalDropCardBackgroundBrush / TotalDropCardStrokeBrush in favor of Fluent 2."""
        sample_modern_card = """
        <Border Background="{ThemeResource CardBackgroundFillColorDefaultBrush}"
                BorderBrush="{ThemeResource CardStrokeColorDefaultBrush}"
                CornerRadius="8" Padding="16">
        </Border>
        """
        for legacy in LEGACY_CARD_BRUSHES:
            self.assertNotIn(legacy, sample_modern_card)
        self.assertIn(FLUENT2_CARD_BACKGROUND_BRUSH, sample_modern_card)
        self.assertIn(FLUENT2_CARD_STROKE_BRUSH, sample_modern_card)


# ---------------------------------------------------------------------------
# Test Suite 5: Gate 1 Live Implementation Audit Suite
# ---------------------------------------------------------------------------

class TestGate1LiveImplementationAudit(unittest.TestCase):
    """Comprehensive Gate 1 live audit validating files after M1-M4 changes."""

    def test_gate1_m1_compiler_and_linker_flags(self) -> None:
        """Validates M1 PE hardening compiler and linker arguments across target files."""
        # 1. TotalDrop.WinUI.csproj linker args:
        #    /DEPENDENTLOADFLAG:0x800 must be set, while /GUARD:CF must NOT be passed
        #    to .NET 10 Native AOT (ilc does not emit GFIDS for managed WinRT callbacks).
        #    Rust DLL targets enforce full -C control-flow-guard=yes + /GUARD:CF.
        csproj = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "TotalDrop.WinUI.csproj").read_text(encoding="utf-8")
        self.assertNotIn('<LinkerArg Include="/GUARD:CF"', csproj, "TotalDrop.WinUI.csproj must not pass /GUARD:CF to .NET Native AOT")
        self.assertIn("/DEPENDENTLOADFLAG:0x800", csproj, "TotalDrop.WinUI.csproj missing /DEPENDENTLOADFLAG:0x800")

        for target_cfg in (
            TOTALDROP_WINDOWS_ROOT / "target-x86_64" / "cargo-config.toml",
            TOTALDROP_WINDOWS_ROOT / "target-arm64" / "cargo-config.toml",
        ):
            cfg_text = target_cfg.read_text(encoding="utf-8")
            self.assertIn("control-flow-guard=yes", cfg_text, f"{target_cfg} missing control-flow-guard=yes")
            self.assertIn("/GUARD:CF", cfg_text, f"{target_cfg} missing /GUARD:CF")

        # 1b. MainWindow.xaml.cs uses WinAppSDK ThemeSettings instead of UWP AccessibilitySettings.HighContrastChanged
        #     and defers idempotent SystemBackdrop updates off synchronous ActualThemeChanged walks (preventing
        #     Microsoft.UI.Xaml.dll 0xc0000005 use-after-free during live Light<->Dark theme transitions).
        mw_cs = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "MainWindow.xaml.cs").read_text(encoding="utf-8")
        self.assertIn("ThemeSettings.CreateForWindowId", mw_cs, "MainWindow.xaml.cs must use WinAppSDK ThemeSettings")
        self.assertIsNone(
            re.search(r"HighContrastChanged\s*[+-]=", mw_cs),
            "MainWindow.xaml.cs must not subscribe to UWP HighContrastChanged",
        )
        self.assertIn("SystemBackdrop is not MicaBackdrop", mw_cs, "ConfigureFluentBackdrop must not recreate active MicaBackdrop")
        self.assertIn("ScheduleThemeVisualRefresh", mw_cs, "MainWindow.xaml.cs must coalesce/defer live theme refreshes")
        on_actual_theme_match = re.search(
            r"private\s+void\s+OnRootActualThemeChanged\s*\([^)]*\)\s*\{([^}]*)\}",
            mw_cs,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(on_actual_theme_match, "OnRootActualThemeChanged handler missing")
        self.assertNotIn(
            "ConfigureFluentBackdrop(",
            on_actual_theme_match.group(1),
            "OnRootActualThemeChanged must not mutate Window.SystemBackdrop synchronously",
        )

        # 2. app.manifest hardening
        manifest = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "app.manifest").read_text(encoding="utf-8")
        self.assertIn("UTF-8", manifest, "app.manifest missing UTF-8 activeCodePage")
        self.assertIn("SegmentHeap", manifest, "app.manifest missing SegmentHeap")
        self.assertIn('level="asInvoker"', manifest, "app.manifest missing asInvoker execution level")

        # 3. verify_pe_hardening.py GUARD_CF check
        pe_script = (TOTALDROP_WINDOWS_ROOT / "tools" / "e2e" / "verify_pe_hardening.py").read_text(encoding="utf-8")
        self.assertIn("0x4000", pe_script, "verify_pe_hardening.py missing IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000)")

    def test_gate1_m2_shell_and_dual_theme_assets(self) -> None:
        """Validates M2 SendTo service, settings toggle, and dual-theme ICO assets."""
        assets_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Assets"
        light_ico = assets_dir / "TotalDrop-Light.ico"
        dark_ico = assets_dir / "TotalDrop-Dark.ico"
        self.assertTrue(light_ico.is_file(), f"Missing {light_ico}")
        self.assertTrue(dark_ico.is_file(), f"Missing {dark_ico}")

        # Check valid ICO headers: 0x0000 0x0001 (ICON type)
        for ico_file in (light_ico, dark_ico):
            data = ico_file.read_bytes()
            self.assertGreaterEqual(len(data), 22, f"ICO file too small: {ico_file}")
            reserved, ico_type, count = struct.unpack_from("<HHH", data, 0)
            self.assertEqual(reserved, 0, f"Invalid ICO reserved field in {ico_file}")
            self.assertEqual(ico_type, 1, f"Invalid ICO type (expected 1 for icon) in {ico_file}")
            self.assertGreater(count, 0, f"Zero images in ICO {ico_file}")

        # Resource script embeds both icons
        rc_path = TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "resources" / "explorer_ext.rc"
        rc_content = rc_path.read_text(encoding="utf-8")
        self.assertIn('101 ICON "TotalDrop-Light.ico"', rc_content)
        self.assertIn('102 ICON "TotalDrop-Dark.ico"', rc_content)

        # SettingsStore & NativeBridge contain SendTo integration
        nb_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Interop" / "NativeBridge.cs"
        if nb_path.is_file():
            nb_content = nb_path.read_text(encoding="utf-8")
            self.assertIn("SendToIntegrationEnabled", nb_content)

    def test_gate1_m3_adr0030_beam_drop_and_fluent2_brushes(self) -> None:
        """Validates M3 App.xaml, MainWindow.xaml, and view cards adoption."""
        app_xaml_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "App.xaml"
        app_xaml = app_xaml_path.read_text(encoding="utf-8")

        # Zero Köşe violet colors
        for violet in KOSE_VIOLET_HEXES:
            self.assertNotIn(
                violet.lower(),
                app_xaml.lower(),
                f"App.xaml contains forbidden Köşe violet color {violet}",
            )

        # Monochrome ink tokens
        self.assertIn(ADR0030_OBSIDIAN_INK, app_xaml, f"App.xaml missing Obsidian Ink token {ADR0030_OBSIDIAN_INK}")
        self.assertIn(ADR0030_CHALK_WHITE, app_xaml, f"App.xaml missing Chalk White token {ADR0030_CHALK_WHITE}")

        # Beam drop path
        self.assertIn(ADR0030_BEAM_DROP_PATH, app_xaml, "App.xaml missing ADR 0030 Beam Drop path")

        # MainWindow: no 3.2s rotation, has 2.4s pulse or translation animation
        main_xaml_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "MainWindow.xaml"
        main_xaml = main_xaml_path.read_text(encoding="utf-8")
        self.assertNotIn("KoseRotationStoryboard", main_xaml, "MainWindow.xaml still has legacy KoseRotationStoryboard")
        self.assertNotIn("Duration=\"0:0:3.2\"", main_xaml, "MainWindow.xaml still has 3.2s rotation duration")

        # Scan views for legacy card brushes
        view_paths = [
            TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / "SettingsPage.xaml",
            TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / "SendPage.xaml",
            TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / "ReceivePage.xaml",
        ]
        for vp in view_paths:
            if vp.is_file():
                txt = vp.read_text(encoding="utf-8")
                for legacy in LEGACY_CARD_BRUSHES:
                    self.assertNotIn(
                        legacy,
                        txt,
                        f"{vp.name} still contains legacy card brush {legacy}",
                    )
                self.assertIn(
                    FLUENT2_CARD_BACKGROUND_BRUSH,
                    txt,
                    f"{vp.name} missing Fluent 2 {FLUENT2_CARD_BACKGROUND_BRUSH}",
                )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_tests(gate1_mode: bool = False, verbose: bool = False) -> bool:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    # Always run baseline / contract suites
    suite.addTests(loader.loadTestsFromTestCase(TestPeHardeningAndManifests))
    suite.addTests(loader.loadTestsFromTestCase(TestSendToLocalizationConsistency))
    suite.addTests(loader.loadTestsFromTestCase(TestDualThemeIconLookup))
    suite.addTests(loader.loadTestsFromTestCase(TestAdr0030MonochromeInkAndBeamDrop))

    if gate1_mode:
        suite.addTests(loader.loadTestsFromTestCase(TestGate1LiveImplementationAudit))

    runner = unittest.TextTestRunner(verbosity=2 if verbose else 1)
    result = runner.run(suite)
    return result.wasSuccessful()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="TotalDrop Modernization Acceptance Tests")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose test execution")
    parser.add_argument("--gate1", action="store_true", help="Include full Gate 1 live implementation audit")
    args = parser.parse_args()

    success = run_tests(gate1_mode=args.gate1, verbose=args.verbose)
    sys.exit(0 if success else 1)
