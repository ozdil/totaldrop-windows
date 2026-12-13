#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Independent Black-Box Acceptance and Regression Test Suite for TotalDrop Windows Modernization.

Validates the full set of Windows 11 modernization contracts (ADR 0016, ADR 0030):
1. PE Hardening, static CRT, and Application Manifest contracts.
2. 35-Language SendTo Localization consistency, filename safety, and sweep cleanup protocol.
3. Dual-Theme Icon lookup logic (Light ID 101, Dark ID 102) and resource scripts.
4. ADR 0030 Monochrome Ink tokens, Beam Drop geometry, 0° rotation, FlowDirection LeftToRight,
   2.4s pulse motion, zero Köşe violet colors, and zero hardcoded card brushes.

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

# ---------------------------------------------------------------------------
# Canonical Windows 11 Modernization Constants (ADR 0016 & ADR 0030)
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
        self.assertEqual(locales_data.get("localeCount"), 35)
        json_locales = {entry["tag"] for entry in locales_data["locales"]}
        self.assertEqual(
            json_locales,
            set(EXPECTED_35_LOCALES),
            "Strings/locales.json tags do not match EXPECTED_35_LOCALES",
        )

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
        """Verifies WindowsSendToService.cs implements 35-locale sweep, caching, sanitization, and create-before-sweep."""
        svc_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Interop" / "WindowsSendToService.cs"
        self.assertTrue(svc_path.is_file(), f"Missing {svc_path}")
        svc = svc_path.read_text(encoding="utf-8")

        # All 35 canonical locales must be registered in Canonical35Locales.
        for loc in EXPECTED_35_LOCALES:
            self.assertIn(f'"{loc}"', svc, f"WindowsSendToService.cs missing locale {loc!r}")

        # Must cache 35-locale names, resolve app version dynamically, strip UnicodeCategory.Format,
        # check DOS stems before first dot, stage stable icon under TotalDrop\Icons, and create before sweeping.
        self.assertIn("_cached35LocalizedShortcutNames", svc)
        self.assertIn("ResolveAppVersion()", svc)
        self.assertNotIn('"0.1.0-beta.1"', svc, "WindowsSendToService.cs must not hardcode app version")
        self.assertIn("UnicodeCategory.Format", svc)
        self.assertIn("IndexOf('.')", svc)
        self.assertIn("TryStageStableIcon", svc)
        self.assertIn("excludeFileName: shortcutName", svc)

        # Verify CreateShortcut runs before SweepAndCleanSendToFolderCore in SyncCore.
        sync_match = re.search(r"private\s+static\s+bool\s+SyncCore\s*\([^)]*\)\s*\{(.+?)\n    \}", svc, re.DOTALL)
        self.assertIsNotNone(sync_match, "SyncCore method missing in WindowsSendToService.cs")
        sync_body = sync_match.group(1)
        create_idx = sync_body.find("CreateShortcut(")
        sweep_idx = sync_body.find("SweepAndCleanSendToFolderCore(dir, excludeFileName: shortcutName")
        self.assertGreater(create_idx, 0, "SyncCore must call CreateShortcut")
        self.assertGreater(sweep_idx, create_idx, "SyncCore must sweep stale shortcuts only after CreateShortcut succeeds")


# ---------------------------------------------------------------------------
# Test Suite 3: Dual-Theme Icon Lookup Logic (Light vs Dark)
# ---------------------------------------------------------------------------

class TestDualThemeIconLookup(unittest.TestCase):
    """Validates Dual-theme icon lookup logic (AppsUseLightTheme -> 101 vs 102) in Rust and C# sources."""

    def test_dual_theme_registry_specification_contract(self) -> None:
        """Verifies actual Rust explorer-ext and C# SendTo implementations encode 101 (Light) / 102 (Dark)."""
        lib_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "src" / "lib.rs").read_text(encoding="utf-8")
        com_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "src" / "com.rs").read_text(encoding="utf-8")
        svc_cs = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Interop" / "WindowsSendToService.cs").read_text(encoding="utf-8")

        self.assertIn("pub const ICON_RESOURCE_ID_LIGHT: i32 = 101;", lib_rs)
        self.assertIn("pub const ICON_RESOURCE_ID_DARK: i32 = 102;", lib_rs)
        self.assertIn("resolve_icon_resource_id(Some(1)), 101", lib_rs)
        self.assertIn("resolve_icon_resource_id(Some(0)), 102", lib_rs)
        self.assertIn("resolve_icon_resource_id(None), 101", lib_rs)
        self.assertIn("AppsUseLightTheme", com_rs)
        self.assertIn("appsUseLightTheme == 0 ? 102 : 101", svc_cs)

    def test_explorer_ext_resource_script_declarations(self) -> None:
        """Checks explorer_ext.rc defines both light (101) and dark (102) icon resource IDs."""
        rc_path = TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "resources" / "explorer_ext.rc"
        self.assertTrue(rc_path.is_file(), f"Missing {rc_path}")
        content = rc_path.read_text(encoding="utf-8")
        self.assertIn('101 ICON "TotalDrop-Light.ico"', content, "101 ICON resource declaration missing")
        self.assertIn('102 ICON "TotalDrop-Dark.ico"', content, "102 ICON resource declaration missing")

    def test_dual_theme_ico_files_exist_or_renderable(self) -> None:
        """render-windows-assets.py exists and defines both TotalDrop-Light.ico and TotalDrop-Dark.ico."""
        renderer = TOTALDROP_WINDOWS_ROOT / "tools" / "render-windows-assets.py"
        self.assertTrue(renderer.is_file(), f"Missing {renderer}")
        content = renderer.read_text(encoding="utf-8")
        self.assertIn("TotalDrop-Light.ico", content)
        self.assertIn("TotalDrop-Dark.ico", content)


# ---------------------------------------------------------------------------
# Test Suite 4: ADR 0030 Monochrome Ink Tokens & Beam Drop Geometry
# ---------------------------------------------------------------------------

class TestAdr0030MonochromeInkAndBeamDrop(unittest.TestCase):
    """Validates ADR 0030 Monochrome Ink tokens, Beam Drop geometry, and Fluent 2 card brushes in actual sources."""

    def test_beam_drop_path_string_constants(self) -> None:
        """Validates canonical ADR 0030 Beam Drop path data in App.xaml."""
        app_xaml = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "App.xaml").read_text(encoding="utf-8")
        self.assertIn(ADR0030_BEAM_DROP_PATH, app_xaml)
        self.assertIn(ADR0030_DONE_DROPLET_PATH, app_xaml)
        self.assertIn(ADR0030_DONE_CHECK_PATH, app_xaml)

    def test_palette_token_specifications(self) -> None:
        """Monochrome Ink palette tokens in Rust bridge and App.xaml match ADR 0030."""
        session_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-windows-bridge" / "src" / "session.rs").read_text(encoding="utf-8")
        app_xaml = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "App.xaml").read_text(encoding="utf-8")
        self.assertIn(f'"{ADR0030_OBSIDIAN_INK}"', session_rs)
        self.assertIn(f'"{ADR0030_CHALK_WHITE}"', session_rs)
        self.assertIn(f'Color="{ADR0030_OBSIDIAN_INK}"', app_xaml)
        self.assertIn(f'Color="{ADR0030_CHALK_WHITE}"', app_xaml)

    def test_legacy_kose_violet_absent_across_winui_xaml(self) -> None:
        """All XAML files under ui-winui3-fluent2 contain zero legacy Köşe violet hex codes."""
        ui_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2"
        xaml_files = list(ui_dir.rglob("*.xaml"))
        self.assertGreater(len(xaml_files), 0)
        for xaml_file in xaml_files:
            content_lower = xaml_file.read_text(encoding="utf-8").lower()
            for violet in KOSE_VIOLET_HEXES:
                self.assertNotIn(violet.lower(), content_lower, f"{xaml_file.name} contains forbidden violet {violet}")

    def test_beam_drop_orientation_and_motion_rules(self) -> None:
        """Rules: 0° rotation, FlowDirection LeftToRight, 2.4s Beam Pulse across XAML and Rust bridge."""
        session_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-windows-bridge" / "src" / "session.rs").read_text(encoding="utf-8")
        main_xaml = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "MainWindow.xaml").read_text(encoding="utf-8")
        self.assertIn("MARK_CYCLE_MS: u32 = 2400;", session_rs)
        self.assertIn('Width="112" Height="112"', main_xaml)
        self.assertIn('FlowDirection="LeftToRight"', main_xaml)
        self.assertIn('Duration="0:0:2.4"', main_xaml)
        self.assertNotIn("RotateTransform", main_xaml)

    def test_card_brush_modernization_rules(self) -> None:
        """All Settings/Send/Receive views use Fluent 2 card brushes with zero legacy custom card brushes."""
        for view_name in ("SettingsPage.xaml", "SendPage.xaml", "ReceivePage.xaml"):
            content = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / view_name).read_text(encoding="utf-8")
            for legacy in LEGACY_CARD_BRUSHES:
                self.assertNotIn(legacy, content, f"{view_name} still uses legacy {legacy}")
            self.assertIn(FLUENT2_CARD_BACKGROUND_BRUSH, content, f"{view_name} missing {FLUENT2_CARD_BACKGROUND_BRUSH}")
            self.assertIn(FLUENT2_CARD_STROKE_BRUSH, content, f"{view_name} missing {FLUENT2_CARD_STROKE_BRUSH}")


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

        # Scan views for legacy card brushes and verify SendTo settings card & live solid fallback contracts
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

        # SettingsPage SendTo card must not reuse AppTagline or duplicate ExplorerSendWith on ToggleSwitch.Header
        settings_xaml = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / "SettingsPage.xaml").read_text(encoding="utf-8")
        self.assertNotIn("AppTagline", settings_xaml, "SettingsPage.xaml must not reuse AppTagline in SendTo card")
        self.assertIn("ViewModel.Strings.DesktopComment", settings_xaml, "SettingsPage.xaml SendTo card must bind DesktopComment")
        toggle_match = re.search(r'<ToggleSwitch[^>]*x:Name="SendToIntegrationToggle"[^>]*/>', settings_xaml, re.DOTALL)
        self.assertIsNotNone(toggle_match, "SendToIntegrationToggle missing in SettingsPage.xaml")
        self.assertNotIn("Header=", toggle_match.group(0), "SendToIntegrationToggle must not duplicate card heading as Header")

        # MainWindow solid fallback must resolve via live ThemeResource Style / ThemeDictionaries, not startup-frozen Application.Current.Resources
        mw_cs = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "MainWindow.xaml.cs").read_text(encoding="utf-8")
        self.assertIn("SolidFallbackShellStyle", mw_cs)
        self.assertIn("TryResolveLiveThemeBrush", mw_cs)
        self.assertNotIn(
            'Application.Current?.Resources.TryGetValue("SolidBackgroundFillColorBaseBrush"',
            mw_cs,
            "ApplySolidFallbackBackground must not resolve SolidBackgroundFillColorBaseBrush from startup-frozen Application.Current.Resources",
        )
        self.assertIn("WindowsSendToService.SyncAsync", mw_cs, "MainWindow locale refresh must offload SendTo sync via SyncAsync")

        # SettingsViewModel must propagate Sync failure via TryApplySendToIntegration and not duplicate locale refresh
        vm_cs = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "ViewModels" / "TransferViewModels.cs").read_text(encoding="utf-8")
        self.assertIn("Store.TryApplySendToIntegration(", vm_cs)
        self.assertNotIn("nameof(UiStringsViewModel.ExplorerSendWith)", vm_cs, "SettingsViewModel must not duplicate MainWindow's locale SendTo sync")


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
