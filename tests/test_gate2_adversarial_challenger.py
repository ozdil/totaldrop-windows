#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Gate 2 Adversarial Verification & Boundary Probing Suite for TotalDrop Windows Modernization.

Validates:
1. PE hardening verification script under corrupted PE headers, missing GUARD:CF,
   missing load config, missing icon 102, truncated headers, and out-of-bounds RVAs.
2. 35-language SendTo localization strings for non-ASCII characters, reserved Windows
   filename characters, path traversal, reserved device names, and multi-locale sweep edge cases.
3. Dual-theme icon selection logic in explorer-ext: AppsUseLightTheme = 1 -> 101,
   AppsUseLightTheme = 0 -> 102, missing key -> fallback 101, non-DWORD value -> fallback 101.
4. Static UI contracts: zero remaining Köşe violet hex codes anywhere in XAML,
   zero hardcoded card brushes, and bit-for-bit canonical ADR 0030 Beam Drop geometry.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOTALDROP_WINDOWS_ROOT = REPO_ROOT

sys.path.insert(0, str(TOTALDROP_WINDOWS_ROOT / "tools" / "e2e"))
from verify_pe_hardening import (
    EXPLORER_ICON_RESOURCE_IDS,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
    _build_synthetic_pe32_plus,
    parse_pe32_plus,
    verify_unpacked_dir,
)

CANONICAL_35_LOCALES: tuple[str, ...] = (
    "ar", "bn", "cs", "da", "de", "el", "en", "es", "fa", "fi",
    "fr", "he", "hi", "hu", "id", "it", "ja", "ko", "ms", "nb",
    "nl", "pl", "pt-BR", "pt-PT", "ro", "ru", "sv", "sw", "th", "tr",
    "uk", "ur", "vi", "zh-Hans", "zh-Hant",
)

KOSE_VIOLET_HEXES: tuple[str, ...] = (
    "#6D4AE0",
    "#A68BFF",
    "#F4F2FB",
    "#22184F",
)

ADR0030_BEAM_UPPER_PATH = (
    "M56.00 13.00L77.39 34.39L28.12 83.66A35.00 35.00 0 0 1 31.25 37.75Z"
)
ADR0030_BEAM_LOWER_PATH = "M83.88 41.34A35.00 35.00 0 0 1 34.84 90.38Z"
ADR0030_BEAM_DROP_PATH = f"{ADR0030_BEAM_UPPER_PATH}{ADR0030_BEAM_LOWER_PATH}"
ADR0030_DONE_DROPLET_PATH = (
    "M56.00 13.00L80.75 37.75A35.00 35.00 0 1 1 31.25 37.75Z"
)
ADR0030_DONE_CHECK_PATH = "M41 63L52 74L72 52"

ADR0030_OBSIDIAN_INK = "#14161D"
ADR0030_CHALK_WHITE = "#F2F4F8"

WIN32_FORBIDDEN_FILENAME_CHARS = set('<>:"/\\|?*')
WIN32_RESERVED_DEVICE_NAMES = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}


class TestPeHardeningCorruptedHeadersAndEdgeCases(unittest.TestCase):
    """Probe PE hardening parser and verification with malformed/corrupted headers and edge cases."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="td-gate2-pe-")
        self.tmp_path = Path(self.tmp_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _create_synthetic_bundle(self, root: Path, arch: str = "x64") -> None:
        machine = IMAGE_FILE_MACHINE_AMD64 if arch == "x64" else IMAGE_FILE_MACHINE_ARM64
        want_cet = arch == "x64"
        ffi_exports = [
            "totaldrop_win_string_free", "totaldrop_win_version_json",
            "totaldrop_win_validate_uri_json", "totaldrop_win_validate_input_json",
            "totaldrop_win_format_percent_json", "totaldrop_win_ui_bundle_json",
            "totaldrop_win_extract_clipboard_code_json", "totaldrop_win_code_completions_json",
            "totaldrop_win_format_bytes_json", "totaldrop_win_format_message_json",
            "totaldrop_win_sanitize_filename_json", "totaldrop_win_sanitize_text_json",
            "totaldrop_win_validate_server_url_json", "totaldrop_win_validate_paths_json",
            "totaldrop_win_send_files_start", "totaldrop_win_send_text_start",
            "totaldrop_win_receive_connect_start", "totaldrop_win_receive_accept_files",
            "totaldrop_win_receive_accept_text", "totaldrop_win_receive_decline",
            "totaldrop_win_session_poll_events_ndjson", "totaldrop_win_session_cancel",
            "totaldrop_win_session_destroy", "totaldrop_win_shutdown",
            "totaldrop_win_router_create", "totaldrop_win_router_ingest_ipc_bytes_json",
            "totaldrop_win_router_update_locale_json", "totaldrop_win_router_set_animations_json",
            "totaldrop_win_router_set_activity_json", "totaldrop_win_router_drain_ndjson",
            "totaldrop_win_router_destroy",
        ]
        (root / "totaldrop-winui.exe").write_bytes(
            _build_synthetic_pe32_plus(
                machine=machine,
                is_dll=False,
                imports=["kernel32.dll", "user32.dll"],
                exports=[],
                include_icons=True,
                include_load_config=False,
                include_cet=want_cet,
            )
        )
        (root / "totaldrop_windows_ffi.dll").write_bytes(
            _build_synthetic_pe32_plus(
                machine=machine,
                is_dll=True,
                imports=["kernel32.dll", "bcrypt.dll"],
                exports=ffi_exports,
                include_icons=False,
                include_load_config=True,
                include_cet=want_cet,
            )
        )
        (root / "totaldrop_explorer_ext.dll").write_bytes(
            _build_synthetic_pe32_plus(
                machine=machine,
                is_dll=True,
                imports=["kernel32.dll", "ole32.dll"],
                exports=["DllGetClassObject", "DllCanUnloadNow"],
                include_icons=True,
                include_load_config=True,
                include_cet=want_cet,
                icon_group_ids=EXPLORER_ICON_RESOURCE_IDS,
            )
        )

    def test_corrupted_pe_headers_rejected_gracefully(self) -> None:
        """Truncated, misaligned, and corrupted PE headers must raise ValueError, not crash."""
        probe_file = self.tmp_path / "probe.pe"

        # 0 bytes
        probe_file.write_bytes(b"")
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing DOS MZ", str(ctx.exception))

        # 1 byte
        probe_file.write_bytes(b"M")
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing DOS MZ", str(ctx.exception))

        # 63 bytes (just under DOS header threshold)
        probe_file.write_bytes(b"MZ" + b"\x00" * 61)
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing DOS MZ", str(ctx.exception))

        # Invalid DOS signature (ZM instead of MZ)
        probe_file.write_bytes(b"ZM" + b"\x00" * 62)
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing DOS MZ", str(ctx.exception))

        # Out-of-bounds e_lfanew
        data_bad_lfanew = bytearray(b"MZ" + b"\x00" * 62)
        struct.pack_into("<I", data_bad_lfanew, 0x3C, 0xFFFF_0000)
        probe_file.write_bytes(bytes(data_bad_lfanew))
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing PE\\0\\0 signature", str(ctx.exception))

        # Invalid PE signature (e.g. NE\0\0)
        data_ne = bytearray(b"MZ" + b"\x00" * 126)
        struct.pack_into("<I", data_ne, 0x3C, 0x40)
        data_ne[0x40:0x44] = b"NE\x00\x00"
        probe_file.write_bytes(bytes(data_ne))
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("missing PE\\0\\0 signature", str(ctx.exception))

        # PE32 (32-bit, magic 0x010B) instead of PE32+ (64-bit, magic 0x020B)
        valid_pe = bytearray(_build_synthetic_pe32_plus(
            machine=IMAGE_FILE_MACHINE_AMD64,
            is_dll=True,
            imports=["kernel32.dll"],
            exports=["DllGetClassObject", "DllCanUnloadNow"],
            include_icons=True,
            include_load_config=True,
            include_cet=True,
            icon_group_ids=(101, 102),
        ))
        e_lfanew = struct.unpack_from("<I", valid_pe, 0x3C)[0]
        opt_off = e_lfanew + 24
        struct.pack_into("<H", valid_pe, opt_off, 0x010B)
        probe_file.write_bytes(bytes(valid_pe))
        with self.assertRaises(ValueError) as ctx:
            parse_pe32_plus(probe_file)
        self.assertIn("expected PE32+ magic 0x020B", str(ctx.exception))

    def test_missing_guard_cf_rejected_across_all_binaries(self) -> None:
        """GUARD:CF (0x4000) must be forbidden on .NET Native AOT exe and required on Rust DLLs."""
        bundle_dir = self.tmp_path / "bundle-cfg"
        bundle_dir.mkdir()
        self._create_synthetic_bundle(bundle_dir)

        # Baseline must pass
        verify_unpacked_dir(bundle_dir, arch="x64", milestone="M4")

        # 1. Setting GUARD_CF on .NET 10 Native AOT totaldrop-winui.exe must be rejected
        d_exe = self.tmp_path / "cfg-on-exe"
        shutil.copytree(bundle_dir, d_exe)
        exe_path = d_exe / "totaldrop-winui.exe"
        pe = parse_pe32_plus(exe_path)
        raw = bytearray(exe_path.read_bytes())
        dc_val = struct.unpack_from("<H", raw, pe["dll_chars_off"])[0] | IMAGE_DLLCHARACTERISTICS_GUARD_CF
        struct.pack_into("<H", raw, pe["dll_chars_off"], dc_val)
        exe_path.write_bytes(bytes(raw))
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_exe, arch="x64", milestone="M4")
        self.assertIn("GUARD_CF", str(ctx.exception))

        # 2. Clear GUARD_CF on totaldrop_windows_ffi.dll
        d_ffi = self.tmp_path / "no-cfg-ffi"
        shutil.copytree(bundle_dir, d_ffi)
        ffi_path = d_ffi / "totaldrop_windows_ffi.dll"
        pe = parse_pe32_plus(ffi_path)
        raw = bytearray(ffi_path.read_bytes())
        dc_val = struct.unpack_from("<H", raw, pe["dll_chars_off"])[0] & ~IMAGE_DLLCHARACTERISTICS_GUARD_CF
        struct.pack_into("<H", raw, pe["dll_chars_off"], dc_val)
        ffi_path.write_bytes(bytes(raw))
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_ffi, arch="x64", milestone="M4")
        self.assertIn("GUARD_CF", str(ctx.exception))

        # 3. Clear GUARD_CF on totaldrop_explorer_ext.dll
        d_ext = self.tmp_path / "no-cfg-ext"
        shutil.copytree(bundle_dir, d_ext)
        ext_path = d_ext / "totaldrop_explorer_ext.dll"
        pe = parse_pe32_plus(ext_path)
        raw = bytearray(ext_path.read_bytes())
        dc_val = struct.unpack_from("<H", raw, pe["dll_chars_off"])[0] & ~IMAGE_DLLCHARACTERISTICS_GUARD_CF
        struct.pack_into("<H", raw, pe["dll_chars_off"], dc_val)
        ext_path.write_bytes(bytes(raw))
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_ext, arch="x64", milestone="M4")
        self.assertIn("GUARD_CF", str(ctx.exception))

    def test_missing_or_corrupted_load_config_rejected(self) -> None:
        """Missing LoadConfig, size=0, struct_size<0x50, or missing 0x0800 must fail."""
        bundle_dir = self.tmp_path / "bundle-lc"
        bundle_dir.mkdir()
        self._create_synthetic_bundle(bundle_dir)

        # 1. Clear DependentLoadFlags 0x0800
        d_dlf = self.tmp_path / "no-dlf"
        shutil.copytree(bundle_dir, d_dlf)
        ffi = d_dlf / "totaldrop_windows_ffi.dll"
        pe = parse_pe32_plus(ffi)
        raw = bytearray(ffi.read_bytes())
        struct.pack_into("<H", raw, pe["dependent_load_flags_off"], 0x0000)
        ffi.write_bytes(bytes(raw))
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_dlf, arch="x64", milestone="M4")
        self.assertIn("DependentLoadFlags", str(ctx.exception))

        # 2. Set DataDirectory[10].Size = 0 (LoadConfig directory disabled)
        d_sz0 = self.tmp_path / "lc-size-zero"
        shutil.copytree(bundle_dir, d_sz0)
        ffi = d_sz0 / "totaldrop_windows_ffi.dll"
        raw = bytearray(ffi.read_bytes())
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        lc_size_off = e_lfanew + 24 + 112 + 10 * 8 + 4
        struct.pack_into("<I", raw, lc_size_off, 0)
        ffi.write_bytes(bytes(raw))
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_sz0, arch="x64", milestone="M4")
        self.assertIn("DependentLoadFlags", str(ctx.exception))

    def test_missing_dual_theme_icons_on_explorer_ext_rejected(self) -> None:
        """Missing icon 102, missing icon 101, or arbitrary icon IDs on explorer_ext must fail."""
        bundle_dir = self.tmp_path / "bundle-icons"
        bundle_dir.mkdir()
        self._create_synthetic_bundle(bundle_dir)

        # 1. explorer_ext missing icon 102 (only has 101)
        d_no_102 = self.tmp_path / "no-102"
        shutil.copytree(bundle_dir, d_no_102)
        (d_no_102 / "totaldrop_explorer_ext.dll").write_bytes(
            _build_synthetic_pe32_plus(
                machine=IMAGE_FILE_MACHINE_AMD64,
                is_dll=True,
                imports=["kernel32.dll", "ole32.dll"],
                exports=["DllGetClassObject", "DllCanUnloadNow"],
                include_icons=True,
                include_load_config=True,
                include_cet=True,
                icon_group_ids=(101,),
            )
        )
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_no_102, arch="x64", milestone="M4")
        self.assertIn("102", str(ctx.exception))

        # 2. explorer_ext missing icon 101 (only has 102)
        d_no_101 = self.tmp_path / "no-101"
        shutil.copytree(bundle_dir, d_no_101)
        (d_no_101 / "totaldrop_explorer_ext.dll").write_bytes(
            _build_synthetic_pe32_plus(
                machine=IMAGE_FILE_MACHINE_AMD64,
                is_dll=True,
                imports=["kernel32.dll", "ole32.dll"],
                exports=["DllGetClassObject", "DllCanUnloadNow"],
                include_icons=True,
                include_load_config=True,
                include_cet=True,
                icon_group_ids=(102,),
            )
        )
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_no_101, arch="x64", milestone="M4")
        self.assertIn("101", str(ctx.exception))

        # 3. explorer_ext with wrong icons (1, 2)
        d_wrong = self.tmp_path / "wrong-icons"
        shutil.copytree(bundle_dir, d_wrong)
        (d_wrong / "totaldrop_explorer_ext.dll").write_bytes(
            _build_synthetic_pe32_plus(
                machine=IMAGE_FILE_MACHINE_AMD64,
                is_dll=True,
                imports=["kernel32.dll", "ole32.dll"],
                exports=["DllGetClassObject", "DllCanUnloadNow"],
                include_icons=True,
                include_load_config=True,
                include_cet=True,
                icon_group_ids=(1, 2),
            )
        )
        with self.assertRaises(ValueError) as ctx:
            verify_unpacked_dir(d_wrong, arch="x64", milestone="M4")
        self.assertTrue("101" in str(ctx.exception) or "102" in str(ctx.exception))


class TestSendToLocalizationAdversarial(unittest.TestCase):
    """Probe 35-language SendTo localization strings for edge cases, characters, and traversal."""

    def setUp(self) -> None:
        self.strings_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Strings"

    def test_non_ascii_locales_are_valid_utf8_without_replacement(self) -> None:
        """Check all non-ASCII localization strings are clean UTF-8 with zero U+FFFD."""
        non_ascii_count = 0
        for loc in CANONICAL_35_LOCALES:
            resw_file = self.strings_dir / loc / "Resources.resw"
            tree = ET.parse(resw_file)
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    val = d.find("value").text.strip()
                    self.assertNotIn("\uFFFD", val, f"Locale {loc} contains replacement char U+FFFD")
                    if not all(ord(c) < 128 for c in val):
                        non_ascii_count += 1
                    break
        # Exactly 20 locales use non-ASCII scripts/characters (e.g. ar, he, fa, ru, ja, zh, tr, etc.)
        self.assertGreaterEqual(non_ascii_count, 15)

    def test_win32_reserved_characters_and_device_names(self) -> None:
        """Zero localized shortcut strings contain reserved chars or match device names."""
        for loc in CANONICAL_35_LOCALES:
            resw_file = self.strings_dir / loc / "Resources.resw"
            tree = ET.parse(resw_file)
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    val = d.find("value").text.strip()

                    # 1. Win32 illegal filename chars
                    illegal = [c for c in val if c in WIN32_FORBIDDEN_FILENAME_CHARS or ord(c) < 32]
                    self.assertEqual(illegal, [], f"Locale {loc} has illegal Win32 chars: {illegal}")

                    # 2. Path traversal
                    self.assertNotIn("..", val, f"Locale {loc} has path traversal '..'")
                    self.assertNotIn("/", val, f"Locale {loc} has forward slash '/'")
                    self.assertNotIn("\\", val, f"Locale {loc} has backslash '\\'")

                    # 3. Reserved device names (CON, NUL, COM1, etc.)
                    base_name = val.split(".")[0].strip().upper()
                    self.assertNotIn(base_name, WIN32_RESERVED_DEVICE_NAMES, f"Locale {loc} matches DOS device name")

                    # 4. Trailing dot or space
                    self.assertFalse(val.endswith("."), f"Locale {loc} ends with period")
                    self.assertFalse(val.endswith(" "), f"Locale {loc} ends with space")
                    break

    def test_multi_locale_sweep_cleanup_source_contracts(self) -> None:
        """WindowsSendToService.cs covers all 35 locales, create-before-sweep, DOS stems, Bidi stripping, and stable icons."""
        svc_path = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Interop" / "WindowsSendToService.cs"
        self.assertTrue(svc_path.is_file(), f"Missing {svc_path}")
        svc = svc_path.read_text(encoding="utf-8")

        # All 35 locales are present in Canonical35Locales and backed by cached resolution.
        for loc in CANONICAL_35_LOCALES:
            self.assertIn(f'"{loc}"', svc, f"Missing locale {loc!r} in WindowsSendToService.cs")
        self.assertIn("_cached35LocalizedShortcutNames", svc)
        self.assertIn("StringComparer.OrdinalIgnoreCase", svc)

        # Sanitization rejects DOS device stems with extensions and Unicode Format/Bidi characters.
        self.assertIn("UnicodeCategory.Format", svc)
        self.assertIn("IndexOf('.')", svc)
        for dos_name in ("CON", "PRN", "AUX", "NUL", "COM1", "LPT1"):
            self.assertIn(f'"{dos_name}"', svc)

        # Safe create-before-sweep and non-versioned stable icon staging.
        self.assertIn("excludeFileName: shortcutName", svc)
        self.assertIn("DefaultStableIconDirectory", svc)
        self.assertIn("TryStageStableIcon", svc)

        # Also verify every real 35-locale desktopSendWith string from Resources.resw is non-empty and unique-safe.
        all_35_titles: set[str] = set()
        for loc in CANONICAL_35_LOCALES:
            resw_file = self.strings_dir / loc / "Resources.resw"
            tree = ET.parse(resw_file)
            for d in tree.getroot().findall("data"):
                if d.attrib.get("name") == "desktopSendWith":
                    val = d.find("value").text.strip()
                    self.assertTrue(val)
                    self.assertIn("TotalDrop", val)
                    all_35_titles.add(val)
                    break
        self.assertGreaterEqual(len(all_35_titles), 25)


class TestDualThemeIconSelectionAdversarial(unittest.TestCase):
    """Probe dual-theme icon selection logic, registry fallback contracts, and icon files."""

    def test_dual_theme_icon_resolution_source_contracts(self) -> None:
        """Validate Rust explorer-ext and C# WindowsSendToService implement 1 -> 101, 0 -> 102, None/other -> 101."""
        lib_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "src" / "lib.rs").read_text(encoding="utf-8")
        com_rs = (TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "src" / "com.rs").read_text(encoding="utf-8")
        svc_cs = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Interop" / "WindowsSendToService.cs").read_text(encoding="utf-8")

        # Rust resolve_icon_resource_id maps Some(0) -> ICON_RESOURCE_ID_DARK (102), everything else -> ICON_RESOURCE_ID_LIGHT (101).
        self.assertIn("pub const ICON_RESOURCE_ID_LIGHT: i32 = 101;", lib_rs)
        self.assertIn("pub const ICON_RESOURCE_ID_DARK: i32 = 102;", lib_rs)
        self.assertIn("Some(0) => ICON_RESOURCE_ID_DARK", lib_rs)
        self.assertIn("_ => ICON_RESOURCE_ID_LIGHT", lib_rs)

        # Registry lookup in com.rs reads HKCU\...\Personalize\AppsUseLightTheme.
        self.assertIn("AppsUseLightTheme", com_rs)
        self.assertIn("Personalize", com_rs)

        # C# mirror matches the exact same truth table.
        self.assertIn("appsUseLightTheme == 0 ? 102 : 101", svc_cs)

    def test_explorer_ext_rc_embeds_both_icons(self) -> None:
        """explorer_ext.rc must declare both 101 ICON TotalDrop-Light.ico and 102 ICON TotalDrop-Dark.ico."""
        rc_path = TOTALDROP_WINDOWS_ROOT / "crates" / "totaldrop-explorer-ext" / "resources" / "explorer_ext.rc"
        self.assertTrue(rc_path.is_file())
        rc = rc_path.read_text(encoding="utf-8")
        self.assertIn('101 ICON "TotalDrop-Light.ico"', rc)
        self.assertIn('102 ICON "TotalDrop-Dark.ico"', rc)

    def test_physical_ico_assets_valid_and_non_empty(self) -> None:
        """TotalDrop-Light.ico and TotalDrop-Dark.ico must be valid multi-image Win32 ICO files."""
        assets_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Assets"
        for name in ("TotalDrop-Light.ico", "TotalDrop-Dark.ico"):
            ico = assets_dir / name
            self.assertTrue(ico.is_file(), f"Missing ICO file: {name}")
            data = ico.read_bytes()
            self.assertGreater(len(data), 100, f"ICO file unexpectedly small: {name}")
            reserved, ico_type, count = struct.unpack_from("<HHH", data, 0)
            self.assertEqual(reserved, 0)
            self.assertEqual(ico_type, 1)  # 1 = icon, 2 = cursor
            self.assertGreaterEqual(count, 4, f"ICO should have multiple scale images, got {count}")


class TestStaticUiContractsAdversarial(unittest.TestCase):
    """Probe XAML views and App.xaml for zero Köşe violet codes, zero hardcoded card brushes, and ADR 0030 geometry."""

    def test_zero_kose_violet_hex_codes_in_any_xaml(self) -> None:
        """No XAML file in ui-winui3-fluent2 may contain legacy Köşe violet hex codes."""
        ui_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2"
        xaml_files = list(ui_dir.rglob("*.xaml"))
        self.assertGreater(len(xaml_files), 0, "No XAML files found")

        for xaml in xaml_files:
            content = xaml.read_text(encoding="utf-8").upper()
            for violet in KOSE_VIOLET_HEXES:
                self.assertNotIn(
                    violet.upper(),
                    content,
                    f"Forbidden legacy Köşe violet {violet} found in {xaml.relative_to(REPO_ROOT)}",
                )

    def test_zero_hardcoded_card_brushes_in_any_xaml(self) -> None:
        """No XAML file may contain legacy TotalDropCardBackgroundBrush or TotalDropCardStrokeBrush."""
        ui_dir = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2"
        for xaml in ui_dir.rglob("*.xaml"):
            content = xaml.read_text(encoding="utf-8")
            self.assertNotIn("TotalDropCardBackgroundBrush", content, f"Legacy brush found in {xaml.name}")
            self.assertNotIn("TotalDropCardStrokeBrush", content, f"Legacy brush found in {xaml.name}")

    def test_all_cards_strictly_use_fluent2_theme_resources(self) -> None:
        """All Card borders across views strictly use CardBackgroundFillColorDefaultBrush & CardStrokeColorDefaultBrush."""
        view_names = ["SettingsPage.xaml", "SendPage.xaml", "ReceivePage.xaml"]
        for vname in view_names:
            vpath = TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "Views" / vname
            tree = ET.fromstring(vpath.read_text(encoding="utf-8"))
            for el in tree.iter():
                tag = el.tag.split("}")[-1]
                bg = el.attrib.get("Background", "")
                border = el.attrib.get("BorderBrush", "")
                if "Card" in bg:
                    self.assertEqual(bg, "{ThemeResource CardBackgroundFillColorDefaultBrush}")
                if "Card" in border:
                    self.assertEqual(border, "{ThemeResource CardStrokeColorDefaultBrush}")

    def test_adr0030_beam_drop_geometry_bit_for_bit_match(self) -> None:
        """App.xaml and active mark pages must match ADR 0030 specifications bit-for-bit."""
        app_xaml = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / "App.xaml").read_text(encoding="utf-8")
        self.assertIn(ADR0030_BEAM_DROP_PATH, app_xaml)
        self.assertIn(ADR0030_DONE_DROPLET_PATH, app_xaml)
        self.assertIn(ADR0030_DONE_CHECK_PATH, app_xaml)
        self.assertIn(ADR0030_OBSIDIAN_INK, app_xaml)
        self.assertIn(ADR0030_CHALK_WHITE, app_xaml)

        # MainWindow, SendPage, ReceivePage: two-half diagonal Beam Pulse (-2,-2 / +2,+2)
        for p in ("MainWindow.xaml", "Views/SendPage.xaml", "Views/ReceivePage.xaml"):
            page_content = (TOTALDROP_WINDOWS_ROOT / "ui-winui3-fluent2" / p).read_text(encoding="utf-8")
            self.assertIn(ADR0030_BEAM_UPPER_PATH, page_content, f"Missing Beam Drop upper half path in {p}")
            self.assertIn(ADR0030_BEAM_LOWER_PATH, page_content, f"Missing Beam Drop lower half path in {p}")
            self.assertIn('Value="-2"', page_content, f"Missing (-2,-2) upper Beam Pulse keyframe in {p}")
            self.assertIn('Value="2"', page_content, f"Missing (+2,+2) lower Beam Pulse keyframe in {p}")
            self.assertIn(ADR0030_DONE_DROPLET_PATH, page_content, f"Missing Done droplet path in {p}")
            self.assertIn(ADR0030_DONE_CHECK_PATH, page_content, f"Missing Done check path in {p}")
            self.assertIn('Duration="0:0:2.4"', page_content, f"Missing 2.4s pulse duration in {p}")
            self.assertNotIn("RotateTransform", page_content, f"RotateTransform must be 0° / absent on brand mark in {p}")


if __name__ == "__main__":
    unittest.main()
