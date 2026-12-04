"""Pure-Python Android Binary XML (AXML) and APK Archive Inspector.

Provides dependency-free, fault-tolerant parsing of compiled binary AndroidManifest.xml
files inside Android .apk archives (supporting both UTF-16LE and UTF-8 string pools),
plus DEX bytecode API heuristics and APK signature checks.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any, Dict, List, Optional, Set


# Standard Android Attribute Resource IDs (android namespace)
_ATTR_ID_NAMES: Dict[int, str] = {
    0x01010001: "label",
    0x01010003: "name",
    0x0101000E: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x0101053F: "usesCleartextTraffic",
}

_CHUNK_AXML_FILE = 0x0003
_CHUNK_STRING_POOL = 0x0001
_CHUNK_RESOURCE_MAP = 0x0180
_CHUNK_XML_START_ELEMENT = 0x0102

_FLAG_UTF8 = 1 << 8

_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12
_TYPE_STRING = 0x03


def _read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _read_s32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def _decode_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first & 0x80:
        second = data[offset + 1]
        return ((first & 0x7F) << 8) | second, offset + 2
    return first, offset + 1


def _decode_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    first = _read_u16(data, offset)
    if first & 0x8000:
        second = _read_u16(data, offset + 2)
        return ((first & 0x7FFF) << 16) | second, offset + 4
    return first, offset + 2


def _parse_string_pool(chunk_data: bytes, chunk_start: int, chunk_size: int) -> List[str]:
    if chunk_size < 28:
        return []
    header_size = _read_u16(chunk_data, chunk_start + 2)
    string_count = _read_u32(chunk_data, chunk_start + 8)
    flags = _read_u32(chunk_data, chunk_start + 16)
    strings_start = _read_u32(chunk_data, chunk_start + 20)
    is_utf8 = bool(flags & _FLAG_UTF8)

    offsets_start = chunk_start + header_size
    abs_strings_start = chunk_start + strings_start
    result: List[str] = []

    for i in range(string_count):
        off_pos = offsets_start + i * 4
        if off_pos + 4 > chunk_start + chunk_size:
            break
        str_rel = _read_u32(chunk_data, off_pos)
        pos = abs_strings_start + str_rel
        if pos >= chunk_start + chunk_size:
            result.append("")
            continue
        try:
            if is_utf8:
                _, pos = _decode_utf8_len(chunk_data, pos)  # utf16 char len
                byte_len, pos = _decode_utf8_len(chunk_data, pos)
                raw = chunk_data[pos : pos + byte_len]
                result.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_utf16_len(chunk_data, pos)
                raw = chunk_data[pos : pos + char_len * 2]
                result.append(raw.decode("utf-16le", errors="replace"))
        except Exception:
            result.append("")
    return result


def extract_permissions_dual_encoding(manifest_bytes: bytes) -> List[str]:
    """Extract android.permission.* strings from both UTF-8 and UTF-16LE AXML bytes."""
    perms: Set[str] = set()

    # UTF-8 / ASCII pattern (covers UTF-8 AXML and plain-text test manifests)
    utf8_pat = re.compile(rb"android\.permission\.([A-Z0-9_]{2,64})", re.IGNORECASE)
    for m in utf8_pat.finditer(manifest_bytes):
        suffix = m.group(1).decode("utf-8", errors="replace").upper()
        perms.add(f"android.permission.{suffix}")

    # UTF-16LE pattern (covers standard aapt/aapt2 compiled AndroidManifest.xml)
    prefix_u16 = "android.permission.".encode("utf-16le")
    idx = 0
    while True:
        found = manifest_bytes.find(prefix_u16, idx)
        if found == -1:
            break
        start = found + len(prefix_u16)
        chars: List[str] = []
        pos = start
        while pos + 1 < len(manifest_bytes) and len(chars) < 64:
            ch = manifest_bytes[pos]
            hi = manifest_bytes[pos + 1]
            if hi != 0:
                break
            c = chr(ch)
            if c.isalnum() or c == "_":
                chars.append(c)
                pos += 2
            else:
                break
        if len(chars) >= 2:
            perms.add("android.permission." + "".join(chars).upper())
        idx = start if start > idx else idx + 2

    return sorted(perms)


def parse_axml_manifest(manifest_bytes: bytes) -> Dict[str, Any]:
    """Parse binary AndroidManifest.xml using pure-Python AXML chunk decoding."""
    out: Dict[str, Any] = {
        "is_binary_axml": False,
        "package_name": None,
        "app_name": None,
        "version_name": None,
        "version_code": None,
        "min_sdk": 0,
        "target_sdk": 0,
        "permissions": [],
        "debuggable": False,
        "allow_backup": None,
        "uses_cleartext_traffic": False,
        "has_accessibility_service": False,
        "exported_receivers_count": 0,
        "exported_services_count": 0,
    }

    if len(manifest_bytes) < 8:
        out["permissions"] = extract_permissions_dual_encoding(manifest_bytes)
        return out

    root_type = _read_u16(manifest_bytes, 0)
    if root_type != _CHUNK_AXML_FILE:
        # Plain text / synthetic XML manifest used in lightweight archives or unit tests
        out["permissions"] = extract_permissions_dual_encoding(manifest_bytes)
        text = manifest_bytes.decode("utf-8", errors="ignore")
        pkg_m = re.search(r'package\s*=\s*["\']([a-zA-Z0-9_.]+)["\']', text)
        if pkg_m:
            out["package_name"] = pkg_m.group(1)
        return out

    out["is_binary_axml"] = True
    root_header_size = _read_u16(manifest_bytes, 2)
    pos = root_header_size
    total_len = len(manifest_bytes)

    strings: List[str] = []
    resource_ids: List[int] = []
    perms_found: List[str] = []

    def get_str(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= total_len:
        chunk_type = _read_u16(manifest_bytes, pos)
        header_size = _read_u16(manifest_bytes, pos + 2)
        chunk_size = _read_u32(manifest_bytes, pos + 4)
        if chunk_size < 8 or pos + chunk_size > total_len:
            break

        if chunk_type == _CHUNK_STRING_POOL:
            strings = _parse_string_pool(manifest_bytes, pos, chunk_size)

        elif chunk_type == _CHUNK_RESOURCE_MAP:
            count = (chunk_size - header_size) // 4
            for i in range(count):
                resource_ids.append(_read_u32(manifest_bytes, pos + header_size + i * 4))

        elif chunk_type == _CHUNK_XML_START_ELEMENT and chunk_size >= 36:
            name_idx = _read_s32(manifest_bytes, pos + 20)
            tag_name = get_str(name_idx)
            attr_start = _read_u16(manifest_bytes, pos + 24)
            attr_size = _read_u16(manifest_bytes, pos + 26)
            attr_count = _read_u16(manifest_bytes, pos + 28)

            # In AXML, attributeStart is offset from the start of the XML node extension (pos + 16)
            attrs_base = pos + 16 + attr_start
            elem_attrs: Dict[str, Any] = {}

            for a_idx in range(attr_count):
                a_pos = attrs_base + a_idx * attr_size
                if a_pos + 20 > pos + chunk_size:
                    break
                attr_name_idx = _read_s32(manifest_bytes, a_pos + 4)
                raw_val_idx = _read_s32(manifest_bytes, a_pos + 8)
                val_type = manifest_bytes[a_pos + 15]
                val_data = _read_s32(manifest_bytes, a_pos + 16)

                attr_name = get_str(attr_name_idx)
                if not attr_name and 0 <= attr_name_idx < len(resource_ids):
                    attr_name = _ATTR_ID_NAMES.get(resource_ids[attr_name_idx], "")
                elif 0 <= attr_name_idx < len(resource_ids):
                    canonical = _ATTR_ID_NAMES.get(resource_ids[attr_name_idx])
                    if canonical and not attr_name:
                        attr_name = canonical

                if raw_val_idx >= 0:
                    val: Any = get_str(raw_val_idx)
                elif val_type == _TYPE_STRING:
                    val = get_str(val_data)
                elif val_type == _TYPE_INT_BOOLEAN:
                    val = bool(val_data != 0)
                elif val_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
                    val = val_data
                else:
                    val = val_data

                if attr_name:
                    elem_attrs[attr_name] = val

            if tag_name == "manifest":
                if elem_attrs.get("package"):
                    out["package_name"] = str(elem_attrs["package"])
                if elem_attrs.get("versionName"):
                    out["version_name"] = str(elem_attrs["versionName"])
                if elem_attrs.get("versionCode") is not None:
                    out["version_code"] = str(elem_attrs["versionCode"])

            elif tag_name == "uses-sdk":
                if isinstance(elem_attrs.get("minSdkVersion"), int):
                    out["min_sdk"] = elem_attrs["minSdkVersion"]
                if isinstance(elem_attrs.get("targetSdkVersion"), int):
                    out["target_sdk"] = elem_attrs["targetSdkVersion"]

            elif tag_name in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
                perm_name = elem_attrs.get("name")
                if isinstance(perm_name, str) and perm_name.strip():
                    clean_perm = perm_name.strip()
                    if clean_perm not in perms_found:
                        perms_found.append(clean_perm)

            elif tag_name == "application":
                if elem_attrs.get("debuggable") is True:
                    out["debuggable"] = True
                if "allowBackup" in elem_attrs:
                    out["allow_backup"] = bool(elem_attrs["allowBackup"])
                if elem_attrs.get("usesCleartextTraffic") is True:
                    out["uses_cleartext_traffic"] = True
                lbl = elem_attrs.get("label")
                if isinstance(lbl, str) and lbl.strip() and not lbl.startswith("@"):
                    out["app_name"] = lbl.strip()

            elif tag_name == "service":
                perm = str(elem_attrs.get("permission") or "")
                if "BIND_ACCESSIBILITY_SERVICE" in perm:
                    out["has_accessibility_service"] = True
                if elem_attrs.get("exported") is True:
                    out["exported_services_count"] += 1

            elif tag_name == "receiver":
                if elem_attrs.get("exported") is True:
                    out["exported_receivers_count"] += 1

        pos += chunk_size

    # Always merge with dual-encoding regex to ensure 100% coverage even for odd chunks
    regex_perms = extract_permissions_dual_encoding(manifest_bytes)
    merged_perms = list(dict.fromkeys(perms_found + regex_perms))
    out["permissions"] = merged_perms
    return out


def inspect_apk_archive_signals(apk_bytes: bytes, max_dex_scan_bytes: int = 8_000_000) -> Dict[str, Any]:
    """Inspect signing files and DEX string/API indicators inside an APK ZIP archive."""
    signals: Dict[str, Any] = {
        "has_v1_signature": False,
        "has_v2_signature_block": b"APK Sig Block 42" in apk_bytes[-65536:] if len(apk_bytes) > 64 else False,
        "dex_indicators": [],
        "embedded_suspicious_urls": [],
    }

    dex_patterns: List[tuple[bytes, str]] = [
        (b"DexClassLoader", "Dynamic DEX code loading (DexClassLoader)"),
        (b"PathClassLoader", "Dynamic class loader invocation"),
        (b"SmsManager", "Programmatic SMS sending/interception API (SmsManager)"),
        (b"getSubscriberId", "SIM/IMSI subscriber identity harvesting API"),
        (b"getDeviceId", "IMEI/Device hardware ID harvesting API"),
        (b"Runtime;->exec", "Native shell command execution (Runtime.exec)"),
        (b"ProcessBuilder", "Subprocess execution capability (ProcessBuilder)"),
        (b"AccessibilityService", "Android AccessibilityService automation/overlay hook"),
    ]

    try:
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
            names = zf.namelist()
            signals["has_v1_signature"] = any(
                n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
                for n in names
            )

            scanned_bytes = 0
            found_indicators: Set[str] = set()
            for name in names:
                if name.endswith(".dex") and "/" not in name and scanned_bytes < max_dex_scan_bytes:
                    try:
                        dex_data = zf.read(name)
                        scanned_bytes += len(dex_data)
                        for needle, desc in dex_patterns:
                            if needle in dex_data:
                                found_indicators.add(desc)
                    except Exception:
                        pass

            signals["dex_indicators"] = sorted(found_indicators)
    except Exception:
        pass

    return signals
