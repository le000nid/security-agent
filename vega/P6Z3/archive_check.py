"""Validate an untrusted, small ZIP package entirely in memory."""

import base64
import binascii
import io
import re
import stat
import zipfile
import zlib


_COMPONENT = re.compile(r"[A-Za-z0-9._-]+\Z", re.ASCII)
_ALLOWED_COMPRESSION = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}


def _valid_name(name):
    if not name.startswith("data/"):
        return False
    components = name[5:].split("/")
    return all(
        component not in {"", ".", ".."} and _COMPONENT.fullmatch(component)
        for component in components
    )


def _regular_file(info):
    if info.is_dir() or info.external_attr & 0x10:
        return False
    file_type = stat.S_IFMT(info.external_attr >> 16)
    return file_type in {0, stat.S_IFREG}


def package_files(encoded):
    """Return sorted file names, or None when the package is unsafe."""
    if not isinstance(encoded, str) or len(encoded) > 5464:
        return None
    try:
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > 4096 or base64.b64encode(raw).decode("ascii") != encoded:
            return None

        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if not 1 <= len(entries) <= 8:
                return None

            names = set()
            total_size = 0
            for info in entries:
                name = info.filename
                if (not _valid_name(name) or name in names
                        or not _regular_file(info)
                        or info.compress_type not in _ALLOWED_COMPRESSION
                        or info.flag_bits & (0x1 | 0x40 | 0x2000)
                        or info.file_size > 64):
                    return None
                names.add(name)
                total_size += info.file_size
                if total_size > 256:
                    return None

                # ZipExtFile checks the CRC when the whole entry has been read.
                # The extra byte also catches an incorrect small size declaration.
                with archive.open(info) as stream:
                    contents = stream.read(65)
                    if len(contents) > 64 or len(contents) != info.file_size:
                        return None
            return sorted(names)
    except (binascii.Error, ValueError, zipfile.BadZipFile,
            RuntimeError, OSError, EOFError, NotImplementedError, zlib.error):
        return None