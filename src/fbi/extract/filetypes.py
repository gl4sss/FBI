"""내용으로 파일 유형을 판별한다 (EXT-02).

확장자는 믿지 않는다. 이진 형식은 앞머리의 표지로 판별하고, 텍스트일 때만
이름과 첫 줄을 참고해 텍스트 안에서의 종류(스크립트, 설정 등)를 가린다.
"""

from __future__ import annotations

import json
import re
from enum import StrEnum
from pathlib import PurePosixPath


class FileType(StrEnum):
    ELF = "elf"
    ZIP = "zip"
    APK = "apk"
    DEX = "dex"
    JAVA_CLASS = "java_class"
    SQUASHFS = "squashfs"
    DEVICE_TREE = "device_tree"
    SQLITE = "sqlite"
    GZIP = "gzip"
    ARCHIVE = "archive"
    PNG = "png"
    JPEG = "jpeg"
    GIF = "gif"
    WEBP = "webp"
    ICON = "icon"
    FONT = "font"
    AUDIO = "audio"
    VIDEO = "video"
    PDF = "pdf"
    PEM = "pem"
    XML = "xml"
    JSON = "json"
    HTML = "html"
    JAVASCRIPT = "javascript"
    SHELL = "shell"
    LUA = "lua"
    PHP = "php"
    PYTHON = "python"
    PERL = "perl"
    PROPERTIES = "properties"
    TEXT = "text"
    EMPTY = "empty"
    UNKNOWN = "unknown"


# 코드도 설정도 아닌 것이 형식에서 분명한 유형. 인벤토리 단계에서 바로 제외한다.
NON_CODE_TYPES = frozenset(
    {
        FileType.PNG,
        FileType.JPEG,
        FileType.GIF,
        FileType.WEBP,
        FileType.ICON,
        FileType.FONT,
        FileType.AUDIO,
        FileType.VIDEO,
        FileType.PDF,
        FileType.EMPTY,
    }
)

# 줄 단위로 읽을 수 있어 스크립트 단위로 만드는 유형.
SCRIPT_TYPES = frozenset(
    {
        FileType.JAVASCRIPT,
        FileType.SHELL,
        FileType.LUA,
        FileType.PHP,
        FileType.PYTHON,
        FileType.PERL,
        FileType.HTML,
    }
)

# 파일 하나를 설정 단위 하나로 만드는 유형.
CONFIG_TYPES = frozenset(
    {FileType.XML, FileType.JSON, FileType.PROPERTIES, FileType.TEXT, FileType.PEM}
)

# FBI가 검토 단위로 바꿀 수 있는 유형. 범위 선정의 후보가 된다.
REVIEWABLE_TYPES = SCRIPT_TYPES | CONFIG_TYPES | {FileType.ELF}

_MAGIC: list[tuple[bytes, FileType]] = [
    (b"\x7fELF", FileType.ELF),
    (b"dex\n", FileType.DEX),
    (b"PK\x03\x04", FileType.ZIP),
    (b"PK\x05\x06", FileType.ZIP),
    (b"hsqs", FileType.SQUASHFS),
    (b"sqsh", FileType.SQUASHFS),
    (b"qshs", FileType.SQUASHFS),
    (b"shsq", FileType.SQUASHFS),
    (b"\xd0\x0d\xfe\xed", FileType.DEVICE_TREE),
    (b"\xca\xfe\xba\xbe", FileType.JAVA_CLASS),
    (b"SQLite format 3\x00", FileType.SQLITE),
    (b"\x1f\x8b", FileType.GZIP),
    (b"\xfd7zXZ\x00", FileType.ARCHIVE),
    (b"BZh", FileType.ARCHIVE),
    (b"7z\xbc\xaf\x27\x1c", FileType.ARCHIVE),
    (b"\x89PNG\r\n\x1a\n", FileType.PNG),
    (b"\xff\xd8\xff", FileType.JPEG),
    (b"GIF87a", FileType.GIF),
    (b"GIF89a", FileType.GIF),
    (b"\x00\x00\x01\x00", FileType.ICON),
    (b"OTTO", FileType.FONT),
    (b"\x00\x01\x00\x00\x00", FileType.FONT),
    (b"wOFF", FileType.FONT),
    (b"wOF2", FileType.FONT),
    (b"OggS", FileType.AUDIO),
    (b"ID3", FileType.AUDIO),
    (b"fLaC", FileType.AUDIO),
    (b"%PDF-", FileType.PDF),
]

_SUFFIX_TYPES = {
    ".js": FileType.JAVASCRIPT,
    ".mjs": FileType.JAVASCRIPT,
    ".sh": FileType.SHELL,
    ".lua": FileType.LUA,
    ".php": FileType.PHP,
    ".py": FileType.PYTHON,
    ".pl": FileType.PERL,
    ".pm": FileType.PERL,
    ".htm": FileType.HTML,
    ".html": FileType.HTML,
    ".asp": FileType.HTML,
    ".shtml": FileType.HTML,
    ".stm": FileType.HTML,
}
_SHEBANG_TYPES = (
    ("lua", FileType.LUA),
    ("php", FileType.PHP),
    ("python", FileType.PYTHON),
    ("perl", FileType.PERL),
    ("node", FileType.JAVASCRIPT),
    ("sh", FileType.SHELL),
    ("ash", FileType.SHELL),
)
_PROPERTIES_SUFFIXES = {".properties", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml", ".cnf"}
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_SHEBANG_WORD = re.compile(r"[A-Za-z]+")


def _looks_like_text(head: bytes) -> bool:
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # 잘린 다중 바이트 문자 때문에 끝에서만 실패한 것은 텍스트로 본다.
        if exc.start < len(head) - 4:
            return False
    control = sum(1 for b in head if b < 9 or 13 < b < 32)
    return control <= len(head) // 100


def _shebang_type(first_line: str) -> FileType | None:
    """`#!/usr/bin/env lua` → LUA. 해석기의 이름으로 가린다."""
    words = [PurePosixPath(word).name for word in first_line[2:].split()]
    for word in words:
        name = "".join(_SHEBANG_WORD.findall(word)[:1])
        if name == "env":
            continue
        for key, file_type in _SHEBANG_TYPES:
            if name == key or (key != "sh" and name.startswith(key)):
                return file_type
        if name.endswith("sh"):  # bash, dash, ksh, zsh
            return FileType.SHELL
        return None
    return None


def _text_type(head: bytes, name: str) -> FileType:
    text = head.decode("utf-8", errors="replace").lstrip("﻿ \t\r\n")
    lowered = text[:200].lower()
    suffix = PurePosixPath(name).suffix.lower()
    if text.startswith("#!"):
        by_shebang = _shebang_type(text.split("\n", 1)[0])
        if by_shebang is not None:
            return by_shebang
    if _PEM.search(text[:4096]):
        return FileType.PEM
    if lowered.startswith("<?php") or suffix == ".php":
        return FileType.PHP
    if lowered.startswith("<!doctype html") or lowered.startswith("<html"):
        return FileType.HTML
    if suffix in _SUFFIX_TYPES:
        return _SUFFIX_TYPES[suffix]
    if text.startswith("<?xml") or text.startswith("<"):
        return FileType.XML
    if text[:1] in "{[":
        try:
            json.loads(text)
            return FileType.JSON
        except ValueError:
            if suffix == ".json":
                return FileType.JSON
    if suffix in _PROPERTIES_SUFFIXES:
        return FileType.PROPERTIES
    return FileType.TEXT


def detect(head: bytes, name: str = "") -> FileType:
    """파일의 앞부분(수 KB)과 이름으로 유형을 판별한다."""
    if not head:
        return FileType.EMPTY
    for magic, file_type in _MAGIC:
        if head.startswith(magic):
            return file_type
    if head[:4] == b"RIFF" and len(head) >= 12:
        kind = head[8:12]
        if kind == b"WEBP":
            return FileType.WEBP
        if kind == b"WAVE":
            return FileType.AUDIO
        if kind == b"AVI ":
            return FileType.VIDEO
    if head[4:8] == b"ftyp":
        return FileType.VIDEO
    if len(head) > 262 and head[257:262] == b"ustar":
        return FileType.ARCHIVE
    if _looks_like_text(head):
        return _text_type(head, name)
    return FileType.UNKNOWN
