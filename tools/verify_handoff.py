#!/usr/bin/env python3
"""核对同批 Red Magic 测试附件，将校验通过的源码解压至新的私有目录。"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile
import zlib


MIB = 1024 * 1024
MAX_SOURCE = 64 * MIB
MAX_MEMBER = 8 * MIB
ZIP_NAME = "Red-Magic.zip"
RUN_NAME = "Red-Magic-Setup.run"
MANIFEST = "red-magic/SHA256SUMS"


def read_input(file, maximum):
    try:
        descriptor = os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        raise ValueError(f"无法打开交付文件 {file.name}（{type(error).__name__}）。") from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError(f"输入必须是大小在限制内的普通文件：{file.name}")
        data = stream.read(maximum + 1)
        if len(data) != info.st_size:
            raise ValueError(f"读取期间文件长度改变：{file.name}")
    return data


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("交付核验 JSON 有重复字段。")
        result[key] = value
    return result


def checked_attachment(directory, name, records):
    matches = [row for row in records if row.get("name") == name]
    if len(matches) != 1:
        raise ValueError(f"交付核验文件必须包含唯一记录：{name}")
    row = matches[0]
    data = read_input(directory / name, MAX_SOURCE)
    digest = hashlib.sha256(data).hexdigest()
    lengths = [row[key] for key in ("bytes", "size") if key in row]
    if (not lengths or any(type(length) is not int or length != len(data) for length in lengths)
            or row.get("sha256") != digest):
        raise ValueError(f"长度或 SHA-256 不符：{name}")
    return data, {"name": name, "bytes": len(data), "sha256": digest}


def source_files(archive):
    members = archive.infolist()
    if not 1 <= len(members) <= 4096 or sum(member.file_size for member in members) > MAX_SOURCE:
        raise ValueError("ZIP 展开长度或条目数超出源码包范围。")
    paths = {}
    for member in members:
        name = member.filename.removesuffix("/")
        parts = name.split("/")
        file_type = stat.S_IFMT(member.external_attr >> 16)
        expected_type = stat.S_IFDIR if member.is_dir() else stat.S_IFREG
        if (member.orig_filename != member.filename or "\\" in name or any(ord(char) < 32 for char in name)
                or parts[0] != "red-magic" or any(part in ("", ".", "..") for part in parts)
                or len(parts) == 1 and not member.is_dir() or name in paths
                or file_type not in (0, expected_type) or member.flag_bits & 1
                or member.file_size > MAX_MEMBER or member.is_dir() and member.file_size):
            raise ValueError("ZIP 条目路径、类型、大小或唯一性检查失败。")
        paths[name] = member
    for name in paths:
        if any(str(parent) in paths and not paths[str(parent)].is_dir() for parent in Path(name).parents):
            raise ValueError("ZIP 文件与目录路径冲突。")

    if MANIFEST not in paths or paths[MANIFEST].is_dir():
        raise ValueError("ZIP 缺少源码清单 SHA256SUMS。")
    contents = {name: archive.read(member) for name, member in paths.items() if not member.is_dir()}
    expected = {}
    for line in contents[MANIFEST].decode("utf-8").splitlines():
        digest, separator, relative = line.partition("  ")
        if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest) or relative in expected:
            raise ValueError("源码清单有无效或重复记录。")
        expected[relative] = digest
    actual = {name.removeprefix("red-magic/"): hashlib.sha256(data).hexdigest()
              for name, data in contents.items() if name != MANIFEST}
    if not actual or actual != expected:
        raise ValueError("源码文件集或 SHA-256 与 SHA256SUMS 不符。")
    return paths, contents


def verify(directory, work_parent):
    receipt = json.loads(read_input(directory / "Red-Magic-Verification.json", MAX_SOURCE),
                         object_pairs_hook=unique_fields)
    records = receipt.get("files") if isinstance(receipt, dict) else None
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        raise ValueError("交付核验 JSON 缺少有效的 files 记录。")
    data, zip_record = checked_attachment(directory, ZIP_NAME, records)
    checked = [zip_record]
    if os.path.lexists(directory / RUN_NAME):
        _, run_record = checked_attachment(directory, RUN_NAME, records)
        checked.append(run_record)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        paths, contents = source_files(archive)

    private = Path(tempfile.mkdtemp(prefix="red-magic-test-", dir=work_parent.resolve(strict=True)))
    try:
        for name, member in paths.items():
            destination = private / name
            if member.is_dir():
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with destination.open("xb") as stream:
                    stream.write(contents[name])
                destination.chmod(0o700 if member.external_attr >> 16 & 0o111 else 0o600)
    except BaseException:
        shutil.rmtree(private)
        raise
    return {"status": "verified", "source": str(private / "red-magic"), "files": checked}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delivery", required=True, type=Path, help="同批 ZIP、核验 JSON 及可选安装器所在目录")
    parser.add_argument("--work-parent", required=True, type=Path, help="用于建立私有测试目录的现有目录")
    args = parser.parse_args()
    try:
        result = verify(args.delivery, args.work_parent)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error) as error:
        # ZIP parser errors may include untrusted entry names. Keep them out of the response.
        kind = type(error).__name__
        detail = str(error) if type(error) is ValueError else f"无法读取输入或创建私有测试目录（{kind}）。"
        print(json.dumps({"status": "blocked", "reason": "package_verification_failed", "detail": detail},
                         ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
