"""Download the pinned upstream assets once. Builds themselves run offline."""
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile

from build import ASSETS, asset_paths, digest, verify


def unpack(archive, target):
    # Copy just the expected executable. Never extract paths supplied by an archive.
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as package:
            member, = [p for p in package.namelist() if Path(p).name == "sing-box.exe"]
            with package.open(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    else:
        with tarfile.open(archive, "r:gz") as package:
            member, = [p for p in package if p.isfile() and Path(p.name).name == "sing-box"]
            with package.extractfile(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def fetch(target, entry):
    if target.is_file() and digest(target) == entry["sha256"]:
        print("Verified", target.name)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        result = Path(tmp) / target.name
        download = Path(tmp) / "archive" if "archive_hash" in entry else result
        headers = {"User-Agent": "mudi7-asset-fetch"}
        if download == result:
            headers["Accept"] = "application/vnd.github.raw+json"
        request = urllib.request.Request(entry["url"], headers=headers)
        with urllib.request.urlopen(request, timeout=60) as response, download.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        if download != result:
            if "sha256:" + digest(download) != entry["archive_hash"]:
                raise ValueError(f"Archive digest mismatch for {target.name}")
            unpack(download, result)
        if digest(result) != entry["sha256"]:
            raise ValueError(f"File digest mismatch for {target.name}")
        if target.name == "check-linux":
            result.chmod(0o755)
        result.replace(target)
        print("Installed", target.name)


def main():
    lock = json.loads((ASSETS / "lock.json").read_bytes())
    for path in asset_paths():
        fetch(path, lock[path.name])
    verify()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise SystemExit(f"Asset setup failed: {exc}") from None
