"""Locate the installed binaries using the registered Windows service."""

from pathlib import Path


def install_dir():
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\TunnelLatch"
    ) as key:
        image, _ = winreg.QueryValueEx(key, "ImagePath")
    path = Path(image.strip('"'))
    if not path.is_absolute() or path.name.lower() != "tlservice.exe":
        raise ValueError("Unexpected TunnelLatch service path")
    return path.parent
