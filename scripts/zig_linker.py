import glob
import os
import shutil
import subprocess
import sys


def find_zig() -> str:
    env_zig = os.environ.get("LANX_ZIG_EXE")
    if env_zig and os.path.isfile(env_zig):
        return env_zig
    in_path = shutil.which("zig")
    if in_path:
        return in_path
    winget_glob = os.path.expandvars(
        r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\zig.zig*\zig-*\zig.exe"
    )
    matches = sorted(glob.glob(winget_glob), reverse=True)
    if matches:
        return matches[0]
    raise FileNotFoundError(
        "zig.exe not found in PATH, LANX_ZIG_EXE, or WinGet Packages"
    )


def main() -> int:
    zig = find_zig()
    args = []
    for a in sys.argv[1:]:
        if "--fix-cortex-a53-843419" in a:
            continue
        if a.startswith("@"):
            p = a[1:]
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                lines = [
                    ln
                    for ln in f.read().splitlines()
                    if "--fix-cortex-a53-843419" not in ln
                ]
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        args.append(a)
    return subprocess.call([zig, "cc", "-target", "aarch64-linux-musl"] + args)


if __name__ == "__main__":
    sys.exit(main())
