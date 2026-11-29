#!/usr/bin/env python3
"""Generate a deterministic synthetic Git repository for the remote-read benchmark."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

MIB = 1024 * 1024
# Tree file count, commit count, filler file size, large blob size.
SHAPES = {
    "small": (32, 8, 1024, 0),
    "wide": (1024, 12, 4096, 0),
    "deep": (128, 128, 4096, 0),
    "large": (64, 16, 4096, 8 * MIB),
}
READ_PATHS = ["README.md", "src/lib.rs"]
BASE_BRANCH = "benchmark-base"


def generate(directory, shape):
    files, depth, filler_bytes, large_bytes = SHAPES[shape]
    repo = directory / "repo"
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z",
               GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", f"core.excludesFile={os.devnull}",
             "-c", f"core.attributesFile={os.devnull}", *args], env=env)

    def put(path, data):
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def binary(label, size):
        # Distinct incompressible bytes with an explicit NUL marker.
        return b"\0" + hashlib.shake_256(f"{shape}/{label}".encode()).digest(size - 1)

    def commit(message):
        git("add", "--all")
        git("-c", "core.filemode=false", "commit", "-qm", message)

    directory.mkdir()
    repo.mkdir()
    git("init", "-q", "-b", "main", "--object-format=sha1", "--template=")
    put(READ_PATHS[0], b"# Synthetic repository\n\nFixture revision: base.\n")
    put(READ_PATHS[1], b"pub const VERSION: usize = 1;\n")
    put("data/binary.bin", binary("binary", 4096))
    if large_bytes:
        put("data/large.bin", binary("large", large_bytes))
    for index in range(files - 4 - bool(large_bytes)):
        put(f"data/{index // 64:03d}/{index:04d}.bin", binary(str(index), filler_bytes))
    for index in range(depth - 1):
        put("data/history.bin", binary(f"history/{index}", 32768))
        commit(f"Fixture history {index + 1}")
    git("branch", BASE_BRANCH)
    put(READ_PATHS[0], b"# Synthetic repository\n\nFixture revision: head.\n")
    put(READ_PATHS[1], b"pub const VERSION: usize = 2;\n")
    put("data/history.bin", binary("history/head", 32768))
    commit("Fixture head")
    git("gc", "--quiet")

    manifest = {
        "shape": shape,
        "files": files,
        "commits": depth,
        "head_tree_bytes": sum(file.stat().st_size for file in repo.rglob("*")
                               if file.is_file() and ".git" not in file.relative_to(repo).parts),
        "local_pack_bytes": sum(file.stat().st_size for file in
                                (repo / ".git" / "objects" / "pack").glob("*.pack")),
        "large_blob_bytes": large_bytes,
        "base_branch": BASE_BRANCH,
        "base": git("rev-parse", BASE_BRANCH).decode().strip(),
        "head": git("rev-parse", "HEAD").decode().strip(),
        "read_paths": READ_PATHS,
        "binary_path": "data/binary.bin",
        "large_path": "data/large.bin" if large_bytes else None,
    }
    (directory / "fixture.json").write_text(json.dumps(manifest, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shape", choices=SHAPES)
    parser.add_argument("directory", type=Path, help="new directory for the repo and fixture.json")
    args = parser.parse_args()
    try:
        generate(args.directory, args.shape)
    except (OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"fixture generation failed: {error}\n")


if __name__ == "__main__":
    main()
