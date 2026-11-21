"""模块大小限制检查：递归扫描目录下所有 .py 文件，行数超限则报错退出。

CI 用法：
    uv run python scripts/check_module_size.py src --max-lines 400
任何文件超过 --max-lines 行（默认 400）时逐一打印"路径: 行数"并以退出码 1 失败。
"""

import argparse
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="检查 .py 文件行数是否超限")
    parser.add_argument("directory", type=Path, help="要扫描的目录")
    parser.add_argument("--max-lines", type=int, default=400, help="单文件行数上限")
    args = parser.parse_args()

    if not args.directory.is_dir():
        print(f"目录不存在或不是目录: {args.directory}", file=sys.stderr)
        return 1

    paths = sorted(args.directory.rglob("*.py"))
    if not paths:
        print(f"目录中没有 Python 文件: {args.directory}", file=sys.stderr)
        return 1

    oversized = []
    for path in paths:
        lines = len(path.read_text(encoding="utf-8").splitlines())
        if lines > args.max_lines:
            oversized.append((path, lines))

    for path, lines in oversized:
        print(f"{path}: {lines}")
    return 1 if oversized else 0


if __name__ == "__main__":
    sys.exit(main())
