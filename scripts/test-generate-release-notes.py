#!/usr/bin/env python3
# @author kongweiguang
"""针对 nndesk-server/scripts/generate-release-notes.py 的自动化自检。"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "generate-release-notes.py"

spec = importlib.util.spec_from_file_location("server_generate_release_notes", SCRIPT)
assert spec is not None and spec.loader is not None
notes_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes_mod)


def _git(repo: Path, *args: str) -> None:
    """在测试临时仓库执行 git 命令并固定提交者身份。"""
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test User",
            "-c",
            "user.email=test@example.com",
            *args,
        ],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )


def main() -> None:
    """验证分类、忽略 chore、跨标签区间提取与产物清单渲染。"""
    assert notes_mod.classify("feat(devices): 新增移动端角色") == ("新功能", "新增移动端角色")
    assert notes_mod.classify("fix(devices): 防止占位设备名覆盖") == (
        "修复",
        "防止占位设备名覆盖",
    )
    assert notes_mod.classify("chore(release): 升级版本号至 0.1.2") is None

    with tempfile.TemporaryDirectory(prefix="nndesk-server-notes-test-") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        _git(repo, "init")
        (repo / "README.md").write_text("init\n", encoding="utf-8")
        _git(repo, "add", "README.md")
        _git(repo, "commit", "-m", "feat: 首个服务端版本")
        _git(repo, "tag", "v0.1.0")

        (repo / "README.md").write_text("v0.1.1\n", encoding="utf-8")
        _git(repo, "add", "README.md")
        _git(repo, "commit", "-m", "fix(devices): 防止占位设备名覆盖云端名称")
        (repo / "README.md").write_text("v0.1.1-doc\n", encoding="utf-8")
        _git(repo, "add", "README.md")
        _git(repo, "commit", "-m", "docs(readme): 补充英文文档")
        (repo / "README.md").write_text("v0.1.1-chore\n", encoding="utf-8")
        _git(repo, "add", "README.md")
        _git(repo, "commit", "-m", "chore(release): 升级版本号至 0.1.1")
        _git(repo, "tag", "v0.1.1")

        out = Path(tmp) / "release-notes.md"
        subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--tag",
                "v0.1.1",
                "--repository",
                str(repo),
                "--out",
                str(out),
            ],
            check=True,
        )
        markdown = out.read_text(encoding="utf-8")
        assert "## nnDesk Server v0.1.1" in markdown
        assert "### 修复\n\n- 防止占位设备名覆盖云端名称" in markdown
        assert "### 改进\n\n- 补充英文文档" in markdown
        assert "### 新功能" not in markdown
        assert "首个服务端版本" not in markdown
        assert "升级版本号" not in markdown
        assert "nndesk-server-v0.1.1-linux-x86_64.tar.gz" in markdown
        assert "compare/v0.1.0...v0.1.1" in markdown

    print("nndesk-server generate-release-notes.py self-tests passed.")


if __name__ == "__main__":
    main()
