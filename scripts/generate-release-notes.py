#!/usr/bin/env python3
# @author kongweiguang
"""按约定式提交生成 nnDesk Server GitHub Release 发布说明（Markdown）。

设计原因：GitHub CLI 的 `--generate-notes` 仅收集已合并 Pull Request；直接从 `main`
分支打标签发布时会生成仅含 Full Changelog 链接的空白说明。参考 Kerminal 的按标签区间
自动分类提交与 Gmark 的安装包说明和可选补充说明，确保每个版本发布说明都包含真实变更、
产物清单与校验指引。
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPOSITORY_SLUG = "kongweiguang/nndesk-server"

# 分节顺序保持“新功能、改进、修复”，与桌面端 nnDesk 和 Kerminal 一致。
SECTION_ORDER = ("新功能", "改进", "修复")

# 约定式提交类型到分节映射；chore 仅记录版本号提升与杂务，不进入面向用户的发布说明。
CATEGORY_BY_TYPE = {
    "feat": "新功能",
    "fix": "修复",
    "perf": "改进",
    "refactor": "改进",
    "docs": "改进",
    "build": "改进",
    "test": "改进",
    "ci": "改进",
    "style": "改进",
    "revert": "改进",
}

SUBJECT_PATTERN = re.compile(r"^(?P<type>[a-z]+)(?:\([^)]*\))?!?:\s*(?P<summary>\S.*)$")
FALLBACK_SECTION = "改进"

NOTICE_LINES = (
    "### 注意",
    "",
    "- 每个平台归档均包含 `nndesk-server` 单二进制、`README.md`、`docs/api.md` 与 `LICENSE`。",
    "- 下载后请使用 `SHA256SUMS.txt` 校验压缩包完整性。",
    "- nnDesk Server 采用 `GPL-3.0-or-later` 开源协议，配套桌面客户端 [nnDesk](https://github.com/kongweiguang/nndesk) 与移动端 [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile)。",
)


def classify(subject: str) -> tuple[str, str] | None:
    """将单条提交标题映射为 `(分节, 摘要)`；返回 None 表示该提交不进入发布说明。"""
    trimmed = subject.strip()
    if not trimmed:
        return None
    match = SUBJECT_PATTERN.match(trimmed)
    if match is None:
        return (FALLBACK_SECTION, trimmed)
    section = CATEGORY_BY_TYPE.get(match.group("type"))
    if section is None:
        return None
    return (section, match.group("summary").strip())


def collect_sections(subjects: list[str]) -> dict[str, list[str]]:
    """按分节聚合提交摘要并按首次出现顺序去重，保留时间线上下文。"""
    sections: dict[str, list[str]] = {section: [] for section in SECTION_ORDER}
    for subject in subjects:
        classified = classify(subject)
        if classified is None:
            continue
        section, summary = classified
        entries = sections.setdefault(section, [])
        if summary not in entries:
            entries.append(summary)
    return sections


def render_download_section(tag: str) -> list[str]:
    """生成对应版本标签的三平台单二进制产物与校验清单。"""
    return [
        "### 下载与校验",
        "",
        f"- **Linux x64**：`nndesk-server-{tag}-linux-x86_64.tar.gz`",
        f"- **macOS Apple Silicon**：`nndesk-server-{tag}-macos-aarch64.tar.gz`",
        f"- **Windows x64**：`nndesk-server-{tag}-windows-x86_64.zip`",
        "- **校验清单**：`SHA256SUMS.txt`",
    ]


def render_markdown(
    tag: str,
    version: str,
    sections: dict[str, list[str]],
    source_commit: str,
    previous_tag: str | None = None,
    extra_notes: str = "",
) -> str:
    """渲染完整的 GitHub Release Markdown 正文，省略空分节并保留对比链接与提交号。"""
    prerelease = "-" in version
    lines = [f"## nnDesk Server {tag}", ""]
    if prerelease:
        lines.append(
            "这是 nnDesk Server 预发布测试版本，提供单二进制自建账号、多端设备目录同步与内置 Iroh 1.5 加密中继服务。"
        )
    else:
        lines.append(
            "nnDesk 单二进制自建服务端，提供内置 SQLite 账号/多端设备目录同步、内置 Iroh 1.5 加密中继与 UDP QAD 地址发现。"
        )

    cleaned_extra = extra_notes.strip()
    if cleaned_extra:
        lines.extend(["", cleaned_extra])

    populated = [section for section in SECTION_ORDER if sections.get(section)]
    if populated:
        for section in populated:
            lines.extend(["", f"### {section}", ""])
            lines.extend(f"- {entry}" for entry in sections[section])
    elif not cleaned_extra:
        lines.extend(["", "本次发布主要包含版本维护与构建更新。"])

    lines.extend(["", *render_download_section(tag), "", *NOTICE_LINES])

    footer: list[str] = []
    if previous_tag:
        footer.append(
            f"**Full Changelog**: https://github.com/{REPOSITORY_SLUG}/compare/{previous_tag}...{tag}"
        )
    footer.append(f"提交：`{source_commit}`")
    lines.extend(["", *footer])
    return "\n".join(lines) + "\n"


def _git(arguments: list[str], repository: Path) -> subprocess.CompletedProcess[str]:
    """在目标仓库以 UTF-8 解码执行 git 子进程，避免 Windows 默认代码页损坏中文提交标题。"""
    return subprocess.run(
        ["git", *arguments],
        cwd=repository,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def resolve_previous_tag(tag: str, repository: Path) -> str | None:
    """定位当前标签之前最近的一个 `v*` 发布标签；首个版本或浅克隆不可达时返回 None。"""
    result = _git(
        ["describe", "--tags", "--abbrev=0", "--match", "v*", f"{tag}^"],
        repository,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def collect_subjects(tag: str, previous_tag: str | None, repository: Path) -> list[str]:
    """读取当前发布区间内的非合并提交标题；不存在上一标签时取该标签可达的全部提交。"""
    revision = f"{previous_tag}..{tag}" if previous_tag else tag
    result = _git(["log", "--no-merges", "--pretty=format:%s", revision], repository)
    if result.returncode != 0:
        raise SystemExit(f"git log failed for {revision}: {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line.strip()]


def resolve_commit(tag: str, repository: Path) -> str:
    """解析发布标签指向的完整提交哈希，写入发布说明便于核对源码快照。"""
    result = _git(["rev-parse", f"{tag}^{{commit}}"], repository)
    if result.returncode != 0:
        raise SystemExit(f"git rev-parse failed for {tag}: {result.stderr.strip()}")
    return result.stdout.strip()


def build_notes(
    tag: str,
    version: str,
    repository: Path,
    extra_notes: str = "",
) -> str:
    """基于仓库真实提交历史生成完整 Markdown 发布说明。"""
    previous_tag = resolve_previous_tag(tag, repository)
    subjects = collect_subjects(tag, previous_tag, repository)
    sections = collect_sections(subjects)
    source_commit = resolve_commit(tag, repository)
    return render_markdown(
        tag=tag,
        version=version,
        sections=sections,
        source_commit=source_commit,
        previous_tag=previous_tag,
        extra_notes=extra_notes,
    )


def main(argv: list[str] | None = None) -> int:
    """命令行入口：支持写文件供 CI 发布或输出到标准输出便于本地预览。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.1.3")
    parser.add_argument(
        "--version",
        help="SemVer version; defaults to tag without leading 'v'",
    )
    parser.add_argument(
        "--repository",
        default=".",
        help="Git repository root; defaults to current directory",
    )
    parser.add_argument(
        "--extra-notes",
        default="",
        help="Optional extra Markdown notes prepended above auto-classified commits",
    )
    parser.add_argument(
        "--out",
        help="Output path for Markdown release notes; writes to stdout when omitted",
    )
    arguments = parser.parse_args(argv)

    repository = Path(arguments.repository).resolve()
    version = arguments.version or arguments.tag.lstrip("v")
    markdown = build_notes(
        tag=arguments.tag,
        version=version,
        repository=repository,
        extra_notes=arguments.extra_notes,
    )
    if arguments.out:
        output = Path(arguments.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(markdown, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
