#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 GitHub 官方 meta 接口的分组网段摘要写成 META.md。

由 .github/workflows/meta-sync.yml 每天跑一次；只在内容变化时才提交。
输出是给人看的摘要，不替代官方 JSON，也不参与模块构建（tools/ 不进包）。
"""
import datetime
import json
import pathlib
import urllib.request

URL = "https://api.github.com/meta"
GROUPS = [
    ("web", "github.com 网页与静态资源"),
    ("api", "api.github.com"),
    ("git", "git 协议与 HTTPS 克隆"),
    ("pages", "GitHub Pages"),
    ("packages", "Packages 软件包仓库"),
    ("hooks", "Webhook 回调"),
    ("copilot", "Copilot"),
    ("codespaces", "Codespaces"),
    ("importer", "仓库导入"),
    ("github_enterprise_importer", "Enterprise 导入"),
    ("actions", "Actions 运行器出网"),
    ("actions_macos", "Actions macOS 运行器"),
]


def fetch_meta():
    req = urllib.request.Request(URL, headers={"User-Agent": "ghsni-meta-sync"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def build_markdown(data):
    rows = []
    total = 0
    for key, desc in GROUPS:
        arr = data.get(key) or []
        if not arr:
            continue
        v4 = [x for x in arr if ":" not in x]
        v6 = [x for x in arr if ":" in x]
        total += len(arr)
        rows.append((key, desc, len(arr), len(v4), len(v6), " ".join(arr[:3])))

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "# GitHub 官方网段（实时快照）",
        "",
        "> 本文件由 GitHub Actions 每天自动重建，数据来自 `https://api.github.com/meta`，"
        "点开看到的永远是最新一次官方数据。",
        ">",
        "> 最后更新：%s ｜ 全量 %d 条" % (now, total),
        "",
        "## 分组条数",
        "",
        "| 分组 | 用途 | 条数 | IPv4 | IPv6 | 样例（前 3 条） |",
        "|---|---|---:|---:|---:|---|",
    ]
    for key, desc, n, a, b, sample in rows:
        out.append("| `%s` | %s | %d | %d | %d | `%s` |" % (key, desc, n, a, b, sample))
    out += [
        "",
        "## 怎么读这张表",
        "",
        "- 模块只把与网页访问相关的段归并进 `meta.cidrs`（IPv4 164 行）与 `meta6.cidrs`，不搬全量；",
        "- `actions` 一组条数最多，是 Actions 运行器出网地址，与网页访问无关；",
        "- 完整原始清单以 `api.github.com/meta` 为准，本表只是它的分组摘要。",
    ]
    return "\n".join(out) + "\n", total


def main():
    md, total = build_markdown(fetch_meta())
    path = pathlib.Path(__file__).resolve().parent.parent / "META.md"
    path.write_text(md, encoding="utf-8")
    print("wrote %s, total %d" % (path, total))


if __name__ == "__main__":
    main()
