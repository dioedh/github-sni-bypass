# bin/ciadpi

本目录不放二进制（仓库里只保留说明），安装包 `github-sni-bypass-v1.4.2.zip` 里已内含 arm64 版 `ciadpi`。

自己构建的话：

```sh
git clone https://github.com/hufrea/byedpi && cd byedpi
AARCH64_CC=aarch64-linux-gnu-gcc make
# 产物即 ciadpi，拷到本目录并 chmod 755
```
