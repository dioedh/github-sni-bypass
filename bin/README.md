# bin/ciadpi

本目录不存放二进制（arm64 可执行文件约 143 KB），避免仓库里塞大文件。

两种取得方式：

1. 从 Release 里的 `github-sni-bypass-v1.2.zip` 解压，把里面的 `bin/ciadpi` 拷回来；
2. 自行编译 [hufrea/byedpi](https://github.com/hufrea/byedpi)：

```sh
AARCH64_CC=aarch64-linux-gnu-gcc make
# 产物即 ciadpi，拷到本目录并 chmod 755
```
