// 下载域镜像：把受管下载域的请求改成「镜像站前缀 + 原链接」。
//
// 机制只有一条：客户端点官方下载链接时，本进程回一条 302，Location 就是
// 「https://<镜像站>/」+「原链接」，文件由镜像站直接传给客户端，数据面不经本进程。
// 之所以不再由进程代取：代取要求进程自己连镜像站，而 ghrp 已降权到 uid2000，netd 不给它
// 做 DNS、Go 静态二进制在 Android 上也没有可用根池；围绕「进程要自己连」派生出来的地址
// 解析、根池装配、候选 IP 择优随之全部删掉，只留前缀拼装这一条。
package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// serveMirror 把该请求转成镜像站前缀链接：GET/HEAD 用 302（客户端按原方法重放），
// 其它方法用 307 保方法。
//
// 路径与查询直接用请求行里的原始 target（RequestURI），不从 r.URL 重拼：实测浏览器发来的
// 下载请求经本进程处理后 r.URL 为空，重拼出来只剩「镜像站/https://域」这种没有路径的地址，
// 镜像站当然取不到文件。RequestURI 是线上原样字节，签名参数（X-Amz/sig/jwt）也因此一字节不改。
func serveMirror(w http.ResponseWriter, r *http.Request, host, mirror string) {
	log.Printf("下载域请求形状 method=%s host=%s uri=%q url=%q", r.Method, host, r.RequestURI, r.URL.String())
	tail := r.RequestURI
	if tail == "" || tail[0] != '/' {
		tail = r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			tail += "?" + r.URL.RawQuery
		}
	}
	target := "https://" + mirror + "/https://" + host + tail
	code := http.StatusFound
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		code = http.StatusTemporaryRedirect
	}
	log.Printf("下载域前缀转发 %s -> %s code=%d", host, target, code)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, code)
}

// ---------- 镜像站失效时降级回直连 ----------
//
// 为什么由哨兵探活、进程只读文件：
//   1) ghrp 已降权到 uid2000，没有 DNS（实测 uid2000 下 curl 直接
//      `Could not resolve host: gh-proxy.com`，而同一时刻 root 得 200/2.46s），
//      进程自己发不了对镜像站的请求；
//   2) 302 一跳之后字节不再经过本进程，客户端到镜像站失败，进程无从得知。
// 所以判定放在 root 侧的哨兵（有网、能解析），结论写进一个状态文件，这里按内容热读。
var mirrorOff atomic.Bool

// mirrorUsable 报告镜像站当前是否可用。状态文件缺失或读不到时保持 true：
// 默认沿用前缀转发，不因巡检缺位改变既有行为。
func mirrorUsable() bool { return !mirrorOff.Load() }

// watchMirrorState 盯状态文件的**内容**：含 off 判不可用，其余判可用。
// 不用 mtime 判变更——uid2000 对 /data 下的文件 stat 会 EACCES
// （watchHint 有同样的实测记录），靠 mtime 会静默失效。每 every 读一次小文件，无网络动作。
func watchMirrorState(path string, every time.Duration) {
	var last, lastErr string
	for range time.Tick(every) {
		b, err := os.ReadFile(path)
		if err != nil {
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Printf("镜像状态读取失败 %s: %v", path, err)
			}
			continue
		}
		lastErr = ""
		cur := strings.ToLower(strings.TrimSpace(string(b)))
		if cur == last {
			continue
		}
		last = cur
		off := strings.Contains(cur, "off")
		if off == mirrorOff.Load() {
			continue
		}
		mirrorOff.Store(off)
		if off {
			log.Printf("镜像站判定不可用：下载域改回直连官方边缘，不再前缀转发")
		} else {
			log.Printf("镜像站恢复可用：下载域恢复前缀转发")
		}
	}
}
