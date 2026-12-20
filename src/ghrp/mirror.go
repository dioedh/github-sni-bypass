// 下载域镜像：把受管下载域的请求改成「镜像站前缀 + 原链接」。
//
// 机制只有一条：客户端请求命中镜像域时，本进程回一条 302，Location 就是
// 「https://<镜像站>/」+「原链接」，文件由镜像站直接传给客户端，数据面不经本进程。
//
// 放不放行由池里同轮的实测结论决定（main.go 的 mirrorAlive）：这一轮没测通该域镜像，
// 请求就不进这里，直接走直连竞速。镜像站死掉只让这些域退回直连的旧表现，不会让整块功能归零。
//
// 之所以不再由进程代取：代取要求进程自己连镜像站，而 ghrp 已降权到 uid2000，netd 不给它
// 做 DNS、Go 静态二进制在 Android 上也没有可用根池；围绕「进程要自己连」派生出来的地址
// 解析、根池装配、候选 IP 择优随之全部删掉，只留前缀拼装这一条。
package main

import (
	"log"
	"net/http"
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
