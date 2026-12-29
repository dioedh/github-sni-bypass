package main

// 重启前数据对接重启后。
//
// 实测开机日志反复出现「53 上没有监听者」「解析不到 api.steampp.net」「解析不到
// githubdocs.rmbgame.net」：开机早期解析主路径根本拿不到地址，于是证书挂载已完成、
// 443 也已监听，GitHub 却还打不开。
//
// 所以把上一次进程解析到的地址落盘（$STATE/upstream.ips），开机第一次解析空手而归时
// 直接用它。只在「跟随 53 / 内置 DoH / 内置 UDP 全都没答案」时兜一下，
// 运行期仍然每次按 上游实现 重新解析，不做运行期缓存。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const snapFile = "upstream.ips"

func (e *engine) loadIpSnap(state string) {
	path := filepath.Join(state, snapFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	m := map[string][]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, "\t", 2)
		if len(f) != 2 || f[0] == "" || f[1] == "" {
			continue
		}
		var ips []string
		for _, ip := range strings.Split(f[1], ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				ips = append(ips, ip)
			}
		}
		if len(ips) > 0 {
			m[strings.ToLower(strings.TrimSpace(f[0]))] = ips
		}
	}
	e.snapMu.Lock()
	e.snap = m
	e.snapMu.Unlock()
	if len(m) > 0 {
		e.logf("重启前数据：载入 %d 个域的解析结果（%s）", len(m), path)
	}
}

func (e *engine) snapFor(host string) []string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if ips, ok := e.snap[h]; ok {
		return append([]string(nil), ips...)
	}
	return nil
}

func (e *engine) snapSet(host string, ips []string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || len(ips) == 0 {
		return
	}
	e.snapMu.Lock()
	if e.snap == nil {
		e.snap = map[string][]string{}
	}
	if !sameStrings(e.snap[h], ips) {
		e.snap[h] = append([]string(nil), ips...)
		e.snapDirty = true
	}
	e.snapMu.Unlock()
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// snapLoop 定期把内存里的解析结果刷到盘上（不每条都写盘，避免拖慢请求）。
func (e *engine) snapLoop(state string) {
	for range time.Tick(20 * time.Second) {
		e.flushSnap(state)
	}
}

func (e *engine) flushSnap(state string) {
	e.snapMu.Lock()
	if !e.snapDirty {
		e.snapMu.Unlock()
		return
	}
	m := make(map[string][]string, len(e.snap))
	for k, v := range e.snap {
		m[k] = v
	}
	e.snapDirty = false
	e.snapMu.Unlock()

	path := filepath.Join(state, snapFile)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	var b strings.Builder
	b.WriteString("# 上一次运行解析到并连通过的地址；重启后解析不到时直接用它（不做运行期缓存）\n")
	b.WriteString("# 域名<TAB>IP1,IP2,...\n")
	b.WriteString(fmt.Sprintf("# 更新时间：%s\n", time.Now().Format("2006-01-02 15:04:05")))
	for _, k := range keys {
		b.WriteString(k + "\t" + strings.Join(m[k], ",") + "\n")
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}
