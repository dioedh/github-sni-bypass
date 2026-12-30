// ghfast —— GitHub 证书反代（设备侧唯一实现）
//
// 语义对齐 上游实现的「GitHub 加速」：
//
//	hosts 把 GitHub 相关域名钉到回环地址，本进程在 443 终止 TLS，
//	按 ClientHello 的 SNI 用本机 CA 现签叶证书，再以同一 SNI 连上游真实 IP 并透传字节。
//
// 只做三件事：签发证书、选上游 IP、双向透传。不做 TUN、不改路由、不接管别的域名。
package main

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	caCommonName = "GitHub Accel CA"
	caOrg        = "Delete&"
	caValidYears = 100
	certStartYea = 2026
	// 照 上游实现 HttpProxyServiceImpl.cs:168-190 GetReverseProxyIp：每次 OnRequest 都重新解析、
	// 只取第一条，从不跨请求缓存 IP。
	dialTimeout = 6 * time.Second
	// 上游单条候选的预算：这条线路到 GitHub 的 185.199.x 段抖动很大，
	// 实测 TLS 握手 1.0～8.5s 不等（TCP 连接反而 0.12～1.2s 就成），
	// 卡在 2s 会让「1.4/2.2s 能成的那次」被判失败、白换下一条。
	upConnTimeout  = 1500 * time.Millisecond
	upTLSHandshake = 3 * time.Second
	probeTimeout   = 8 * time.Second
)

type engine struct {
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey

	certMu sync.Mutex
	certs  map[string]*tls.Certificate

	roots     *x509.CertPool
	domains   map[string]bool
	sniRepl   map[string]string   // domains.conf 第二列：连上游时用来替换真名的 SNI（空=不发 SNI）
	ipRepl    map[string][]string // domains.conf 第三列：配置的上游 IP（对应 上游实现的 ForwardDomainIP，填了就不解析）
	// state 是运行状态目录（-state 参数），拉 meta.json 时要落在这里。
	state string
	// 官方网段表 meta.json 的内存副本，2 小时重取一次；它不是候选池，实测仍逐条真连。
	metaMu  sync.Mutex
	metaDoc *metaDoc
	metaAt  time.Time
	// 每域上一次实测通过的地址（只在进程内，不落盘）。连不通就当场丢掉重测。
	liveMu sync.Mutex
	liveUp map[string]liveUp
	// 网络在线状态：由内核网络事件驱动刷新（netState，见 redirect_watch.go）。
	// 本地没网（飞行模式 / 断网）时必须先把「没网」和「上游死」分开：
	// 没网时一律不判上游死、不作废缓存、不枚举，否则缓存会被全判无效、还白耗电。
	netMu     sync.Mutex
	netOnline bool
	netKey    string
	// 每域最近一次重测的时刻：同一域失败风暴里 5 秒内只重测一次，避免几十个资源同时失败
	// 时并发打出 16×N 条探测连接。
	retryMu sync.Mutex
	retryAt map[string]time.Time
	// 每域最近一次后台评优的时刻：评优要在同域另外多测两条候选，一个域每次冷启动只跑一轮，
	// 60 秒内不重复（换网清空后本来就会重新冷启动，不需要另加触发）。
	evalMu sync.Mutex
	evalAt map[string]time.Time
	// 每域正在跑的对冲请求数：同一域最多 2 条并行对冲，防止首屏几十个资源把请求翻倍。
	hedgeMu sync.Mutex
	hedgeN  map[string]int

	// 每域正在进行的那一轮实测：同一域的并发实测合并成一轮（probeOnce），
	// 避免首屏几十个请求同时首访一个域时各自打一轮枚举。
	probeMu sync.Mutex
	probing map[string]*probeCall

	snapMu sync.RWMutex
	snap      map[string][]string // 上一次运行解析到的地址（落盘，重启后解析不到时用）
	snapDirty bool
	// upSess 是连上游时的 TLS 会话缓存。上游实现的反代内核是 Titanium/.NET 的 SslStream，
	// 后者默认带 client session cache；Go 默认没有，不显式给就会每个请求都做一次完整握手，
	// 在抖动的链路上每多一个往返就多一次超时机会。
	// 注意：Go 的 cache key 取 tls.Config.ServerName，而本模块照 上游实现 经常把 SNI 删空，
	// 空 SNI 会让所有域共用同一个 key、复用错会话，所以这里按域名各给一份。
	sessMu sync.Mutex
	sess   map[string]tls.ClientSessionCache
	// 每个受管域一个 ReverseProxy，对应 上游实现的 EnableConnectionPool。
	proxyMu sync.Mutex
	proxies map[string]*httputil.ReverseProxy
	// 连接池按上游端点（IP:Port）共享，粒度照 Titanium 的 UpStreamEndPoint。
	transports map[string]*http.Transport
	// 端点 → 连它时用的 SNI（建 Transport 时读一次）。
	epMu  sync.Mutex
	epSni map[string]string
	// 下载域镜像（照 上一代版本 的 RS_MIRROR_HARD）：站名与域名清单来自 conf/config.conf。
	mirrorStation string
	mirrorHard    map[string]bool
	mirrorMu      sync.Mutex
	mirrorTr      *http.Transport
	mirrorTrKey   string
	mirrorIPList  []string
	mirrorIPExp   time.Time
	// 运行期在线开关：action.sh 的 + / - 只写 <state>/mirror.mode，
	// 引擎请求期按 1 秒缓存读它，切换不重启进程、不断 443 监听、不重建连接池。
	mirrorModeOn  bool
	mirrorModeExp time.Time
	// 两个下载域的边缘地址（公共 DNS over TCP 的结果），按域缓存 5 分钟。
	// 只有 isDownloadHost 为真的域会读写它，其它域仍走「跟随设备 53」那条路径。
	dlMu sync.Mutex
	dlIP map[string]dlEntry
	// 下载域整圈实测失败的时刻（1 分钟内不再重测，直接落镜像）。
	dlFail map[string]time.Time
	logMu         sync.Mutex
	logFile       *os.File
}

// sessCache 取该域名专属的上游 TLS 会话缓存（上游/Titanium 的 session cache 对应物）。
func (e *engine) sessCache(host string) tls.ClientSessionCache {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if e.sess == nil {
		e.sess = make(map[string]tls.ClientSessionCache)
	}
	c := e.sess[host]
	if c == nil {
		c = tls.NewLRUClientSessionCache(8)
		e.sess[host] = c
	}
	return c
}

func main() {
	var (
		initCA    = flag.Bool("init", false, "生成或读取 CA，打印 CA_HASH_NAME")
		caDir     = flag.String("ca", "/data/adb/github-sni-bypass/ca", "CA 目录")
		stateDir  = flag.String("state", "/data/adb/github-sni-bypass", "模块数据目录")
		confPath  = flag.String("conf", "", "域名/IP 配置目录（默认 <MODDIR>/conf）")
		probeDo   = flag.String("probe", "", "对本地 443 用该域名做一次真实 TLS 校验")
		upCheck   = flag.String("upcheck", "", "诊断：直连该域名上游，打印根证书数量与握手结果")
		stagesDo  = flag.String("stages", "", "诊断：把该域每条候选拆成 TCP/TLS/首字节/正文 四段计时")
		addrsDo   = flag.Bool("addrs", false, "打印各受管域当下的解析地址（重定向规则集的地址来源）")
		fetchDo   = flag.String("fetch", "", "自检：经本机 443 反代取回该 URL，打印状态码与首字节耗时")
		fetchPage = flag.String("fetchpage", "", "自检：取回该页面并抽样其静态资源，验资源能不能真回来")
	)
	flag.Parse()

	e := &engine{
		certs:      map[string]*tls.Certificate{},
		proxies:    map[string]*httputil.ReverseProxy{},
		transports: map[string]*http.Transport{},
		liveUp:     map[string]liveUp{},
		epSni:      map[string]string{},
		state:      *stateDir,
		retryAt:    map[string]time.Time{},
		evalAt:     map[string]time.Time{},
		hedgeN:     map[string]int{},
		probing:    map[string]*probeCall{},
		dlIP:       map[string]dlEntry{},
		// 先按「有网」起步：netlink 一有事件会立刻用内核真实状态覆盖它，
		// 开机早期没有事件时也不能因为状态未知就拒绝服务。
		netOnline: true,
	}

	if *initCA {
		hash, err := e.loadOrCreateCA(*caDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "INIT_ERR %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("CA_HASH_NAME=%s\n", hash)
		return
	}

	if *probeDo != "" {
		if err := probeLocal(*probeDo); err != nil {
			fmt.Printf("PROBE_FAIL %v\n", err)
			os.Exit(1)
		}
		fmt.Println("PROBE_OK")
		return
	}

	if *upCheck != "" {
		upstreamCheck(*upCheck)
		return
	}

	if *stagesDo != "" {
		stagesCheck(*stagesDo)
		return
	}

	if *addrsDo {
		if err := e.loadConf(*confPath); err != nil {
			fmt.Fprintf(os.Stderr, "ADDRS_ERR %v\n", err)
			os.Exit(1)
		}
		e.addrsDump()
		return
	}

	if *fetchDo != "" {
		if err := fetchOneCheck(*fetchDo); err != nil {
			os.Exit(1)
		}
		return
	}

	if *fetchPage != "" {
		if err := fetchPageCheck(*fetchPage); err != nil {
			os.Exit(1)
		}
		return
	}

	if err := e.run(*stateDir, *confPath); err != nil {
		fmt.Fprintf(os.Stderr, "RUN_ERR %v\n", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- CA ----

func (e *engine) loadOrCreateCA(dir string) (string, error) {
	crtPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if fileExists(crtPath) && fileExists(keyPath) {
		if err := e.readCA(crtPath, keyPath); err == nil {
			return certHashName(e.caCert), nil
		}
		// 文件在但读不出来：按损坏处理，重签一张，避免每次开机都挂着旧坏证书。
	}
	if err := e.createCA(crtPath, keyPath); err != nil {
		return "", err
	}
	return certHashName(e.caCert), nil
}

func (e *engine) createCA(crtPath, keyPath string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	serial, err := randSerial()
	if err != nil {
		return err
	}
	now := certNotBefore()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   caCommonName,
			Organization: []string{caOrg},
			Country:      []string{"CN"},
		},
		NotBefore:             now,
		NotAfter:              now.AddDate(caValidYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{caCommonName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := writeFile(crtPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := writeFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return e.readCA(crtPath, keyPath)
}

func (e *engine) readCA(crtPath, keyPath string) error {
	cb, err := os.ReadFile(crtPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(cb)
	if block == nil {
		return fmt.Errorf("ca.crt 不是 PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	kblock, _ := pem.Decode(kb)
	if kblock == nil {
		return fmt.Errorf("ca.key 不是 PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(kblock.Bytes); err == nil {
		key = k
	} else if k2, err2 := x509.ParsePKCS8PrivateKey(kblock.Bytes); err2 == nil {
		if rk, ok := k2.(*rsa.PrivateKey); ok {
			key = rk
		}
	}
	if key == nil {
		return fmt.Errorf("ca.key 解析失败")
	}
	e.caCert, e.caKey = cert, key
	return nil
}

// certHashName 与 OpenSSL subject_hash_old 同口径：MD5(Subject DER) 前 4 字节按小端取整，8 位十六进制。
// 文件名必须带序号后缀 `.0`：Android 的 DirectoryCertificateSource 只认 `<hash>.<n>`，
// 没有 `.0` 的文件会被静默跳过（文件在、指纹对、日志全绿，客户端仍报「不认识的颁发机构」）。
// 实测：裸 hash 时 curl 走系统库一律 unknown CA，补上 .0 后 api.github.com 直接 200。
func certHashName(c *x509.Certificate) string {
	sum := md5.Sum(c.RawSubject)
	return fmt.Sprintf("%08x.0", binary.LittleEndian.Uint32(sum[:4]))
}

// certNotBefore 证书起始时刻：固定从今年（2026-01-01 UTC）算起。
// 开机早期设备时钟常停在 1970/1971，按 time.Now() 签出来的证书一出生就过期，
// 客户端一律报「不认识的颁发机构」（2026-12-29 实测踩过）。
func certNotBefore() time.Time {
	return time.Date(certStartYea, 1, 1, 0, 0, 0, 0, time.UTC)
}

// ---------------------------------------------------------------- 叶证书 ----

func (e *engine) getCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host == "" {
		return nil, fmt.Errorf("ClientHello 没有 SNI")
	}
	if !e.managed(host) {
		return nil, fmt.Errorf("未受管域名 %s", host)
	}
	e.certMu.Lock()
	defer e.certMu.Unlock()
	if c, ok := e.certs[host]; ok {
		return c, nil
	}
	c, err := e.mintLeaf(host)
	if err != nil {
		return nil, err
	}
	e.certs[host] = c
	return c, nil
}

func (e *engine) mintLeaf(host string) (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	notBefore := certNotBefore()
	notAfter := e.caCert.NotAfter
	cn := host
	if len(cn) > 64 {
		cn = cn[:64]
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, e.caCert, &key.PublicKey, e.caKey)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// ---------------------------------------------------------------- 启动 ----

// loadConf 只加载域名清单与两列覆盖配置，供 -addrs 这类不起服务的子命令复用。
func (e *engine) loadConf(conf string) error {
	if conf == "" {
		conf = filepath.Join(modDir(), "conf")
	}
	p := filepath.Join(conf, "domains.conf")
	e.domains = loadDomains(p)
	e.sniRepl = loadSniRepl(p)
	e.ipRepl = loadIpRepl(p)
	if len(e.domains) == 0 {
		return fmt.Errorf("域名清单为空：%s", p)
	}
	return nil
}

func (e *engine) run(state, conf string) error {
	if conf == "" {
		conf = filepath.Join(modDir(), "conf")
	}
	if err := os.MkdirAll(filepath.Join(state, "run"), 0o755); err != nil {
		return err
	}
	e.logFile, _ = os.OpenFile(filepath.Join(state, "ghfast.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if e.logFile != nil {
		if st, err := e.logFile.Stat(); err == nil && st.Size() > 1<<20 {
			e.logFile.Truncate(0)
			e.logFile.Seek(0, 0)
		}
	}
	if _, err := e.loadOrCreateCA(filepath.Join(state, "ca")); err != nil {
		return err
	}
	e.roots = systemRoots()
	if err := e.loadConf(conf); err != nil {
		return err
	}
	e.loadMirrorConfig()

	release, err := acquireLock(filepath.Join(state, "run"))
	if err != nil {
		return err
	}
	defer release()

	e.logf("启动：CA=%s", certHashName(e.caCert))
	// 重启前数据对接重启后：上一次解析到的地址落盘，开机第一次解析就可能拿到空
	// （实测开机日志反复出现「53 上没有监听者」「解析不到 api.steampp.net」）。
	// 先载入盘上快照，解析主路径全部拿不到时才用它，保证挂载一完成就能连上游。
	e.loadIpSnap(state)
	go e.snapLoop(state)
	// 重定向规则的安装归引擎自己：启动建一次，之后由内核网络事件驱动重建，
	// 规则为空时每 30 秒补一次（redirect_watch.go）。开机没网也不会整天不接管。
	go e.startRedirectWatch()
	if err := e.serve(); err != nil {
		return err
	}
	return nil
}

func acquireLock(runDir string) (func(), error) {
	lockPath := filepath.Join(runDir, "ghfast.lock")
	if pid, ok := readPid(lockPath); ok && processAlive(pid) {
		return nil, fmt.Errorf("已有实例在跑（pid %d）", pid)
	}
	if err := os.MkdirAll(lockPath, 0o755); err != nil {
		os.RemoveAll(lockPath)
		if err = os.MkdirAll(lockPath, 0o755); err != nil {
			return nil, err
		}
	}
	pid := os.Getpid()
	os.WriteFile(filepath.Join(lockPath, "pid"), []byte(fmt.Sprintf("%d\n", pid)), 0o644)
	os.WriteFile(filepath.Join(runDir, "ghfast.pid"), []byte(fmt.Sprintf("%d\n", pid)), 0o644)
	release := func() {
		os.RemoveAll(lockPath)
		os.Remove(filepath.Join(runDir, "ghfast.pid"))
	}
	return release, nil
}

func readPid(path string) (int, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid); err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
		return true
	}
	return false
}

func (e *engine) serve() error {
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	start := func(network, addr string, handler func(net.Conn)) {
		ln, err := net.Listen(network, addr)
		if err != nil {
			// 443 是主路径，绑定失败必须上报；80/::1 缺失只记日志。
			if strings.HasSuffix(addr, ":443") {
				errCh <- fmt.Errorf("绑定 %s 失败：%w", addr, err)
			} else {
				e.logf("跳过监听 %s：%v", addr, err)
			}
			return
		}
		e.logf("监听 %s", addr)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handler(c)
			}
		}()
	}

	go func() {
		time.Sleep(300 * time.Millisecond)
		errCh <- nil
	}()
	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("监听启动超时")
	}

	if e.modeRelay() {
		start("tcp4", "127.0.0.1:443", e.handleTLS)
		start("tcp6", "[::1]:443", e.handleTLS)
		e.logf("443：relay 模式（字节直通，每连接各握手一次）")
	} else {
		// 照 上游实现 EnableConnectionPool：443 走 HTTP 反代，按域保留上游空闲连接。
		for _, a := range []struct{ net, addr string }{
			{"tcp4", "127.0.0.1:443"},
			{"tcp6", "[::1]:443"},
		} {
			if err := e.startHTTPS(a.net, a.addr); err != nil {
				if a.addr == "127.0.0.1:443" {
					return fmt.Errorf("绑定 %s 失败：%w", a.addr, err)
				}
				e.logf("跳过监听 %s：%v", a.addr, err)
			}
		}
		e.logf("443：http 反代模式（上游连接池，空闲 90s 复用）")
	}
	start("tcp4", "127.0.0.1:80", e.handleHTTP)
	// 照 上游实现 GithubSshReverseProxyHandler / GithubGitReverseProxyHandler：
	// 本地 22 与 9418 纯 TCP 中继到 github.com 的同号端口（SshPort/GitPort）。
	start("tcp4", "127.0.0.1:22", e.handleTCPRelay("github.com", 22))
	start("tcp4", "127.0.0.1:9418", e.handleTCPRelay("github.com", 9418))

	// 预连成功但客户端中途放弃（没走到取回那步）的上游会留在表里，定时回收避免堆积。
	wg.Wait()
	return nil
}

// ---------------------------------------------------------------- 连接 ----

// configFor 照 上游实现 HttpProxyServiceImpl:96 `EnableHttp2 = true` 的口径：
// 服务端固定声明自己支持 h2 与 http/1.1，由 TLS 握手按客户端报的列表自己协商。
// 不去猜客户端、不去握手阶段连上游、也不改写客户端的结果——那都是自造机制。
func (e *engine) configFor(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host == "" {
		return nil, fmt.Errorf("ClientHello 没有 SNI")
	}
	if !e.managed(host) {
		return nil, fmt.Errorf("未受管域名 %s", host)
	}
	// 照 上游实现：连接上游只发生在请求到来（OnRequest）那一刻，握手阶段不连上游。
	return &tls.Config{
		GetCertificate: e.getCert,
		NextProtos:     upstreamALPN(),
		MinVersion:     tls.VersionTLS12,
	}, nil
}

// upstreamALPN 是 Titanium（上游实现的反代内核）在 EnableHttp2 时对外声明的协议序。
func upstreamALPN() []string { return []string{"h2", "http/1.1"} }

func (e *engine) handleTLS(c net.Conn) {
	defer c.Close()
	tReady := time.Now()
	_ = c.SetDeadline(time.Now().Add(dialTimeout))
	tlsConn := tls.Server(c, &tls.Config{
		GetCertificate:     e.getCert,
		GetConfigForClient: e.configFor,
		NextProtos:         upstreamALPN(),
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		e.logf("本地握手失败：%v", err)
		return
	}
	host := tlsConn.ConnectionState().ServerName
	_ = c.SetDeadline(time.Time{})

	// 照 上游实现的 TryGetDomainConfig：只服务清单里的域名。
	// 清单外的 SNI 不签证书、不转发，避免把本机 443 变成开放代理。
	if !e.managed(host) {
		e.logf("未受管域名 %q，拒绝服务", host)
		return
	}

	// 照 上游实现 OnRequest：请求到来这一刻才连上游，且只连一次。
	// 两侧必须同一协议才能字节直通，所以上游按本地刚谈成的协议去谈；没谈成（空）就按 h1。
	proto := tlsConn.ConnectionState().NegotiatedProtocol
	if proto == "" {
		proto = "http/1.1"
	}
	upTLS, err := e.dialUpstreamTLSProto(host, []string{proto})
	if err != nil {
		e.logf("上游不可达 %s（本地 ALPN=%q）：%v", host, proto, err)
		return
	}
	defer upTLS.Close()
	_ = upTLS.NetConn().SetDeadline(time.Time{})
	// 就绪日志：本地 ALPN 决定浏览器是否复用同一条连接，上游协议决定能否字节直通，
	// 耗时决定「页面要等多久才拿到这块资源」。这三项是定位「先乱后正常」的唯一客观依据。
	e.logf("就绪 %s 本地=%q 上游=%q 耗时=%dms", host, proto, upTLS.ConnectionState().NegotiatedProtocol, time.Since(tReady).Milliseconds())

	e.relay(tlsConn, upTLS)
}

func (e *engine) relay(a, b *tls.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		if t, ok := b.NetConn().(interface{ CloseWrite() error }); ok {
			_ = t.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		if t, ok := a.NetConn().(interface{ CloseWrite() error }); ok {
			_ = t.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// handleTCPRelay 照 TcpReverseProxyHandler：按域名解析后连接同号端口，纯字节双向中继。
func (e *engine) handleTCPRelay(host string, port int) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		ips := e.resolveHost(host)
		var up net.Conn
		var lastErr error
		for _, ip := range ips {
			if p := net.ParseIP(ip); p == nil || p.IsLoopback() || p.IsPrivate() || p.IsUnspecified() {
				continue
			}
			d := net.Dialer{Timeout: dialTimeout}
			conn, err := d.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
			if err != nil {
				lastErr = err
				continue
			}
			up = conn
			e.logf("TCP %s:%d → %s", host, port, ip)
			break
		}
		if up == nil {
			e.logf("TCP %s:%d 不可达：%v", host, port, lastErr)
			return
		}
		defer up.Close()
		done := make(chan struct{}, 2)
		cp := func(dst, src net.Conn) {
			_, _ = io.Copy(dst, src)
			if t, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = t.CloseWrite()
			}
			done <- struct{}{}
		}
		go cp(up, c)
		go cp(c, up)
		<-done
		<-done
	}
}

func (e *engine) handleHTTP(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(io.LimitReader(c, 8192))
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 3 {
		return
	}
	host := ""
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			break
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(l), "host:") {
			host = strings.TrimSpace(l[5:])
			break
		}
	}
	if host == "" {
		host = "github.com"
	}
	fmt.Fprintf(c, "HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s%s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", host, parts[1])
}

// ---------------------------------------------------------------- 上游 ----

func (e *engine) dialUpstreamTLS(host string) (*tls.Conn, error) {
	return e.dialUpstreamTLSProto(host, []string{"http/1.1"})
}

// dialUpstreamTLSProto 按给定 ALPN 列表连上游，用于与客户端保持同一协议（h2 字节直通）。
func (e *engine) dialUpstreamTLSProto(host string, protos []string) (*tls.Conn, error) {
	if host == "" {
		return nil, fmt.Errorf("空 SNI")
	}
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	ips := e.resolveHost(host)
	// 照 上游实现：解析出回环就是 DNS 污染，直接判失败，绝不连回环（会连回自己）。
	public := make([]string, 0, len(ips))
	for _, ip := range ips {
		p := net.ParseIP(ip)
		if p == nil || p.IsLoopback() || p.IsPrivate() || p.IsUnspecified() {
			continue
		}
		public = append(public, ip)
	}
	if len(public) == 0 {
		if len(ips) > 0 {
			e.logf("DNS 污染 %s：解析结果 %v 全是回环/私网，拒绝", host, ips)
			return nil, fmt.Errorf("DNS 污染：%v", ips)
		}
		return nil, fmt.Errorf("解析不到地址")
	}
	ips = public
	// 照 上游实现 GetReverseProxyIp + Implementation_DnsAnalysisServiceImpl（`?.First()`）：
	// 顺序取第一条，不并发赛跑、不失败换下一条——换下一条等于每个请求白付一个握手预算。
	ip := ips[0]
	d := net.Dialer{Timeout: upConnTimeout}
	raw, err := d.Dial("tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		e.logf("上游连不上 %s @ %s：%v", host, ip, err)
		return nil, err
	}
	// 照 上游实现 HttpProxyServiceImpl:268-284 ——连上游时改写 ClientHello 的 server_name 扩展：
	// 配置里给了替代 SNI 就用它替换，没给就整个删掉（Go 里 ServerName 为空即不发送 SNI）。
	// 同时照 :385-391 OnCertificateValidation 的 e.IsValid = true：删了 SNI 后上游证书的域名
	// 必然对不上目标域，所以上游证书一律放行，不按域名校验。
	tc := tls.Client(raw, &tls.Config{
		ServerName:         e.upstreamSNI(host),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		NextProtos:         protos,
		// 复用同一域名的 TLS 会话（TLS1.3 PSK），把整条握手的往返省掉。
		ClientSessionCache: e.sessCache(host),
	})
	tHand := time.Now()
	_ = raw.SetDeadline(time.Now().Add(upTLSHandshake))
	if err := tc.Handshake(); err != nil {
		raw.Close()
		e.logf("上游握手失败 %s @ %s：%v", host, ip, err)
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	e.logf("上游 %s → %s（握手 %dms）", host, ip, time.Since(tHand).Milliseconds())
	return tc, nil
}

// loadSniRepl 读 domains.conf 第二列：`域名 [替代SNI]`。
// 照 上游实现 配置项的 ServerName 字段：填了就替换 ClientHello 里的 server_name，没填就不发 SNI。
func loadSniRepl(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			out[strings.ToLower(f[0])] = strings.ToLower(f[1])
		}
	}
	return out
}

// loadIpRepl 读 domains.conf 第三列：`域名 [替代SNI] [上游IP,上游IP...]`。
// 照 上游实现 配置项的 ForwardDomainIP：填了就直连这些 IP、不做 DNS 解析（它是提前把可用 IP 写进配置，
// 靠这一步避开被掐死的 IP）；不填就照常跟随 53 解析。
func loadIpRepl(path string) map[string][]string {
	out := map[string][]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		var ips []string
		for _, one := range strings.Split(f[2], ",") {
			one = strings.TrimSpace(one)
			if net.ParseIP(one) != nil {
				ips = append(ips, one)
			}
		}
		if len(ips) > 0 {
			out[strings.ToLower(f[0])] = ips
		}
	}
	return out
}

// upstreamSNI 返回连上游时实际要发的 SNI：空串表示不发（Go 的 tls 在 ServerName 为空时不写 server_name 扩展）。
// 默认不发，照 上游实现 里 ServerName 为空即 Extensions.Remove("server_name")——这条是之前把 github.com
// 从 000 拉回 200 的实测结论，不许回退；只有 domains.conf 第二列显式填了名字才替换。
func (e *engine) upstreamSNI(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	pick := func(v string) string {
		if v == "-" {
			return ""
		}
		return v
	}
	if v, ok := e.sniRepl[h]; ok {
		return pick(v)
	}
	for d, v := range e.sniRepl {
		if strings.HasSuffix(h, "."+d) {
			return pick(v)
		}
	}
	return ""
}

func loadDomains(path string) map[string]bool {
	out := map[string]bool{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 只认第一列。domains.conf 是「域名 [替代SNI] [上游IP]」三列格式，
		// 整行当域名会造出 "gist.github.com github.com" 这种不存在的名字：
		// 该域既不会出现在 -addrs 里、也永远解析不出，等于静默丢域（2026-12-30 实测）。
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		out[strings.ToLower(f[0])] = true
	}
	return out
}

// managed 判断该 SNI 是否在受管清单内（含清单条目的下级子域）。
func (e *engine) managed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" {
		return false
	}
	if e.domains[h] {
		return true
	}
	for d := range e.domains {
		if strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func (e *engine) resolveHost(host string) []string {
	return e.lookupHost(host)
}

// lookupHost 是解析主路径：唯一跟随设备上监听 53 的解析器。
func (e *engine) lookupHost(host string) []string {
	// 配置里给了上游 IP 就直接用（上游实现 ForwardDomainIP 同义），不再解析，避开被污染的答案。
	if ips, ok := e.ipRepl[host]; ok && len(ips) > 0 {
		return ips
	}
	for d, ips := range e.ipRepl {
		if len(ips) > 0 && strings.HasSuffix(host, "."+d) {
			return ips
		}
	}

	// 解析主路径：唯一来源——跟随设备上当前监听 53 的解析器。谁接管了 53 就跟谁，
	// 系统自带的跟随系统，模块接管的跟随模块；不看系统 hosts（已被本模块钉到回环），
	// 也不内置任何公共 DNS / DoH 预设。
	var ips []string
	listeners := port53Listeners()
	if len(listeners) > 0 {
		ips = udpLookupVia(listeners, host)
		if len(ips) == 0 {
			e.logf("跟随 53（%s）没解析出 %s", strings.Join(listeners, ","), host)
		}
	} else {
		e.logf("53 上没有监听者")
	}
	// 解析主路径全空：用上一次进程解析到并落盘的地址（重启前数据对接重启后）。
	// 只在拿不到任何答案时兜一下，不影响「每次 OnRequest 重新解析」的口径。
	if len(ips) == 0 {
		if snap := e.snapFor(host); len(snap) > 0 {
			e.logf("解析不到 %s，用上次落盘的地址 %v", host, snap)
			ips = snap
		}
	}
	if len(ips) == 0 {
		e.logf("上游 %s 解析失败（跟随 53 与内置 DNS 都没拿到地址）", host)
	}
	if len(ips) > 0 {
		e.snapSet(host, ips)
	}
	return ips
}

// ---------------------------------------------------------------- 上游地址 ----

// follow53LookupA 只查 A 记录，供枚举/探测取候选地址用。
// 解析源唯一：设备上当前监听 53 的那个解析器（port53Listeners 读内核 socket 表得到），
// 不内置任何公共 DNS / DoH 预设，也不读 system hosts——hosts 已被本模块钉到回环。
func follow53LookupA(host string) []string {
	for _, srv := range port53Listeners() {
		if ips := dnsQuery(srv, host, 1); len(ips) > 0 {
			return ips
		}
	}
	return nil
}
// ------------------------------------------------ 解析：全局跟随 53 监听者 ----

// port53Listeners 给出解析要问的 53 地址，口径是「设备上谁接管了 53 就跟谁」。
//
// 2026-12-30 实测：AdGuard 绑的是 127.0.0.1:43483，53 上没有监听 socket，
// 是 iptables 的 `-A OUTPUT -j ADGUARD` + `--dport 53 -j REDIRECT --to-ports 43483`
// 把发往 53 的包转给它。所以只读 socket 表找 :0035 会永远为空（这正是 CDN 域一直
// 拿不到候选、只能靠内置 DoH 的原因）。正确做法是直接问 127.0.0.1:53，让内核去转，
// 谁接管就落到谁手上；socket 表里若另有绑在具体地址上的解析器，再一并补上。
func port53Listeners() []string {
	var out []string
	seen := map[string]bool{}
	add := func(addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}
	add("127.0.0.1:53")
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			local := fields[1]
			if !strings.HasSuffix(local, ":0035") {
				continue
			}
			// 只有未连接状态的监听 socket 才应答查询
			if fields[3] != "07" {
				continue
			}
			hostPort := strings.TrimSuffix(local, ":0035")
			var ip net.IP
			if len(hostPort) == 8 { // IPv4，小端十六进制
				var a, b2, c, d4 uint64
				fmt.Sscanf(hostPort, "%02X%02X%02X%02X", &a, &b2, &c, &d4)
				ip = net.IPv4(byte(a), byte(b2), byte(c), byte(d4))
			} else if len(hostPort) == 32 { // IPv6，每组为小端 32 位
				raw := make([]byte, 16)
				for g := 0; g < 4; g++ {
					var w uint64
					fmt.Sscanf(hostPort[g*8:(g+1)*8], "%08X", &w)
					raw[g*4+0] = byte(w)
					raw[g*4+1] = byte(w >> 8)
					raw[g*4+2] = byte(w >> 16)
					raw[g*4+3] = byte(w >> 24)
				}
				ip = net.IP(raw)
			}
			if ip == nil {
				continue
			}
			switch {
			case ip.IsUnspecified():
				add("127.0.0.1:53")
				add("[::1]:53")
			case ip.To4() != nil:
				add(ip.String() + ":53")
			default:
				add("[" + ip.String() + "]:53")
			}
		}
	}
	return out
}


func udpLookupVia(servers []string, host string) []string {
	for _, srv := range servers {
		// 只问这一个解析器，把 AAAA 与 A 的答案并成一个列表交出去，
		// 不排协议族优先级——谁能用由后面的实测/试连决定。
		var ips []string
		ips = append(ips, dnsQuery(srv, host, 28)...)
		ips = append(ips, dnsQuery(srv, host, 1)...)
		if len(ips) > 0 {
			return ips
		}
	}
	return nil
}

// dnsQuery 一个 QTYPE（1=A，28=AAAA）；返回值按应答顺序，去重。
func dnsQuery(server, host string, qtype uint16) []string {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	q := make([]byte, 0, 64)
	q = append(q, id[0], id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)

	conn, err := net.DialTimeout("udp", server, 3*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil
	}
	resp := buf[:n]
	if resp[0] != id[0] || resp[1] != id[1] {
		return nil
	}
	qdcount := int(resp[4])<<8 | int(resp[5])
	ancount := int(resp[6])<<8 | int(resp[7])
	off := 12
	for i := 0; i < qdcount; i++ {
		off = skipDnsName(resp, off)
		off += 4
	}
	var ips []string
	seen := map[string]bool{}
	add := func(ip string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	for i := 0; i < ancount && off >= 0 && off < n; i++ {
		off = skipDnsName(resp, off)
		if off < 0 || off+10 > n {
			break
		}
		typ := int(resp[off])<<8 | int(resp[off+1])
		rdlen := int(resp[off+8])<<8 | int(resp[off+9])
		off += 10
		if off+rdlen > n {
			break
		}
		if typ == int(qtype) {
			switch {
			case typ == 1 && rdlen == 4:
				add(net.IPv4(resp[off], resp[off+1], resp[off+2], resp[off+3]).String())
			case typ == 28 && rdlen == 16:
				add(net.IP(resp[off : off+16]).String())
			}
		}
		off += rdlen
	}
	return ips
}

// skipDnsName 跳过一个（可能带压缩指针的）域名，返回下一个字段的偏移；越界返回 -1。
func skipDnsName(b []byte, off int) int {
	for off >= 0 && off < len(b) {
		c := b[off]
		if c == 0 {
			return off + 1
		}
		if c&0xC0 == 0xC0 {
			return off + 2
		}
		off += int(c) + 1
	}
	return -1
}

// ---------------------------------------------------------------- 自检/工具 ----

// systemRoots 取系统根证书。Android 上 Go 的 SystemCertPool 常返回空池
// （它只认 /etc 下那几份 bundle），此时直接扫 Android 自己的 cacerts 目录。
func systemRoots() *x509.CertPool {
	if pool, err := x509.SystemCertPool(); err == nil && pool != nil && len(pool.Subjects()) > 0 {
		return pool
	}
	out := x509.NewCertPool()
	dirs := []string{
		"/apex/com.android.conscrypt/cacerts",
		"/system/etc/security/cacerts",
		"/data/misc/user/0/cacerts-added",
	}
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range ents {
			b, err := os.ReadFile(filepath.Join(dir, ent.Name()))
			if err != nil {
				continue
			}
			for {
				var blk *pem.Block
				blk, b = pem.Decode(b)
				if blk == nil {
					break
				}
				if blk.Type != "CERTIFICATE" {
					continue
				}
				if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
					out.AddCert(c)
				}
			}
		}
	}
	return out
}

func upstreamCheck(host string) {
	pool := systemRoots()
	fmt.Printf("ROOTS=%d\n", len(pool.Subjects()))
	listeners := port53Listeners()
	fmt.Printf("PORT53=%v\n", listeners)
	var ips []string
	if len(listeners) > 0 {
		ips = udpLookupVia(listeners, host)
	}
	fmt.Printf("FOLLOW53_IPS=%v\n", ips)

	for _, ip := range ips {
		d := net.Dialer{Timeout: dialTimeout}
		raw, derr := d.Dial("tcp", net.JoinHostPort(ip, "443"))
		if derr != nil {
			fmt.Printf("DIAL %s FAIL %v\n", ip, derr)
			continue
		}
		tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
		herr := tc.Handshake()
		fmt.Printf("HANDSHAKE %s %v\n", ip, herr)
		if herr == nil {
			st := tc.ConnectionState()
			fmt.Printf("CHAIN %d SUBJ %s\n", len(st.PeerCertificates), st.PeerCertificates[0].Subject.String())
		}
		raw.Close()
		if herr == nil {
			return
		}
	}
}

func probeLocal(host string) error {
	d := net.Dialer{Timeout: probeTimeout}
	raw, err := d.Dial("tcp", "127.0.0.1:443")
	if err != nil {
		return fmt.Errorf("连不上本地 443：%w", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(probeTimeout))
	pool := systemRoots()
	if len(pool.Subjects()) == 0 {
		return fmt.Errorf("读不到系统证书库")
	}
	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("证书校验失败：%w", err)
	}
	return nil
}

func (e *engine) logf(format string, args ...any) {
	if e.logFile == nil {
		// 诊断子命令没有日志文件时打到 stderr，别把失败吞掉。
		fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
		return
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	fmt.Fprintf(e.logFile, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}

func modDir() string {
	if d := os.Getenv("MODDIR"); d != "" {
		return d
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(filepath.Dir(exe))
	}
	return "."
}

func randSerial() (*big.Int, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	buf[0] = (buf[0] & 0x7f) | 0x01
	return new(big.Int).SetBytes(buf), nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
