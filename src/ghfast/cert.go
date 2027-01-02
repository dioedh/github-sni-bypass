// 本地 CA 与按域现签证书。
//
// 本文件是旧模块证书链的原样搬入件（2027-01-01 重建时逐条对照搬回），
// 只把原来的 engine 方法改成包级函数，算法、参数、文件名口径一律不动。
// 这三处是「客户端认不认我们的证书」的全部要害，任何一处改动都会退回到 unknown CA：
//
//  1. 文件名必须 <hash>.0 —— Android 的 DirectoryCertificateSource 只认 `<hash>.<n>`，
//     裸 hash 的文件会被静默跳过（文件在、指纹对、日志全绿，客户端仍报
//     「不认识的颁发机构」）。实测：裸 hash 时 curl 走系统库一律 unknown CA，
//     补上 .0 后 api.github.com 直接 200。
//  2. 证书起始时刻固定从 2026-01-01 UTC 起 —— 开机早期设备时钟常停在 1970/1971，
//     按 time.Now() 签出来的证书在真实时间线上是「1971 年签发」，客户端一律报 unknown CA。
//  3. CA 的 DN / 有效期 / MaxPathLen 照旧件，不自己发挥；CA 与叶证书的 NotAfter 对齐。
package main

import (
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caCommonName = "GitHub Accel CA"
	caOrg        = "Delete&"
	caValidYears = 100
	certStartYea = 2026
)

var (
	certMu    sync.Mutex
	caCert    *x509.Certificate
	caKey     crypto.Signer
	certCache = map[string]*tls.Certificate{}
)

// caDir 返回 CA 目录。运行期固定 <state>/ca，-init 时可覆盖。
func caDir() string { return filepath.Join(stateDir, "ca") }

// certHashName 与 OpenSSL subject_hash_old 同口径：MD5(Subject DER) 前 4 字节按小端取整，
// 8 位十六进制，再带序号后缀 `.0`。带 `.0` 这一条就是 Android 认不认这张证书的分水岭。
func certHashName(c *x509.Certificate) string {
	sum := md5.Sum(c.RawSubject)
	return fmt.Sprintf("%08x.0", binary.LittleEndian.Uint32(sum[:4]))
}

// certNotBefore 证书起始时刻：固定从 2026-01-01 UTC 算起。
// 开机早期设备时钟常停在 1970/1971，按 time.Now() 签出来的证书一出生就「过期」，
// 客户端一律报「不认识的颁发机构」（2026-12-29 实测踩过，这里照旧件保留）。
func certNotBefore() time.Time {
	return time.Date(certStartYea, 1, 1, 0, 0, 0, 0, time.UTC)
}

func randSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b), nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func writeFile(p string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(p, data, mode); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// ---- CA ----

// loadOrCreateCA 读取或生成 CA，返回证书库文件名（含 .0 后缀）。
// 文件在但读不出来按损坏处理并重签，避免每次开机都挂着旧坏证书。
func loadOrCreateCA(dir string) (string, error) {
	crtPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if fileExists(crtPath) && fileExists(keyPath) {
		if err := readCA(crtPath, keyPath); err == nil {
			return certHashName(caCert), nil
		}
	}
	if err := createCA(crtPath, keyPath); err != nil {
		return "", err
	}
	return certHashName(caCert), nil
}

func createCA(crtPath, keyPath string) error {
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
	return readCA(crtPath, keyPath)
}

func readCA(crtPath, keyPath string) error {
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
	caCert, caKey = cert, key
	return nil
}

// ---- 叶证书 ----

// certFor 给一个域名现签证书，同一域名只签一次。
func certFor(name string) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(name, "."))
	if host == "" {
		return nil, fmt.Errorf("ClientHello 没有 SNI")
	}
	certMu.Lock()
	defer certMu.Unlock()
	if c, ok := certCache[host]; ok {
		return c, nil
	}
	if caCert == nil || caKey == nil {
		if _, err := loadOrCreateCA(caDir()); err != nil {
			return nil, err
		}
	}
	c, err := mintLeaf(host)
	if err != nil {
		return nil, err
	}
	certCache[host] = c
	return c, nil
}

func mintLeaf(host string) (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	notBefore := certNotBefore()
	notAfter := caCert.NotAfter // 与 CA 同时到期，避免叶证书活得比 CA 长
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
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	// 只发叶证书：CA 由客户端自己那份（已装进系统库）负责，不重复下发。
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// runInit 对应 `ghfast -init -ca <dir>`：幂等地准备 CA 并打印契约行。
// lib/cacert.sh 只解析 CA_HASH_NAME 这一行，且期望它已经是 <hash>.0 的文件名。
func runInit(dir string) {
	if dir == "" {
		dir = caDir()
	}
	hash, err := loadOrCreateCA(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INIT_ERR %v\n", err)
		os.Exit(1)
	}
	os.WriteFile(filepath.Join(dir, "hash"), []byte(hash+"\n"), 0o644)
	fmt.Printf("CA_HASH_NAME=%s\n", hash)
}
