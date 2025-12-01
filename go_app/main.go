package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath" // 关键：导入 filepath 包
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	stateFilePath     = "/var/lib/haproxy/authorized_ips.state"
	haproxySocketPath = "/var/run/haproxy/haproxy.sock"
	haproxyMapPath    = "/etc/haproxy/whitelist.map"
)

var (
	secretKey  string
	ttlSeconds int64
	fileMutex  sync.Mutex
)

func main() {
	secretKey = os.Getenv("AUTH_SECRET_KEY")
	if secretKey == "" {
		log.Fatal("FATAL: AUTH_SECRET_KEY 环境变量未设置。")
	}

	ttlStr := os.Getenv("AUTH_IP_TTL_SECONDS")
	if ttlStr == "" {
		ttlStr = "86400"
	}
	var err error
	ttlSeconds, err = strconv.ParseInt(ttlStr, 10, 64)
	if err != nil {
		log.Fatalf("FATAL: 无效的 AUTH_IP_TTL_SECONDS: %v", err)
	}

	listenPort := os.Getenv("AUTH_GO_APP_PORT")
	if listenPort == "" {
		listenPort = "5000"
	}

	http.HandleFunc("/auth/", authHandler)

	log.Printf("Go 授权服务启动于端口 %s", listenPort)
	log.Printf("IP 授权有效期为 %d 秒", ttlSeconds)

	if err := http.ListenAndServe(":"+listenPort, nil); err != nil {
		log.Fatalf("FATAL: 无法启动服务器: %v", err)
	}
}

func authHandler(w http.ResponseWriter, r *http.Request) {
	keyFromURL := strings.TrimPrefix(r.URL.Path, "/auth/")
	if keyFromURL != secretKey {
		log.Printf("警告: 从 %s 收到无效密钥", r.RemoteAddr)
		http.Error(w, "Unauthorized: Invalid key", http.StatusUnauthorized)
		return
	}

	clientIP := r.Header.Get("X-Real-IP")
	if clientIP == "" {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientIP = r.RemoteAddr
		} else {
			clientIP = ip
		}
	}

	expireTimestamp := time.Now().Unix() + ttlSeconds

	if err := updateStateFile(clientIP, expireTimestamp); err != nil {
		log.Printf("错误: 更新 IP %s 的状态文件失败: %v", clientIP, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := updateHaproxyMap(clientIP); err != nil {
		log.Printf("错误: 更新 HAProxy 实时白名单失败 (IP: %s): %v", clientIP, err)
	}

	log.Printf("成功: IP %s 已被授权 %d 秒。", clientIP, ttlSeconds)
	fmt.Fprintf(w, "Success! IP %s has been authorized for %d seconds (until %s UTC).\n",
		clientIP, ttlSeconds, time.Unix(expireTimestamp, 0).UTC().Format(time.RFC3339))
}

// updateStateFile 以原子方式更新状态文件
func updateStateFile(ip string, timestamp int64) error {
	fileMutex.Lock()
	defer fileMutex.Unlock()

	content, err := os.ReadFile(stateFilePath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取状态文件失败: %w", err)
	}

	lines := strings.Split(string(content), "\n")
	found := false
	var newLines []string
	for _, line := range lines {
		trimmedLine := strings.TrimSpace(line)
		if trimmedLine == "" {
			continue
		}
		parts := strings.Fields(trimmedLine)
		if len(parts) > 0 && parts[0] == ip {
			newLines = append(newLines, fmt.Sprintf("%s %d", ip, timestamp))
			found = true
		} else {
			newLines = append(newLines, trimmedLine)
		}
	}

	if !found {
		newLines = append(newLines, fmt.Sprintf("%s %d", ip, timestamp))
	}

	// 关键修正：在目标目录创建临时文件，以避免 "invalid cross-device link" 错误
	stateDir := filepath.Dir(stateFilePath)
	tempFile, err := os.CreateTemp(stateDir, "state.*.tmp")
	if err != nil {
		return fmt.Errorf("在目标目录创建临时文件失败: %w", err)
	}
	defer os.Remove(tempFile.Name())

	if _, err := tempFile.WriteString(strings.Join(newLines, "\n") + "\n"); err != nil {
		tempFile.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}

	// 现在 rename 操作在同一个文件系统内，会原子性地成功
	if err := os.Rename(tempFile.Name(), stateFilePath); err != nil {
		return fmt.Errorf("原子性替换状态文件失败: %w", err)
	}

	return nil
}

// updateHaproxyMap 使用 socat 更新 HAProxy 的实时 map
func updateHaproxyMap(ip string) error {
	cmdStr := fmt.Sprintf("add map %s %s 1", haproxyMapPath, ip)
	cmd := exec.Command("socat", "stdio", fmt.Sprintf("unix-connect:%s", haproxySocketPath))
	cmd.Stdin = strings.NewReader(cmdStr)
	
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("socat 命令执行失败: %w. 输出: %s", err, string(output))
	}
	return nil
}
