package tasks

import (
	"net"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Task struct {
	ID      int                    `json:"id"`
	Type    string                 `json:"type"`
	Payload map[string]interface{} `json:"payload"`
}

type Result struct {
	TaskID int    `json:"task_id"`
	Output string `json:"output"`
	Error  string `json:"error"`
}

type AgentState struct {
	Sleep  int
	Jitter int
}

func Execute(t Task, state *AgentState) Result {
	res := Result{TaskID: t.ID}
	out, err := dispatch(t, state)
	res.Output = out
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

func dispatch(t Task, state *AgentState) (string, error) {
	p := t.Payload
	switch t.Type {
	case "shell":
		cmd := getString(p, "cmd")
		if cmd == "" {
			return "", fmt.Errorf("missing cmd")
		}
		return runShell(cmd)
	case "sysinfo":
		return sysinfoJSON(state)
	case "ps":
		return listProcesses()
	case "pwd":
		wd, err := os.Getwd()
		return wd, err
	case "cd":
		path := getString(p, "path")
		if path == "" {
			return "", fmt.Errorf("missing path")
		}
		if err := os.Chdir(path); err != nil {
			return "", err
		}
		wd, _ := os.Getwd()
		return "cwd=" + wd, nil
	case "ls":
		path := getString(p, "path")
		if path == "" {
			path = "."
		}
		return listDir(path)
	case "cat":
		path := getString(p, "path")
		if path == "" {
			return "", fmt.Errorf("missing path")
		}
		maxB := getInt(p, "max_bytes", 200000)
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		if len(b) > maxB {
			b = b[:maxB]
		}
		return string(b), nil
	case "download":
		path := getString(p, "path")
		if path == "" {
			return "", fmt.Errorf("missing path")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		// return base64 with a small header
		return "B64:" + base64.StdEncoding.EncodeToString(b), nil
	case "upload":
		path := getString(p, "path")
		contentB64 := getString(p, "content_b64")
		if path == "" || contentB64 == "" {
			return "", fmt.Errorf("missing path or content_b64")
		}
		b, err := base64.StdEncoding.DecodeString(contentB64)
		if err != nil {
			return "", fmt.Errorf("decode content: %w", err)
		}
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0755)
		}
		mode := os.FileMode(0644)
		if err := os.WriteFile(path, b, mode); err != nil {
			return "", err
		}
		return fmt.Sprintf("wrote %d bytes to %s", len(b), path), nil
	case "mkdir":
		path := getString(p, "path")
		if path == "" {
			return "", fmt.Errorf("missing path")
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return "", err
		}
		return "ok", nil
	case "rm":
		path := getString(p, "path")
		if path == "" {
			return "", fmt.Errorf("missing path")
		}
		if err := os.RemoveAll(path); err != nil {
			return "", err
		}
		return "ok", nil
	case "sleep":
		sec := getInt(p, "seconds", state.Sleep)
		if sec < 1 {
			sec = 1
		}
		if sec > 3600 {
			sec = 3600
		}
		state.Sleep = sec
		return fmt.Sprintf("sleep=%d", sec), nil
	case "jitter":
		j := getInt(p, "percent", state.Jitter)
		if j < 0 {
			j = 0
		}
		if j > 90 {
			j = 90
		}
		state.Jitter = j
		return fmt.Sprintf("jitter=%d", j), nil
	case "env":
		return strings.Join(os.Environ(), "\n"), nil
	case "whoami":
		u := os.Getenv("USER")
		if u == "" {
			u = os.Getenv("USERNAME")
		}
		host, _ := os.Hostname()
		wd, _ := os.Getwd()
		return fmt.Sprintf("user=%s uid=%d gid=%d host=%s cwd=%s pid=%d", u, os.Getuid(), os.Getgid(), host, wd, os.Getpid()), nil
	case "netstat":
		if runtime.GOOS == "windows" {
			return runShell("netstat -ano")
		}
		return runShell("ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null || netstat -an")
	case "ifconfig":
		if runtime.GOOS == "windows" {
			return runShell("ipconfig /all")
		}
		return runShell("ip addr show 2>/dev/null || ifconfig -a 2>/dev/null")
	case "exec":
		cmdStr := getString(p, "cmd")
		if cmdStr == "" {
			return "", fmt.Errorf("missing cmd")
		}
		args := getStringSlice(p, "args")
		c := exec.Command(cmdStr, args...)
		out, err := c.CombinedOutput()
		s := string(out)
		if len(s) > 500000 { s = s[:500000] + "\n...[truncated]" }
		if err != nil {
			if s == "" { return "", err }
			return s, err
		}
		return s, nil
	case "portscan":
		host := getString(p, "host")
		ports := getIntSlice(p, "ports")
		if host == "" || len(ports) == 0 {
			return "", fmt.Errorf("missing host or ports")
		}
		timeoutMs := getInt(p, "timeout_ms", 500)
		return portScan(host, ports, timeoutMs), nil
	case "setenv":
		k := getString(p, "key")
		v := getString(p, "value")
		if k == "" { return "", fmt.Errorf("missing key") }
		if err := os.Setenv(k, v); err != nil { return "", err }
		return "ok", nil
	case "getenv":
		k := getString(p, "key")
		if k == "" { return "", fmt.Errorf("missing key") }
		return os.Getenv(k), nil
	case "exit":
		// handled by caller specially
		return "exiting", nil
	default:
		return "", fmt.Errorf("unknown task type: %s", t.Type)
	}
}

func runShell(cmdStr string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd.exe", "/C", cmdStr)
	} else {
		cmd = exec.Command("/bin/sh", "-c", cmdStr)
	}
	out, err := cmd.CombinedOutput()
	s := string(out)
	const max = 500000
	if len(s) > max {
		s = s[:max] + "\n...[truncated]"
	}
	if err != nil {
		if s == "" {
			return "", err
		}
		return s, err
	}
	return s, nil
}

func listDir(path string) (string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			fmt.Fprintf(&b, "? %s\n", e.Name())
			continue
		}
		mode := info.Mode().String()
		size := info.Size()
		mod := info.ModTime().UTC().Format(time.RFC3339)
		fmt.Fprintf(&b, "%s %10d %s %s\n", mode, size, mod, e.Name())
	}
	return b.String(), nil
}

func listProcesses() (string, error) {
	if runtime.GOOS == "windows" {
		return runShell("tasklist /v")
	}
	// try ps with common flags
	out, err := runShell("ps -eo pid,ppid,user,stat,comm,args 2>/dev/null || ps aux")
	return out, err
}

func sysinfoJSON(state *AgentState) (string, error) {
	host, _ := os.Hostname()
	wd, _ := os.Getwd()
	exe, _ := os.Executable()
	m := map[string]interface{}{
		"hostname":  host,
		"pid":       os.Getpid(),
		"ppid":      os.Getppid(),
		"uid":       os.Getuid(),
		"gid":       os.Getgid(),
		"exe":       exe,
		"cwd":       wd,
		"os":        runtime.GOOS,
		"arch":      runtime.GOARCH,
		"go":        runtime.Version(),
		"cpus":      runtime.NumCPU(),
		"sleep":     state.Sleep,
		"jitter":    state.Jitter,
		"time_utc":  time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(m, "", "  ")
	return string(b), err
}

func getString(m map[string]interface{}, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func getInt(m map[string]interface{}, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return int(i)
		}
	}
	return def
}

func getStringSlice(m map[string]interface{}, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func getIntSlice(m map[string]interface{}, key string) []int {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]int, 0, len(arr))
	for _, it := range arr {
		switch n := it.(type) {
		case float64:
			out = append(out, int(n))
		case int:
			out = append(out, n)
		}
	}
	return out
}

func portScan(host string, ports []int, timeoutMs int) string {
	if timeoutMs < 50 { timeoutMs = 50 }
	if timeoutMs > 5000 { timeoutMs = 5000 }
	if len(ports) > 1024 { ports = ports[:1024] }
	var b strings.Builder
	for _, p := range ports {
		addr := fmt.Sprintf("%s:%d", host, p)
		conn, err := netDialTimeout("tcp", addr, time.Duration(timeoutMs)*time.Millisecond)
		if err == nil {
			conn.Close()
			fmt.Fprintf(&b, "%d open\n", p)
		}
	}
	if b.Len() == 0 {
		return "no open ports found in scanned set"
	}
	return b.String()
}

func netDialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, addr, timeout)
}
