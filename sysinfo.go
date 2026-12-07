package sysinfo

import (
	"net"
	"os"
	"os/user"
	"runtime"
	"strings"
)

type Info struct {
	Hostname   string `json:"hostname"`
	Username   string `json:"username"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	PID        int    `json:"pid"`
	ProcName   string `json:"proc_name"`
	InternalIP string `json:"internal_ip"`
	Sleep      int    `json:"sleep"`
	Jitter     int    `json:"jitter"`
}

func Collect(sleep, jitter int) Info {
	host, _ := os.Hostname()
	usr := "unknown"
	if u, err := user.Current(); err == nil {
		usr = u.Username
	}
	proc := os.Args[0]
	if parts := strings.Split(proc, string(os.PathSeparator)); len(parts) > 0 {
		proc = parts[len(parts)-1]
	}
	return Info{
		Hostname:   host,
		Username:   usr,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		PID:        os.Getpid(),
		ProcName:   proc,
		InternalIP: internalIP(),
		Sleep:      sleep,
		Jitter:     jitter,
	}
}

func internalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		// fallback: list interfaces
		addrs, err2 := net.InterfaceAddrs()
		if err2 != nil {
			return ""
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() {
				if ipn.IP.To4() != nil {
					return ipn.IP.String()
				}
			}
		}
		return ""
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return ""
	}
	return local.IP.String()
}
