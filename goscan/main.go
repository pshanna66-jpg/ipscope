// ipscope-scan: 여러 IP의 TCP 포트가 열려 있는지 빠르게 확인하는 작은 도구.
//
// IPScope 서버(scanner/bulkscan.py)가 실행한다. 대상 IP는 표준 입력으로 한 줄에 하나씩 받고,
// 결과는 표준 출력에 한 줄에 JSON 하나씩 쓴다(열린 포트는 찾는 즉시 open 줄로). TCP 접속(connect)만 시도하고 데이터는 보내지 않는다.
// 표준 라이브러리만 쓴다.
//
// 인가된 대상에만 쓴다. 루프백·링크로컬·멀티캐스트 등 예약 대역은 거부한다.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxPorts      = 1024
	hostWindow    = 256 // 한 번에 섞어서 두드리는 호스트 수. 한 호스트에 접속이 몰리지 않게 한다.
	progressEvery = 500 * time.Millisecond
)

type openPort struct {
	Port int     `json:"port"`
	Ms   float64 `json:"ms"`
}

type hostLine struct {
	Type    string     `json:"type"`
	IP      string     `json:"ip"`
	Open    []openPort `json:"open"`
	Closed  int        `json:"closed"`
	NoReply int        `json:"no_reply"`
}

// 열린 포트를 찾자마자 내보내는 줄. 그 호스트의 나머지 포트가 끝나면 hostLine 이 뒤따른다.
type openLine struct {
	Type string  `json:"type"`
	IP   string  `json:"ip"`
	Port int     `json:"port"`
	Ms   float64 `json:"ms"`
}

type progressLine struct {
	Type        string `json:"type"`
	ProbesDone  int64  `json:"probes_done"`
	ProbesTotal int64  `json:"probes_total"`
	HostsDone   int64  `json:"hosts_done"`
	HostsTotal  int64  `json:"hosts_total"`
}

type doneLine struct {
	Type      string `json:"type"`
	Cancelled bool   `json:"cancelled"`
	ElapsedMs int64  `json:"elapsed_ms"`
}

type host struct {
	addr    netip.Addr
	mu      sync.Mutex
	open    []openPort
	closed  int
	noReply int
	left    int
}

type probe struct {
	host *host
	port int
}

func parsePorts(text string) ([]int, error) {
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("올바른 포트가 아님: %q", part)
		}
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("포트가 없음")
	}
	if len(ports) > maxPorts {
		return nil, fmt.Errorf("포트가 너무 많음 (최대 %d개)", maxPorts)
	}
	sort.Ints(ports)
	return ports, nil
}

// refused: 스캔하면 안 되는 대역인가. 사설 대역(10/8 등)은 호출한 쪽이 판단한다.
func refused(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() ||
		(addr.Is4() && addr.As4()[0] >= 240)
}

func readTargets(input *bufio.Scanner, limit int, allowReserved bool) ([]*host, error) {
	seen := map[netip.Addr]bool{}
	var hosts []*host
	for input.Scan() {
		text := strings.TrimSpace(input.Text())
		if text == "" {
			continue
		}
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("올바른 IP 주소가 아님: %.60q", text)
		}
		addr = addr.Unmap()
		if !allowReserved && refused(addr) {
			return nil, fmt.Errorf("스캔할 수 없는 대역: %s", addr)
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		hosts = append(hosts, &host{addr: addr})
		if len(hosts) > limit {
			return nil, fmt.Errorf("대상이 너무 많음 (최대 %d개)", limit)
		}
	}
	if err := input.Err(); err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, errors.New("대상이 없음")
	}
	return hosts, nil
}

// connect: 포트 하나에 접속을 시도한다. 열림이면 걸린 시간(ms), 닫힘(거부)이면 closed=true.
func connect(ctx context.Context, addr netip.Addr, port int, timeout time.Duration) (ms float64, open bool, closed bool) {
	dialer := net.Dialer{Timeout: timeout}
	target := netip.AddrPortFrom(addr, uint16(port)).String()
	for attempt := 0; ; attempt++ {
		started := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			elapsed := time.Since(started)
			conn.Close()
			return float64(elapsed.Microseconds()) / 1000, true, false
		}
		// 열 수 있는 연결 수가 모자라면 잠깐 쉬었다 다시 해 본다 (결과를 "응답 없음"으로 잘못 적지 않게).
		if (errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)) && attempt < 20 && ctx.Err() == nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return 0, false, errors.Is(err, syscall.ECONNREFUSED)
	}
}

func main() {
	portsText := flag.String("ports", "", "쉼표로 구분한 포트 목록 (필수)")
	timeout := flag.Duration("timeout", 1500*time.Millisecond, "포트 하나의 접속 제한 시간")
	workers := flag.Int("workers", 500, "동시에 시도하는 접속 수")
	rate := flag.Int("rate", 2000, "1초에 새로 시작하는 접속 수의 상한")
	maxTargets := flag.Int("max-targets", 65536, "받아들이는 대상 IP 수의 상한")
	allowReserved := flag.Bool("allow-reserved", false, "루프백 등 예약 대역 허용 (테스트 전용)")
	flag.Parse()

	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "ipscope-scan:", err)
		os.Exit(2)
	}
	ports, err := parsePorts(*portsText)
	if err != nil {
		fail(err)
	}
	if *workers < 1 || *workers > 10000 || *rate < 1 || *rate > 100000 || *timeout < 50*time.Millisecond || *timeout > 30*time.Second {
		fail(errors.New("workers(1–10000), rate(1–100000), timeout(50ms–30s) 범위를 벗어남"))
	}
	hosts, err := readTargets(bufio.NewScanner(os.Stdin), *maxTargets, *allowReserved)
	if err != nil {
		fail(err)
	}
	for _, target := range hosts {
		target.left = len(ports)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	out := bufio.NewWriter(os.Stdout)
	var outMu sync.Mutex
	emit := func(line any) {
		data, _ := json.Marshal(line)
		outMu.Lock()
		out.Write(data)
		out.WriteByte('\n')
		out.Flush()
		outMu.Unlock()
	}

	total := int64(len(hosts)) * int64(len(ports))
	var probesDone, hostsDone atomic.Int64
	started := time.Now()

	// 속도 제한: 10ms마다 rate/100 개씩 접속 허가를 채운다.
	tokens := make(chan struct{}, max(*rate/10, 1))
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		carry := 0.0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				carry += float64(*rate) / 100
				for ; carry >= 1; carry-- {
					select {
					case tokens <- struct{}{}:
					default:
						carry = 0
					}
				}
			}
		}
	}()

	jobs := make(chan probe, *workers)
	var group sync.WaitGroup
	for i := 0; i < *workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for job := range jobs {
				select {
				case <-ctx.Done():
					continue // 남은 일은 버린다
				case <-tokens:
				}
				ms, open, closed := connect(ctx, job.host.addr, job.port, *timeout)
				if ctx.Err() != nil {
					continue
				}
				target := job.host
				target.mu.Lock()
				switch {
				case open:
					target.open = append(target.open, openPort{Port: job.port, Ms: ms})
					// 잠근 채로 내보내 이 줄이 항상 그 호스트의 host 줄보다 먼저 나가게 한다.
					emit(openLine{Type: "open", IP: target.addr.String(), Port: job.port, Ms: ms})
				case closed:
					target.closed++
				default:
					target.noReply++
				}
				target.left--
				finished := target.left == 0
				target.mu.Unlock()
				probesDone.Add(1)
				if finished {
					sort.Slice(target.open, func(a, b int) bool { return target.open[a].Port < target.open[b].Port })
					found := target.open
					if found == nil {
						found = []openPort{}
					}
					hostsDone.Add(1)
					emit(hostLine{Type: "host", IP: target.addr.String(), Open: found, Closed: target.closed, NoReply: target.noReply})
				}
			}
		}()
	}

	progress := func() {
		emit(progressLine{Type: "progress", ProbesDone: probesDone.Load(), ProbesTotal: total, HostsDone: hostsDone.Load(), HostsTotal: int64(len(hosts))})
	}
	ticking := make(chan struct{})
	go func() {
		ticker := time.NewTicker(progressEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ticking:
				return
			case <-ticker.C:
				progress()
			}
		}
	}()

	// 호스트를 묶음으로 나누고, 묶음 안에서는 포트를 먼저 돌려 한 호스트에 접속이 연달아 몰리지 않게 한다.
feed:
	for from := 0; from < len(hosts); from += hostWindow {
		window := hosts[from:min(from+hostWindow, len(hosts))]
		for _, port := range ports {
			for _, target := range window {
				select {
				case <-ctx.Done():
					break feed
				case jobs <- probe{host: target, port: port}:
				}
			}
		}
	}
	close(jobs)
	group.Wait()
	close(ticking)
	progress()
	emit(doneLine{Type: "done", Cancelled: ctx.Err() != nil, ElapsedMs: time.Since(started).Milliseconds()})
}
