package main

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("443, 22,80,22")
	if err != nil || len(ports) != 3 || ports[0] != 22 || ports[2] != 443 {
		t.Fatalf("got %v %v", ports, err)
	}
	for _, bad := range []string{"", "0", "65536", "http", "22;80", "-1"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q 가 통과함", bad)
		}
	}
}

func TestRefusedRanges(t *testing.T) {
	for _, text := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::", "240.0.0.1", "255.255.255.255"} {
		if !refused(netip.MustParseAddr(text)) {
			t.Errorf("%s 가 거부되지 않음", text)
		}
	}
	for _, text := range []string{"8.8.8.8", "10.0.0.1", "192.168.0.1", "2001:4860:4860::8888"} {
		if refused(netip.MustParseAddr(text)) {
			t.Errorf("%s 가 거부됨", text)
		}
	}
}

func read(text string, limit int, allow bool) ([]*host, error) {
	return readTargets(bufio.NewScanner(strings.NewReader(text)), limit, allow)
}

func TestReadTargets(t *testing.T) {
	hosts, err := read("8.8.8.8\n\n 1.1.1.1 \n8.8.8.8\n::ffff:9.9.9.9\n", 10, false)
	if err != nil || len(hosts) != 3 || hosts[2].addr.String() != "9.9.9.9" {
		t.Fatalf("got %v %v", hosts, err)
	}
	for _, bad := range []string{"example.com", "8.8.8.8/24", "8.8.8.8:80", "fe80::1%en0", "127.0.0.1", "::ffff:127.0.0.1", ""} {
		if _, err := read(bad, 10, false); err == nil {
			t.Errorf("%q 가 통과함", bad)
		}
	}
	if _, err := read("1.1.1.1\n1.1.1.2\n1.1.1.3", 2, false); err == nil {
		t.Error("상한을 넘는 대상이 통과함")
	}
	if _, err := read("127.0.0.1", 10, true); err != nil {
		t.Error("테스트용 허용이 동작하지 않음")
	}
}

func TestConnectOpenAndClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	loopback := netip.MustParseAddr("127.0.0.1")
	if _, open, _ := connect(context.Background(), loopback, port, time.Second); !open {
		t.Error("열린 포트를 열림으로 보지 않음")
	}
	listener.Close()
	if _, open, closed := connect(context.Background(), loopback, port, time.Second); open || !closed {
		t.Errorf("닫힌 포트: open=%v closed=%v", open, closed)
	}
}
