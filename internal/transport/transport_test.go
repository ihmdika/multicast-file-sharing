package transport

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestParseGroupAddress(t *testing.T) {
	tests := []struct {
		name        string
		group       string
		defaultPort int
		wantIP      string
		wantPort    int
		wantErr     bool
	}{
		{
			name:        "valid group with port",
			group:       "239.0.0.1:5000",
			defaultPort: 0,
			wantIP:      "239.0.0.1",
			wantPort:    5000,
			wantErr:     false,
		},
		{
			name:        "valid group without port uses defaultPort",
			group:       "239.255.10.20",
			defaultPort: 7890,
			wantIP:      "239.255.10.20",
			wantPort:    7890,
			wantErr:     false,
		},
		{
			name:        "empty group uses defaults",
			group:       "",
			defaultPort: 6000,
			wantIP:      DefaultGroupIP,
			wantPort:    6000,
			wantErr:     false,
		},
		{
			name:        "non multicast IP rejected",
			group:       "192.168.1.1:5000",
			defaultPort: 5000,
			wantErr:     true,
		},
		{
			name:        "loopback unicast rejected",
			group:       "127.0.0.1:5000",
			defaultPort: 5000,
			wantErr:     true,
		},
		{
			name:        "invalid IP format",
			group:       "999.999.999.999:5000",
			defaultPort: 5000,
			wantErr:     true,
		},
		{
			name:        "invalid port number",
			group:       "239.0.0.1:999999",
			defaultPort: 5000,
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := ParseGroupAddress(tc.group, tc.defaultPort)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for group %q, got nil (addr=%v)", tc.group, addr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if addr.IP.String() != tc.wantIP {
				t.Errorf("expected IP %s, got %s", tc.wantIP, addr.IP.String())
			}
			if addr.Port != tc.wantPort {
				t.Errorf("expected port %d, got %d", tc.wantPort, addr.Port)
			}
		})
	}
}

func TestResolveInterface(t *testing.T) {
	// Empty interface should return nil
	ifi, ip, err := ResolveInterface("")
	if err != nil || ifi != nil || ip != nil {
		t.Fatalf("expected nil for empty interface, got ifi=%v, ip=%v, err=%v", ifi, ip, err)
	}

	// Loopback keyword
	ifi, ip, err = ResolveInterface("loopback")
	if err != nil {
		t.Fatalf("failed to resolve loopback: %v", err)
	}
	if ifi == nil || ip == nil {
		t.Fatalf("expected non-nil loopback interface and IP")
	}
	if !ip.IsLoopback() {
		t.Errorf("expected loopback IP, got %v", ip)
	}

	// 127.0.0.1 by IP
	ifi2, ip2, err := ResolveInterface("127.0.0.1")
	if err != nil {
		t.Fatalf("failed to resolve 127.0.0.1: %v", err)
	}
	if ifi2 == nil || !ip2.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("expected 127.0.0.1, got %v on %v", ip2, ifi2)
	}

	// Unknown interface name
	_, _, err = ResolveInterface("nonexistent_iface_xyz123")
	if err == nil {
		t.Errorf("expected error for nonexistent interface, got nil")
	}
}

func TestMulticastSingleSenderReceiver(t *testing.T) {
	port := 19101
	group := fmt.Sprintf("239.255.1.1:%d", port)

	cfg := Config{
		Group:     group,
		Interface: "loopback",
		Loopback:  BoolPtr(true),
		TTL:       1,
	}

	rcv, err := NewReceiver(cfg)
	if err != nil {
		t.Fatalf("NewReceiver error: %v", err)
	}
	defer rcv.Close()

	snd, err := NewSender(cfg)
	if err != nil {
		t.Fatalf("NewSender error: %v", err)
	}
	defer snd.Close()

	payload := []byte("hello-single-receiver-test")
	receivedCh := make(chan []byte, 1)
	errCh := make(chan error, 1)

	go func() {
		buf := make([]byte, 1024)
		n, _, rErr := rcv.ReceiveWithTimeout(buf, 2*time.Second)
		if rErr != nil {
			errCh <- rErr
			return
		}
		receivedCh <- append([]byte(nil), buf[:n]...)
	}()

	time.Sleep(50 * time.Millisecond)

	if sErr := snd.Send(payload); sErr != nil {
		t.Fatalf("snd.Send error: %v", sErr)
	}

	select {
	case data := <-receivedCh:
		if !bytes.Equal(data, payload) {
			t.Fatalf("received %q, want %q", string(data), string(payload))
		}
	case rErr := <-errCh:
		t.Fatalf("receive error: %v", rErr)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for datagram")
	}
}

func TestMulticastMultipleListeners(t *testing.T) {
	// Requirements: "Verify multiple local listeners can each see the same datagram."
	port := 19102
	group := fmt.Sprintf("239.255.1.2:%d", port)

	cfg := Config{
		Group:     group,
		Interface: "loopback",
		Loopback:  BoolPtr(true),
		TTL:       1,
	}

	const numListeners = 3
	receivers := make([]*Receiver, numListeners)
	for i := 0; i < numListeners; i++ {
		r, err := NewReceiver(cfg)
		if err != nil {
			t.Fatalf("failed to create receiver %d: %v", i, err)
		}
		defer r.Close()
		receivers[i] = r
	}

	snd, err := NewSender(cfg)
	if err != nil {
		t.Fatalf("NewSender error: %v", err)
	}
	defer snd.Close()

	testDatagram := []byte("multicast-shared-datagram-test-payload-12345")
	var wg sync.WaitGroup
	wg.Add(numListeners)

	received := make([][]byte, numListeners)
	errs := make([]error, numListeners)

	for i := 0; i < numListeners; i++ {
		idx := i
		rcv := receivers[idx]
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			n, _, rErr := rcv.ReceiveWithTimeout(buf, 3*time.Second)
			if rErr != nil {
				errs[idx] = rErr
				return
			}
			received[idx] = append([]byte(nil), buf[:n]...)
		}()
	}

	// Give listeners time to be ready in recvfrom
	time.Sleep(100 * time.Millisecond)

	if sErr := snd.Send(testDatagram); sErr != nil {
		t.Fatalf("snd.Send error: %v", sErr)
	}

	wg.Wait()

	for i := 0; i < numListeners; i++ {
		if errs[i] != nil {
			t.Errorf("listener %d returned error: %v", i, errs[i])
		}
		if !bytes.Equal(received[i], testDatagram) {
			t.Errorf("listener %d received %q, want %q", i, string(received[i]), string(testDatagram))
		}
	}
}

func TestMulticastReceiverTimeout(t *testing.T) {
	port := 19103
	group := fmt.Sprintf("239.255.1.3:%d", port)

	cfg := Config{
		Group:     group,
		Interface: "loopback",
		Loopback:  BoolPtr(true),
	}

	rcv, err := NewReceiver(cfg)
	if err != nil {
		t.Fatalf("NewReceiver error: %v", err)
	}
	defer rcv.Close()

	buf := make([]byte, 512)
	start := time.Now()
	_, _, rErr := rcv.ReceiveWithTimeout(buf, 100*time.Millisecond)
	elapsed := time.Since(start)

	if rErr == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if elapsed < 80*time.Millisecond {
		t.Errorf("timeout returned too early: %v", elapsed)
	}

	netErr, ok := rErr.(net.Error)
	if !ok || !netErr.Timeout() {
		if !os.IsTimeout(rErr) {
			t.Errorf("expected timeout net.Error, got %v", rErr)
		}
	}
}

func TestSenderReceiverClose(t *testing.T) {
	port := 19104
	group := fmt.Sprintf("239.255.1.4:%d", port)

	cfg := Config{
		Group:     group,
		Interface: "loopback",
	}

	rcv, err := NewReceiver(cfg)
	if err != nil {
		t.Fatalf("NewReceiver error: %v", err)
	}
	readResult := make(chan error, 1)
	go func() {
		_, _, err := rcv.ReceiveWithTimeout(make([]byte, 64), 5*time.Second)
		readResult <- err
	}()
	if err := rcv.Close(); err != nil {
		t.Errorf("first rcv.Close error: %v", err)
	}
	select {
	case err := <-readResult:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("read during shutdown: got %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Error("closing the receiver did not release the read")
	}
	// Idempotent close
	if err := rcv.Close(); err != nil {
		t.Errorf("second rcv.Close error: %v", err)
	}

	buf := make([]byte, 64)
	if _, _, err := rcv.Receive(buf); err == nil {
		t.Error("expected error reading from closed receiver, got nil")
	}

	snd, err := NewSender(cfg)
	if err != nil {
		t.Fatalf("NewSender error: %v", err)
	}
	if err := snd.Close(); err != nil {
		t.Errorf("first snd.Close error: %v", err)
	}
	if err := snd.Close(); err != nil {
		t.Errorf("second snd.Close error: %v", err)
	}
	if err := snd.Send([]byte("test")); err == nil {
		t.Error("expected error sending from closed sender, got nil")
	}
}
