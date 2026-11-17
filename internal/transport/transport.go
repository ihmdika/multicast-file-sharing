// Package transport provides IPv4 UDP multicast sending and receiving.
package transport

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultGroupIP   = "239.0.0.1"
	DefaultGroupPort = 5000
	// DefaultTTL is the default time-to-live for multicast datagrams (local subnet).
	DefaultTTL        = 1
	DefaultBufferSize = 65536
)

type Config struct {
	// Group is the multicast group in "IP:port" or "IP" format.
	// Defaults to "239.0.0.1:5000" if empty.
	Group string

	// Port is used when Group does not include an explicit port.
	Port int

	// Interface specifies a network interface by name (e.g. "lo0", "eth0", "en0")
	// or by local IPv4 address (e.g. "127.0.0.1"). If empty, the system default
	// multicast interface is used. Use "loopback" to auto-detect loopback.
	Interface string

	// Loopback controls whether transmitted multicast packets are looped back
	// to local sockets on the sending host. Defaults to true (essential for single-host tests).
	Loopback *bool

	// TTL specifies the multicast time-to-live. Defaults to 1 if <= 0.
	TTL int

	// BufferSize specifies the socket buffer size in bytes. Defaults to 64KB if <= 0.
	BufferSize int
}

// LoopbackEnabled returns whether loopback is enabled. Defaults to true.
func (c *Config) LoopbackEnabled() bool {
	if c.Loopback == nil {
		return true
	}
	return *c.Loopback
}

// EffectiveTTL returns the configured TTL or DefaultTTL if unset.
func (c *Config) EffectiveTTL() int {
	if c.TTL <= 0 {
		return DefaultTTL
	}
	return c.TTL
}

// EffectiveBufferSize returns the buffer size or DefaultBufferSize if unset.
func (c *Config) EffectiveBufferSize() int {
	if c.BufferSize <= 0 {
		return DefaultBufferSize
	}
	return c.BufferSize
}

func BoolPtr(b bool) *bool {
	return &b
}

// Sender transmits IPv4 UDP multicast datagrams.
type Sender struct {
	conn      *net.UDPConn
	groupAddr *net.UDPAddr
	ifi       *net.Interface
	localIP   net.IP
}

func NewSender(cfg Config) (*Sender, error) {
	if cfg.TTL > 255 {
		return nil, fmt.Errorf("multicast TTL %d exceeds 255", cfg.TTL)
	}
	groupAddr, err := ParseGroupAddress(cfg.Group, cfg.Port)
	if err != nil {
		return nil, fmt.Errorf("invalid multicast group: %w", err)
	}

	ifi, ifiIP, err := ResolveInterface(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface resolution error: %w", err)
	}

	bindIP := net.IPv4zero
	if ifiIP != nil {
		bindIP = ifiIP
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("failed to open UDP sender socket: %w", err)
	}

	err = multicastOptions(conn, func(fd int) error {
		if err := setMulticastByte(fd, syscall.IP_MULTICAST_LOOP, loopbackValue(cfg.LoopbackEnabled())); err != nil {
			return fmt.Errorf("set IP_MULTICAST_LOOP: %w", err)
		}
		if err := setMulticastByte(fd, syscall.IP_MULTICAST_TTL, byte(cfg.EffectiveTTL())); err != nil {
			return fmt.Errorf("set IP_MULTICAST_TTL: %w", err)
		}
		if ifiIP != nil {
			if err := syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, [4]byte(ifiIP.To4())); err != nil {
				return fmt.Errorf("set IP_MULTICAST_IF: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		conn.Close()
		return nil, err
	}

	_ = conn.SetWriteBuffer(cfg.EffectiveBufferSize())

	return &Sender{
		conn:      conn,
		groupAddr: groupAddr,
		ifi:       ifi,
		localIP:   ifiIP,
	}, nil
}

func multicastOptions(conn *net.UDPConn, apply func(fd int) error) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = apply(int(fd))
	}); err != nil {
		return err
	}
	return optionErr
}

func setMulticastByte(fd, option int, value byte) error {
	// BSD uses a byte for these options. Linux also accepts an int.
	if err := syscall.SetsockoptByte(fd, syscall.IPPROTO_IP, option, value); err == nil {
		return nil
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, option, int(value))
}

func loopbackValue(enabled bool) byte {
	if enabled {
		return 1
	}
	return 0
}

// Send transmits a datagram to the configured multicast group.
func (s *Sender) Send(payload []byte) error {
	if s.conn == nil {
		return errors.New("sender closed")
	}
	_, err := s.conn.WriteToUDP(payload, s.groupAddr)
	return err
}

// SendTo transmits a datagram to a specific destination address.
func (s *Sender) SendTo(payload []byte, addr *net.UDPAddr) error {
	if s.conn == nil {
		return errors.New("sender closed")
	}
	_, err := s.conn.WriteToUDP(payload, addr)
	return err
}

func (s *Sender) LocalAddr() net.Addr {
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

func (s *Sender) GroupAddr() *net.UDPAddr {
	return s.groupAddr
}

// Interface returns the outbound network interface, or nil if using default.
func (s *Sender) Interface() *net.Interface {
	return s.ifi
}

func (s *Sender) Conn() *net.UDPConn {
	return s.conn
}

func (s *Sender) SetWriteDeadline(t time.Time) error {
	if s.conn == nil {
		return errors.New("sender closed")
	}
	return s.conn.SetWriteDeadline(t)
}

func (s *Sender) Close() error {
	if s.conn == nil {
		return nil
	}
	if err := s.conn.Close(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// Receiver joins and listens on an IPv4 UDP multicast group.
type Receiver struct {
	conn      *net.UDPConn
	groupAddr *net.UDPAddr
	ifi       *net.Interface
}

func NewReceiver(cfg Config) (*Receiver, error) {
	groupAddr, err := ParseGroupAddress(cfg.Group, cfg.Port)
	if err != nil {
		return nil, fmt.Errorf("invalid multicast group: %w", err)
	}

	ifi, _, err := ResolveInterface(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface resolution error: %w", err)
	}

	conn, err := net.ListenMulticastUDP("udp4", ifi, groupAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to join multicast group %s: %w", groupAddr.String(), err)
	}

	_ = conn.SetReadBuffer(cfg.EffectiveBufferSize())

	if cfg.LoopbackEnabled() {
		err := multicastOptions(conn, func(fd int) error {
			return setMulticastByte(fd, syscall.IP_MULTICAST_LOOP, 1)
		})
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("set IP_MULTICAST_LOOP: %w", err)
		}
	}

	return &Receiver{
		conn:      conn,
		groupAddr: groupAddr,
		ifi:       ifi,
	}, nil
}

func (r *Receiver) Receive(buf []byte) (int, *net.UDPAddr, error) {
	if r.conn == nil {
		return 0, nil, errors.New("receiver closed")
	}
	return r.conn.ReadFromUDP(buf)
}

// ReceiveWithTimeout reads the next multicast datagram with an explicit deadline.
func (r *Receiver) ReceiveWithTimeout(buf []byte, timeout time.Duration) (int, *net.UDPAddr, error) {
	if r.conn == nil {
		return 0, nil, errors.New("receiver closed")
	}
	if timeout > 0 {
		if err := r.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return 0, nil, err
		}
		defer func() {
			_ = r.conn.SetReadDeadline(time.Time{})
		}()
	}
	return r.conn.ReadFromUDP(buf)
}

// SendTo allows the receiver socket to send datagrams (e.g. unicast recovery requests).
func (r *Receiver) SendTo(payload []byte, addr *net.UDPAddr) error {
	if r.conn == nil {
		return errors.New("receiver closed")
	}
	_, err := r.conn.WriteToUDP(payload, addr)
	return err
}

func (r *Receiver) LocalAddr() net.Addr {
	if r.conn == nil {
		return nil
	}
	return r.conn.LocalAddr()
}

func (r *Receiver) GroupAddr() *net.UDPAddr {
	return r.groupAddr
}

// Interface returns the network interface joined, or nil if default.
func (r *Receiver) Interface() *net.Interface {
	return r.ifi
}

func (r *Receiver) Conn() *net.UDPConn {
	return r.conn
}

func (r *Receiver) SetReadDeadline(t time.Time) error {
	if r.conn == nil {
		return errors.New("receiver closed")
	}
	return r.conn.SetReadDeadline(t)
}

func (r *Receiver) Close() error {
	if r.conn == nil {
		return nil
	}
	if err := r.conn.Close(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// ParseGroupAddress parses a multicast address string into *net.UDPAddr.
// If port is omitted in the string, defaultPort is used (or DefaultGroupPort if <= 0).
func ParseGroupAddress(group string, defaultPort int) (*net.UDPAddr, error) {
	if defaultPort <= 0 {
		defaultPort = DefaultGroupPort
	}
	group = strings.TrimSpace(group)
	if group == "" {
		group = fmt.Sprintf("%s:%d", DefaultGroupIP, defaultPort)
	}

	var host, portStr string
	if strings.Contains(group, ":") {
		var err error
		host, portStr, err = net.SplitHostPort(group)
		if err != nil {
			return nil, fmt.Errorf("invalid group format %q: %w", group, err)
		}
	} else {
		host = group
		portStr = strconv.Itoa(defaultPort)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address %q", host)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("only IPv4 multicast is supported (got %q)", host)
	}
	if !ip4.IsMulticast() {
		return nil, fmt.Errorf("IP address %s is not in IPv4 multicast range (224.0.0.0/4)", host)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %q", portStr)
	}

	return &net.UDPAddr{IP: ip4, Port: port}, nil
}

// ResolveInterface resolves an interface by name or IP.
// The name "loopback" selects the local loopback interface on any supported host.
// If nameOrIP is empty, nil interface and nil IP are returned (system default).
func ResolveInterface(nameOrIP string) (*net.Interface, net.IP, error) {
	nameOrIP = strings.TrimSpace(nameOrIP)
	if nameOrIP == "" {
		return nil, nil, nil
	}

	if strings.EqualFold(nameOrIP, "loopback") {
		return FindLoopbackInterface()
	}

	ifi, err := net.InterfaceByName(nameOrIP)
	if err == nil {
		ip, err := InterfaceIPv4(ifi)
		if err != nil {
			return nil, nil, fmt.Errorf("interface %s has no IPv4 address: %w", nameOrIP, err)
		}
		return ifi, ip, nil
	}

	targetIP := net.ParseIP(nameOrIP)
	if targetIP != nil && targetIP.To4() != nil {
		targetIPv4 := targetIP.To4()
		ifaces, err := net.Interfaces()
		if err != nil {
			return nil, nil, err
		}
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP.To4()
				case *net.IPAddr:
					ip = v.IP.To4()
				}
				if ip != nil && ip.Equal(targetIPv4) {
					return &iface, ip, nil
				}
			}
		}
		return nil, nil, fmt.Errorf("no network interface found with IP %s", nameOrIP)
	}

	return nil, nil, fmt.Errorf("unknown network interface %q", nameOrIP)
}

// FindLoopbackInterface finds the first active loopback network interface.
func FindLoopbackInterface() (*net.Interface, net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 && ifi.Flags&net.FlagUp != 0 {
			ip, err := InterfaceIPv4(&ifi)
			if err == nil {
				return &ifi, ip, nil
			}
		}
	}
	return nil, nil, errors.New("no active IPv4 loopback interface found")
}

// InterfaceIPv4 extracts the first IPv4 address configured on an interface.
func InterfaceIPv4(ifi *net.Interface) (net.IP, error) {
	if ifi == nil {
		return nil, errors.New("nil interface")
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP.To4()
		case *net.IPAddr:
			ip = v.IP.To4()
		}
		if ip != nil {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address found on interface %s", ifi.Name)
}
