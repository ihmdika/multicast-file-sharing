// Command probe provides a minimal CLI tool to send or receive multicast
// datagrams for testing and verification purposes.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ihmdika/multicast-file-sharing/internal/transport"
)

func main() {
	mode := flag.String("mode", "", "Operation mode: send or recv")
	group := flag.String("group", "239.0.0.1:5000", "Multicast group address (IP:port)")
	iface := flag.String("iface", "", "Network interface name or IP (e.g. lo0, loopback)")
	msg := flag.String("msg", "probe-ping", "Message payload to send (send mode)")
	timeout := flag.Duration("timeout", 5*time.Second, "Read timeout (recv mode)")
	count := flag.Int("count", 1, "Number of datagrams to receive before exiting (recv mode)")
	readyToken := flag.String("ready", "READY", "Token printed when receiver is listening")
	ttl := flag.Int("ttl", 1, "Multicast TTL")
	loopback := flag.Bool("loopback", true, "Enable multicast loopback")

	flag.Parse()

	cfg := transport.Config{
		Group:     *group,
		Interface: *iface,
		Loopback:  loopback,
		TTL:       *ttl,
	}

	switch *mode {
	case "recv":
		rcv, err := transport.NewReceiver(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe recv init error: %v\n", err)
			os.Exit(1)
		}
		defer rcv.Close()

		// Signal to the driving test harness that the socket is bound and joined
		fmt.Println(*readyToken)
		_ = os.Stdout.Sync()

		buf := make([]byte, 65536)
		for i := 0; i < *count; i++ {
			n, src, err := rcv.ReceiveWithTimeout(buf, *timeout)
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe recv error on datagram %d: %v\n", i+1, err)
				os.Exit(2)
			}
			fmt.Printf("RECEIVED:%s\n", string(buf[:n]))
			fmt.Fprintf(os.Stderr, "probe received %d bytes from %v\n", n, src)
			_ = os.Stdout.Sync()
		}

	case "send":
		snd, err := transport.NewSender(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe send init error: %v\n", err)
			os.Exit(1)
		}
		defer snd.Close()

		if err := snd.Send([]byte(*msg)); err != nil {
			fmt.Fprintf(os.Stderr, "probe send error: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("SENT:%s\n", *msg)
		_ = os.Stdout.Sync()

	default:
		fmt.Fprintf(os.Stderr, "invalid mode %q: must be send or recv\n", *mode)
		flag.Usage()
		os.Exit(1)
	}
}
