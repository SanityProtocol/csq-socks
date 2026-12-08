// csqs-socks: the SOCKS5 server of `csq-socks up` on Linux (no auth, CONNECT only). csq-socks opens the listening
// socket in the host namespace on 127.0.0.1:PORT and starts this program inside netns csqs, unprivileged, with that
// socket as fd $CSQS_FD — so every outbound connect and every name lookup (socks5h) goes through the csqtt tunnel's TUN.
// $CSQS_DNS (csq-socks set -dns): tls://IP[:PORT][#NAME] or https://URL — names are then looked up there by DoT or DoH,
// inside the tunnel too, over one kept connection; otherwise by the netns resolv.conf, which also resolves a DoH URL's
// own host. It prints "serving" once it accepts: csq-socks waits for that line.
//
// release.sh builds it together with ../windows/socks.go and ../windows/resolve.go, one copy of the SOCKS server and
// the DoT/DoH resolver for both platforms, as a static linux/amd64 binary: CGO_ENABLED=0, the standard library only.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
)

func main() {
	fd, err := strconv.Atoi(os.Getenv("CSQS_FD"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "csqs-socks: no listening socket in CSQS_FD")
		os.Exit(2)
	}
	f := os.NewFile(uintptr(fd), "listener")
	ls, err := net.FileListener(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "csqs-socks:", err)
		os.Exit(1)
	}
	// no TCP keepalive (Go's default probes an idle connection every 15 s): an idle connection sends nothing through
	// the tunnel, as with the Python server this replaces
	d := net.Dialer{KeepAlive: -1}
	dial := func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	if spec := os.Getenv("CSQS_DNS"); spec != "" {
		r := newResolver(spec, d.DialContext)
		go r.warm()
		dial = r.dial
	}
	fmt.Println("csqs-socks: serving on", ls.Addr())
	serveSocks(ls, dial)
}
