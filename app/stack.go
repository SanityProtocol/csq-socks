//go:build windows || darwin

package main

// The other end of the client's port in up, where the system gives a normal user no interface: a TCP/IP stack in this program.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// openStack: the tunnel's address and DNS on a stack of our own, its packets to and from the client's port; what dials through it
func openStack(tip netip.Addr, dns []netip.Addr, mtu, cport int) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{tip}, dns, mtu)
	if err != nil {
		return nil, fmt.Errorf("Сетевой стек: %v", err)
	}
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cport})
	if err != nil {
		return nil, fmt.Errorf("Порт клиента: %v", err)
	}
	uc.SetReadBuffer(1 << 20)
	uc.SetWriteBuffer(1 << 20)
	go func() { // stack → client
		bufs, sizes := [][]byte{make([]byte, 65535)}, []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				uc.Write(bufs[i][:sizes[i]])
			}
		}
	}()
	go func() { // client → stack
		buf := make([]byte, 65535)
		for {
			n, err := uc.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				// the client not listening yet answers ICMP port unreachable, which Windows reports here
				time.Sleep(50 * time.Millisecond)
				continue
			}
			dev.Write([][]byte{buf[:n]}, 0)
		}
	}()
	return tnet.DialContext, nil
}
