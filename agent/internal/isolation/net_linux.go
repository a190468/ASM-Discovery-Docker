//go:build linux

package isolation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"golang.org/x/sys/unix"
)

// SystemNet usa a rede do host (network_mode: host e CAP_NET_RAW).
type SystemNet struct {
	discovery.SystemNet
}

func (SystemNet) Interface(name string) (discovery.Iface, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil || ifi.Flags&net.FlagUp == 0 {
		return discovery.Iface{}, fmt.Errorf("%s: %w", name, ErrDown)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return discovery.Iface{}, fmt.Errorf("%s: %w", name, err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		p, err := netip.ParsePrefix(ipn.String())
		if err != nil || !p.Addr().Is4() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		return discovery.Iface{Name: ifi.Name, Index: ifi.Index, MAC: ifi.HardwareAddr, Addr: p.Addr(), Prefix: p.Masked()}, nil
	}
	return discovery.Iface{}, fmt.Errorf("%s: %w", name, ErrNoAddress)
}

// SSID lê o nome do Wi-Fi pelo nl80211 (leitura sem privilégio).
func (SystemNet) SSID(ifc discovery.Iface) string { return wifiSSID(ifc.Index) }

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (SystemNet) Exchange(ctx context.Context, ifc discovery.Iface, frames []Frame, interval, wait time.Duration) ([][]byte, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("socket AF_PACKET negado (falta CAP_NET_RAW?): %w", err)
		}
		return nil, fmt.Errorf("socket AF_PACKET: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	// Sem prender a leitura a ifc: com as duas redes na mesma faixa, o host
	// responde por ARP pelos dois IPs e a resposta do alvo pode chegar pela
	// interface principal. parseReply só aceita o que responde a este teste.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP)}); err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	// Envio e leitura no mesmo laço (sem goroutine escrevendo no fd).
	var out [][]byte
	var sendErr error
	buf := make([]byte, 2048)
	next := time.Now()
	deadline := time.Time{}
	i := 0
	for ctx.Err() == nil {
		for i < len(frames) && !time.Now().Before(next) {
			f := frames[i]
			to := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifc.Index, Halen: 6}
			copy(to.Addr[:], f.DstMAC)
			if err := unix.Sendto(fd, f.Packet, 0, to); err != nil && sendErr == nil {
				sendErr = fmt.Errorf("enviar por %s: %w", ifc.Name, err)
			}
			i++
			next = next.Add(interval)
			if i == len(frames) {
				deadline = time.Now().Add(wait)
			}
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			break
		}
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				time.Sleep(time.Millisecond)
				continue
			}
			return out, err
		}
		// Só o que chegou de fora (não os próprios envios).
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
	return out, sendErr
}
