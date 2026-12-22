//go:build linux

package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"golang.org/x/sys/unix"
)

// SystemNet acessa a rede do host. Interfaces de container e virtualização
// local (docker0, br-<id> do compose, veth…) ficam de fora: proto.IsVirtualInterface.
// Requer network_mode: host e CAP_NET_RAW
// (só o ARP sweep usa socket raw; o resto é UDP comum em porta efêmera).
type SystemNet struct {
	// ProcNet padrão: /proc/net (no container com network_mode: host, é o
	// namespace de rede do host).
	ProcNet string
	// Skip: interfaces que a varredura ignora (guest_interfaces da política
	// local: a rede de visitantes não entra no inventário da principal).
	Skip []string
	// Only: se não vazio, só estas interfaces entram (ASM_AGENT_SCOPES).
	Only []string
}

func (s SystemNet) procNet(name string) string {
	dir := s.ProcNet
	if dir == "" {
		dir = "/proc/net"
	}
	return dir + "/" + name
}

func (s SystemNet) Interfaces() ([]Iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	vlans := map[string]int{}
	if f, err := os.Open(s.procNet("vlan/config")); err == nil {
		vlans = parseProcNetVLAN(f)
		_ = f.Close()
	}
	var out []Iface
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 ||
			ifi.Flags&net.FlagBroadcast == 0 || len(ifi.HardwareAddr) != 6 ||
			proto.IsVirtualInterface(ifi.Name) || slices.Contains(s.Skip, ifi.Name) ||
			(len(s.Only) > 0 && !slices.Contains(s.Only, ifi.Name)) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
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
			out = append(out, Iface{Name: ifi.Name, Index: ifi.Index, MAC: ifi.HardwareAddr,
				Addr: p.Addr(), Prefix: p.Masked(), VLAN: vlanID(ifi.Name, vlans)})
		}
	}
	return out, nil
}

func (s SystemNet) ARPTable() ([]ARPEntry, error) {
	f, err := os.Open(s.procNet("arp"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseProcNetARP(f)
}

func (s SystemNet) DefaultRoutes() ([]Route, error) {
	f, err := os.Open(s.procNet("route"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseProcNetRoute(f)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// arpKey identifica uma resposta ARP: quem respondeu e por qual IP.
type arpKey struct {
	ip  netip.Addr
	mac string
}

func (SystemNet) ARPSweep(ctx context.Context, ifc Iface, targets []netip.Addr, interval, wait time.Duration) ([]ARPEntry, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ARP)))
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("socket AF_PACKET negado (falta CAP_NET_RAW?): %w", err)
		}
		return nil, fmt.Errorf("socket AF_PACKET: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifc.Index}); err != nil {
		return nil, fmt.Errorf("bind em %s: %w", ifc.Name, err)
	}
	tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}

	bcast := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifc.Index, Halen: 6}
	copy(bcast.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})

	// O emissor usa o fd cru: ele precisa terminar antes do Close, senão poderia
	// escrever num número de fd já reaproveitado por outro socket.
	ctx, cancel := context.WithCancel(ctx)
	sendDone := make(chan error, 1)
	senderFinished := false
	defer func() {
		cancel()
		if !senderFinished {
			<-sendDone //nolint:errcheck // o erro do emissor já não importa aqui
		}
	}()
	go func() {
		t := time.NewTicker(max(interval, time.Millisecond))
		defer t.Stop()
		for _, ip := range targets {
			if err := unix.Sendto(fd, marshalARPRequest(ifc.MAC, ifc.Addr, ip), 0, bcast); err != nil {
				sendDone <- fmt.Errorf("enviar ARP para %s: %w", ip, err)
				return
			}
			select {
			case <-ctx.Done():
				sendDone <- ctx.Err()
				return
			case <-t.C:
			}
		}
		sendDone <- nil
	}()

	var (
		out      []ARPEntry
		seen     = map[arpKey]bool{}
		deadline time.Time
		sendErr  error
		buf      = make([]byte, 128)
	)
	for {
		if deadline.IsZero() {
			select {
			case sendErr = <-sendDone:
				senderFinished = true
				deadline = time.Now().Add(wait)
			default:
			}
		} else if time.Now().After(deadline) {
			break
		}
		if ctx.Err() != nil {
			break
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return out, err
		}
		p, err := parseARP(buf[:n])
		if err != nil || p.SenderIP == ifc.Addr || isZero(p.SenderMAC) || !p.SenderIP.IsValid() || p.SenderIP.IsUnspecified() {
			continue
		}
		// Um IP pode ser respondido por mais de uma placa: guarda cada par.
		if k := (arpKey{p.SenderIP, p.SenderMAC.String()}); !seen[k] {
			seen[k] = true
			out = append(out, ARPEntry{IP: p.SenderIP, MAC: p.SenderMAC, Device: ifc.Name})
		}
	}
	return out, sendErr
}

func (SystemNet) UDPExchange(ctx context.Context, ifc Iface, ex Exchange) ([]Packet, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			mreq := &unix.IPMreqn{Ifindex: int32(ifc.Index)} //nolint:gosec // índice de interface cabe em int32
			if serr = unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, mreq); serr != nil {
				return
			}
			if ex.TTL > 0 {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, ex.TTL)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(ifc.Addr, 0).String())
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	defer func() { _ = conn.Close() }()

	go func() {
		for i, d := range ex.Out {
			if i > 0 && ex.Gap > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(ex.Gap):
				}
			}
			_, err := conn.WriteToUDPAddrPort(d.Payload, d.Dst)
			switch {
			case err != nil && ex.OnSendError != nil:
				ex.OnSendError(i, err)
			case err == nil && ex.OnSent != nil:
				ex.OnSent(i, time.Now())
			}
		}
	}()
	total := time.Duration(len(ex.Out))*ex.Gap + ex.Wait
	deadline := time.Now().Add(total)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)

	var out []Packet
	buf := make([]byte, 9000)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return out, nil
			}
			return out, err
		}
		out = append(out, Packet{Src: src.Addr().Unmap(), Payload: append([]byte(nil), buf[:n]...), At: time.Now()})
	}
}
