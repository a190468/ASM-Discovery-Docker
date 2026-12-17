package discovery

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Descrição UPnP (UPnP Device Architecture 2.0 §2): o XML do LOCATION traz o
// nome amigável, o fabricante, o modelo e o tipo do aparelho. Como no original
// (DeviceScanner.HandleDescription), o XML só é buscado no próprio aparelho que
// respondeu ao M-SEARCH: LOCATION apontando para outro IP é ignorado, para uma
// resposta forjada não fazer o agente buscar URLs arbitrárias.

const (
	upnpFetchTimeout  = 3 * time.Second
	upnpMaxBody       = 256 << 10
	upnpMaxConcurrent = 8
	upnpMaxField      = 128
)

// HTTPGetFunc busca uma URL e devolve o corpo (até o limite de quem chama).
type HTTPGetFunc func(ctx context.Context, url string) ([]byte, error)

// defaultHTTPGet faz GET direto ao aparelho: sem proxy (a LAN não passa pelo
// proxy do host), sem seguir redirecionamento e com corpo limitado.
func defaultHTTPGet() HTTPGetFunc {
	client := &http.Client{
		Timeout: upnpFetchTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: upnpFetchTimeout}).DialContext,
			ResponseHeaderTimeout: upnpFetchTimeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, u string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "asm-agent")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, upnpMaxBody))
	}
}

// descriptionURL valida o LOCATION: http, host igual ao IP que respondeu.
func descriptionURL(src netip.Addr, location string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil || u.Scheme != "http" || u.User != nil {
		return "", false
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || host.Unmap() != src {
		return "", false
	}
	return u.String(), true
}

type upnpDescription struct {
	Device struct {
		DeviceType   string `xml:"deviceType"`
		FriendlyName string `xml:"friendlyName"`
		Manufacturer string `xml:"manufacturer"`
		ModelName    string `xml:"modelName"`
		ModelNumber  string `xml:"modelNumber"`
	} `xml:"device"`
}

// parseDescription lê o aparelho raiz do XML. encoding/xml não resolve
// entidades externas, então XML hostil não lê arquivos nem faz requisições.
func parseDescription(body []byte, info *proto.SSDPInfo) error {
	var d upnpDescription
	if err := xml.Unmarshal(body, &d); err != nil {
		return err
	}
	dev := d.Device
	if dev.DeviceType == "" && dev.FriendlyName == "" && dev.Manufacturer == "" && dev.ModelName == "" {
		return errors.New("XML sem <device>")
	}
	info.DeviceType = cleanField(dev.DeviceType)
	info.FriendlyName = cleanField(dev.FriendlyName)
	info.Manufacturer = cleanField(dev.Manufacturer)
	info.ModelName = cleanField(dev.ModelName)
	info.ModelNumber = cleanField(dev.ModelNumber)
	return nil
}

// cleanField tira controles e espaços extras e limita o tamanho: o texto vem do
// aparelho e vai para a UI.
func cleanField(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if r := []rune(s); len(r) > upnpMaxField {
		s = string(r[:upnpMaxField])
	}
	return s
}

// fetchDescriptions busca, em paralelo e com limite, o XML de cada aparelho
// SSDP com LOCATION válido. Falhas viram avisos de depuração, não erro: o
// aparelho continua no resultado só com os cabeçalhos do M-SEARCH.
func fetchDescriptions(ctx context.Context, get HTTPGetFunc, infos map[netip.Addr]*proto.SSDPInfo,
	keep func(netip.Addr) bool, logf func(msg string, args ...any)) {
	sem := make(chan struct{}, upnpMaxConcurrent)
	var wg sync.WaitGroup
	for ip, info := range infos {
		if !keep(ip) {
			continue
		}
		u, ok := descriptionURL(ip, info.Location)
		if !ok {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Go(func() {
			defer func() { <-sem }()
			fctx, cancel := context.WithTimeout(ctx, upnpFetchTimeout)
			defer cancel()
			body, err := get(fctx, u)
			if err == nil {
				err = parseDescription(body, info)
			}
			if err != nil {
				logf("descrição UPnP não lida", "ip", ip, "url", u, "err", err)
			}
		})
	}
	wg.Wait()
}
