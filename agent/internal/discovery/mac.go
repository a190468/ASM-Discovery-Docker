package discovery

import (
	"fmt"
	"net"
	"strings"
)

// FormatMAC devolve o MAC em minúsculo, separado por ":". MAC inválido ou nulo
// vira "".
func FormatMAC(hw net.HardwareAddr) string {
	if len(hw) != 6 || isZero(hw) {
		return ""
	}
	return strings.ToLower(hw.String())
}

// ParseMAC aceita "aa:bb:cc:dd:ee:ff", "aa-bb-..." e "aabb.ccdd.eeff".
func ParseMAC(s string) (net.HardwareAddr, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(hw) != 6 {
		return nil, fmt.Errorf("MAC %q não é EUI-48", s)
	}
	return hw, nil
}

// IsLocallyAdministered informa se o bit LAA (segundo bit menos significativo do
// primeiro octeto) está ligado. É o caso dos MACs privados/aleatórios de iOS,
// Android, Windows e macOS, e também de interfaces virtuais.
func IsLocallyAdministered(hw net.HardwareAddr) bool {
	return len(hw) > 0 && hw[0]&0x02 != 0
}

// IsMulticastMAC informa se o bit I/G está ligado (endereço de grupo).
func IsMulticastMAC(hw net.HardwareAddr) bool {
	return len(hw) > 0 && hw[0]&0x01 != 0
}

func isZero(hw net.HardwareAddr) bool {
	for _, b := range hw {
		if b != 0 {
			return false
		}
	}
	return true
}
