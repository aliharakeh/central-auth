package apply

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"central-auth/internal/config"
)

// ErrSkipped means that this user may not look.
var ErrSkipped = errors.New("this user cannot read it (normal with certbot)")

// Exposed tries the app's port on every non-loopback address of this host.
func Exposed(upstream string) error {
	u, err := url.Parse(upstream)
	if err != nil {
		return err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
			continue
		}
		target := net.JoinHostPort(n.IP.String(), u.Port())
		if c, err := net.DialTimeout("tcp", target, 300*time.Millisecond); err == nil {
			c.Close()
			return fmt.Errorf("port answers on %s; make the app listen on 127.0.0.1 only", target)
		}
	}
	return nil
}

// Certificate checks that every host is on the certificate and that it is renewed.
func Certificate(cfg *config.Config) error {
	b, err := os.ReadFile(cfg.TLS.Certificate)
	if errors.Is(err, os.ErrPermission) {
		return ErrSkipped
	}
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("not a PEM file")
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	for _, h := range cfg.Hosts() {
		if err := crt.VerifyHostname(h); err != nil {
			return err
		}
	}
	// Certificates for IP addresses last under a week, so 10 days cannot be
	// the limit for every certificate.
	limit := min(10*24*time.Hour, crt.NotAfter.Sub(crt.NotBefore)/3)
	if left := time.Until(crt.NotAfter); left < limit {
		return fmt.Errorf("expires %s; check that renewal works", crt.NotAfter.Format(time.DateOnly))
	}
	return nil
}
