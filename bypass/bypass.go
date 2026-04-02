package bypass

import (
	"bufio"
	"net"
	"os"
	"strings"
)

type List struct {
	domains []string
	ips     []net.IP
	cidrs   []*net.IPNet
}

func Parse(filePath, csvList string) (*List, error) {
	l := &List{}

	if filePath != "" {
		f, err := os.Open(filePath)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			l.addEntry(strings.TrimSpace(scanner.Text()))
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}

	if csvList != "" {
		for _, entry := range strings.Split(csvList, ",") {
			l.addEntry(strings.TrimSpace(entry))
		}
	}

	return l, nil
}

func (l *List) addEntry(entry string) {
	if entry == "" || strings.HasPrefix(entry, "#") {
		return
	}

	// CIDR
	if strings.Contains(entry, "/") {
		_, cidr, err := net.ParseCIDR(entry)
		if err == nil {
			l.cidrs = append(l.cidrs, cidr)
			return
		}
	}

	// IP
	if ip := net.ParseIP(entry); ip != nil {
		l.ips = append(l.ips, ip)
		return
	}

	// Domain (exact or glob like *.example.com)
	l.domains = append(l.domains, strings.ToLower(entry))
}

func (l *List) Contains(host string) bool {
	if l == nil {
		return false
	}

	// Strip port
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	// Check as IP
	if ip := net.ParseIP(host); ip != nil {
		for _, entry := range l.ips {
			if entry.Equal(ip) {
				return true
			}
		}
		for _, cidr := range l.cidrs {
			if cidr.Contains(ip) {
				return true
			}
		}
		return false
	}

	// Check as domain
	host = strings.ToLower(host)
	for _, d := range l.domains {
		if d == host {
			return true
		}
		// Glob: *.example.com matches foo.example.com
		if strings.HasPrefix(d, "*.") {
			suffix := d[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && host != d[2:] {
				return true
			}
		}
	}

	return false
}
