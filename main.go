// gorecon - minimal pentest recon tool (standard library only).
// Use ONLY against targets you are authorized to test.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- result types ----------

type PortResult struct {
	Port   int    `json:"port"`
	Banner string `json:"banner,omitempty"`
}

type HTTPResult struct {
	URL      string            `json:"url"`
	Status   int               `json:"status"`
	Title    string            `json:"title,omitempty"`
	Server   string            `json:"server,omitempty"`
	Headers  map[string]string `json:"interesting_headers,omitempty"`
	Redirect string            `json:"redirect,omitempty"`
}

type TLSResult struct {
	Port     int      `json:"port"`
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	SANs     []string `json:"sans,omitempty"`
	NotAfter string   `json:"not_after"`
	Version  string   `json:"tls_version"`
}

type HostReport struct {
	Host  string       `json:"host"`
	IPs   []string     `json:"ips"`
	Ports []PortResult `json:"open_ports"`
	HTTP  []HTTPResult `json:"http,omitempty"`
	TLS   []TLSResult  `json:"tls,omitempty"`
}

type Report struct {
	Target     string       `json:"target"`
	StartedAt  string       `json:"started_at"`
	DurationMs int64        `json:"duration_ms"`
	DNS        DNSInfo      `json:"dns"`
	Subdomains []string     `json:"subdomains,omitempty"`
	Hosts      []HostReport `json:"hosts"`
}

type DNSInfo struct {
	A     []string `json:"a,omitempty"`
	CNAME string   `json:"cname,omitempty"`
	MX    []string `json:"mx,omitempty"`
	NS    []string `json:"ns,omitempty"`
	TXT   []string `json:"txt,omitempty"`
}

// ---------- config ----------

type Config struct {
	Target     string
	Ports      []int
	Wordlist   string
	Threads    int
	Timeout    time.Duration
	JSONOut    string
	Authorized bool
	NoHTTP     bool
}

var defaultPorts = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3000,3306,3389,5000,5432,5900,6379,8000,8080,8443,8888,9200,27017"

func parsePorts(s string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			b := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(b[0])
			hi, err2 := strconv.Atoi(b[1])
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			for p := lo; p <= hi; p++ {
				seen[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// ---------- DNS ----------

func dnsLookup(ctx context.Context, host string) DNSInfo {
	r := net.DefaultResolver
	var info DNSInfo
	if ips, err := r.LookupHost(ctx, host); err == nil {
		info.A = ips
	}
	if c, err := r.LookupCNAME(ctx, host); err == nil && strings.TrimSuffix(c, ".") != host {
		info.CNAME = c
	}
	if mx, err := r.LookupMX(ctx, host); err == nil {
		for _, m := range mx {
			info.MX = append(info.MX, fmt.Sprintf("%s (pref %d)", m.Host, m.Pref))
		}
	}
	if ns, err := r.LookupNS(ctx, host); err == nil {
		for _, n := range ns {
			info.NS = append(info.NS, n.Host)
		}
	}
	if txt, err := r.LookupTXT(ctx, host); err == nil {
		info.TXT = txt
	}
	return info
}

// wildcardIPs detects wildcard DNS so brute-force results aren't all false positives.
func wildcardIPs(ctx context.Context, domain string) map[string]bool {
	w := map[string]bool{}
	probe := fmt.Sprintf("gorecon-%d.%s", time.Now().UnixNano(), domain)
	if ips, err := net.DefaultResolver.LookupHost(ctx, probe); err == nil {
		for _, ip := range ips {
			w[ip] = true
		}
	}
	return w
}

func bruteSubdomains(ctx context.Context, domain, wordlist string, threads int) ([]string, error) {
	f, err := os.Open(wordlist)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	wild := wildcardIPs(ctx, domain)
	if len(wild) > 0 {
		fmt.Fprintf(os.Stderr, "[!] wildcard DNS detected (%d IPs); filtering matches\n", len(wild))
	}

	jobs := make(chan string)
	var mu sync.Mutex
	var found []string
	var wg sync.WaitGroup

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sub := range jobs {
				fqdn := sub + "." + domain
				ips, err := net.DefaultResolver.LookupHost(ctx, fqdn)
				if err != nil || len(ips) == 0 {
					continue
				}
				allWild := len(wild) > 0
				for _, ip := range ips {
					if !wild[ip] {
						allWild = false
						break
					}
				}
				if allWild {
					continue
				}
				mu.Lock()
				found = append(found, fqdn)
				mu.Unlock()
				fmt.Fprintf(os.Stderr, "[+] subdomain %s -> %s\n", fqdn, strings.Join(ips, ","))
			}
		}()
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		jobs <- strings.ToLower(w)
	}
	close(jobs)
	wg.Wait()
	sort.Strings(found)
	return found, sc.Err()
}

// ---------- port scan ----------

func grabBanner(conn net.Conn, timeout time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	b := strings.TrimSpace(string(buf[:n]))
	// keep printable ASCII only
	b = strings.Map(func(r rune) rune {
		if r >= 32 && r < 127 {
			return r
		}
		return ' '
	}, b)
	return b
}

func scanPorts(host string, ports []int, threads int, timeout time.Duration) []PortResult {
	jobs := make(chan int)
	var mu sync.Mutex
	var open []PortResult
	var wg sync.WaitGroup

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				addr := net.JoinHostPort(host, strconv.Itoa(p))
				conn, err := net.DialTimeout("tcp", addr, timeout)
				if err != nil {
					continue
				}
				banner := grabBanner(conn, timeout)
				conn.Close()
				mu.Lock()
				open = append(open, PortResult{Port: p, Banner: banner})
				mu.Unlock()
				fmt.Fprintf(os.Stderr, "[+] %s open\n", addr)
			}
		}()
	}
	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open
}

// ---------- HTTP / TLS ----------

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

var interesting = []string{
	"X-Powered-By", "X-AspNet-Version", "X-Generator", "Via",
	"Strict-Transport-Security", "Content-Security-Policy",
	"X-Frame-Options", "Access-Control-Allow-Origin", "Set-Cookie",
}

func probeHTTP(host string, port int, timeout time.Duration) []HTTPResult {
	client := &http.Client{
		Timeout: timeout * 3,
		Transport: &http.Transport{
			// Recon must see self-signed/expired certs; we report them, not trust them.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Proxy:           nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var out []HTTPResult
	for _, scheme := range []string{"https", "http"} {
		u := fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "gorecon/1.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()

		r := HTTPResult{URL: u, Status: resp.StatusCode, Server: resp.Header.Get("Server"),
			Redirect: resp.Header.Get("Location"), Headers: map[string]string{}}
		if m := titleRe.FindSubmatch(body); m != nil {
			r.Title = strings.Join(strings.Fields(string(m[1])), " ")
		}
		for _, h := range interesting {
			if v := resp.Header.Get(h); v != "" {
				r.Headers[h] = v
			}
		}
		out = append(out, r)
		break // first scheme that answers wins
	}
	return out
}

var tlsVersions = map[uint16]string{
	tls.VersionTLS10: "TLS1.0", tls.VersionTLS11: "TLS1.1",
	tls.VersionTLS12: "TLS1.2", tls.VersionTLS13: "TLS1.3",
}

func probeTLS(host string, port int, timeout time.Duration) *TLSResult {
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)),
		&tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err != nil {
		return nil
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	c := st.PeerCertificates[0]
	return &TLSResult{
		Port: port, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		SANs: c.DNSNames, NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		Version: tlsVersions[st.Version],
	}
}

// ---------- orchestration ----------

func reconHost(host string, cfg Config) HostReport {
	hr := HostReport{Host: host}
	if ips, err := net.LookupHost(host); err == nil {
		hr.IPs = ips
	}
	hr.Ports = scanPorts(host, cfg.Ports, cfg.Threads, cfg.Timeout)
	if cfg.NoHTTP {
		return hr
	}
	for _, p := range hr.Ports {
		if t := probeTLS(host, p.Port, cfg.Timeout); t != nil {
			hr.TLS = append(hr.TLS, *t)
		}
		hr.HTTP = append(hr.HTTP, probeHTTP(host, p.Port, cfg.Timeout)...)
	}
	return hr
}

func main() {
	var cfg Config
	var ports string
	flag.StringVar(&cfg.Target, "t", "", "target domain or IP (required)")
	flag.StringVar(&ports, "p", defaultPorts, "ports: list and/or ranges, e.g. 22,80,8000-8100")
	flag.StringVar(&cfg.Wordlist, "w", "", "subdomain wordlist (optional; domains only)")
	flag.IntVar(&cfg.Threads, "c", 100, "concurrency")
	flag.DurationVar(&cfg.Timeout, "timeout", 1500*time.Millisecond, "per-connection timeout")
	flag.StringVar(&cfg.JSONOut, "o", "", "write JSON report to file")
	flag.BoolVar(&cfg.NoHTTP, "no-http", false, "skip HTTP/TLS probing")
	flag.BoolVar(&cfg.Authorized, "authorized", false, "confirm you have written permission to test the target")
	flag.Parse()

	if cfg.Target == "" {
		flag.Usage()
		os.Exit(2)
	}
	if !cfg.Authorized {
		fmt.Fprintln(os.Stderr, "refusing to run: pass -authorized to confirm you have permission to test this target")
		os.Exit(2)
	}
	var err error
	if cfg.Ports, err = parsePorts(ports); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	rep := Report{Target: cfg.Target, StartedAt: start.UTC().Format(time.RFC3339)}
	isIP := net.ParseIP(cfg.Target) != nil

	if !isIP {
		fmt.Fprintln(os.Stderr, "[*] DNS records")
		rep.DNS = dnsLookup(ctx, cfg.Target)
		if cfg.Wordlist != "" {
			fmt.Fprintln(os.Stderr, "[*] subdomain brute-force")
			if rep.Subdomains, err = bruteSubdomains(ctx, cfg.Target, cfg.Wordlist, cfg.Threads); err != nil {
				fmt.Fprintln(os.Stderr, "wordlist error:", err)
			}
		}
	}

	hosts := append([]string{cfg.Target}, rep.Subdomains...)
	for _, h := range hosts {
		fmt.Fprintf(os.Stderr, "[*] scanning %s (%d ports)\n", h, len(cfg.Ports))
		rep.Hosts = append(rep.Hosts, reconHost(h, cfg))
	}
	rep.DurationMs = time.Since(start).Milliseconds()

	printSummary(rep)
	if cfg.JSONOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(cfg.JSONOut, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write error:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[*] JSON report: %s\n", cfg.JSONOut)
	}
}

func printSummary(r Report) {
	fmt.Printf("\n=== gorecon: %s (%dms) ===\n", r.Target, r.DurationMs)
	if len(r.DNS.A) > 0 {
		fmt.Printf("A:   %s\n", strings.Join(r.DNS.A, ", "))
	}
	if r.DNS.CNAME != "" {
		fmt.Printf("CNAME: %s\n", r.DNS.CNAME)
	}
	if len(r.DNS.NS) > 0 {
		fmt.Printf("NS:  %s\n", strings.Join(r.DNS.NS, ", "))
	}
	if len(r.DNS.MX) > 0 {
		fmt.Printf("MX:  %s\n", strings.Join(r.DNS.MX, ", "))
	}
	for _, h := range r.Hosts {
		fmt.Printf("\n[%s] %s\n", h.Host, strings.Join(h.IPs, ", "))
		for _, p := range h.Ports {
			line := fmt.Sprintf("  %-6d open", p.Port)
			if p.Banner != "" {
				b := p.Banner
				if len(b) > 60 {
					b = b[:60] + "..."
				}
				line += "  " + b
			}
			fmt.Println(line)
		}
		for _, x := range h.HTTP {
			fmt.Printf("  HTTP %s -> %d  title=%q server=%q\n", x.URL, x.Status, x.Title, x.Server)
		}
		for _, t := range h.TLS {
			fmt.Printf("  TLS  :%d %s  CN/subject=%s  expires=%s  SANs=%v\n", t.Port, t.Version, t.Subject, t.NotAfter, t.SANs)
		}
	}
}