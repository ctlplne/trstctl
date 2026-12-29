// SPDX-License-Identifier: BUSL-1.1

// Command panos-standin runs a stand-in Palo Alto firewall with a web server
// behind it, to try an inspection rollout without a firewall. It listens on this
// machine only. The XML API is the part that internal/connector/paloalto/
// paloaltotest models; ASSUMPTIONS.md beside it lists what no firewall has
// confirmed.
//
//	go run ./tools/panos-standin -dir /tmp/standin
//
// It writes api-key, root.pem and the server's certificate into -dir, and reads
// server.pem and server-key.pem from there again whenever they change, as a web
// server does on a renewal.
//
// With -panorama the XML API is a Panorama's that manages two firewalls, which
// clients pass on two addresses (-traffic and -traffic2); each firewall also has
// an API of its own (-firewall1 and -firewall2) for discovery. With -pair two
// firewalls are an active/passive pair behind -traffic (-firewall1 and
// -firewall2 are their management addresses); a line "failover" on standard
// input moves the active role.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/netsec"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	dir := flag.String("dir", "", "folder for the API key and the certificates (required)")
	apiAddr := flag.String("api", "127.0.0.1:64200", "address of the firewall's XML API (plain HTTP, this machine only)")
	trafficAddr := flag.String("traffic", "127.0.0.1:64201", "address that clients connect to, through the firewall")
	serverAddr := flag.String("server", "127.0.0.1:64202", "address of the web server behind it")
	name := flag.String("name", "web.example.test", "name of the web server")
	version := flag.String("version", "11.1.4", "PAN-OS version to behave as")
	panorama := flag.Bool("panorama", false, "a Panorama that manages two firewalls")
	pair := flag.Bool("pair", false, "an active/passive pair of firewalls")
	traffic2 := flag.String("traffic2", "127.0.0.1:64203", "address that clients connect to through the second firewall (-panorama)")
	firewall1 := flag.String("firewall1", "127.0.0.1:64204", "API of the first firewall (-panorama, -pair)")
	firewall2 := flag.String("firewall2", "127.0.0.1:64205", "API of the second firewall (-panorama, -pair)")
	flag.Parse()
	if *dir == "" {
		return fmt.Errorf("name a folder with -dir")
	}
	if *panorama && *pair {
		return fmt.Errorf("choose -panorama or -pair")
	}
	for _, address := range []string{*apiAddr, *trafficAddr, *serverAddr, *traffic2, *firewall1, *firewall2} {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host != "localhost" && !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("%s: the stand-in listens on this machine only", address)
		}
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}

	random, err := crypto.NewTransferPassphrase()
	if err != nil {
		return err
	}
	apiKey := []byte(hex.EncodeToString(random))
	issuer, err := certtest.NewIssuer()
	if err != nil {
		return err
	}
	chain, key, err := issuer.Server(*name)
	if err != nil {
		return err
	}
	for file, content := range map[string][]byte{"api-key": apiKey, "root.pem": issuer.RootPEM, "server.pem": chain, "server-key.pem": key} {
		if err := os.WriteFile(filepath.Join(*dir, file), content, 0o600); err != nil {
			return err
		}
	}

	server, err := infratest.StartEchoServer(*serverAddr, chain, key)
	if err != nil {
		return err
	}
	defer server.Close()
	_, destination, err := net.SplitHostPort(*serverAddr)
	if err != nil {
		return err
	}
	site := site{apiKey: apiKey, chain: chain, key: key, server: server.Addr(), version: *version}
	defer site.close()
	switch {
	case *panorama:
		err = site.panorama(*apiAddr, [2]string{*firewall1, *firewall2}, [2]string{*trafficAddr, *traffic2})
	case *pair:
		err = site.pair([2]string{*firewall1, *firewall2}, *trafficAddr)
	default:
		err = site.single(*apiAddr, *trafficAddr)
	}
	if err != nil {
		return err
	}
	log.Printf("API key       in %s, administrator %q, decryption rule \"inbound-web\"", filepath.Join(*dir, "api-key"), paloaltotest.Administrator)
	log.Printf("clients       trust %s for %s", filepath.Join(*dir, "root.pem"), *name)
	log.Printf("web server    port %s, certificate from %s", destination, filepath.Join(*dir, "server.pem"))
	if *pair {
		go site.readCommands(os.Stdin)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	served, logged := chain, [2]int{}
	for {
		select {
		case <-stop:
			return nil
		case <-tick.C:
		}
		next, errChain := os.ReadFile(filepath.Join(*dir, "server.pem"))      // #nosec G304 -- the folder that the person named (CWE-22)
		nextKey, errKey := os.ReadFile(filepath.Join(*dir, "server-key.pem")) // #nosec G304 -- the folder that the person named (CWE-22)
		if errChain == nil && errKey == nil && !bytes.Equal(next, served) && server.SetCertificate(next, nextKey) == nil {
			served = next
			log.Print("web server: new certificate loaded")
		}
		for i, fw := range site.firewalls {
			for entries := fw.Logs(); logged[i] < len(entries); logged[i]++ {
				e := entries[logged[i]]
				outcome := "inspected"
				if e.Error != "" {
					outcome = e.Error
				}
				log.Printf("decryption log %d: rule %s, %s, serial %s: %s", i+1, e.Rule, e.ServerName, e.Serial, outcome)
			}
		}
	}
}

// site is the firewalls of one stand-in and what they hold.
type site struct {
	apiKey, chain, key []byte
	server, version    string
	firewalls          []*paloaltotest.Server
	closers            []func()
}

func (s *site) close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
}

// serve puts a firewall's or Panorama's XML API on address.
func (s *site) serve(address string, device *paloaltotest.Server) (string, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return "", err
	}
	api := &http.Server{Handler: device.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = api.Serve(listener) }()
	s.closers = append(s.closers, device.Close, func() { _ = api.Close() })
	return "http://" + listener.Addr().String(), nil
}

func (s *site) firewall(address, serial, name string) (*paloaltotest.Server, string, error) {
	fw := paloaltotest.NewDevice(s.apiKey, paloaltotest.Options{Version: s.version, Serial: serial, Hostname: name})
	s.firewalls = append(s.firewalls, fw)
	url, err := s.serve(address, fw)
	return fw, url, err
}

func (s *site) traffic(fw *paloaltotest.Server, address string) (string, error) {
	proxy, bound, err := fw.StartTraffic(address, s.server, "vsys1", "127.0.0.1")
	if err != nil {
		return "", err
	}
	s.closers = append(s.closers, proxy.Close)
	return bound, nil
}

// byHand does what the firewall's administrator did before: import the
// server's certificate and key, and make the decryption rule.
func (s *site) byHand(fw *paloaltotest.Server, url string) error {
	c := paloalto.New(url, s.apiKey)
	defer c.Close()
	if _, err := connector.Run(context.Background(), c, connector.NewHTTPOps(netsec.InsecureLoopbackClient(30*time.Second)),
		connector.NewDeployment("by-hand", s.chain, s.key)); err != nil {
		// A device may echo credential material in its reply.
		return fmt.Errorf("initial certificate import failed, check the local firewall API and server certificate")
	}
	return fw.AddRule(paloaltotest.Administrator, rule("by-hand"))
}

func rule(certificate string) paloaltotest.Rule {
	return paloaltotest.Rule{Name: "inbound-web", Destination: []string{"127.0.0.1"}, Certificates: []string{certificate}, LogSuccess: true}
}

func (s *site) single(apiAddr, trafficAddr string) error {
	fw, url, err := s.firewall(apiAddr, "", "")
	if err != nil {
		return err
	}
	if err := s.byHand(fw, url); err != nil {
		return err
	}
	traffic, err := s.traffic(fw, trafficAddr)
	if err != nil {
		return err
	}
	log.Printf("firewall API  %s", url)
	log.Printf("through it    %s", traffic)
	return nil
}

func (s *site) panorama(apiAddr string, firewalls, traffic [2]string) error {
	pano := paloaltotest.NewDevicePanorama(s.apiKey, paloaltotest.Options{Version: s.version})
	url, err := s.serve(apiAddr, pano)
	if err != nil {
		return err
	}
	serials := []string{"007000000000001", "007000000000002"}
	steps := []func() error{
		func() error { return pano.AddDeviceGroup("web", "") },
		func() error { return pano.AddTemplate("tpl-web") },
		func() error { return pano.AddTemplateStack("stack-web", []string{"tpl-web"}, serials) },
	}
	for i, serial := range serials {
		steps = append(steps, func() error {
			fw, own, err := s.firewall(firewalls[i], serial, fmt.Sprintf("fw-%d", i+1))
			if err != nil {
				return err
			}
			if err := pano.Manage(fw, "web"); err != nil {
				return err
			}
			bound, err := s.traffic(fw, traffic[i])
			log.Printf("firewall %d    API %s, clients through %s", i+1, own, bound)
			return err
		})
	}
	steps = append(steps,
		func() error { return pano.AddTemplateCertificate("tpl-web", "by-hand", s.chain, s.key) },
		func() error { return pano.AddPanoramaRule("web", "pre-rulebase", rule("by-hand")) },
		pano.Push)
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	log.Printf("Panorama API  %s (manager panorama, device_group web, template tpl-web)", url)
	return nil
}

func (s *site) pair(firewalls [2]string, trafficAddr string) error {
	first, firstURL, err := s.firewall(firewalls[0], "007000000000001", "fw-1")
	if err != nil {
		return err
	}
	second, secondURL, err := s.firewall(firewalls[1], "007000000000002", "fw-2")
	if err != nil {
		return err
	}
	paloaltotest.PairUp(first, second, false, true)
	if err := s.byHand(first, firstURL); err != nil {
		return err
	}
	second.Settle()
	proxy, bound, err := paloaltotest.StartPairTraffic(first, second, trafficAddr, s.server, "vsys1", "127.0.0.1")
	if err != nil {
		return err
	}
	s.closers = append(s.closers, proxy.Close)
	log.Printf("pair          endpoint %s, peer_endpoint %s, clients through %s", firstURL, secondURL, bound)
	log.Printf("              type failover and Enter to move the active role")
	return nil
}

func (s *site) readCommands(in io.Reader) {
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		if strings.TrimSpace(lines.Text()) == "failover" {
			s.firewalls[0].Failover()
			log.Printf("the active member is now fw-%d", map[bool]int{true: 1, false: 2}[s.firewalls[0].IsActive()])
		}
	}
}
