package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/certmanager"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/demo"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/proxy"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printHelp()
		return nil
	}

	switch args[0] {
	case "ca":
		return runCA(args[1:])
	case "serve":
		return runServe(args[1:])
	case "demo":
		return runDemo(args[1:])
	case "export":
		return runExport(args[1:])
	case "version":
		fmt.Printf("tlsdbg %s commit=%s date=%s\n", version.Version, version.Commit, version.Date)
		return nil
	case "help", "-h", "--help":
		printHelp()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runCA(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("ca command requires init, leaf or print")
	}
	fs := flag.NewFlagSet("ca "+args[0], flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".tlsdbg", "CA directory")
	hosts := fs.String("hosts", "localhost,127.0.0.1,::1", "comma-separated SAN hosts for leaf")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch args[0] {
	case "init":
		ca, err := certmanager.InitCA(*dir)
		if err != nil {
			return err
		}
		fmt.Printf("created or loaded local dev CA: %s\n", ca.Cert.Subject.CommonName)
		fmt.Printf("certificate: %s\n", certmanager.CACertFile)
		fmt.Printf("directory: %s\n", *dir)
		return nil
	case "leaf":
		certPath, keyPath, err := certmanager.WriteLeaf(*dir, splitCSV(*hosts))
		if err != nil {
			return err
		}
		fmt.Printf("leaf certificate: %s\nleaf key: %s\n", certPath, keyPath)
		return nil
	case "print":
		raw, err := os.ReadFile(*dir + string(os.PathSeparator) + certmanager.CACertFile)
		if err != nil {
			return err
		}
		fmt.Print(string(raw))
		return nil
	default:
		return fmt.Errorf("unknown ca command %q", args[0])
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "127.0.0.1:8443", "local listener")
	upstream := fs.String("upstream", "", "upstream application URL, e.g. http://127.0.0.1:8080")
	enableTLS := fs.Bool("tls", true, "serve HTTPS with a local development certificate")
	caDir := fs.String("ca-dir", ".tlsdbg", "CA directory")
	capturePath := fs.String("capture", "capture.ndjson", "NDJSON capture path")
	harPath := fs.String("har", "", "write HAR on shutdown")
	redactConfig := fs.String("redact", "", "redaction config JSON")
	maxBody := fs.Int64("max-body", 1<<20, "maximum captured body bytes")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "allow binding outside loopback")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *upstream == "" {
		return fmt.Errorf("--upstream is required")
	}

	printConsent(*listen, *upstream, *enableTLS, *capturePath)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := proxy.Run(ctx, proxy.Config{
		Listen:           *listen,
		Upstream:         *upstream,
		EnableTLS:        *enableTLS,
		CADir:            *caDir,
		CapturePath:      *capturePath,
		HARPath:          *harPath,
		RedactConfigPath: *redactConfig,
		MaxBodyBytes:     *maxBody,
		AllowNonLoopback: *allowNonLoopback,
	})
	if *harPath != "" && *capturePath != "" {
		if exportErr := proxy.ExportHAR(*capturePath, *harPath); exportErr != nil && err == nil {
			err = exportErr
		}
	}
	return err
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "sample app listener")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("sample app listening on http://%s\n", *listen)
	return demo.Run(*listen)
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	capturePath := fs.String("capture", "capture.ndjson", "NDJSON capture path")
	harPath := fs.String("har", "capture.har", "HAR output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := proxy.ExportHAR(*capturePath, *harPath); err != nil {
		return err
	}
	fmt.Printf("wrote HAR: %s\n", *harPath)
	return nil
}

func printConsent(listen, upstream string, tlsEnabled bool, capturePath string) {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	fmt.Printf("tlsdbg local debug proxy\n")
	fmt.Printf("  listen:   %s://%s\n", scheme, listen)
	fmt.Printf("  upstream: %s\n", upstream)
	fmt.Printf("  capture:  %s\n", capturePath)
	fmt.Println("  scope:    only use with applications you own or are explicitly authorized to debug")
	fmt.Println("  safety:   secrets are redacted by default, but captures may still contain sensitive metadata")
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func printHelp() {
	fmt.Println(`tlsdbg - local TLS debug proxy for owned development apps

Usage:
  tlsdbg ca init   [--dir .tlsdbg]
  tlsdbg ca leaf   [--dir .tlsdbg] [--hosts localhost,127.0.0.1,::1]
  tlsdbg ca print  [--dir .tlsdbg]
  tlsdbg demo      [--listen 127.0.0.1:8080]
  tlsdbg serve     --upstream http://127.0.0.1:8080 [--listen 127.0.0.1:8443] [--tls]
  tlsdbg export    --capture capture.ndjson --har capture.har
  tlsdbg version

Example:
  tlsdbg ca init
  tlsdbg demo --listen 127.0.0.1:8080
  tlsdbg serve --upstream http://127.0.0.1:8080 --capture capture.ndjson --har capture.har`)
}
