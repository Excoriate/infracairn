// Command catalog-bench qualifies warmed catalog reads against a built registry.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	searchLimit   = 300 * time.Millisecond
	metadataLimit = 200 * time.Millisecond
)

type result struct {
	Lane        string      `json:"lane"`
	Kind        requestKind `json:"kind"`
	Requests    int         `json:"requests"`
	Errors      int         `json:"errors"`
	FirstError  string      `json:"first_error,omitempty"`
	P50         float64     `json:"p50_ms"`
	P95         float64     `json:"p95_ms"`
	P99         float64     `json:"p99_ms"`
	Max         float64     `json:"max_ms"`
	Limit       float64     `json:"target_p95_ms"`
	MeetsTarget bool        `json:"meets_target"`
	LaneElapsed float64     `json:"lane_elapsed_seconds"`
	LaneRate    float64     `json:"lane_requests_per_second"`
}

func summarize(lane string, kind requestKind, samples []sample, elapsed time.Duration) result {
	limit := searchLimit
	if kind == metadataKind {
		limit = metadataLimit
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	out := result{
		Lane: lane, Kind: kind, Limit: ms(limit), LaneElapsed: elapsed.Seconds(),
		LaneRate: float64(len(samples)) / elapsed.Seconds(),
	}
	durations := make([]time.Duration, 0, len(samples))
	for _, s := range samples {
		if s.kind != kind {
			continue
		}
		out.Requests++
		if s.err != nil {
			out.Errors++
			if out.FirstError == "" {
				out.FirstError = s.err.Error()
			}
			continue
		}
		durations = append(durations, s.elapsed)
	}
	if len(durations) == 0 {
		return out
	}
	slices.Sort(durations)
	percentile := func(p int) time.Duration { return durations[(len(durations)*p+99)/100-1] }
	out.P50, out.P95, out.P99, out.Max = ms(percentile(50)), ms(percentile(95)), ms(percentile(99)), ms(durations[len(durations)-1])
	out.MeetsTarget = out.Errors == 0 && percentile(95) < limit
	return out
}

func server(ctx context.Context, binary, data string, client *http.Client) (string, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		return "", nil, err
	}
	origin := "http://" + address
	logs, err := os.Create(filepath.Join(data, "registry.log"))
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(ctx, binary, "serve", "--listen", address, "--public-url", origin,
		"--data-dir", data, "--web-root", filepath.Join(data, "no-web"), "--allow-http-loopback")
	command.Env = []string{"HOME=" + data, "PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
	command.Stdout, command.Stderr = logs, logs
	if err := command.Start(); err != nil {
		cancel()
		return "", nil, errors.Join(err, logs.Close())
	}
	exited := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(exited)
	}()
	stop := func() {
		cancel()
		<-exited
		_ = logs.Close()
	}
	deadline := time.After(20 * time.Second)
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-poll.C:
			var ready map[string]any
			probe, cancelProbe := context.WithTimeout(ctx, time.Second)
			err := readJSON(probe, client, origin+"/readyz", &ready)
			cancelProbe()
			if err == nil {
				return origin, stop, nil
			}
		case <-exited:
			stop()
			output, _ := os.ReadFile(filepath.Join(data, "registry.log"))
			return "", nil, fmt.Errorf("registry exited before readiness: %s", output[:min(len(output), 4096)])
		case <-deadline:
			stop()
			return "", nil, errors.New("registry did not reach readiness")
		}
	}
}

func cgroup(name string) string {
	if data, err := os.ReadFile("/sys/fs/cgroup/" + name); err == nil {
		return strings.TrimSpace(string(data))
	}
	return "unavailable"
}

func run(ctx context.Context, binary, lane string, readers, perReader int) (bool, error) {
	absolute, err := filepath.Abs(binary)
	if err != nil {
		return false, err
	}
	if stat, err := os.Stat(absolute); err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0o111 == 0 {
		return false, errors.New("build the InfraCairn binary and pass it with --binary")
	}
	built, err := os.Open(absolute)
	if err != nil {
		return false, err
	}
	digest := sha256.New()
	_, hashErr := io.Copy(digest, built)
	if err := errors.Join(hashErr, built.Close()); err != nil {
		return false, err
	}
	dir, err := os.MkdirTemp("", "infracairn-catalog-bench-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	seedStart := time.Now()
	f, err := seed(ctx, dir)
	if err != nil {
		return false, fmt.Errorf("seed persisted catalog: %w", err)
	}
	dbStat, err := os.Stat(filepath.Join(dir, "catalog.db"))
	if err != nil {
		return false, err
	}
	seedElapsed := time.Since(seedStart)
	transport := &http.Transport{
		MaxIdleConns: readers, MaxIdleConnsPerHost: readers, MaxConnsPerHost: readers, IdleConnTimeout: time.Minute,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 90 * time.Second}
	origin, stop, err := server(ctx, absolute, dir, client)
	if err != nil {
		return false, err
	}
	defer stop()
	search := func(int) requestKind { return searchKind }
	metadata := func(int) requestKind { return metadataKind }
	mixed := func(sequence int) requestKind {
		if (sequence+sequence/10)%2 == 0 {
			return searchKind
		}
		return metadataKind
	}
	all := []result{}
	for _, workload := range []struct {
		name  string
		kinds []requestKind
		pick  func(int) requestKind
	}{
		{"search_only", []requestKind{searchKind}, search},
		{"metadata_only", []requestKind{metadataKind}, metadata},
		{"mixed", []requestKind{searchKind, metadataKind}, mixed},
	} {
		if lane != "all" && lane != workload.name {
			continue
		}
		fmt.Fprintf(os.Stderr, "%s: warming with %d requests\n", workload.name, readers*2)
		warmup, _ := f.workload(ctx, client, origin, readers, 2, workload.pick)
		for _, sample := range warmup {
			if sample.err != nil {
				return false, fmt.Errorf("%s warmup failed: %w", workload.name, sample.err)
			}
		}
		fmt.Fprintf(os.Stderr, "%s: measuring %d requests with %d readers\n", workload.name, readers*perReader, readers)
		samples, elapsed := f.workload(ctx, client, origin, readers, perReader, workload.pick)
		for _, kind := range workload.kinds {
			report := summarize(workload.name, kind, samples, elapsed)
			all = append(all, report)
			fmt.Fprintf(os.Stderr, "%s %s: p95 %.2f ms, %d errors in %d requests\n",
				workload.name, kind, report.P95, report.Errors, report.Requests)
		}
	}
	passed := true
	failures := 0
	for _, report := range all {
		passed = passed && report.MeetsTarget
		failures += report.Errors
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{
		"platform": runtime.GOOS + "/" + runtime.GOARCH, "go_version": runtime.Version(),
		"visible_cpus": runtime.NumCPU(), "gomaxprocs": runtime.GOMAXPROCS(0),
		"cgroup_cpu_max": cgroup("cpu.max"), "cgroup_memory_max": cgroup("memory.max"),
		"database": "sqlite", "artifact_storage": "filesystem", "transport": "loopback HTTP",
		"registry_sha256": hex.EncodeToString(digest.Sum(nil)),
		"catalog_bytes":   dbStat.Size(), "seed_seconds": seedElapsed.Seconds(), "coordinates": packages,
		"package_versions": packageVersions, "public_package_versions": publicPackages * versions,
		"readers": readers, "requests_per_reader_per_lane": perReader, "warmup_per_reader_per_lane": 2,
		"results": all, "meets_targets": passed,
	}); err != nil {
		return false, err
	}
	if failures != 0 {
		return false, fmt.Errorf("benchmark observed %d failed or invalid HTTP responses", failures)
	}
	return passed, nil
}

func main() {
	binary := flag.String("binary", "build/infracairn", "path to the actual registry binary")
	lane := flag.String("lane", "all", "all, search_only, metadata_only or mixed")
	readers := flag.Int("readers", 50, "concurrent readers per lane")
	requests := flag.Int("requests", 20, "measured requests per reader per lane")
	reportOnly := flag.Bool("report-only", false, "report latency misses without a failing exit")
	flag.Parse()
	if *readers < 2 || *readers > 100 || *requests < 2 || *requests > 200 ||
		!slices.Contains([]string{"all", "search_only", "metadata_only", "mixed"}, *lane) || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "expected 2–100 readers, 2–200 requests per reader, and a valid lane")
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	passed, err := run(ctx, *binary, *lane, *readers, *requests)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !passed && !*reportOnly {
		os.Exit(2)
	}
}
