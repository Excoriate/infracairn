package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
)

type requestKind string

const (
	searchKind   requestKind = "search"
	metadataKind requestKind = "exact_metadata"
)

type catalogRow struct {
	Address catalog.Address `json:"address"`
	Latest  struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Title   string `json:"title"`
		Summary string `json:"summary"`
	} `json:"latest"`
	Public bool `json:"public"`
}

func readJSON(ctx context.Context, client *http.Client, target string, output any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		return errors.New("response missed JSON content type")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(body) > 1<<20 || json.Unmarshal(body, output) != nil {
		return errors.New("response was not bounded, valid JSON")
	}
	return nil
}

func (f fixture) search(ctx context.Context, client *http.Client, base string, sequence int) error {
	index := (sequence*617 + 37) % publicPackages
	var query string
	var first, last int
	broad := false
	switch sequence % 10 {
	case 0, 1, 2, 3, 4:
		query, first, last = packageName(index), index, index+1
	case 5, 6, 7:
		first = (index / 5) * 5
		query, last = group(first), first+5
	case 8:
		query, first, last, broad = "landing-zone", 0, publicPackages, true
	default:
		// This exists in the persisted fixture and must be hidden anonymously.
		query = packageName(publicPackages + sequence%(packages-publicPackages))
	}
	var result struct {
		Packages []catalogRow `json:"packages"`
	}
	if err := readJSON(ctx, client, base+"/api/v1/catalog?q="+url.QueryEscape(query), &result); err != nil {
		return fmt.Errorf("search %s: %w", query, err)
	}
	count := len(result.Packages)
	if result.Packages == nil || !broad && count != last-first || broad && (count == 0 || count > 100) {
		return fmt.Errorf("search %s returned %d rows, expected %d or a valid capped broad response", query, count, last-first)
	}
	seen := map[int]bool{}
	for _, row := range result.Packages {
		ix, err := strconv.Atoi(strings.TrimPrefix(row.Address.Name, "service-"))
		if err != nil || ix < first || ix >= last || seen[ix] || broad && ix%2 != 0 {
			return fmt.Errorf("search %s returned an unexpected or duplicate package", query)
		}
		seen[ix] = true
		version, err := strconv.Atoi(strings.TrimPrefix(row.Latest.Version, "1.0."))
		if err != nil || version < 0 || version >= versions || !broad && version != versions-1 {
			return fmt.Errorf("search %s returned an unexpected latest version", query)
		}
		want := f.manifest(ix, version)
		if row.Address != want.Address || !row.Public || row.Latest.Version != want.Version ||
			row.Latest.ID != want.ID() || row.Latest.Title != want.Title || row.Latest.Summary != want.Summary {
			return fmt.Errorf("search %s returned different package metadata", query)
		}
	}
	return nil
}

func (f fixture) metadata(ctx context.Context, client *http.Client, base string, sequence int) error {
	key := (sequence*617 + 37) % (publicPackages * versions)
	want := f.manifest(key/versions, key%versions)
	id := want.ID()
	var got catalog.Release
	if err := readJSON(ctx, client, base+"/api/v1/releases/"+id, &got); err != nil {
		return err
	}
	body, err := json.Marshal(want.Normalize())
	if err != nil {
		return err
	}
	obtained, err := json.Marshal(got.Manifest.Normalize())
	if err != nil {
		return err
	}
	if got.ID != id || got.Digest != catalog.Digest(body) || !got.NamespaceOpen ||
		got.Access != catalog.Active || !slices.Equal(obtained, body) {
		return errors.New("exact metadata response differed from the seeded release")
	}
	return nil
}

type sample struct {
	kind    requestKind
	elapsed time.Duration
	err     error
}

func (f fixture) workload(ctx context.Context, client *http.Client, base string, readers, perReader int,
	kindAt func(int) requestKind,
) ([]sample, time.Duration) {
	start := make(chan struct{})
	all := make([]sample, readers*perReader)
	var workers sync.WaitGroup
	for reader := range readers {
		workers.Go(func() {
			<-start
			for request := range perReader {
				// Interleave neighboring readers irrespective of response order.
				sequence := request*readers + reader
				kind := kindAt(sequence)
				started := time.Now()
				var err error
				switch kind {
				case searchKind:
					err = f.search(ctx, client, base, sequence)
				case metadataKind:
					err = f.metadata(ctx, client, base, sequence)
				}
				all[sequence] = sample{kind: kind, elapsed: time.Since(started), err: err}
			}
		})
	}
	began := time.Now()
	close(start)
	workers.Wait()
	return all, time.Since(began)
}
