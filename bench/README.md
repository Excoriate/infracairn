# Catalog read performance

The benchmark runs the built InfraCairn server against a persisted SQLite catalog and measures actual HTTP reads. The [PRD](../.ai/PRD.md) proposes warm p95 below 300 ms for search and below 200 ms for exact metadata, with 10,000 package versions and 50 concurrent readers.

## Reproduce

Run this from the repository root with a local Linux Docker engine and Buildx. The runner builds both binaries from the checkout using pinned images, then starts a native-architecture container capped at four CPUs and 8 GiB. During measurement Docker permits only loopback networking.

```sh
sh bench/run-linux.sh
```

The program writes its JSON report to stdout and progress to stderr. Exit code 2 means at least one measured p95 missed its target. Exit code 1 means setup or response verification failed, including any measured HTTP errors. Use `--report-only` to collect a report without failing on latency targets. For a smaller Docker VM, override its bounds explicitly and report the different conditions.

```sh
INFRACAIRN_BENCH_CPUS=2 INFRACAIRN_BENCH_MEMORY_GIB=4 \
  sh bench/run-linux.sh --requests 4 --report-only
```

For a native diagnostic against a previously built binary, run `go run ./bench --binary build/infracairn`. Add `--lane search_only`, `--lane metadata_only`, or `--lane mixed` to isolate a lane. The native diagnostic uses the host’s limits and reports the binary hash alongside the results.

## Workload

- The fixture contains 1,000 distinct module coordinates, 10 active versions per coordinate, and 20 namespaces. One private namespace contains 500 versions. The harness stages and promotes through the catalog and verifies the totals from the closed and reopened database.
- The server uses filesystem blob storage. The fixture derives a populated module contract and README from a real module archive. Search and exact metadata requests read the catalog. Archive delivery is outside this workload.
- Each lane uses 50 concurrent reader loops by default. Each loop makes two unmeasured warmup requests and 20 measured requests using persistent connections. Three lanes measure search by itself, exact metadata by itself, and an even mix. The workload is closed-loop, so each reader issues its next request after completing the previous one.
- Search uses 50% unique package queries, 30% five-package metadata groups, 10% broad queries, and 10% misses against known private coordinates. Search results must match the seeded coordinates, identities, visibility, and displayed metadata. Exact metadata requests rotate through public versions and compare the full manifest and manifest digest.
- Timings span request start through validation of the response. The report lists nearest-rank p50, p95, p99 and maximum in milliseconds for successful requests, the number of failed requests, and total lane throughput. In the mixed lane, the overall throughput is repeated on both result rows.

The measurement shares one container between the registry and load generator. It uses local HTTP and a warmed SQLite fixture, so the results do not cover TLS, ingress, remote latency, cold start, indexing lag, PostgreSQL, or competing registries. Docker’s base layers and build cache may remain after the runner removes its fixture image and container.

## Baseline measurement

The observed configuration used an Apple M1 Max running OrbStack Docker 29.8.2, a native Linux/arm64 container, Go 1.26.12, two CPUs, and 4 GiB. The runner verified 10,000 active versions and used 50 readers, four measured requests per reader per lane, and 100 warmup requests per lane. The fixture database was 89,083,904 bytes. Docker could not provide the PRD’s four-CPU, 8-GiB reference configuration on this host.

| Lane | Request | Samples | Errors | p50 | p95 | p99 | Target |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Search only | Search | 200 | 0 | 6,859.91 ms | 16,371.52 ms | 19,311.74 ms | <300 ms |
| Metadata only | Exact metadata | 200 | 0 | 11.04 ms | 22.37 ms | 29.46 ms | <200 ms |
| Mixed | Search | 100 | 0 | 3,421.64 ms | 6,904.50 ms | 9,069.12 ms | <300 ms |
| Mixed | Exact metadata | 100 | 0 | 3,133.52 ms | 7,506.22 ms | 7,895.38 ms | <200 ms |

Baseline registry SHA-256 `08992cda0544a9859cc8e2853d4ed7063b806b1a4318a1077e7baa8a6b62dbd9`. Search scanned and lowercased serialized manifests through the same single SQLite connection used by metadata reads. The mixed lane showed metadata latency rising alongside search load.

The current search path writes compact cards when releases become active and backfills existing releases at catalog startup. It filters by namespace access and recovery state, selects the highest matching SemVer per address, and applies the result limit after deduplication. Searchable text includes addresses, titles, summaries, interface names and types, and the first 2 KiB of each README. Attached schema observations contribute up to 64 KiB of unique symbol names for an active provider or mirror release. SQLite uses its built-in trigram index for literal substring queries of at least three Unicode characters. Shorter queries and PostgreSQL use the compact text directly. [SQLite FTS5 trigram tokenizer](https://www.sqlite.org/fts5.html#the_trigram_tokenizer)

## Measurement with the search index

The same Docker configuration, catalog, queries, warmup, and sample counts produced the following results with the indexed binary.

| Lane | Request | Samples | Errors | p50 | p95 | p99 | Target |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Search only | Search | 200 | 0 | 124.68 ms | 212.88 ms | 268.08 ms | <300 ms |
| Metadata only | Exact metadata | 200 | 0 | 11.44 ms | 23.13 ms | 27.21 ms | <200 ms |
| Mixed | Search | 100 | 0 | 70.08 ms | 145.17 ms | 183.97 ms | <300 ms |
| Mixed | Exact metadata | 100 | 0 | 62.24 ms | 125.06 ms | 143.16 ms | <200 ms |

Registry SHA-256 `f47372202980a2926909a0a68d0183cd0d54fd47033fc65e0e4a7a046fcf99c3`. Search-only p95 fell from 16,371.52 ms to 212.88 ms. The fixture database grew from 89,083,904 to 136,323,072 bytes. The observed workload met all four thresholds on the two-CPU, 4-GiB configuration. A separate run on the PRD reference host remains outstanding.

The strict run with 20 measured requests per reader per lane also exited zero on the two-CPU, 4-GiB configuration. This build included provider schema symbol indexing. The benchmark fixture itself contains modules.

| Lane | Request | Samples | Errors | p50 | p95 | p99 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Search only | Search | 1,000 | 0 | 130.29 ms | 268.91 ms | 340.73 ms |
| Metadata only | Exact metadata | 1,000 | 0 | 10.52 ms | 20.69 ms | 26.84 ms |
| Mixed | Search | 500 | 0 | 81.45 ms | 156.71 ms | 201.07 ms |
| Mixed | Exact metadata | 500 | 0 | 73.02 ms | 145.77 ms | 183.23 ms |

Strict-run registry SHA-256 `187ed225f6fd3ee016d8631ce70493bca51d95e9bb269d72c9019993afc91a03`.
