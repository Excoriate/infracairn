# Exact-version module documentation

InfraCairn reads documentation from the module archive admitted for the exact release. For packages with a selected module subdirectory, the file inventory and previews are relative to that directory. The extractor reads the same ZIP or gzip-compressed tar format validated at publication. Re-extracting documentation leaves the published manifest, contracts, checksums and install archive unchanged.

The root documentation includes a README preview, a changelog preview and recognized file names. It prefers `README.md` over `README.markdown`, `README.txt` and `README`. It looks for `CHANGELOG`, `CHANGES` and `HISTORY` files in that order, with the same extension preference. A changelog preview may include several versions because it preserves the material included in the exact archive.

Examples and submodules follow the conventional `examples/` and `modules/` directories within the selected root. A directory qualifies when it directly contains a README or Terraform configuration. `has_configuration` records the presence of a direct `.tf` or `.tf.json` file. A README-only entry remains a documentation entry.

The file inventory exposes recognized README and changelog names and Terraform configuration paths. Configuration contents, state, variable-value files, private keys, and hidden files are outside this projection. The extractor reads members in place without resolving external sources or running Terraform, OpenTofu, or providers. README and changelog text is publisher-authored. Render Markdown with raw HTML disabled and treat links as untrusted destinations.

## Limits

Each result includes up to 24 lexically ordered example entries, 24 submodule entries and 24 recognized paths per directory. Each text preview is at most 16 KiB, cut at a UTF-8 character boundary. The response identifies capped collections and previews. `coverage.text_omitted` reports an unsupported encoding or control character found in a considered preview. The selected README or changelog may fall back to a supported lower-priority file. The archive's normal entry, path and expansion limits apply to the entire read.

An empty collection means the archive did not expose entries under the documented convention, within the reported coverage. This inventory provides source facts at one version. A separate evidence record is required to certify that an example or submodule initializes, validates or applies.
