# Public domain intelligence

This standalone offline workflow ranks externally observed hostnames for analyst review. It does not perform DNS, HTTP, or TLS activity against candidate hosts. A similarity score describes a match to the input label. It conveys no conclusion about abuse, registration, reachability or ownership.

## Design

- `sources.py` defines the only supported provider endpoints, byte limits and refresh intervals.
- `acquisition.py` checks the fixed HTTPS URL and all resolved addresses, connects to a pinned public address with normal certificate validation, rejects redirects, and bounds response reads and retries. Acquisition writes a raw sample and a checksum sidecar through temporary files.
- `snapshots.py` streams CSV or domain text, optionally gzip-compressed. It checks the source and SHA-256, uses the existing PROTEUS identity and public-suffix implementation and builds a local SQLite snapshot atomically. Exact host duplicates are removed. Distinct hostnames with the same registrable domain remain distinct. URL paths, query strings and credentials are discarded before indexing.
- `search.py` searches the registrable label while preserving the observed hostname. Similarity uses the existing edit-distance and Unicode skeleton functions after a cheap prefilter. A bounded heap holds the best results. Exact, alternate-TLD, hyphenated, prefix/suffix, account-keyword, Unicode and fuzzy matches are distinguished. Two- and three-character brands require an exact compact label or a hyphenated token with account context, and never use fuzzy matching.
- The CLI stores the provider timestamp when present plus acquisition UTC, raw checksum, scope and source URL. Per-host observation time remains null for these two inputs. CERT Polska provenance explicitly indicates a provider warning-list observation. Analyst verification remains `unverified`.

Download limits are 8,000,000 bytes for the Majestic prefix and 16,000,000 bytes for CERT Polska. The indexer accepts at most 128,000,000 raw/expanded bytes and 16,384 bytes per input line. It does not extract archive members. The network path uses a 10-second socket timeout and checks a 60-second elapsed budget between buffered body reads. DNS resolution is subject to the host resolver. CERT Polska allows one automatic retry for transient transport failures or selected provider errors. Majestic makes one attempt per invocation to respect its daily download policy. After a failed Majestic request, observe the provider interval before invoking the command again. Rate-limited responses and responses with provider retry instructions are surfaced to the operator.

Use a trusted local directory for the source sidecar and snapshot. A checksum verifies the acquired bytes against the sidecar. The indexer preserves documented metadata fields and drops unrelated keys. It is neither a provider signature nor permission to trust a third-party SQLite database. Keep per-provider acquisition state in one canonical local directory so refresh checks are effective. Schedule retries and cross-worker deduplication externally if needed.

## Commands

Run from the repository root with the existing Python virtual environment. Set `$cache` to an absolute path outside the repository. The following example reuses already acquired files.

```powershell
$cli = 'core.discovery.public_datasets'
$py = '.\.venv\Scripts\python.exe'
& $py -m $cli import --source majestic --raw "$cache\majestic-million-prefix.csv" --metadata "$cache\majestic-million-prefix.csv.json" --snapshot "$cache\majestic.sqlite"
& $py -m $cli import --source cert-polska --raw "$cache\cert-polska-domains.txt" --metadata "$cache\cert-polska-domains.txt.json" --snapshot "$cache\cert-polska.sqlite"
& $py -m $cli search --snapshot "$cache\cert-polska.sqlite" --brand paypal --exclude paypal.com --limit 5
& $py -m $cli search --snapshot "$cache\majestic.sqlite" --domain microsoft.com --exclude microsoft.ai --exclude microsoft365.com --threshold 82 --limit 5
& $py -m $cli compare --previous "$cache\previous.sqlite" --current "$cache\cert-polska.sqlite" --brand paypal
```

For a scheduled refresh, use `acquire --source majestic` or `acquire --source cert-polska` with `--raw` and `--snapshot`. Preserve previous verified indexes before replacing the current one, keeping the same acquisition path for rate enforcement. Compare snapshots of the same source and input scope. Added and removed names represent dataset membership only. Rank changes or warning-list expiry can change membership without any corresponding registration or takedown. Imports of a different slice need separate scope metadata and review before comparison.

## Integration boundary

The existing discovery pipeline already handles CT, RDAP/registration, verification, candidate prioritization, and provenance. The experimental adapters cover DNSniffer and other commercial/approval-based access. This package adds only the two licensed local-feed paths. It does not duplicate provider adapters or create a new production discovery stage.

A future seam can supply an independently budgeted shortlist before the existing verification stage. Deduplicate by canonical hostname while keeping source events separate and distinguishing external observations from permutations. Keep provider timestamps and their meaning attached to evidence. Gate live deployment on source terms, conservative rate scheduling and analyst approval. Preserve existing risk semantics and verification budgets.
