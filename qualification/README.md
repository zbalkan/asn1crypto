# Temporary ML-DSA qualification

Baseline: c6cc26bc53434466ee34da13874bf756c7a39fe4 (same source tree as a70af530ca99b546324e193322b2710311995f82). Original author commit: 9c6c2030a1c8b2ef6a0486e9ed865d03268badb7.

The previous CI run 46597444256 reported 816 successful asn1crypto tests on each of 14 Windows/Linux configurations (11,424 executions). Each subsequently failed on 19 external oscrypto TLS tests. Three macOS jobs were cancelled. See https://github.com/zbalkan/asn1crypto/actions/runs/46597444256.

This branch is temporary. The original CI workflow excludes pushes to this branch only to avoid repeating the known external network failures; neither feature/ml-dsa-support nor master is altered. The qualification workflow invokes the registered asn1crypto suite directly, with an explicit nonzero failure exit. All jobs use the exact checkout; RFC and Windows integration jobs install that checkout. No pilot certificate is installed into the operating system trust store.

## Review and scope

RFC 9881 sections 2–4 and 6: the three identifiers, absent parameters, raw public-key and signature octets and tagged private-key alternatives align with the patch. Structural parsing preserves nonconforming values; it is not PKIX validation or private-key consistency verification. Public bit_size reports encoded key length, not strength; private bit_size and byte_size deliberately raise ValueError for the three representations, pending upstream API agreement. Signature metadata identifies the ML-DSA parameter set; no separate digest is implied. RFC 9882 section 3.3 allows multiple CMS digest algorithms, so a signature OID alone cannot determine a unique CMS hash. Do not invent a mapping. The generic unknown-OID problem, wrap APIs, algorithm-specific strict validation and cryptographic verification remain outside the scope.

Sources: https://www.rfc-editor.org/rfc/rfc9881.html ; https://www.rfc-editor.org/rfc/rfc9882.html ; https://github.com/TrustedRootProgram/Program-Requirements/blob/main/trusted-root/2026/august-2026.md ; https://github.com/TrustedRootProgram/Program-Requirements/blob/main/PQC%20Pilot%20Program.md .

## Evidence to collect

- Full suite per runner and Python version, plus the 14 earlier configurations. Python 2.6/2.7 were previously tested; other historical Python 3 versions may not be available on current hosted runners.
- RFC Appendix C actual examples: all three SPKIs and certificates; all nine private-key encoding combinations. This is structural validation, including the inconsistent example if present, not signature or seed consistency verification.
- All seven fingerprint-matched Microsoft pilot roots: reproduce the baseline error, parse native with the patched library, check key/signature metadata and force DER round-trip. Prefer Windows ROOT store, fall back to the Windows Update file endpoint if available. Missing files or digest mismatches fail the gate.
- CryptoLyzer 1.6.1: verify process-local preparse with all pilot roots and unmodified Windows trust, explicitly record native presence versus process-local supplementation. Run an unmodified end-to-end CLI scan of example.com separately. Success of the latter on a runner lacking pilot roots is not equivalent to reproduction on the original workstation.
- Record job outcomes and remaining limitations. Do not claim completion from a queued job or conflate unavailable network resources with parser failures.

Final cleanup requires collecting results before removing this branch. No PR, upstream comment or merge is authorised by this qualification.
