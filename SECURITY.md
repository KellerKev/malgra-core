# Security

## Reporting a problem

Report a weakness in Malgra Core privately, never in a public issue: use this repository's private
vulnerability reporting ("Report a vulnerability" under the Security tab), or the contact page at
[kevinkeller.org/contact](https://kevinkeller.org/contact/).

Please include the version or commit, what an attacker gains, and, if you can, a test or a script
that shows it. Reports are acknowledged, and a fix and a disclosure date are agreed before anything
is published.

The most serious class of problem is evidence that says something Core did not do: a receipt, a
ledger record, a posture or a checkpoint whose content does not match what happened, or a change to
the ledger that the offline checks do not detect. Next come a request Core serves without a valid
API key, and a request attestation Core accepts that OAA specs/04 says to refuse.

## Scope

Malgra Core is published to read, to try and to study what [Open Agent Attestation](https://github.com/KellerKev/OAA)
describes, and to use as a small gateway; it has not been reviewed for production use. Without
API keys it listens on loopback only, and serving anyone who reaches that address is by design, not
a vulnerability. Core serves HTTPS when it has a certificate (`[http] tls_cert`, `tls_key`)
and plain HTTP otherwise: reaching it from another machine needs TLS, Core's own or a proxy's, and
a key sent without TLS is not a weakness in Core. A TLS key file that others may read is refused. Keep its configuration, instance key and
agent keys readable only by their owner (mode 0600).
