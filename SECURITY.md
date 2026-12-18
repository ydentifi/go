# Security

## Reporting a vulnerability

Vulnerabilities are to be reported to [security@ydentifi.io](mailto:security@ydentifi.io); for reference, see our [security policy](https://ydentifi.io/legal/security).

## Scan results for v0.2.1

Scanned on 17 December 2026, against the advisory databases of that day.

| Scan | Tool | Result |
|---|---|---|
| Vulnerabilities in the code the SDK calls | [govulncheck](https://go.dev/doc/security/vuln/) v1.8.0 · [Go vulnerability database](https://vuln.go.dev) | 🟢 No vulnerabilities found |
| Vulnerabilities in the dependencies | [govulncheck](https://go.dev/doc/security/vuln/) v1.8.0 · [Go vulnerability database](https://vuln.go.dev) | 🟢 No vulnerabilities found in 6 modules |
| Licences of the dependencies | [SBOM](security/sbom.cdx.json) | 🟢 6 modules: BSD-3-Clause (4), Apache-2.0 (2) |
| Secrets in the published files | [betterleaks](https://github.com/betterleaks/betterleaks) v1.9.0 | 🟢 No leaks found |
| Static analysis | [gosec](https://github.com/securego/gosec) v2.29.0 · [errcheck](https://github.com/kisielk/errcheck) v1.9.0 | 🟢 No issues found |

🟢 Nothing found · 🟡 Found, and does not affect this release: the [VEX](security/vex.openvex.json) states why · 🔴 Found, and affects this release

## Files

- [`security/sbom.cdx.json`](security/sbom.cdx.json): the dependencies and their licences, as a CycloneDX 1.5 SBOM.
- [`security/vex.openvex.json`](security/vex.openvex.json): each known vulnerability found in a dependency, with why it does or does not affect this release, as OpenVEX. This release has none.
- [`security/security-record.json`](security/security-record.json): the table above, as JSON. Its `digest` identifies the files the scans ran on: every file of this release except `SECURITY.md` and `security/`, which were written after the scans. It is not the hash of any download: the files are verified with the signed tag, as below, and the module with the Go checksum database, which the `go` command consults for every module it downloads.

## Verifying this release

The tag `v0.2.1` is signed with Ydentifi's publishing key, which GitHub publishes for the account `ydentifi-engineering`. The signature covers this file and `security/`.

```sh
git clone --branch v0.2.1 https://github.com/ydentifi/go ydentifi-go && cd ydentifi-go
curl -s https://api.github.com/users/ydentifi-engineering/ssh_signing_keys \
  | jq -r '.[] | "engineering@ydentifi.io " + .key' > ../allowed_signers
git -c gpg.ssh.allowedSignersFile=../allowed_signers verify-tag v0.2.1
```

A valid signature prints `Good "git" signature for engineering@ydentifi.io`.

The vulnerability scan runs again, against the current database, in the same checkout:

```sh
go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...
```
