# Cert Probe security policy

## Report a vulnerability privately

Anyone with a GitHub account can [report a vulnerability privately](https://github.com/sticksnstonesHURT/cert-probe/security/advisories/new).

You can also open the repository's **Security** tab, select **Advisories**,
then **Report a vulnerability**. No CWE assignment is required.

Please keep sensitive details out of public issues, discussions and pull requests.
If you are unsure whether a finding qualifies, report it privately.

### What to include

- The affected component, release version and, if available, commit or image digest.
- Relevant platform, configuration and any conditions needed to trigger the issue.
- Minimal reproduction steps, expected behaviour and what you observed.
- The potential impact, who could be affected and any known workaround.

Redact credentials, private keys and personal data from examples and logs.
Test only on systems you own or have permission to assess.

## Supported versions

Only the latest published stable release is supported for security fixes.

See [GitHub Releases](https://github.com/sticksnstonesHURT/cert-probe/releases)
for the current version (currently v0.5.0). The 0.5.1 patch is in preparation.

Unsigned releases through v0.4.0 are unsupported and receive no security backports.

Security fixes land on `main` for inclusion in the next release.

## Response and coordinated disclosure

A solo maintainer reviews reports as availability permits. There is no
guaranteed response or resolution time. The maintainer aims to acknowledge
reports in the private GitHub thread, ask for any missing details and assess
impact and urgency.

For confirmed issues, the maintainer will work with the reporter to coordinate
a fix or mitigation and discuss disclosure timing before a public change
reveals the issue. Please use the private thread to discuss any disclosure
deadline so affected users have an opportunity to protect themselves.

## Out of scope on their own

- The absence of API authentication, API keys or OAuth is an explicit
  [product decision](docs/api-v1.md#1-scope-and-product-context).
- The local CLI permits private-network inspection when the user explicitly
  passes `--allow-private`.
- Tests generate disposable certificates and keys under `tests/fixture/`.
- Older releases through v0.4.0 lack signatures.

The signed v0.5.0 release ships with keyless Sigstore signatures through
GitHub Artifact Attestations, detached `.sigstore.json` bundles, CycloneDX
SBOMs and `SHA256SUMS`. [Verify the evidence](docs/devsecops.md#consumer-verification)
before extraction. Report unexpected failures or suspected replacement privately.

Please report any security-control bypass, unintended private-network access,
exposure of sensitive material or evidence of release tampering, even when
it involves one of the behaviours above.
