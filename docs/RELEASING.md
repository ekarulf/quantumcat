# Secure Enclave validation before publication

The release workflow leaves each tag in draft. On an Apple Silicon Mac running
macOS 26 or later, use a clean checkout of the release tag, the Go toolchain
from `go.mod`, and GitHub CLI authenticated for the release repository.
Run as your normal user so qcat honors the explicit helper path.

```sh
git fetch --tags origin
git switch --detach vX.Y.Z
bash scripts/validate-enclave-release.sh vX.Y.Z
```

The script downloads the draft's Darwin ARM64 archive and `SHA256SUMS`
and checks the archive digest and all four signatures. It runs
`mosh-qcat --help` and `qrelay --help` and compares the packaged CLI's
version and full commit with the local tag. From the same archive it stages
`qcat-se` in a private directory and runs the tag's interoperability test
against that helper. The test exercises Enclave client and server signing,
Go signature verification, and Enclave decapsulation with Go key confirmation.

Attach `metadata.txt` and `test.json` from the printed directory to the draft.
Check that the metadata names the intended tag, commit and archive digest and
that the named hardware test passed. Record the evidence in the release
checklist. If the tag, archive or checksum changes, rerun validation before
publishing. Missing hardware, a skipped test, or a failure leaves the release
in draft.
