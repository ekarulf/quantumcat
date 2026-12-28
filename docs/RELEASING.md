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

## Desktop archives

The five desktop builds include `ThirdPartyNotices.txt` for the packages
and build tags selected by `scripts/package-release.sh`. Run the script with
Go from `go.mod` and Python 3.10 or later. Review changed licenses and any
new embedded assets before tagging. CI checks the Tailcat terms inside
each archive. Verify all five digests and `BUILD_COMMIT` files against the
draft tag. After publishing, update the Homebrew formula’s three URLs and
hashes, install the notices with the documentation and run the formula test.

## iOS, iPadOS and macOS

The Apple apps have their own marketing version and build number. Both
packet tunnels inherit them. The tag workflow builds unsigned apps for
verification. Keep signed archives and store uploads separate.

1. Check the last uploaded builds on both platforms. Set a new
   `CURRENT_PROJECT_VERSION` in both projects. Use the established private
   `Config/Local.xcconfig` for each platform. Compare the team, app ID,
   packet tunnel ID, App Group, Keychain group and CloudKit container
   with the previous distribution. Two apps can share a bundle ID while
   retaining different App Groups and Keychain groups.
2. Build and verify from a clean checkout with Xcode 26 or later on
   Apple silicon. For a dependency or build tag change, regenerate the
   notices, review the diff and commit the updated resource.

   ```sh
   ./ios/build-bridge.sh iphoneos
   ./macos/build-bridge.sh
   python3 scripts/apple-notices.py | cmp - ios/Config/ThirdPartyNotices.txt
   ./macos/Tests/run.sh
   ./ios/Tests/run-bridge.sh --enclave
   ```

3. Archive the QuantumCat scheme with the Release configuration for a
   generic iOS device and for macOS. Export locally and verify signatures,
   versions, privacy manifests, notices, entitlements and matching debug
   symbols. Check production CloudKit on the app only. Keep signing
   material and team-specific settings out of Git.
4. Test an in-place upgrade on each platform. Compare the device identity
   and saved peers before connecting. Check VPN On Demand, sleep and wake,
   network changes, renewal, revocation and optional sync. On Mac check
   the default CLI store and explicit app access. Follow the [iOS](../ios/README.md)
   and [macOS](../macos/README.md) device checks on dedicated hardware.
5. Review the export questionnaire and store metadata for the intended
   distribution. Upload, tester assignment and public review are separate
   actions. Never attach signed Apple builds or provisioning profiles to
   the public GitHub release.
