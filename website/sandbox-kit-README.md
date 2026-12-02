# oxfuzz 0.9.14 sandbox build kit

This kit builds the local Docker image required by the desktop app. It contains
only the sandbox recipe, verification scripts, Clang helper source, bundled
Semgrep rules, the optional automotive sidecar recipe and license notices. Application source and credentials are not
included. The Dockerfile downloads pinned upstream toolchain releases.

Requirements: Docker with its daemon running, Bash, Python 3, internet access
for the initial build, and several GB of free disk space. The default build
targets the Docker host architecture (Apple silicon/arm64 or x86_64).

Run from this directory:

    ./scripts/build-sandbox.sh

Or pull the prebuilt image from GitHub Container Registry instead of building
it. The script tags it with the local name and runs the same compiler checks:

    ./scripts/pull-sandbox.sh

Keep the resulting image named oxfuzz/fuzz-sandbox:0.2.4. Start oxfuzz, configure
a provider, and check sandbox readiness in Settings before opening a project.
Every generated harness still requires the application's review and human
approval flow. Do not execute generated harnesses on the host.

## Optional: automotive sidecar

The automotive commands (PCAP and DBC decoding, virtual CAN, the Stateful Lab
and captured replay) run in a separate Scapy sidecar image. It is not
published as a prebuilt image; build it yourself from this directory:

    ./scripts/build-scapy-sidecar.sh

That builds oxfuzz/scapy-automotive:2.7.0 from sidecars/scapy_automotive. The
image installs Scapy (GPL-2.0-only) and python-can (LGPL-3.0-only); read
sidecars/scapy_automotive/LICENSE-DISTRIBUTION.md before you share the built
image with anyone. Nothing else in oxfuzz needs this image.

Kernel fuzzing additionally requires a compatible instrumented kernel, rootfs
and guest SSH key. Those files are not shipped in this kit. Physical automotive
interfaces are outside this kit's setup scope.

The build verifies compilers and an offline Semgrep scan. Third-party tools have
their own upstream licenses. See LICENSE, third_party/semgrep/LICENSE,
third_party/semgrep/UPSTREAM.md and third_party/semgrep-rules/LICENSE. The Dockerfile
identifies the source URLs and versions fetched during the build.
