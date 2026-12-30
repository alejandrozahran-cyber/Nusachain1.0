# L3 dependency profiles

The portable `requirements.txt` remains the development/default Docker profile
for existing users and other architectures. It pins direct versions, not all
transitive distributions. Do not use that profile as reproducible release
evidence.

`requirements-linux-amd64-cp311.lock` pins the 31 wheel versions and SHA-256
hashes observed in the Linux x86_64 CPython 3.11 CI dependency set. The hashes
were obtained from the official PyPI metadata and checked against downloaded
wheel bytes; the CI download filenames and versions were identical in the
Dec 28 and Dec 30 builds, but their historical hashes were not logged.

The lock intentionally contains one reviewed wheel per package and preserves
the uvicorn standard extras. CI verifies direct pins and the runtime profile,
then forces pip to reinstall and verify the full dependency graph and hashes. The L3 CI Docker
build explicitly selects the locked profile:

```sh
docker build --build-arg L3_DEPENDENCY_PROFILE=linux-amd64-cp311 -t nusa-l3-review l3-ai
```

This is a build-only review command, not a deployment. The locked profile
rejects unsupported platforms, any mismatched hash, or unavailable wheel. Use
a separately reviewed lock for another target; do not silently fall back to
the portable profile for a release. A version or wheel change requires
regeneration from trusted sources, dependency metadata/hash checks, review,
and CI (including the L3 and scratch runtime suites). Keep the direct manifest
and lock in sync. Image SBOM, OS packages, signed release provenance and
independent security review remain separate requirements.
