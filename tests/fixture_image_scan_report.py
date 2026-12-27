"""One scan entry in the shape of the scanner's own JSON report.

Mirrors the golden snapshot of a present release of the scanner's
repository - anchore/grype tag v0.124.0, file
``grype/presenter/json/testdata/snapshot/TestJsonImgsPresenter.golden``
and the Go structs behind it (``presenter/models`` document, match,
vulnerability, source; ``vulnerability.ProviderStatus.MarshalJSON`` for
the database status) - with made-up names and digests. Every test that
feeds a report document to the reader builds on this shape, so no test
passes because its fixture was bent to fit the reader.
"""

REPORT = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2026-1001",
                "dataSource": "https://advisories.example.test/CVE-2026-1001",
                "severity": "Critical",
                "urls": [],
                "cvss": [],
                "epss": [],
                "fix": {"versions": ["2.0.1", "3.1.0"], "state": "fixed"},
                "advisories": [],
                "risk": 100.0,
            },
            "relatedVulnerabilities": [],
            "matchDetails": [
                {
                    "type": "exact-direct-match",
                    "matcher": "dpkg-matcher",
                    "searchedBy": {"distro": {"type": "example-linux", "version": "12"}},
                    "found": {"constraint": "< 3.1.0"},
                    "fix": {"suggestedVersion": "3.1.0"},
                }
            ],
            "artifact": {
                "id": "baadf00d",
                "name": "libexample",
                "version": "2.0.0",
                "type": "apk",
                "architecture": "x86_64",
                "locations": [],
                "language": "",
                "licenses": [],
                "cpes": [],
                "purl": "pkg:apk/example-linux/libexample@2.0.0",
                "upstreams": [],
                "metadataType": "",
                "metadata": None,
            },
        }
    ],
    "source": {
        "type": "image",
        "target": {
            "userInput": "registry.example.test/team/service:1.0",
            "imageID": "sha256:" + "2" * 64,
            "manifestDigest": "sha256:" + "1" * 64,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "tags": ["1.0"],
            "imageSize": 40359000,
            "layers": [],
            "manifest": "sha256:" + "3" * 64,
            "config": "sha256:" + "4" * 64,
            "repoDigests": ["registry.example.test/team/service@sha256:" + "a" * 64],
            "architecture": "amd64",
            "os": "linux",
        },
    },
    "distro": {"name": "example-linux", "version": "12", "idLike": []},
    "descriptor": {
        "name": "grype",
        "version": "0.124.0",
        "timestamp": "2026-12-27T08:00:00Z",
        "db": {
            "status": {
                "schemaVersion": "6.3.0",
                "from": "registry.example.test/feed/v6",
                "built": "2026-12-27T02:30:00Z",
                "path": "/var/cache/grype/db/v6",
                "valid": True,
            },
            "providers": {},
        },
    },
}
