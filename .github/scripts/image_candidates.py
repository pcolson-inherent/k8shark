"""Validate BuildKit's OCI output and expose each runtime digest to Trivy."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ARCHITECTURES = ("amd64", "arm64")
PROVENANCE = {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}
SBOM = "https://spdx.dev/Document"


def read_blob(layout, descriptor):
    digest = descriptor["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"Invalid digest: {digest}")
    data = (layout / "blobs/sha256" / digest.removeprefix("sha256:")).read_bytes()
    if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Blob digest mismatch: {digest}")
    return json.loads(data)


def validate(layout):
    entries = json.loads((layout / "index.json").read_bytes())["manifests"]
    if len(entries) != 1 or entries[0]["mediaType"] != INDEX:
        raise ValueError("Expected exactly one OCI image index")

    runtimes = {}
    attestations = {}
    for entry in read_blob(layout, entries[0])["manifests"]:
        if entry["mediaType"] != MANIFEST:
            raise ValueError("Expected an OCI image manifest")
        platform = entry["platform"]
        annotations = entry.get("annotations", {})
        manifest = read_blob(layout, entry)
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            if platform != {"os": "unknown", "architecture": "unknown"}:
                raise ValueError(f"Unexpected attestation platform: {platform}")
            subject = annotations["vnd.docker.reference.digest"]
            attestations.setdefault(subject, set()).update(
                layer.get("annotations", {}).get("in-toto.io/predicate-type")
                for layer in manifest["layers"]
            )
            continue

        arch = platform["architecture"]
        variants = ("", "v8") if arch == "arm64" else ("",)
        if (platform["os"] != "linux" or arch not in ARCHITECTURES
                or platform.get("variant", "") not in variants or arch in runtimes):
            raise ValueError(f"Unexpected or duplicate runtime platform: {platform}")
        config = read_blob(layout, manifest["config"])
        if (config["os"], config["architecture"]) != ("linux", arch):
            raise ValueError(f"Image config does not match linux/{arch}")
        runtimes[arch] = entry

    if runtimes.keys() != set(ARCHITECTURES):
        raise ValueError("Expected runtime images for linux/amd64 and linux/arm64")
    if attestations.keys() != {entry["digest"] for entry in runtimes.values()}:
        raise ValueError("Expected attestations for exactly the runtime digests")
    for entry in runtimes.values():
        predicates = attestations[entry["digest"]]
        if SBOM not in predicates or PROVENANCE.isdisjoint(predicates):
            raise ValueError(f"Missing provenance or SBOM for {entry['digest']}")
    return entries[0]["digest"], runtimes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    index, runtimes = validate(args.layout)

    with args.output.open("a") as output:
        print(f"{args.layout.name.removesuffix('-oci')}={index}", file=output)
        for arch, entry in runtimes.items():
            # Trivy selects the first child of a nested index. Give it a
            # top-level descriptor for the exact runtime manifest instead.
            scan = args.layout.with_name(f"{args.layout.name}-{arch}")
            scan.mkdir()
            (scan / "blobs").symlink_to((args.layout / "blobs").resolve())
            shutil.copyfile(args.layout / "oci-layout", scan / "oci-layout")
            (scan / "index.json").write_text(json.dumps({
                "schemaVersion": 2, "manifests": [entry],
            }))
            print(f"{scan.name}={scan}@{entry['digest']}", file=output)


if __name__ == "__main__":
    main()
