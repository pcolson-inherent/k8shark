import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from image_candidates import INDEX, MANIFEST, validate


class ImageCandidatesTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.layout = Path(temp.name)
        self.blobs = self.layout / "blobs/sha256"
        self.blobs.mkdir(parents=True)

    def blob(self, content, media_type=MANIFEST, **descriptor):
        data = json.dumps(content).encode()
        digest = hashlib.sha256(data).hexdigest()
        (self.blobs / digest).write_bytes(data)
        return {"mediaType": media_type, "digest": "sha256:" + digest, **descriptor}

    def runtime(self, arch, *, os="linux", config_arch=None):
        config = self.blob({"os": os, "architecture": config_arch or arch})
        return self.blob({"config": config}, platform={"os": os, "architecture": arch})

    def attestation(self, runtime, *, sbom=True):
        predicates = ["https://slsa.dev/provenance/v0.2"]
        if sbom:
            predicates.append("https://spdx.dev/Document")
        return self.blob(
            {"layers": [{"annotations": {"in-toto.io/predicate-type": p}} for p in predicates]},
            platform={"os": "unknown", "architecture": "unknown"},
            annotations={
                "vnd.docker.reference.type": "attestation-manifest",
                "vnd.docker.reference.digest": runtime["digest"],
            },
        )

    def index(self, *children):
        index = self.blob({"manifests": children}, INDEX)
        (self.layout / "index.json").write_text(json.dumps({"manifests": [index]}))
        return index["digest"]

    def test_selects_both_runtime_digests_even_with_interleaved_attestations(self):
        amd64, arm64 = self.runtime("amd64"), self.runtime("arm64")
        arm64["platform"]["variant"] = "v8"
        expected = self.index(self.attestation(arm64), arm64, amd64, self.attestation(amd64))
        self.assertEqual(validate(self.layout), (expected, {"amd64": amd64, "arm64": arm64}))

    def test_rejects_missing_unexpected_and_duplicate_platforms(self):
        amd64, arm64 = self.runtime("amd64"), self.runtime("arm64")
        for children in (
            (amd64,),
            (amd64, arm64, self.runtime("386")),
            (amd64, arm64, amd64),
            (amd64, self.runtime("arm64", os="windows")),
        ):
            with self.subTest(children=children), self.assertRaisesRegex(ValueError, "platform|runtime"):
                self.index(*children)
                validate(self.layout)

    def test_rejects_config_architecture_mismatch(self):
        self.index(self.runtime("amd64"), self.runtime("arm64", config_arch="amd64"))
        with self.assertRaisesRegex(ValueError, "config does not match linux/arm64"):
            validate(self.layout)

    def test_rejects_attestations_with_wrong_subject_or_missing_sbom(self):
        amd64, arm64 = self.runtime("amd64"), self.runtime("arm64")
        for attestation in (self.attestation(self.runtime("386")), self.attestation(arm64, sbom=False)):
            with self.subTest(attestation=attestation), self.assertRaisesRegex(ValueError, "attestations|SBOM"):
                self.index(amd64, arm64, self.attestation(amd64), attestation)
                validate(self.layout)
