#!/usr/bin/env python3
"""Check SBOM files with the validators of the CycloneDX and SPDX projects.

    pip install "cyclonedx-python-lib[json-validation]==11.14.0" "spdx-tools==0.8.5"
    python scripts/validate_sbom.py sbom.cyclonedx.json sbom.spdx.json
"""
import json
import sys
from pathlib import Path


def cyclonedx_errors(text, bom):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(SchemaVersion.from_version(bom["specVersion"])).validate_str(text)
    errors = [str(error)] if error else []
    # The schema does not check that references lead somewhere.
    components = [bom["metadata"]["component"], *bom["components"]]
    refs = {c["bom-ref"] for c in components}
    if len(refs) != len(components):
        errors.append("two components have the same bom-ref")
    for entry in bom["dependencies"]:
        for ref in (entry["ref"], *entry["dependsOn"]):
            if ref not in refs:
                errors.append(f"unknown reference {ref}")
    return errors


def spdx_errors(document):
    from spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser import JsonLikeDictParser
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

    found = validate_full_spdx_document(JsonLikeDictParser().parse(document))
    return [message.validation_message for message in found]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    failed = False
    for name in sys.argv[1:]:
        text = Path(name).read_text(encoding="utf-8")
        document = json.loads(text)
        is_cyclonedx = document.get("bomFormat") == "CycloneDX"
        errors = cyclonedx_errors(text, document) if is_cyclonedx else spdx_errors(document)
        print(f"{name}: {f'{len(errors)} errors' if errors else 'valid'}")
        for error in errors[:10]:
            print(f"  {error}")
        failed |= bool(errors)
    sys.exit(failed)


if __name__ == "__main__":
    main()
