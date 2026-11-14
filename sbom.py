#! /usr/bin/env python3
"""
Builds SBOMs for the generated images.
"""

import json
import os
import shutil
import subprocess
from sys import argv

import common

def syft(path: str, name: str, target: str) -> None:
    if not os.path.exists("work"):
        os.mkdir("work")
    subprocess.run(["syft", f"docker:sbom/{name}:{target}", "-o", f"spdx-json=syft.spdx.json"], cwd="work")
    with open("work/syft.spdx.json", "r") as i, open(f"{path}/sbom/syft-{target}.spdx.json", "w") as o:
        json.dump(json.load(i), o, indent=2)

def trivy(path: str, name: str, target: str) -> None:
    subprocess.run(["trivy", "image", f"sbom/{name}:{target}", "-f", "spdx-json", "-o", f"sbom/trivy-{target}.spdx.json"], cwd=path)

def sbomtool(path: str, name: str, target: str) -> None:
    if not os.path.exists("work"):
        os.mkdir("work")
    subprocess.run(["sbom-tool", "generate", "-pn", "sbom-mex", "-ps", "mex", "-pv", "1.0.0", "-di", f"sbom/{name}:{target}", "-m", "."], cwd="work")
    shutil.copy("work/_manifest/spdx_2.2/manifest.spdx.json", f"{path}/sbom/sbomtool-{target}.spdx.json")

def bom(path: str, name: str, target: str) -> None:
    if not os.path.exists("work"):
        os.mkdir("work")
    subprocess.run(["docker", "save", f"sbom/{name}:{target}", "-o", "image.tar"], cwd="work")
    subprocess.run(["bom", "generate", "--image-archive", f"../../work/image.tar", "--format", "json", "-o", f"sbom/bom-{target}.spdx.json"], cwd=path)

def scout(path: str, name: str, target: str) -> None:
    subprocess.run(["docker", "scout", "sbom", "--format", "spdx", f"local://sbom/{name}:{target}", "-o", f"sbom/scout-{target}.spdx.json"], cwd=path)

scanners = [syft, trivy, sbomtool, bom, scout]

def main() -> None:
    common.getArgs() # strips argv of known args

    with open("recipes.json", "r") as f:
        full = json.load(f)
        recipes = common.recipes(full)
        confounders = full["confounders"]

    common.sanity(recipes, confounders)

    for recipe in recipes:
        if len(argv) > 1:
            if not any(a in recipe["name"] for a in argv[1:]):
                continue

        targets = common.targets(recipe, confounders)

        print(f"handling {recipe["name"]}")
        path = f"out/{recipe["name"]}"
        for target in targets:
            for scanner in scanners:
                scanner(path, recipe["name"], target)

if __name__ == "__main__":
    main()
