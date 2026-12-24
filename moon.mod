name = "guangting0905/c2pa-verify"

version = "0.1.0"

readme = "README.mbt.md"

repository = "https://github.com/guangting0905/c2pa-verify"

license = "Apache-2.0"

keywords = [
  "c2pa",
  "content-credentials",
  "provenance",
  "jumbf",
  "cose",
  "x509",
  "image",
]

preferred_target = "wasm-gc"

description = "Read-only C2PA content credentials verifier for JPEG, PNG and WebP in pure MoonBit."

import {
  "moonbitstack/mooncrypt@0.7.0",
  "moonbitstack/mooncred@0.10.0",
  "moonbitlang/x@0.5.10",
}
