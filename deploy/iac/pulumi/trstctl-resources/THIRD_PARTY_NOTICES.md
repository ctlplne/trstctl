# Pulumi example: reviewed dependency notices

This private example installs its npm dependencies in the operator's environment.
The repository distributes its source and lockfile; its current server images,
standalone programs and SDK packages do not bundle this example's `node_modules`.
This file records the two dependencies whose license metadata needed inspection.
It is not a replacement for the notices of every dependency in a bundled tree.

If you redistribute an installed dependency tree, retain its original license and
copyright files. Keep the following attribution with the unchanged SPDX data, a
copy of or link to its license, and any notices already accompanying it. Identify
any modifications to that data. These third-party terms apply to those components;
the trstctl core, Enterprise and client license terms remain as stated in their
respective license files.

## spdx-exceptions 2.5.0

Title: SPDX license exception identifiers (`spdx-exceptions`). Original attribution:
Copyright © 2010-2015 Linux Foundation and its Contributors. The package lists
The Linux Foundation as author and Kyle E. Mitchell as contributor. Its README
explains that the identifiers were copied mechanically from the SPDX specification.
This review retains the declared CC-BY-3.0 terms without relying on a jurisdiction's
copyright threshold for factual identifiers.

License: [Creative Commons Attribution 3.0 Unported](https://creativecommons.org/licenses/by/3.0/legalcode.en).
Source: [spdx-exceptions 2.5.0](https://registry.npmjs.org/spdx-exceptions/-/spdx-exceptions-2.5.0.tgz).
The upstream README is retained unchanged under
`deploy/supply-chain/npm-license-evidence/spdx-exceptions-2.5.0.README.md`.
No SPDX data has been modified or bundled into this example by this review.
No sponsorship or endorsement by the attribution parties is asserted.

## @logdna/tail-file 2.2.0

The package metadata says `SEE LICENSE IN LICENSE`; the referenced file is MIT.
Source: [tail-file 2.2.0](https://registry.npmjs.org/@logdna/tail-file/-/tail-file-2.2.0.tgz).
The following text is the package's unchanged license file:

The MIT License (MIT)

Copyright © 2020 LogDNA

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
