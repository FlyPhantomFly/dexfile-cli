# NOTICE

Third-party components bundled in the dexfile-cli fat jar. The MIT
components are covered by the accompanying `LICENSE` ("Third-party
components (MIT)"). The ANTLR runtime is **not** MIT — its own license
text is reproduced below and rides inside the jar under this path.

| Component | Version | License | Source |
| --- | --- | --- | --- |
| DexFile / Smali / AndroidMisc (com.v7878) | vendored snapshot `b0a4837`, AndroidMisc v1.0.1 | MIT | https://github.com/vova7878 (see `vendor/README.md`) |
| antlr4-runtime (org.antlr) | 4.13.2 | BSD 3-Clause | https://www.antlr.org — https://github.com/antlr/antlr4 |

Verification note: the ANTLR text below is reproduced from the
antlr/antlr4 repository's LICENSE.txt from memory of the standard BSD
3-clause template — re-verify it against the actual artifact
(`~/.gradle/caches/.../antlr4-runtime-4.13.2.jar` or a fresh download)
when network access is available. Recorded unverified per the round-8
offline constraints.

## antlr4-runtime 4.13.2 — BSD 3-Clause License

```
[The "BSD licence"]
Copyright (c) 2012 Terence Parr, Sam Harwell
Copyright (c) 2017 Terence Parr, Sam Harwell, Mike Lischke
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

 1. Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in
    the documentation and/or other materials provided with the
    distribution.

 3. Neither the name of the copyright holder nor the names of its
    contributors may be used to endorse or promote products derived
    from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
