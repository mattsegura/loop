# Third-party notices

Loop Core's own source is licensed under [AGPL-3.0-only](LICENSE). Dependencies retain their own licenses. [Cargo.toml](Cargo.toml) lists direct dependencies; [Cargo.lock](Cargo.lock) records resolved versions, not license texts.

## Direct dependencies

The following are the license expressions in the published crate manifests used by v4.0.0:

- `tokio` (async runtime): `MIT`.
- `iroh` (peer transport), `base64` (encoding), `getrandom` (OS randomness), `sha2` (hashing), `serde` and `serde_json` (serialization), and `anyhow` (error handling): `MIT OR Apache-2.0`.

## Inspecting the dependency tree

Use `cargo metadata --locked --format-version 1` in a checkout to list resolved packages, their manifest paths and declared license metadata. Some crates specify a `license_file` instead of a license expression. Consult the license and notice files in the actual packages when redistributing a build. The direct list above is not a complete list of transitive components or their notices.

See [NOTICE](NOTICE) for the Loop name and branding.

## Notice bundled with iroh 1.7.0

The crate also ships `LICENSE-BSD3` for code derived from Tailscale. Its BSD 3-Clause notice follows:

```text
Copyright (c) 2020 Tailscale Inc & AUTHORS.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
