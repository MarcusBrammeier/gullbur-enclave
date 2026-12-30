# Vendored AppImage libraries (Linux x86-64)

These two shared libraries are bundled into the desktop AppImage by
`tauri.conf.json` (`bundle.linux.appimage.files`) because the linuxdeploy
AppImage bundler does not reliably include `libgcrypt.so.20` and its
transitive dependency `libgpg-error.so.0`. The `.deb` declares the same
packages via `bundle.linux.deb.depends`.

They are unmodified copies of the Debian 13 (trixie) amd64 runtime packages
and are LGPL-2.1-or-later; see `apps/desktop/README.md` for the runtime
context.

| File | Package / version | SHA-256 |
| --- | --- | --- |
| `libgcrypt.so.20` | `libgcrypt20` `1.11.0-7+deb13u1` | `c3d1cec07ff0d9f4c3abb67d5d828d4cfcda57c87837f0398efdafe3e01bd92c` |
| `libgpg-error.so.0` | `libgpg-error0` `1.51-4` | `0f791efb82fb4a48f2704bd2bebc509e97d91aeec6102f7148a9dadca1cb7594` |

Verify before updating the bundle:

```bash
cd apps/desktop/src-tauri/local-libs && sha256sum -c <<'EOF'
c3d1cec07ff0d9f4c3abb67d5d828d4cfcda57c87837f0398efdafe3e01bd92c  libgcrypt.so.20
0f791efb82fb4a48f2704bd2bebc509e97d91aeec6102f7148a9dadca1cb7594  libgpg-error.so.0
EOF
```

To refresh, copy `/usr/lib/x86_64-linux-gnu/libgcrypt.so.20` and
`libgpg-error.so.0` from a Debian 13 amd64 system (`libgcrypt20` /
`libgpg-error0` packages), update the version and checksum table above, and
record both `readelf -n` build IDs (`dbef5ef7f710fe4b77170f034e6996ab6148a71d`,
`cd0f84c36020f1d8c39a602a96de10ca3792566e`).
