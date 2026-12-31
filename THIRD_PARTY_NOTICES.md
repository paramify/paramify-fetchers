# Third-party notices

This page is about the container image that Paramify publishes at
`ghcr.io/paramify/paramify-fetchers`, and the container images of this project that
Paramify gives directly to a customer.

The code in this repository has the [GNU General Public License v3.0](LICENSE). An
image also contains programs and libraries that other people wrote. Each one keeps its
own license. The license of this project does not replace it.

## Source code offer

Some of the software in the image has the GNU General Public License (GPL) or the GNU
Lesser General Public License (LGPL). You have the right to the source code of that
software.

**Paramify will give the complete corresponding source code of the GPL and LGPL
software in an image to any person who asks for it.** This offer is valid for three
years from the date that Paramify last distributed that image. The charge will not be more than the
cost to send the source code.

To ask for it, contact [Paramify support](https://support.paramify.com). Write "Source
code request" and give the version or the digest of the image.

You do not need this offer for the code of this project. It is in this repository, at
the tag of each release, and in the image in `/app`.

## Software with a GPL or LGPL license

This list is for the 0.13.0-beta image. Paramify does not change this software. It comes
from [Wolfi](https://github.com/wolfi-dev), except `crc32c`, which comes from
[PyPI](https://pypi.org/project/crc32c/).

| Software | License |
|---|---|
| bash, coreutils, findutils, gawk, gdbm, grep, groff, readline, sed, xz | GPL-3.0-or-later |
| libgcc, libstdc++ | GPL-3.0-or-later with the GCC Runtime Library Exception 3.1 |
| busybox | GPL-2.0-only |
| apk-tools (only in a lower layer of the image) | GPL-2.0-only |
| git | GPL-2.0-or-later and (Artistic-1.0-Perl or GPL-1.0-or-later) |
| libattr | GPL-2.0-or-later |
| libacl | LGPL-2.1-or-later and GPL-2.0-or-later |
| libcom_err | GPL-2.0-or-later, LGPL-2.0-or-later, BSD-3-Clause and MIT |
| libidn2 | GPL-2.0-or-later and LGPL-3.0-or-later |
| libunistring | GPL-2.0-or-later or LGPL-3.0-or-later |
| libuuid (util-linux) | GPL-3.0-or-later, GPL-2.0-or-later, GPL-2.0-only, GPL-1.0-only, LGPL-2.1-or-later and BSD-1-Clause |
| libxcrypt | GPL-2.0-or-later and LGPL-2.1-or-later |
| libzstd | BSD-2-Clause and GPL-2.0-only |
| keyutils | GPL-2.0-or-later or LGPL-2.0-or-later |
| glibc | LGPL-2.1-or-later |
| libsepol | LGPL-2.1-only |
| crc32c | LGPL-2.1-or-later |

These are the licenses that the packages declare. The text of each license is in this
repository, and in the image in `/app`:

- [GPL 3.0](LICENSE)
- [GPL 2.0](LICENSES/GPL-2.0.txt)
- [LGPL 3.0](LICENSES/LGPL-3.0.txt)
- [LGPL 2.1](LICENSES/LGPL-2.1.txt)

## All other software

Most of the other software has the MIT, BSD, Apache 2.0 or Mozilla Public License 2.0.
For the full list, with versions:

- **The signed package list (SBOM).** Each image from the release workflow has one. See
  [Make sure that Paramify built it](deploy/README.md#make-sure-that-paramify-built-it).
- **The records in the image.** `/var/lib/db/sbom` has one file for each Wolfi package,
  with its license and the address of its source. Python packages keep their license data
  in their `.dist-info` folders.

## If you give the image to others

The same licenses apply to you when you give an image to someone outside your
organization. This includes an image that you build from this repository. To run an image
in your own organization, you do not have to publish your manifests or your own fetchers.

This page is for information. It does not change any license, and it is not legal advice.
