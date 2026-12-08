# Package: breeze
# Integration and abstraction glue for vessel + stratus + siphon + tide,
# plus the SQLite session store adapter for anchor/helm.
version       = "0.5.0"
author        = "nim-nation"
description   = "HTTP policy, siphon fault glue, SQLite stores and OAuth2 transport for vessel + stratus"
license       = "MIT"
srcDir        = "src"

requires "nim >= 0.6.5"
requires "https://github.com/nim-nation/vessel#v0.1.0"
requires "https://github.com/nim-nation/stratus#v0.5.2"
requires "https://github.com/nim-nation/siphon#v0.1.0"
requires "https://github.com/nim-nation/tide#v0.1.0"
requires "https://github.com/nim-nation/anchor#v0.1.0"
requires "https://github.com/nim-nation/helm#v0.1.0"
requires "https://github.com/nim-nation/sigil#v0.1.0"
requires "https://github.com/nim-nation/aegis#v0.1.0"
requires "https://github.com/nim-nation/oath#v0.2.0"
requires "https://github.com/nim-nation/jot#v0.1.0"
