# Package: breeze
# Integration and abstraction glue for vessel + stratus + siphon + tide,
# plus the SQLite session store adapter for anchor/helm.
version       = "0.5.0"
author        = "breeze"
description   = "HTTP policy, siphon fault glue, SQLite stores and OAuth2 transport for vessel + stratus"
license       = "MIT"
srcDir        = "src"

requires "nim >= 0.6.5"
requires "vessel >= 0.1.0"
requires "stratus >= 0.3.0"
requires "siphon >= 0.1.0"
requires "tide >= 0.1.0"
requires "anchor >= 0.1.0"
requires "helm >= 0.1.0"
requires "sigil >= 0.1.0"
requires "aegis >= 0.1.0"
requires "oath >= 0.1.0"
requires "jot >= 0.1.0"
