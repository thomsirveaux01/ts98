// Copyright (c) Andrew Cunningham 2026. MIT (see ../LICENSE).

// version.h — the ONE place the shipped version/build number is written.
//
// The contract (human 2026-12-14): the build number increments ONLY when the
// human says "deploy" — a re-deploy to install media. It never moves on
// commit, push, or a feature landing. The number surfaces in the About page.
//
// Current decree: next deploy = version 0.1.0, build 01.
#ifndef TS98_VERSION_H
#define TS98_VERSION_H

#define TS98_VERSION "0.1.0"
#define TS98_BUILD   "02"

#endif /* TS98_VERSION_H */