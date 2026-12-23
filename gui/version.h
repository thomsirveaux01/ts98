// Copyright (c) Andrew Cunningham 2026. MIT (see ../LICENSE).

// version.h — the ONE place the shipped version/build number is written.
//
// The contract (human 2026-12-14): the build number increments ONLY when the
// human says "deploy" — a re-deploy to install media. It never moves on
// commit, push, or a feature landing. The number surfaces in the About page.
//
// Current decree: 1.0.0 build 20 (deploy order 2026-12-23; pin-persistence
// fix, tray-menu status rework, About/Accounts cosmetics, unique node names).
#ifndef TS98_VERSION_H
#define TS98_VERSION_H

#define TS98_VERSION "1.0.0"
#define TS98_BUILD   "20"

/* The upstream Tailscale release this fork is pinned to (cmd/WIN9X.md in
 * tailscale-98 is authoritative). Update by hand when the pin moves. */
#define TS98_UPSTREAM "v1.106.7"

/* Shown in the About page. */
#define TS98_SOURCE_URL "https://github.com/thomsirveaux01/ts98"
#define TS98_AUTHOR     "Andrew Cunningham, 2026"

#endif /* TS98_VERSION_H */