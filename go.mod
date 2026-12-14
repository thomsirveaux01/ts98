module ts98

go 1.27.4

require golang.org/x/sys v0.50.0

// Built against the local patched clone: x-sys-98, windows.
// GUIDFromString no longer depends on ole32!CLSIDFromString, which exists on
// Win9x but is a stub returning ERROR_CALL_NOT_IMPLEMENTED (#120) and was
// panicking two package-level initializers before main().
replace golang.org/x/sys => ../x-sys-98
