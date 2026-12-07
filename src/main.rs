//! The `stenio` binary: a thin entry point over the library.
//!
//! The engine lives in `src/lib.rs`. Keeping this file at a single call is what makes the crate a
//! cacheable `lib` target: `sccache` never caches a `crate-type (bin)` compilation, so every line
//! that lives here is recompiled on each build and every line that lives in the library is not.

fn main() -> anyhow::Result<()> {
    stenio_sentinel::run()
}
