//! AU-X13: a marker whose options are not those of the module.

use pravel::prelude::*;
use pravel_auth::JwtModule;

/// The marker.
struct Marker;

impl ModuleOptions for Marker {
    type Options = String;
    type Imports = ();

    /// Returns the secret alone.
    async fn create((): ()) -> Result<String> {
        Ok(String::new())
    }
}

/// Imports the module with it.
#[module(imports = [JwtModule<Marker>])]
struct AppModule;

/// Never runs.
fn main() {}
