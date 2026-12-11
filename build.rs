// Embeds assets/icon.ico as the exe's icon, the one Explorer shows. With MSVC it needs rc.exe, with the
// MinGW cross build in the pipeline x86_64-w64-mingw32-windres.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("assets/icon.rc", embed_resource::NONE).manifest_optional().unwrap();
    }
}
