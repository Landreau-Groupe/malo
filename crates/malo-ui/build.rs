use std::process::ExitCode;

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=assets");
    let config = slint_build::CompilerConfiguration::new()
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    if let Err(err) = slint_build::compile_with_config("ui/app.slint", config) {
        println!("cargo:warning=échec compilation Slint : {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
