fn main() {
    println!("cargo:rerun-if-changed=src/behavior_model.c");
    println!("cargo:rerun-if-changed=src/behavior_model.h");
    println!("cargo:rerun-if-changed=src/autonomy.c");
    println!("cargo:rerun-if-changed=src/autonomy.h");
    println!("cargo:rerun-if-changed=src/nic_features.c");
    println!("cargo:rerun-if-changed=src/nic_features.h");
    cc::Build::new()
        .file("src/nic_features.c")
        .file("src/behavior_model.c")
        .file("src/autonomy.c")
        .compile("aegis_behavior");
}
