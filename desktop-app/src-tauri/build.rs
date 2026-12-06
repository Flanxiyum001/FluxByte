fn main() {
    tauri_build::try_build(tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(&["status","provisioned","start","cancel","queue_list","queue_add","queue_remove","queue_start","catalog_list","rate_get","rate_set"])))
        .expect("Unable to generate desktop capability manifest");
}
