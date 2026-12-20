fn main() {
    println!("cargo:rerun-if-changed=assets/defendtclod.ico");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("assets/defendtclod.ico")
        .set_manifest(r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false" /></requestedPrivileges></security></trustInfo></assembly>"#)
        .compile()
        .expect("Windows application manifest");
}
