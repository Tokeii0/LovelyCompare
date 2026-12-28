fn main() {
    println!("cargo:rerun-if-changed=../../assets/lovelycompare.ico");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/lovelycompare.ico");
        res.set("ProductName", "LovelyCompare");
        res.set(
            "FileDescription",
            "LovelyCompare Diff, Merge & Forensics Suite",
        );
        res.set("OriginalFilename", "lovelycompare.exe");
        res.set("LegalCopyright", "Copyright (c) LovelyCompare Contributors");
        res.compile()
            .expect("failed to compile Windows icon and version metadata via winresource");
    }
}
