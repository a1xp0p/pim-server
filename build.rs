fn main() {
    // Панель показывает дату сборки независимо от даты запуска службы.
    println!("cargo:rerun-if-changed=src");
    let d = time::OffsetDateTime::now_utc().date();
    println!(
        "cargo:rustc-env=PIM_DATE={:02}.{:02}.{}",
        d.day(),
        d.month() as u8,
        d.year()
    );
}
