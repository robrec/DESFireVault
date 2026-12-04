fn main() {
    // Our own window (rows, entry list, keyboard), with flipctl's widgets under
    // @flipctl, its window under @app and the generated theme under @theme.
    flipctl_app::build::compile("ui/app.slint");
}
