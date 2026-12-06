use nu_plugin::{MsgPackSerializer, serve_plugin};
use nu_plugin_windows::WindowsPlugin;

fn main() {
    serve_plugin(&WindowsPlugin, MsgPackSerializer);
}
