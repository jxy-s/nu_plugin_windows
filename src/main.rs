use nu_plugin::{MsgPackSerializer, serve_plugin};
use nu_plugin_windows::WindowsPlugin;

fn main() {
    nu_plugin_windows::win_util::exit_when_parent_exits();
    serve_plugin(&WindowsPlugin, MsgPackSerializer);
}
