use russh_config::SshConfig;
fn main() {
    println!("{:#?}", SshConfig::parse_home());
}
