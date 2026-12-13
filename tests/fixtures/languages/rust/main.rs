use std::env;
use std::process::Command;

fn list(dir: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(format!("ls {}", dir)).output().expect("run");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn version() -> String {
    let out = Command::new("uname").arg("-a").output().expect("run");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    println!("{}{}", list(&args[1]), version());
}
