import Foundation

func archive(path: String) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/sh")
    p.arguments = ["-c", "tar czf /tmp/out.tgz \(path)"]
    try p.run()
}

func archiveSafe(path: String) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
    p.arguments = ["czf", "/tmp/out.tgz", "--", path]
    try p.run()
}

archive(path: CommandLine.arguments[1])
