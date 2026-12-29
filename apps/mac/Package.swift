// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "Shrug",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "ShrugApp", targets: ["ShrugApp"]),
        .executable(name: "shrug", targets: ["shrug"]),
    ],
    targets: [
        // Shared building blocks: crypto, file and object formats, storage, config, IPC.
        .target(name: "ShrugCore"),
        // A minimal loopback NFSv3 server. Knows nothing about Shrug.
        .target(name: "ShrugNFS"),
        // An SSH agent: reads OpenSSH keys and signs over a Unix socket. Knows nothing about Shrug.
        .target(name: "ShrugSSH"),
        // The engine: lock rules, virtual folder, links and profiles, bucket sync, SSH agent.
        // bsm: reads who is at the other end of a socket (see Caller).
        .target(name: "ShrugDaemon", dependencies: ["ShrugCore", "ShrugNFS", "ShrugSSH"],
                linkerSettings: [.linkedLibrary("bsm")]),
        // Menu bar app that hosts the engine (or runs it headless with --headless).
        .executableTarget(name: "ShrugApp", dependencies: ["ShrugDaemon"]),
        // Command line client that talks to the running app.
        .executableTarget(name: "shrug", dependencies: ["ShrugCore"]),
        .testTarget(name: "ShrugCoreTests", dependencies: ["ShrugCore"]),
        .testTarget(name: "ShrugNFSTests", dependencies: ["ShrugNFS"]),
        // Fixtures: throwaway keys made with ssh-keygen, used nowhere else.
        .testTarget(name: "ShrugSSHTests", dependencies: ["ShrugSSH"], resources: [.copy("Fixtures")]),
        // Fixtures: data in older formats, for the migration tests, and throwaway SSH keys.
        .testTarget(name: "ShrugDaemonTests", dependencies: ["ShrugDaemon", "ShrugCore", "ShrugNFS", "ShrugSSH"],
                    resources: [.copy("Fixtures")]),
    ]
)
