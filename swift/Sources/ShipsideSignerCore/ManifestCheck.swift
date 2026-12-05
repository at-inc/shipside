import ShipsideVerify

/// A build mode a github-actions builder is approved for (`github.modes`, FORMAT §5.3).
public struct BuildMode: Equatable, Sendable {
    public let runner: String
    public let docker: Bool
}

/// The parsed `build-manifest.json` of a github-actions build.
public struct ParsedBuildManifest: Equatable, Sendable {
    public let runner: String
    public let docker: Bool
    public let hostedRunner: Bool
    public let inputsSha256: String?
}

/// Signer-side checks of the attested `build-manifest.json` (FORMAT §5.3, §8.2 step 4). The
/// attestation itself is checked by ShipsideProvenance; these checks are enforced here as well.
public enum ManifestCheck {
    public static let name = "build-manifest.json"

    /// `github.modes`: 1 to 4 objects `{"runner": string, "docker": bool}`.
    public static func modes(of builder: BuilderEntry) -> Result<[BuildMode], SignerCoreError> {
        guard case .array(let mv)? = builder.json["github"]?["modes"], (1...4).contains(mv.count) else {
            return .failure(SignerCoreError("github.modes must list 1 to 4 approved build modes"))
        }
        var out: [BuildMode] = []
        for m in mv {
            guard case .string(let runner)? = m["runner"], !runner.isEmpty, case .bool(let docker)? = m["docker"] else {
                return .failure(SignerCoreError("github.modes entries must be {\"runner\": string, \"docker\": bool}"))
            }
            out.append(BuildMode(runner: runner, docker: docker))
        }
        return .success(out)
    }

    /// Checks the manifest bytes: listed in the statement with this size and sha256, Shipside JSON,
    /// `hostedRunner` true, and `{runner, docker}` one of `modes`.
    public static func check(bytes: [UInt8], statement: ReleaseStatement, modes: [BuildMode]) -> Result<ParsedBuildManifest, SignerCoreError> {
        guard let a = statement.artifact(named: name) else {
            return .failure(SignerCoreError("the statement does not list \(name)"))
        }
        guard UInt64(bytes.count) == a.size, ShipsideCrypto.sha256(bytes) == a.sha256 else {
            return .failure(SignerCoreError("the file does not match the statement's size \(a.size) and sha256 \(Hex.encode(a.sha256))"))
        }
        guard case .success(let v) = ShipsideJSON.parse(bytes),
              case .string(let runner)? = v["runner"], case .bool(let docker)? = v["docker"]
        else { return .failure(SignerCoreError("not a {runner, docker, hostedRunner, inputsSha256} document")) }
        guard case .bool(true)? = v["hostedRunner"] else {
            return .failure(SignerCoreError("hostedRunner is not true: the build job is not proven to have run on a GitHub-hosted runner"))
        }
        let m = ParsedBuildManifest(runner: runner, docker: docker, hostedRunner: true, inputsSha256: v["inputsSha256"]?.stringValue)
        guard modes.contains(BuildMode(runner: runner, docker: docker)) else {
            return .failure(SignerCoreError("build mode {runner \(runner), docker \(docker)} is not one of the builder's approved modes \(modes.map { "{\($0.runner), \($0.docker)}" }.joined(separator: ", "))"))
        }
        return .success(m)
    }
}
