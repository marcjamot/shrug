import Foundation

/// What a client asks to have signed when it logs in to a server (RFC 4252, section 7, and
/// OpenSSH's variant that also names the server's host key).
struct SSHLogin {
    let sessionID: Data
    let user: String
    let hostKey: Data?

    /// Nil unless `data` is exactly a login with this public key.
    init?(signing data: Data, with publicKeyBlob: Data) {
        do {
            var reader = SSHReader(data)
            sessionID = try reader.string()
            guard try reader.u8() == 50 else { return nil } // SSH_MSG_USERAUTH_REQUEST
            user = try reader.text()
            guard try reader.text() == "ssh-connection" else { return nil }
            let method = try reader.text()
            guard ["publickey", "publickey-hostbound-v00@openssh.com"].contains(method), try reader.bool() else { return nil }
            _ = try reader.string() // the algorithm
            guard try reader.string() == publicKeyBlob else { return nil }
            hostKey = method == "publickey" ? nil : try reader.string()
            guard reader.rest.isEmpty else { return nil }
        } catch {
            return nil
        }
        // The name is shown to the user, and may come from a server they're logged in to: nothing
        // that could rearrange the text around it.
        let unshowable: [Unicode.GeneralCategory] = [.control, .format, .lineSeparator, .paragraphSeparator]
        guard !user.isEmpty, !user.unicodeScalars.contains(where: { unshowable.contains($0.properties.generalCategory) }) else {
            return nil
        }
    }
}
