# Shrug

Shrug keeps your private files (SSH keys, kubeconfigs, API tokens, customer data) encrypted, on your Mac and in a cloud bucket you own. While you work they are normal files. When the Mac locks, Shrug locks with it and nothing can be read.

It protects your files if the Mac is lost or stolen. It is not built to stop a skilled attacker who is already on it.

> [!NOTE]
> The code in this repository is written by an AI agent and reviewed by a computer engineer.

> [!NOTE]
> The current version only supports macOS.

## What it offers

Shrug gives you two places for private files. Both lock when the screen locks, the Mac sleeps or you switch user, and a fingerprint or your Shrug password unlocks them.

| | `~/Shrug` | `~/ShrugDisk` |
|---|---|---|
| For | Secrets your tools read: keys, tokens, configs | Data you work on: code, customer files, large files |
| Kept | Your choice per folder: every Mac, the bucket only, or this Mac only | On this Mac only |
| Reached | At the usual path: `~/.ssh/id_ed25519` is a link into `~/Shrug` | Inside `~/ShrugDisk` |
| Speed | Fine for single files, slow for thousands | As fast as the Mac's own disk |
| While locked | Opening a file asks for your fingerprint | Empty until Shrug unlocks. Shrug asks once when you return to the Mac |

`~/Shrug/default` has three folders, which decide where a file is kept:

- `synced/` is on every Mac, even offline.
- `remote/` stays in the bucket and is fetched when you open it.
- `local/` never leaves this Mac.

`local/` and `~/ShrugDisk` both stay on this Mac, and Shrug backs up neither. They differ the way the two columns do. `local/` is for a secret that a tool opens through a link, and it asks for your fingerprint when opened. `~/ShrugDisk` is for everything you work on: it is fast, has no links, and is empty while Shrug is locked.

A group is a folder of secrets that unlock together. `default` opens when Shrug unlocks. Any group you add stays locked, and Shrug asks you when a program wants something in it: `shrug group create prod` makes `~/Shrug/prod`, with the same three folders. See [Locked groups](#locked-groups).

Files are encrypted before upload, names included, so the storage provider can't read them.

## How to use it

1. Create a Google Cloud Storage bucket and a service account with the Storage Object User role on it.
2. Run `./setup` on each Mac. To update, pull the latest version and run it again.
3. Add files. `shrug add ~/.ssh/id_ed25519` moves the key to `~/Shrug/default/synced/ssh/id_ed25519` and leaves a link at the old path. You can also put files straight into `~/Shrug` or `~/ShrugDisk`.

`shrug status` shows what Shrug is doing, and `shrug help` lists every command.

### Locked groups

When a program wants to read a file in a locked group, Shrug asks how much to open. You approve with Touch ID or your Shrug password.

| Choice | What it opens | To | Until |
|---|---|---|---|
| Once | The file | The program that asked | That one request is answered |
| This terminal | The file | Programs in that terminal | The terminal closes |
| Open briefly | The file | Every program | 5 seconds have passed |
| Unlock file | The file, to read | Every program | You lock it |
| Unlock group | Every file in the group, to read and change | Every program | You lock it |

*Once* and *This terminal* are for programs that ask Shrug directly: `shrug get`, `shrug run` and the SSH agent. *This terminal* only appears when the program runs in a terminal. For a file opened through `~/Shrug`, the narrowest choice is *Open briefly*. Changing anything in a locked group always means unlocking the whole group.

Locking a file or a group ends every approval for it, and locking Shrug ends them all. A file you opened on its own, without its group, also locks again when it changes on another Mac. `shrug status` and the menu show what is open and which programs have used a secret.

| Command | What it does |
|---|---|
| `shrug unlock prod/synced/kube/config` | Unlocks one file, to read, for every program |
| `shrug lock prod/synced/kube/config` | Locks it again |
| `shrug unlock prod` | Unlocks the whole group, and `shrug lock prod` locks it |
| `shrug get prod/synced/token` | Prints a file |
| `shrug run --env GH_TOKEN=prod/synced/token -- gh pr list` | Runs a command with the file's contents in a variable |

If the group is unlocked, `shrug lock` with a file locks the whole group.

### SSH keys

Shrug has an SSH agent, which signs in for ssh and git without giving them the key. To use it, run `shrug ssh on`, or say yes when setup asks on a new Mac. This adds these lines to the end of `~/.ssh/config`; `shrug ssh off` removes them:

```
# SSH keys come from Shrug
Host *
  IdentityAgent ~/.shrug/agent.sock
```

If you'd rather leave that file alone, set the agent in your shell's profile instead: `export SSH_AUTH_SOCK=~/.shrug/agent.sock`.

The agent offers the private keys that are directly in a group's `synced/ssh`, `local/ssh` or `remote/ssh` folder. A key in `remote/ssh` is fetched when it's used, so that needs a connection. The agent learns about a locked group's keys the first time you unlock that group on this Mac. It learns keys you add later the next time you unlock it. After that it offers them while the group is locked too, and asks you when one is used. *Once* and *This terminal* then allow signing only, not reading the key.

A key can have a passphrase. If the key or its group is unlocked and the passphrase is saved in the macOS keychain, Shrug uses it from there. Otherwise, Shrug asks for it when the key is first used and keeps it only in memory, until you lock the key or its group, Shrug locks, or the key file changes. For a locked key, Shrug asks even if the passphrase is in the keychain, because looking there would let other programs get at the key. To save a passphrase in the keychain:

```
SSH_AUTH_SOCK=~/.shrug/agent.sock ssh-add --apple-use-keychain ~/Shrug/<group>/<folder>/ssh/<key>
```

The command ends with `Could not add identity`, because Shrug's agent doesn't accept keys from other programs. The passphrase is still saved. The keychain looks up a passphrase by the key's path, so one you saved for `~/.ssh/<key>` works for as long as Shrug's link is there.

Some keys with a passphrase don't work with the agent: those in the older PEM format, those encrypted with AES-GCM or ChaCha20, and those made with more than 2000 rounds (`ssh-keygen -a`). Shrug tells you if you have one. `ssh-keygen -p -f <key>` converts the key, even if you keep the same passphrase.

If `~/.ssh` has a link to a key in a locked group, ssh opens that file before it asks the agent, so Shrug asks you about the file first. `shrug remove ~/.ssh/<key>` removes only the link, on this Mac. The key stays in `~/Shrug`.

## What it doesn't protect against

- When a file is opened through `~/Shrug`, Shrug can't tell which program opened it. While the file is open, any program can read it.
- A program that has received a secret can keep it or pass it on. Locking doesn't take it back.
- `shrug run` puts the secret in the command's environment variables, where your other programs can read it while the command runs. If a tool can get its secret by running a command, have it run `shrug get` instead.
- Keys in an unlocked group, keys whose file you unlocked, and keys in `default` while Shrug is unlocked can all be used to sign without Shrug asking you. That only applies to programs on this Mac: if a server you've forwarded the agent to wants to use a key, Shrug asks you every time, and each approval covers one signature.
- If the passphrase of an SSH key is in the macOS keychain, any program that can read the key file can use the key, the same way ssh does. For a key in an unlocked group, the passphrase then protects nothing on this Mac.

## License

MIT. See [LICENSE](LICENSE).
