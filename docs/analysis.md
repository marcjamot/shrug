# Shrug: analysis and feature study

22 December 2026, at commit `a450fdb`.

> **Update, same day:** features 1 and 2 are now built, and so is the fix for problem 1. All of it is in commit `6693808`. The [README](../README.md#locked-groups) describes how it works. The rest of this document describes Shrug as it was before.

## In short

- **The foundation is good.** Encryption, locking and access control are sound. The review found no way to read files without the keys, and no way in for another user on the Mac.
- **Sync has bugs that lose edits.** The worst, which could silently drop data when a `remote/` file was changed in place, is now fixed. Fix the rest before building anything new.
- **Shrug can't reliably tell which program opens a file.** macOS doesn't pass that on to Shrug, and all three features depend on it.
- **There is a good way around it.** Programs can ask Shrug directly instead of opening a file. Then Shrug knows who is asking, and can approve one use, one program or one terminal.

| Feature | Verdict |
|---|---|
| 1. One-time access, showing file and program | **Yes** for SSH keys, and for secrets fetched through a `shrug` command. **Not reliably** for ordinary file opens |
| 2. Access for one process or terminal only | **Yes** in the same two cases. **Not reliably** for ordinary file opens |
| 3. A disk only one program can read | **Not with today's design.** One disk per project, open only while you work on it, is within reach |

**Recommendation:** fix the data-loss bugs, then build an SSH agent into Shrug. It gives you features 1 and 2 for your most valuable secrets, with real protection.

---

## 1. How Shrug works today

Shrug is about 10,000 lines of Swift, plus 11,000 lines of tests, with no third-party code. It is one menu bar app that does all the work, and a small `shrug` command that talks to it.

```
 Your programs ──open file──▶ macOS ──▶ ~/Shrug ─────▶ Shrug app ──▶ encrypted files in ~/.shrug
                                                          │                    │
 shrug command ──────────private socket───────────────────┘                    └──▶ your bucket

 Your programs ──open file──▶ macOS ──▶ ~/ShrugDisk   (Shrug only attaches and ejects it)
```

- **`~/Shrug`** is a virtual folder. macOS sees it as a network drive (NFS), and Shrug decrypts files as they are read.
- **`~/ShrugDisk`** is a normal encrypted macOS disk. Once attached, Shrug takes no part in reading or writing it.

### Code structure

| Part | Job |
|---|---|
| `ShrugCore` | Encryption, file formats, bucket access, Touch ID |
| `ShrugNFS` | A small, general network drive server that knows nothing about Shrug |
| `ShrugDaemon` | The engine: locking, groups, links, sync, disk |
| `ShrugApp`, `shrug` | The menu bar app and the command |

### Keys

```
Shrug password
 ├─ vault key     same on all your Macs   → synced/ and remote/ in the default group
 ├─ local key     one per Mac             → local/, Shrug's own state, ~/ShrugDisk
 └─ group keys    one random key each     → the contents of that group
```

- A fingerprint opens copies of these keys, protected by the Mac's security chip. After a restart, the password is needed first.
- A locked group stays closed even when Shrug is unlocked. Only its contents are protected: file names are visible once Shrug is unlocked.
- Keys leave Shrug's memory when it locks, and a test checks this.

### Data

| Where | What |
|---|---|
| In memory, only while unlocked | Keys, the file list, links, groups, bucket login |
| `~/.shrug` | Encrypted files, the encrypted file list with a change journal, encrypted settings, the disk image |
| Bucket | Encrypted files with scrambled names, profiles (your links), groups, the list of Macs |

The model is simple and fits the job: one list of files by path, where the path also says which group and folder a file belongs to. Critical files are kept in two copies, and moves are written so a crash midway doesn't lose the file.

**What matters most for your features:** unlocking is all or nothing. Once Shrug or a group is open, every program you run can read it. Nothing in the data model says "for this program" or "for this one time".

---

## 2. Health of the code

### What is good

- Encryption is done properly, and tampering by the storage provider is detected on Macs that already know the file.
- Locking always wins over an unlock that is still in progress.
- Tests follow real use: two Macs syncing, crashes midway, upgrades, a hostile bucket.
- All 397 tests that ran passed. One more, a tool for making test data, is skipped by design.

### Problems to fix

**High**: fixed on 22 December

| # | Problem | When it happens |
|---|---|---|
| 1 | **Lost writes in `remote/`.** Several writes at once to a file that isn't on this Mac can overwrite each other, with no error. It lost data in 14 of 30 test rounds. | Changing a larger file in place, such as a database |

**Medium**: 2, 3, 9 and 11 fixed on 29 December

| # | Problem | When it happens |
|---|---|---|
| 2 | A failed `shrug add` leaves an empty file behind. Trying again links to the empty one, and your real file becomes `.old` | The file can't be read the first time |
| 3 | `shrug add` deletes the original before the copy is safely on disk | Power cut right after adding |
| 4 | A Mac with a fast clock undoes newer edits from other Macs | The clocks differ by more than the time between edits |
| 5 | If two Macs edit the same file offline, the older edit disappears without a word. Links added on both can vanish too | Working offline on two Macs |
| 6 | Names with å, ä, ö can become unreadable | The same letter is stored in two different ways, which macOS programs do |
| 7 | A damaged local copy isn't fetched again from the bucket. A damaged bucket copy blocks that file for good | Disk or upload damage |
| 8 | One unsent file in a locked group holds up link changes and deletes for everything | Shrug locks before the upload |
| 9 | If a program replaces a link to a `remote/` file that isn't on this Mac, the new file never syncs. It stays in your home folder, and the message is unclear | A program saves by swapping the file |
| 10 | Shrug can remember the wrong size for a file, which can make it unreadable on this Mac. Other Macs get it right | A write lands in the middle of a rename |
| 11 | A save that replaces a file can delete it, and its link, on every Mac | Shrug locks, or can't save its list of files, in the middle of the save |

**Worth knowing**

- An empty Shrug password is accepted. Allowing any password is a deliberate choice in the code, but a weak one lets the storage provider guess its way in. I suggest refusing an empty password and warning about short ones.
- The tests take 67 seconds, over your "seconds, not minutes" rule.
- Tests are missing for the problems above: writes at the same time, different clocks, å/ä/ö, and damaged copies.

### Structure

The parts are well separated, with two exceptions. [Engine.swift](../apps/mac/Sources/ShrugDaemon/Engine.swift) handles locking, prompts, key files, the screen and timers. [Store.swift](../apps/mac/Sources/ShrugDaemon/Store.swift) handles the file list, keys and contents. Neither needs a rewrite, but move prompting and approval out of `Engine` before adding the new features, since they build on exactly that.

---

## 3. Your three features

### Why files are the hard part

1. **No program name.** When a program opens a file in `~/Shrug`, macOS tells Shrug which *user* asked, not which *program*. Shrug can guess by checking who has the file open, but the guess can be wrong, and in an experiment it could freeze the drive.
2. **macOS remembers contents.** After one program has read a file, macOS can give it to the next program without sending Shrug a new read request. "Only this call" doesn't hold.
3. **The disk is outside Shrug.** Shrug never sees who reads `~/ShrugDisk`.

Only Apple's Endpoint Security, made for antivirus-type products, can approve each file open per program. It needs Apple's permission, a signed app and a part that runs as administrator. That doesn't fit an app you build from source.

### The way around it

Let programs **ask Shrug** over its private socket instead of opening a file. There, macOS does say which process is calling. From that Shrug can work out the program, what started it and which terminal it belongs to. This was tested and needs no special permission.

The rule is simple: **unlocked is open to all, locked is per request.** Your groups already do half of this. Keep the secrets in a group that stays locked. When a program asks, Shrug opens that one secret for that one caller, and the group stays locked for everyone else. If you unlock the group yourself, every program can read it, as today.

### Feature 1: one-time access

> *ssh, started from Terminal, wants to use `id_ed25519` for github.com. Allow once?*

- **SSH keys:** Shrug acts as the SSH agent, the helper that `ssh` and `git` ask for signatures. The key never leaves Shrug, and one approval is one signature. This is the only case where "only for that call" is fully true.
- **Other secrets:** `shrug get` hands a secret over once. Many tools, such as git, AWS and kubectl, can be set to call a command like this. For the others, `shrug run --env TOKEN=prod/token -- deploy` puts it in that command's environment, where every program you run can read it while the command runs.
- **Ordinary file opens:** the prompt can show the *likely* program, and the group can lock itself again soon after. That helps you notice something odd, but it isn't protection.

### Feature 2: one process or terminal

The same approach, with an approval that lasts longer: for this process, or for this terminal and what it starts, until it closes or Shrug locks. Another terminal gets its own prompt.

**What it won't stop:** anything running *inside* the approved terminal, such as an install script from a package. And once a program has received a secret, it can't be taken back. SSH keys avoid that, because the key itself is never handed out.

### Feature 3: a disk for one program

This isn't possible with today's design, and "one program" is a weaker boundary than it sounds. VS Code on this Mac was 59 processes from 16 different programs, including extensions, AI tools and the terminal. Allowing VS Code means allowing all of them.

| Option | Protection | Cost |
|---|---|---|
| **One disk per project**, open only while you work: `shrug open customer-a -- code --wait .` | Other projects stay closed. While it is open, all your programs can read it | Medium |
| Separate macOS user for sensitive work | Real | No large build, but awkward daily use |
| Virtual machine per project | Real | Heavier, and the work happens inside it |
| Endpoint Security | Real per program, but extensions still get in | Large, and needs Apple's approval |

I recommend one disk per project, with a separate user or a virtual machine for the few cases that need a hard wall.

---

## 4. Suggested order

| Step | What | Size |
|---|---|---|
| 1 | Fix problems 2 and 3, then 4–10 | Small fixes first; 5 and 6 need a design choice |
| 2 | Know the caller on the socket, and move approval into its own part | **Built** |
| 3 | Open one secret from a locked group without unlocking the group, with approvals per use or terminal | **Built** |
| 4 | **SSH agent**: features 1 and 2 for SSH keys | **Built** |
| 5 | `shrug run` and `shrug get`: features 1 and 2 for other secrets | **Built** |
| 6 | One disk per project: the reachable part of feature 3 | Medium |

## 5. Decisions for you

1. **Decided:** unlocked is open to all programs. Per-program access applies to secrets in locked groups, both SSH keys and other secrets.
2. **Decided:** you choose how much to open each time: once, this terminal, the file or the group. The narrowest choice is preselected.
3. **Built, yours to confirm:** a key can stay linked in `~/.ssh`, but ssh then opens the file before it asks Shrug's agent. Shrug tells you and never removes the link by itself.
4. **Is one disk per project enough for feature 3?**
5. **What should happen when two Macs edit the same file?** I recommend keeping the older one as a conflict copy and telling you.

---

## How this was checked

- All the app's code was read, and the default test suite was run. The tests that need a real `~/Shrug` mount were not run.
- Problems 1, 2 and 4–10 were reproduced in a copy of the code, with test disks and a local folder as the bucket. Problem 3 comes from reading the code.
- For problem 1, it is an assumption that macOS sends such writes at the same time in daily use. Shrug is built to accept them that way.
- The macOS limits come from Apple's documentation and small experiments on this Mac (macOS 27). The features themselves have not been prototyped.

Apple and OpenSSH references: [Endpoint Security permission](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client), [FSKit caller information](https://developer.apple.com/documentation/fskit/fscontext), [SSH agent restrictions](https://www.openssh.org/agent-restrict.html).
