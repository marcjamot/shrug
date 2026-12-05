#!/bin/bash
# End-to-end test in a throwaway folder: two "Macs" on this machine, each with its own
# Shrug app, ~/Shrug mount, ~/ShrugDisk and home folder, sharing a plain folder as the bucket.
# It uses only shrug and ordinary file commands. Touches nothing outside the test folder.
#
#   apps/mac/scripts/e2e-test.sh            # KEEP=1 keeps the folder afterwards
#
# LOCK_SCREEN=1 also really locks your screen, to check that Shrug locks with it. That needs
# "Require password after screen saver begins or display is turned off" set to Immediately
# (System Settings > Lock Screen). Unlock your Mac afterwards; the script carries on meanwhile.
#
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN="$HERE/.build/debug"
# The real path (/private/var/..., no "//"), because that's what `mount` prints.
T=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/shrug-e2e.XXXXXX")" && pwd -P)
PW="e2e correct horse battery"
FAILS=0
D1=""
D2=""

pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAILS=$((FAILS + 1)); }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
wait_for() { local what=$1 secs=$2; shift 2; for _ in $(seq 1 "$secs"); do "$@" >/dev/null 2>&1 && { pass "$what"; return; }; sleep 1; done; fail "$what"; }
refused() { ! "$@"; }
mounted() { mount | grep -q " on $1 ("; }
# within 60 tar ...: the command works, and takes no longer than that many seconds.
within() { local secs=$1 start=$SECONDS; shift; "$@" && [ $((SECONDS - start)) -le "$secs" ]; }

# Each Mac's environment. `env` (not a shell function) so that $! is the app itself.
MAC1=(SHRUG_STATE_DIR="$T/state1" SHRUG_MOUNT_DIR="$T/mnt1" SHRUG_HOME_DIR="$T/home1" SHRUG_SOCKET="$T/s1")
MAC2=(SHRUG_STATE_DIR="$T/state2" SHRUG_MOUNT_DIR="$T/mnt2" SHRUG_HOME_DIR="$T/home2" SHRUG_SOCKET="$T/s2")
mac1() { env "${MAC1[@]}" "$@"; }
mac2() { env "${MAC2[@]}" "$@"; }
ctl1() { mac1 "$BIN/shrug" "$@"; }
ctl2() { mac2 "$BIN/shrug" "$@"; }
DISK1="$T/home1/ShrugDisk"
DISK2="$T/home2/ShrugDisk"
status1_has() { ctl1 status | grep -q "$1"; }
status2_has() { ctl2 status | grep -q "$1"; }
# Status (or the links) answers, without that line.
status1_lacks() { local s; s=$(ctl1 status) && ! grep -q -- "$1" <<<"$s"; }
status2_lacks() { local s; s=$(ctl2 status) && ! grep -q -- "$1" <<<"$s"; }
links1_lack() { local s; s=$(ctl1 links) && ! grep -q -- "$1" <<<"$s"; }
answers() { local input=$1; shift; printf '%b' "$input" | "$@"; }
# says "text" shrug ...: works, and prints exactly that.
says() { local want=$1 out; shift; out=$("$@" </dev/null 2>/dev/null) && [ "$out" = "$want" ]; }
# refuses "text" shrug ...: exits 1 with that text on stderr, having printed or asked nothing.
refuses() { local want=$1 out rc; shift; out=$("$@" </dev/null 2>"$T/stderr"); rc=$?; [ "$rc" = 1 ] && [ -z "$out" ] && grep -qF -- "$want" "$T/stderr"; }
# rename(2), as mv does first: without mv's copy-and-delete when a move is refused.
rename() { python3 -I -c 'import os, sys; os.rename(sys.argv[1], sys.argv[2])' "$1" "$2"; }
# Status while locked answers, and names no file, link, Mac or profile.
locked_status1_names_nothing() { local s; s=$(ctl1 status) && grep -q "Unlock to see more" <<<"$s" && ! grep -q -e id_e2e -e mac1 -e "Mac:" -e "Profile:" -e "Links:" <<<"$s"; }
no_names_on_disk() { ! grep -rqa -e id_e2e -e drop.txt -e "PRIVATE KEY" "$1"; }

# True once the process has exited, if that's within that many seconds.
stopped_within() { local pid=$1 secs=$2; for _ in $(seq 1 $((secs * 10))); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
# How many times this Mac's app has said it stopped.
stops() { grep -c ' stopped$' "$1/shrug.log" 2>/dev/null || true; }

cleanup() {
  # An app that doesn't stop when asked is killed, so that cleaning up never hangs on it.
  for pid in $D1 $D2; do
    kill "$pid" 2>/dev/null
    stopped_within "$pid" 15 || kill -9 "$pid" 2>/dev/null
  done
  wait 2>/dev/null
  for m in "$T/mnt1" "$T/mnt2"; do
    if mounted "$m"; then /usr/sbin/diskutil unmount force "$m" >/dev/null 2>&1; fi
    chmod 700 "$m" 2>/dev/null
  done
  for d in "$DISK1" "$DISK2"; do
    if mounted "$d"; then /usr/bin/hdiutil detach "$d" -force >/dev/null 2>&1; fi
    chmod 700 "$d" 2>/dev/null
  done
  if [ "${KEEP:-0}" = 1 ]; then echo "Kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

echo "Building…"
(cd "$HERE" && swift build -q) || exit 1

mkdir -p "$T/home1/.ssh" "$T/home2/.ssh" "$T/bucket"
export SHRUG_NO_TOUCHID=1 SHRUG_TEST_KDF_ITERATIONS=1000 SHRUG_SYNC_SECONDS=1 SHRUG_DEBOUNCE_SECONDS=1
# Space is given back for 100 MB (not 2 GB), so the test doesn't need to write that much.
export SHRUG_TEST_RECLAIM_MB=100

echo "1. First Mac"
env "${MAC1[@]}" "$BIN/ShrugApp" --headless >"$T/daemon1.log" 2>&1 &
D1=$!
wait_for "app answers" 10 ctl1 status
wait_for "~/Shrug mounted" 10 mounted "$T/mnt1"
check "setup creates the vault" answers "$PW\n" ctl1 setup --storage folder --path "$T/bucket" --device mac1 --profile work
check "status says unlocked" status1_has "Shrug:     unlocked"
check "~/ShrugDisk is attached" mounted "$DISK1"
# Used: what its files take, under 100 MB here. (What's free is this Mac's own free space.)
disk_nearly_empty() { ctl1 status | awk '/^Disk:/ && $5 == "used," && ($4 == "bytes" || $4 == "KB" || ($4 == "MB" && $3 < 100)) { ok = 1 } END { exit !ok }'; }
check "...and in status" status1_has "Disk:      ~/ShrugDisk: .* used, .* free on this Mac"
check "...as nearly empty" disk_nearly_empty
check "~/Shrug shows the default group" sh -c "[ \"\$(ls '$T/mnt1' | tr '\n' ' ')\" = 'default ' ]"
check "...with its three folders" sh -c "[ \"\$(ls '$T/mnt1/default' | tr '\n' ' ')\" = 'local remote synced ' ]"
check "nothing can go next to it, or next to them" refused sh -c "touch '$T/mnt1/stray.txt' || touch '$T/mnt1/default/stray.txt' || mkdir '$T/mnt1/stray'"

echo "2. Files and links"
printf 'PRIVATE KEY e2e\n' >"$T/home1/.ssh/id_e2e"
check "add moves a file in and links it" ctl1 add "$T/home1/.ssh/id_e2e"
check "the link points into ~/Shrug" sh -c "[ \"\$(readlink '$T/home1/.ssh/id_e2e')\" = '$T/mnt1/default/synced/ssh/id_e2e' ]"
check "links lists it as ok" sh -c "env ${MAC1[*]} '$BIN/shrug' links | grep -q 'ok  ~/.ssh/id_e2e -> default/synced/ssh/id_e2e'"
check "status counts it" status1_has "Links:     1 working"

MOUNT_READS=1
if ! cat "$T/home1/.ssh/id_e2e" >/dev/null 2>"$T/read.err"; then
  MOUNT_READS=0
  echo "  NOTE reading through the mount failed: $(cat "$T/read.err")"
  # macOS asks once per app; after a "Don't Allow" it refuses without asking.
  APP=${__CFBundleIdentifier:-your terminal app}
  echo "       If it says 'Operation not permitted', macOS refused $APP access to network volumes."
  echo "       Turn on Network Volumes for it in System Settings > Privacy & Security > Files & Folders,"
  echo "       or run 'tccutil reset SystemPolicyNetworkVolumes $APP' so macOS asks again. Then re-run."
  echo
  echo "Stopping: everything after this reads through the mount."
  exit 1
fi
check "read through the link" grep -q 'PRIVATE KEY e2e' "$T/home1/.ssh/id_e2e"
check "ssh-style permission check sees 600" sh -c "[ \"\$(stat -L -f %Lp '$T/home1/.ssh/id_e2e')\" = 600 ]"
ls "$T/mnt1/default/synced" >/dev/null
check "a link to a missing file creates it empty" ctl1 add "$T/home1/project/.env" synced/project/env
check "...and it's empty" sh -c "[ -L '$T/home1/project/.env' ] && [ ! -s '$T/home1/project/.env' ]"
wait_for "a folder listed before shows what Shrug added" 3 sh -c "ls '$T/mnt1/default/synced' | grep -q project"
check "drop a file into synced/" cp "$T/home1/.ssh/id_e2e" "$T/mnt1/default/synced/drop.txt"
check "drop a file into local/" sh -c "echo 'this Mac only' > '$T/mnt1/default/local/mine.txt'"
head -c 3000000 /dev/urandom >"$T/big.bin"
check "copy 3 MB into remote/" cp "$T/big.bin" "$T/mnt1/default/remote/big.bin"
wait_for "everything uploads" 20 status1_has "up to date"
check "the remote file still reads, streamed" cmp "$T/big.bin" "$T/mnt1/default/remote/big.bin"
check "no names or contents in ~/.shrug" no_names_on_disk "$T/state1"
check "...or in the bucket" no_names_on_disk "$T/bucket"

echo "3. Lock"
# What the system could still be holding: a file's contents, an open file, the folders' names.
cat "$T/mnt1/default/local/mine.txt" "$T/mnt1/default/synced/drop.txt" >/dev/null
ls -la "$T/mnt1/default/synced" "$T/mnt1/default/remote" "$T/mnt1/default/local" >/dev/null
exec 3<"$T/mnt1/default/local/mine.txt"
check "lock" ctl1 lock
check "a file that was open can't be read any more" refused sh -c 'cat <&3'
check "nor one that was read just before" refused cat "$T/mnt1/default/local/mine.txt"
exec 3<&-
check "status says locked" status1_has "Shrug:     locked"
check "status names nothing" locked_status1_names_nothing
wait_for "the folders look empty" 3 sh -c "[ -z \"\$(ls -A '$T/mnt1/default/synced' '$T/mnt1/default/remote' '$T/mnt1/default/local' | grep -v ':' | tr -d '\n')\" ]"
check "reading through the link is refused" refused cat "$T/home1/.ssh/id_e2e"
check "a mistyped unlock option is refused" refuses "unlock has no option --pasword" ctl1 unlock --pasword
check "...and it stays locked" status1_has "Shrug:     locked"
check "unlock with the password" answers "$PW\n" ctl1 unlock --password
check "readable again" grep -q 'PRIVATE KEY e2e' "$T/home1/.ssh/id_e2e"
wait_for "the folders list their files again" 3 sh -c "ls '$T/mnt1/default/synced' | grep -q drop.txt && ls '$T/mnt1/default/local' | grep -q mine.txt"

echo "4. The command's words, and login"
# These are refused before anything is sent to the app.
check "a mistyped option is refused" refuses "add has no option --lcoal" ctl1 add --lcoal "$T/home1/.config/token"
check "an extra word is refused" refuses "too many words for lock: 'now'" ctl1 lock prod now
check "...and a word after lock is a group, which there has to be" refuses "There is no group called 'now'" ctl1 lock now
check "...and nothing locked" status1_has "Shrug:     unlocked"
check "an option without its value is refused, asking nothing" refuses "--bucket needs a value" ctl1 setup --bucket
check "an unknown command is refused" refuses "unknown command 'stauts'" ctl1 stauts
check "options that can't go together are refused" refuses "--local and --remote can't go together" ctl1 add "$T/home1/.config/token" --local --remote
no_stray_link() { links1_lack token && links1_lack lcoal && [ ! -e "$T/home1/.config" ]; }
check "...and neither made a link" no_stray_link
help_exits() { local code=$1 out rc; shift; out=$("$@" </dev/null 2>/dev/null); rc=$?; [ "$rc" = "$code" ] && grep -q '^Usage: shrug' <<<"$out"; }
check "shrug alone prints the help and fails" help_exits 1 ctl1
help_names_all() { local h w; h=$(ctl1 help) && for w in '--password' '--storage' '^  notices ' '^  login ' '^  quit '; do grep -q -e "$w" <<<"$h" || return 1; done; }
check "shrug help works, naming --password, --storage, notices, login and quit" help_names_all
LOGIN="Only the installed Shrug can open at login."
check "login says only the installed Shrug can open at login" says "$LOGIN" ctl1 login
check "...login on is refused with the same" refuses "$LOGIN" ctl1 login on
check "...and status has no Login: line" status1_lacks "^Login:"

echo "5. A second Mac"
env "${MAC2[@]}" "$BIN/ShrugApp" --headless >"$T/daemon2.log" 2>&1 &
D2=$!
wait_for "second app answers" 10 ctl2 status
wait_for "second ~/Shrug mounted" 10 mounted "$T/mnt2"
printf 'old key on mac2\n' >"$T/home2/.ssh/id_e2e"
check "a wrong password is refused" refused answers "not the password at all\n" ctl2 setup --storage folder --path "$T/bucket" --device mac2 --profile work
check "...and nothing is set up" test ! -e "$T/state2/keyring.json"
# It's asked to place mac1's links here ("y"). Its own ~/.ssh/id_e2e is in the way: it's kept as id_e2e.old.
check "setup with the password, agreeing to the links" answers "$PW\ny\n" ctl2 setup --storage folder --path "$T/bucket" --device mac2 --profile work
check "its key is now the link, showing Shrug's" sh -c "[ \"\$(readlink '$T/home2/.ssh/id_e2e')\" = '$T/mnt2/default/synced/ssh/id_e2e' ] && grep -q 'PRIVATE KEY e2e' '$T/home2/.ssh/id_e2e'"
check "its own file is kept as id_e2e.old, as it was" sh -c "[ -f '$T/home2/.ssh/id_e2e.old' ] && [ ! -L '$T/home2/.ssh/id_e2e.old' ] && [ \"\$(cat '$T/home2/.ssh/id_e2e.old')\" = 'old key on mac2' ]"
check "...and only once" test ! -e "$T/home2/.ssh/id_e2e.old 2"
NOTE="moved     ~/.ssh/id_e2e to ~/.ssh/id_e2e.old (this Mac's own file, to make way for Shrug's link)"
check "notices tells of it in full" says "$NOTE" ctl2 notices
check "...as status does" status2_has "^Notices:"
check "notices clear removes it, saying which" says "$(printf 'Cleared 1 notice:\n  %s' "$NOTE")" ctl2 notices clear
check "...then there are none" says "No notices." ctl2 notices
check "...nor any to clear" says "No notices to clear." ctl2 notices clear
check "...and status has no Notices: line" status2_lacks "^Notices:"
check "notices takes only clear" refuses "notices takes only clear, not 'all'" ctl2 notices all
check "mac1's other link is placed too" sh -c "[ \"\$(readlink '$T/home2/project/.env')\" = '$T/mnt2/default/synced/project/env' ]"
check "synced/ files arrived" grep -q 'PRIVATE KEY e2e' "$T/mnt2/default/synced/drop.txt"
check "local/ files didn't" test ! -e "$T/mnt2/default/local/mine.txt"
check "remote/ files are listed and read" cmp "$T/big.bin" "$T/mnt2/default/remote/big.bin"
check "an edit through a link on mac2..." sh -c "echo 'edited on mac2' >> '$T/home2/.ssh/id_e2e'"
wait_for "...reaches mac1" 20 grep -q 'edited on mac2' "$T/home1/.ssh/id_e2e"
check "mac1 lists both Macs" status1_has "all Macs: mac1, mac2"

echo "6. Offline"
ls "$T/mnt2/default/synced" >/dev/null
mv "$T/bucket" "$T/bucket.away"
check "save while offline" sh -c "echo 'written offline' > '$T/mnt1/default/synced/plane.txt'"
wait_for "status says offline, waiting" 15 status1_has "offline, 1 change waiting"
mv "$T/bucket.away" "$T/bucket"
wait_for "back online, it uploads" 20 status1_has "up to date"
wait_for "and reaches mac2" 20 grep -q 'written offline' "$T/mnt2/default/synced/plane.txt"
wait_for "...where a folder listed before shows it" 3 sh -c "ls '$T/mnt2/default/synced' | grep -q plane.txt"

echo "7. Remove a link (on this Mac only)"
check "remove" ctl1 remove "$T/home1/project/.env"
check "the link is gone" test ! -e "$T/home1/project/.env"
check "the file stays in ~/Shrug" test -e "$T/mnt1/default/synced/project/env"
check "links shows it removed on this Mac" sh -c "env ${MAC1[*]} '$BIN/shrug' links | grep -q -- '--  ~/project/.env -> default/synced/project/env: removed on this Mac'"
check "status counts it as removed on this Mac..." status1_has "^Links:     1 working, 1 removed on this Mac$"
check "...and lists no line for it" status1_lacks "project/.env"
check "rename a linked file in ~/Shrug" mv "$T/mnt1/default/synced/ssh/id_e2e" "$T/mnt1/default/synced/ssh/id_work"
wait_for "the link follows" 10 sh -c "[ \"\$(readlink '$T/home1/.ssh/id_e2e')\" = '$T/mnt1/default/synced/ssh/id_work' ]"
check "...and still reads" grep -q 'PRIVATE KEY e2e' "$T/home1/.ssh/id_e2e"
wait_for "...on mac2 too" 20 sh -c "[ \"\$(readlink '$T/home2/.ssh/id_e2e')\" = '$T/mnt2/default/synced/ssh/id_work' ]"
# mac2 has the profile as it was after the remove (the rename came later), so it would have
# dropped the link by now if removing took it out of the profile.
check "mac2 keeps the removed link" sh -c "[ \"\$(readlink '$T/home2/project/.env')\" = '$T/mnt2/default/synced/project/env' ]"
check "...and mac1 still doesn't have it" test ! -e "$T/home1/project/.env"

echo "8. Moves between the three folders, and file details"
echo 'moved up' >"$T/mnt1/default/local/up.txt"
check "a rename from local/ to synced/" rename "$T/mnt1/default/local/up.txt" "$T/mnt1/default/synced/up.txt"
check "...is a move" sh -c "grep -q 'moved up' '$T/mnt1/default/synced/up.txt' && [ ! -e '$T/mnt1/default/local/up.txt' ]"
wait_for "...that reaches mac2" 20 grep -q 'moved up' "$T/mnt2/default/synced/up.txt"
echo 'kept here' >"$T/mnt1/default/synced/down.txt"
wait_for "a file in synced/ reaches mac2" 20 grep -q 'kept here' "$T/mnt2/default/synced/down.txt"
check "mv it to local/" mv "$T/mnt1/default/synced/down.txt" "$T/mnt1/default/local/down.txt"
check "...still readable on mac1, and only there" sh -c "grep -q 'kept here' '$T/mnt1/default/local/down.txt' && [ ! -e '$T/mnt1/default/synced/down.txt' ]"
wait_for "...and gone from mac2's synced/" 20 test ! -e "$T/mnt2/default/synced/down.txt"
check "...without reaching its local/" test ! -e "$T/mnt2/default/local/down.txt"
mkdir "$T/mnt1/default/synced/pair" && echo one >"$T/mnt1/default/synced/pair/a.txt" && echo two >"$T/mnt1/default/synced/pair/b.txt"
check "mv a folder of two files from synced/ to remote/" mv "$T/mnt1/default/synced/pair" "$T/mnt1/default/remote/pair"
pair_in() { [ "$(ls "$1" | tr '\n' ' ')" = 'a.txt b.txt ' ] && [ "$(cat "$1/a.txt" "$1/b.txt" | tr '\n' ' ')" = 'one two ' ]; }
pair_moved() { pair_in "$T/mnt1/default/remote/pair" && [ ! -e "$T/mnt1/default/synced/pair" ]; }
check "...it moved" pair_moved
wait_for "...and both files are listed and read on mac2" 20 pair_in "$T/mnt2/default/remote/pair"
printf 'echo hi\n' >"$T/mnt1/default/synced/tool.sh"
wait_for "a file in synced/ reaches mac2, not executable" 20 sh -c "grep -q 'echo hi' '$T/mnt2/default/synced/tool.sh' && [ ! -x '$T/mnt2/default/synced/tool.sh' ]"
check "chmod +x on mac1" chmod +x "$T/mnt1/default/synced/tool.sh"
wait_for "...reaches mac2" 20 test -x "$T/mnt2/default/synced/tool.sh"
check "...with the content unchanged" cmp "$T/mnt1/default/synced/tool.sh" "$T/mnt2/default/synced/tool.sh"
check "touch -t with an old time on mac1" touch -t 202001021234 "$T/mnt1/default/synced/tool.sh"
same_old_time() { local t; t=$(stat -f %m "$T/mnt1/default/synced/tool.sh") && [ "$t" -lt 1600000000 ] && [ "$(stat -f %m "$T/mnt2/default/synced/tool.sh")" = "$t" ]; }
wait_for "...reaches mac2" 20 same_old_time
check "a linked file moved into local/" sh -c "mkdir '$T/mnt1/default/local/ssh' && mv '$T/mnt1/default/synced/ssh/id_work' '$T/mnt1/default/local/ssh/id_work'"
wait_for "...its link follows" 10 sh -c "[ \"\$(readlink '$T/home1/.ssh/id_e2e')\" = '$T/mnt1/default/local/ssh/id_work' ]"
check "...and still reads" grep -q 'PRIVATE KEY e2e' "$T/home1/.ssh/id_e2e"
wait_for "...on mac2 the link points into its own local/" 20 sh -c "[ \"\$(readlink '$T/home2/.ssh/id_e2e')\" = '$T/mnt2/default/local/ssh/id_work' ]"
check "...where it reads as an empty file" sh -c "[ -f '$T/home2/.ssh/id_e2e' ] && [ ! -s '$T/home2/.ssh/id_e2e' ]"
# The next passes used to take the missing file for a deletion and drop the link everywhere.
sleep 5
both_list_it() {
  local l='~/.ssh/id_e2e -> default/local/ssh/id_work'
  ctl1 links | grep -qF "$l" && ctl2 links | grep -qF "$l" &&
    [ "$(readlink "$T/home1/.ssh/id_e2e")" = "$T/mnt1/default/local/ssh/id_work" ] &&
    [ "$(readlink "$T/home2/.ssh/id_e2e")" = "$T/mnt2/default/local/ssh/id_work" ]
}
check "...and a few passes later both Macs still have it, and list it" both_list_it

echo "9. Many files, large files"
mkdir -p "$T/tree"
for i in $(seq 1 500); do mkdir -p "$T/tree/dir$((i % 20))"; echo "file $i" >"$T/tree/dir$((i % 20))/file$i.txt"; done
tar -C "$T" -cf "$T/tree.tar" tree
# Rewriting the whole index for every file took minutes here.
check "500 files extract into local/ in seconds" within 60 tar -C "$T/mnt1/default/local" -xf "$T/tree.tar"
check "...all of them" sh -c "[ \"\$(find '$T/mnt1/default/local/tree' -type f | wc -l | tr -d ' ')\" = 500 ]"
check "500 files extract into synced/ in seconds" within 60 tar -C "$T/mnt1/default/synced" -xf "$T/tree.tar"
wait_for "they upload" 120 status1_has "up to date"
wait_for "...and reach mac2, every one the same" 120 diff -r "$T/tree" "$T/mnt2/default/synced/tree"
check "the 500 delete in seconds too" within 60 rm -rf "$T/mnt1/default/local/tree"
check "an extended attribute sticks to its file" sh -c "xattr -w user.note hello '$T/mnt1/default/local/mine.txt' && [ \"\$(xattr -p user.note '$T/mnt1/default/local/mine.txt')\" = hello ]"
check "...in a ._ file that listings leave out" sh -c "[ -e '$T/mnt1/default/local/._mine.txt' ] && ! ls -A '$T/mnt1/default/local' | grep -q '^\._'"
# With folder attributes cached, the system once took "no ._ file yet" for good and lost these.
check "a file made after its folder was listed takes one too" sh -c "echo later > '$T/mnt1/default/local/later.txt' && xattr -w user.note later '$T/mnt1/default/local/later.txt' && sleep 2 && [ \"\$(xattr -p user.note '$T/mnt1/default/local/later.txt')\" = later ]"
check "a program's fsync works" python3 -I -c "
import os
fd = os.open('$T/mnt1/default/synced/fsynced.txt', os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, b'on the disk')
os.fsync(fd)
os.close(fd)"
# Just past what used to be the largest file Shrug took (1 GiB).
head -c 1200000000 /dev/urandom >"$T/huge.bin"
check "a 1.2 GB file goes into synced/" cp "$T/huge.bin" "$T/mnt1/default/synced/huge.bin"
check "...and reads back the same" cmp "$T/huge.bin" "$T/mnt1/default/synced/huge.bin"
wait_for "it uploads" 180 status1_has "up to date"
wait_for "...and reaches mac2" 180 test -e "$T/mnt2/default/synced/huge.bin"
check "...intact" cmp "$T/huge.bin" "$T/mnt2/default/synced/huge.bin"
check "lock and unlock" sh -c "env ${MAC1[*]} '$BIN/shrug' lock && printf '%s\n' '$PW' | env ${MAC1[*]} '$BIN/shrug' unlock --password"
check "the extended attribute lasted until the lock" sh -c "grep -q 'this Mac only' '$T/mnt1/default/local/mine.txt' && ! xattr -p user.note '$T/mnt1/default/local/mine.txt'"

echo "10. Groups"
check "group create makes one, asking for the password" answers "$PW\n" ctl1 group create prod
check "~/Shrug shows it beside default" sh -c "[ \"\$(ls '$T/mnt1' | tr '\n' ' ')\" = 'default prod ' ]"
check "...with three folders of its own" sh -c "[ \"\$(ls '$T/mnt1/prod' | tr '\n' ' ')\" = 'local remote synced ' ]"
check "a name that means something else is refused" refused ctl1 group create synced
check "a file saved in it" sh -c "mkdir '$T/mnt1/prod/synced/kube' && echo 'PROD CLUSTER e2e' > '$T/mnt1/prod/synced/kube/prodcfg.yaml'"
check "status lists the group" status1_has "Groups:    prod: unlocked"
check "shrug group lists it under default" sh -c "env ${MAC1[*]} '$BIN/shrug' group | tr '\n' ' ' | grep -q 'default *unlocked (opens with Shrug) prod *unlocked'"
wait_for "it uploads" 20 status1_has "up to date"
check "its names and contents aren't in ~/.shrug or the bucket" refused grep -rqa -e 'PROD CLUSTER' -e 'prodcfg' "$T/state1" "$T/bucket"
cat "$T/mnt1/prod/synced/kube/prodcfg.yaml" >/dev/null
check "lock prod locks only that group" says "Locked prod" ctl1 lock prod
check "its file can't be read any more" refused cat "$T/mnt1/prod/synced/kube/prodcfg.yaml"
check "...though its name still shows" sh -c "ls '$T/mnt1/prod/synced/kube' | grep -q prodcfg.yaml"
check "nothing can be saved in it" refused sh -c "echo x > '$T/mnt1/prod/synced/kube/new.txt'"
check "nothing can be moved into it" refused rename "$T/mnt1/default/synced/drop.txt" "$T/mnt1/prod/synced/drop.txt"
check "the default group is still open" grep -q 'PRIVATE KEY e2e' "$T/mnt1/default/synced/drop.txt"
check "status says so" sh -c "env ${MAC1[*]} '$BIN/shrug' status | tr '\n' ' ' | grep -q 'Shrug:     unlocked.*Groups:    prod: locked'"
check "unlock prod takes the password where there's no Touch ID" answers "$PW\n" ctl1 unlock prod
wait_for "readable again" 5 grep -q 'PROD CLUSTER e2e' "$T/mnt1/prod/synced/kube/prodcfg.yaml"
wait_for "mac2 shows the group, locked" 20 status2_has "Groups:    prod: locked"
wait_for "...with its names" 20 sh -c "ls '$T/mnt2/prod/synced/kube' | grep -q prodcfg.yaml"
check "...and not its contents" refused cat "$T/mnt2/prod/synced/kube/prodcfg.yaml"
check "mac2 unlocks it with the password" answers "$PW\n" ctl2 unlock prod
wait_for "...and reads it" 5 grep -q 'PROD CLUSTER e2e' "$T/mnt2/prod/synced/kube/prodcfg.yaml"
check "mv a file from default into the group" mv "$T/mnt1/default/synced/plane.txt" "$T/mnt1/prod/synced/plane.txt"
check "...is a move" sh -c "grep -q 'written offline' '$T/mnt1/prod/synced/plane.txt' && [ ! -e '$T/mnt1/default/synced/plane.txt' ]"
wait_for "...that reaches mac2" 20 sh -c "grep -q 'written offline' '$T/mnt2/prod/synced/plane.txt' && [ ! -e '$T/mnt2/default/synced/plane.txt' ]"
mkdir -p "$T/home1/.aws" && printf 'AWS KEY e2e\n' >"$T/home1/.aws/credentials"
check "add --group links a file into the group" ctl1 add "$T/home1/.aws/credentials" --group prod
check "...its link points there" sh -c "[ \"\$(readlink '$T/home1/.aws/credentials')\" = '$T/mnt1/prod/synced/aws/credentials' ] && grep -q 'AWS KEY e2e' '$T/home1/.aws/credentials'"
check "mv the linked file back to default" mv "$T/mnt1/prod/synced/aws/credentials" "$T/mnt1/default/synced/awscreds"
wait_for "...its link follows" 10 sh -c "[ \"\$(readlink '$T/home1/.aws/credentials')\" = '$T/mnt1/default/synced/awscreds' ]"
check "lock and unlock" sh -c "env ${MAC1[*]} '$BIN/shrug' lock && printf '%s\n' '$PW' | env ${MAC1[*]} '$BIN/shrug' unlock --password"
check "unlocking Shrug leaves the group locked" status1_has "Groups:    prod: locked"
check "an edit on mac2 meanwhile" sh -c "echo 'edited on mac2' >> '$T/mnt2/prod/synced/kube/prodcfg.yaml'"
wait_for "...uploads" 20 status2_has "up to date"
sleep 3
check "...doesn't show on mac1 while the group is locked" refused cat "$T/mnt1/prod/synced/kube/prodcfg.yaml"
check "unlock prod" answers "$PW\n" ctl1 unlock prod
wait_for "...and mac2's edit is there" 20 grep -q 'edited on mac2' "$T/mnt1/prod/synced/kube/prodcfg.yaml"
check "a group with files in it can't be deleted" refused ctl1 group delete prod
check "an empty one can" sh -c "printf '%s\n' '$PW' | env ${MAC1[*]} '$BIN/shrug' group create scratch && [ -d '$T/mnt1/scratch/synced' ] && env ${MAC1[*]} '$BIN/shrug' group delete scratch"
wait_for "...and its folder is gone" 5 test ! -e "$T/mnt1/scratch"
wait_for "everything is in step again" 20 status1_has "up to date"

echo "11. ShrugDisk"
check "500 files extract onto it in a second or two" within 2 tar -C "$DISK1" -xf "$T/tree.tar"
check "...all of them" sh -c "[ \"\$(find '$DISK1/tree' -type f | wc -l | tr -d ' ')\" = 500 ]"
check "a file on it" sh -c "echo 'DISK SECRET e2e' > '$DISK1/note.txt'"
check "the other Mac has its own disk, without it" sh -c "mount | grep -q ' on $DISK2 (' && [ ! -e '$DISK2/note.txt' ]"
check "nothing of it is readable in ~/.shrug" refused grep -rqa -e 'DISK SECRET' -e 'note.txt' "$T/state1"
exec 3<"$DISK1/note.txt"
check "lock" ctl1 lock
check "the disk is ejected, even with a file open on it" refused mounted "$DISK1"
check "...which can't be read any more" refused sh -c 'cat <&3'
exec 3<&-
check "~/ShrugDisk is an empty folder that takes nothing" sh -c "[ -z \"\$(ls -A '$DISK1')\" ] && ! touch '$DISK1/stray.txt'"
check "status doesn't mention it" refused status1_has "Disk:"
check "unlock brings it back" answers "$PW\n" ctl1 unlock --password
check "...with its files" grep -q 'DISK SECRET e2e' "$DISK1/note.txt"
# macOS never gives a deleted file's space in a disk image back by itself.
check "800 MB written to it and deleted" sh -c "head -c 800000000 /dev/urandom > '$DISK1/big.bin' && rm '$DISK1/big.bin'"
wait_for "the disk counts the space as free again" 30 disk_nearly_empty
IMAGE_MB=$(du -sm "$T/state1/disk.sparsebundle" | cut -f1)
check "lock and unlock" sh -c "env ${MAC1[*]} '$BIN/shrug' lock && printf '%s\n' '$PW' | env ${MAC1[*]} '$BIN/shrug' unlock --password"
check "the space went back to this Mac (${IMAGE_MB} MB before)" sh -c "[ \$(du -sm '$T/state1/disk.sparsebundle' | cut -f1) -lt $((IMAGE_MB - 200)) ]"
check "...and every file is still there" sh -c "diff -r '$T/tree' '$DISK1/tree' && grep -q 'DISK SECRET e2e' '$DISK1/note.txt'"

echo "12. A crash"
check "a new file, a new folder and a rename" sh -c "echo 'made just before' > '$T/mnt1/default/local/last.txt' && mkdir '$T/mnt1/default/synced/lastdir' && mv '$T/mnt1/default/local/mine.txt' '$T/mnt1/default/local/moved.txt'"
kill -9 "$D1"
wait "$D1" 2>/dev/null
wait_for "the disk is ejected when Shrug is killed" 5 refused mounted "$DISK1"
env "${MAC1[@]}" "$BIN/ShrugApp" --headless >>"$T/daemon1.log" 2>&1 &
D1=$!
wait_for "the app starts again" 60 ctl1 status
wait_for "...and unlocks" 60 answers "$PW\n" ctl1 unlock --password
wait_for "the new file is there" 60 grep -q 'made just before' "$T/mnt1/default/local/last.txt"
check "...and the folder, and the rename" sh -c "[ -d '$T/mnt1/default/synced/lastdir' ] && grep -q 'this Mac only' '$T/mnt1/default/local/moved.txt' && [ ! -e '$T/mnt1/default/local/mine.txt' ]"
check "...and the large file" cmp "$T/huge.bin" "$T/mnt1/default/synced/huge.bin"
check "...and what was on the disk" grep -q 'DISK SECRET e2e' "$DISK1/note.txt"
wait_for "it syncs again" 60 status1_has "up to date"

if [ "${LOCK_SCREEN:-0}" = 1 ]; then
  echo "13. Screen lock (unlock your Mac when it's done)"
  both_unlocked() { status1_has "Shrug:     unlocked" && status2_has "Shrug:     unlocked"; }
  check "both are unlocked" both_unlocked
  pmset displaysleepnow
  wait_for "mac1 locks with the screen" 5 status1_has "Shrug:     locked"
  wait_for "mac2 locks with the screen" 5 status2_has "Shrug:     locked"
else
  echo "13. Screen lock: skipped (LOCK_SCREEN=1 runs it, and locks your screen)"
fi

echo "14. Quit"
STOPS1=$(stops "$T/state1")
STOPS2=$(stops "$T/state2")
# mac1 is asked by shrug quit, mac2 by a signal. A shrug quit that hangs is killed.
env "${MAC1[@]}" "$BIN/shrug" quit >"$T/quit.out" 2>&1 &
QUIT=$!
check "shrug quit returns within 15 seconds" stopped_within "$QUIT" 15
kill -9 "$QUIT" 2>/dev/null
wait "$QUIT"
QUIT_RC=$?
check "...having worked, saying 'Shrug quit.'" sh -c "[ $QUIT_RC = 0 ] && [ \"\$(cat '$T/quit.out')\" = 'Shrug quit.' ]"
check "...and mac1's app is gone" refused kill -0 "$D1"
check "...status says Shrug is not running" refuses "Shrug is not running" ctl1 status
check "...nothing of mac1's is mounted" sh -c "! mount | grep -q -e ' on $T/mnt1 (' -e ' on $DISK1 ('"
check "...and its log says it stopped" sh -c "[ $(stops "$T/state1") -gt $STOPS1 ]"
check "a second shrug quit says there's nothing to quit" says "Shrug isn't running." ctl1 quit
kill "$D2"
check "mac2's app stops within 15 seconds of a signal" stopped_within "$D2" 15
# One that didn't stop is killed, so the script reports it instead of hanging.
kill -9 "$D1" "$D2" 2>/dev/null
wait "$D1" "$D2" 2>/dev/null
D1=""; D2=""
check "...saying so in its log" sh -c "[ $(stops "$T/state2") -gt $STOPS2 ]"
both_unmounted() { ! mounted "$T/mnt1" && ! mounted "$T/mnt2"; }
wait_for "both folders unmounted" 10 both_unmounted
check "~/Shrug is empty and can't be written to" sh -c "[ -z \"\$(ls -A '$T/mnt1')\" ] && ! touch '$T/mnt1/x' 2>/dev/null"
check "both disks are ejected" sh -c "! mount | grep -q -e ' on $DISK1 (' -e ' on $DISK2 ('"
check "~/ShrugDisk is empty and can't be written to" sh -c "[ -z \"\$(ls -A '$DISK1')\" ] && ! touch '$DISK1/x' 2>/dev/null"

echo
if [ $FAILS = 0 ]; then echo "All checks passed."; else echo "$FAILS check(s) failed. Logs: $T/daemon1.log $T/daemon2.log"; KEEP=1; fi
exit $FAILS
