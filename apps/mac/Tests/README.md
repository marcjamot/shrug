# Tests

Run them all from `apps/mac`:

```
swift test --parallel
```

They use real files in temporary folders, a folder in place of the bucket, and stand-ins for Touch ID and the clock. Each test has its own folder and socket, so they can run at the same time.

## What they protect

1. An edit is never lost.
2. Locked means locked, with no keys left behind.
3. Shrug asks when it should, and opens only what was chosen.
4. All Macs end up with the same files.
5. The storage provider can't read anything, or change anything unnoticed.
6. An update never breaks saved data.

## Adding one

- A test should protect one of the promises above. Before writing a new one, extend a test that already covers the same user journey, if there is one.
- If it takes more than a second, write the reason next to it.
