# Working on iron-webcrypto

iron-webcrypto is about 1,400 lines of TypeScript in eight files, without a dependency, and about 700 tests. This page is for people who want to change it. To report a security problem, see [SECURITY.md](SECURITY.md).

## The idea

- **Only the ticket is hostile.** A ticket is text that an attacker controls. Parse it strictly, authenticate it before you use anything in it, and say nothing about why authentication failed. Keys and options come from the developer. A function reads each argument once, when it is called and before its first `await`, and checks it completely. After that the code trusts its types and does not check again.
- **Subtract first.** A feature, an option or a guard stays only when a real caller or a real attack needs it. Adding later is cheap. Removing later is a breaking change.
- **The platform first.** WebCrypto, `TextEncoder` and the base64 of the runtime do the work. The package has code of its own only where a runtime has a gap, and it has no dependency.
- **`seal` and `unseal` read from top to bottom.** A reader follows them in the order in which things happen, with one step into another file for a concept at most.

## Layout

```text
src/index.ts        the main entry: createSealer, and the steps of seal and unseal
src/keys.ts         from a key to a master key, and from there to the key material of a ticket
src/algorithms.ts   the 61 algorithms: names, wire codes and the two constructions
src/codec.ts        the Codec type and the strict JSON codec
src/errors.ts       IronError and its seven codes
src/validate.ts     the checks on arguments that both entries share
src/encoding.ts     UTF-8, base64url and hex
src/legacy.ts       the legacy entry: seal, unseal and defaults for Fe26.2
tests/              one test file for each source file, helpers.ts, types.test-d.ts and fixtures/
```

[SPEC.md](SPEC.md) describes both ticket formats. A change to what a ticket holds is a change to that file as well.

## Checks

You need Deno 2.8 or newer.

```sh
deno task check          # everything below, in this order
deno task format:fail    # the formatter, without changing a file
deno task lint:fail      # the linter, without fixing
deno task type           # the types of src and tests
deno task test           # the tests, in random order
```

`deno task format` and `deno task lint` do the same checks and change the files. `deno task test:watch` runs the tests again when a file changes. To run one file, name it: `deno test tests/keys.test.ts`.

The formatter covers Markdown too. It keeps a paragraph on one line, so do not wrap prose.

## Tests

A test calls the package as a caller does, and asserts what the caller sees. It imports `iron-webcrypto` and `iron-webcrypto/legacy` by name and does not reach into `src`. `tests/encoding.test.ts` is the exception: it tests the helpers that replace the runtime's own base64 on Node.js 22 and 24.

- **One test file for each source file.** A new test goes into the file of the source file that would have to change to break it. `tests/errors.test.ts` holds what is true of every function: a wrong kind of value in every place, what a message shows, and arguments behind proxies and getters.
- **A title is a sentence.** `describe` names a function or a concept. `it` starts with a verb and states the outcome, with the code in capitals: `rejects an expired ticket with EXPIRED`.
- **A family of cases is a table**, with one `it` for each row. The tables are typed against the public types, so the compiler asks for a row when an algorithm or a code is added.
- **No global is replaced.** There is no fake clock and no fake random source. Time goes through the option `now`, and in the legacy entry through `localtimeOffsetMsec`.
- **No test is skipped.** A probe in `tests/helpers.ts` asks WebCrypto whether the runtime has a primitive. Where the runtime has it, the test runs in full. Where it does not, the test asserts that `createSealer` rejects with `UNSUPPORTED`.
- **Errors are asserted by what a caller matches on.** An `IronError` of the main entry by its `code`. A wrong argument by its class and its exact message. An error of the legacy entry with its message, because public code matches on the messages of `@hapi/iron`.
- **Use only what Node.js 22 has** in a test file. CI runs the same files there.

`tests/fixtures/` holds known tickets, and the tests unseal them. The Fe26.3 tickets were computed outside the package, with PyCryptodome and argon2-cffi. The Fe26.2 tickets were sealed by `@hapi/iron` 7.0.1 and by iron-webcrypto 2.0.0. A new known ticket is a new row. Section 12 of [SPEC.md](SPEC.md) says what a row holds.

`tests/types.test-d.ts` holds the checks on the types. It is never run. `deno task type` checks it.

## Errors

A wrong argument is a `TypeError` for a value of the wrong kind, and a `RangeError` for a value of the right kind that is not accepted. Everything else is an `IronError` with one of seven codes. A new check adds a message and no code.

A message is the package's own words. It shows a name, an id or a number, and never a secret, a password, a salt, an `aad`, a payload, the body of a ticket or text from a thrown value. What the codec, the clock or WebCrypto throws becomes the `cause`, except while a ticket is being authenticated: that failure is `INTEGRITY`, without a cause.

The legacy entry keeps the messages of `@hapi/iron` word for word.

## CI

The test workflow is the shared one of [cross-bdd](https://github.com/brc-dd/cross-bdd). It builds the package, runs `deno task check:only` and packs `dist`. Then it runs every test file on the latest Deno, on Node.js 22, 24 and 26, and on the latest Bun. On Node.js and Bun the tests import the packed package, not the source.

It finds the test files with `git ls-files`, so a new test file has to be tracked before CI sees it.

## Building and releasing

```sh
deno task build      # both entries and their types, bundled into dist/
deno task update     # newer versions of the dependencies and of the pinned tools
deno task release    # the next version: deno.json, CHANGELOG.md, a commit and a tag
```

The three tasks run scripts of [hado](https://github.com/globalbrain/hado) at a pinned tag, through `deno task run`. That task passes `--no-lock`, so that the runner does not write its own dependencies into `deno.lock`.

`deno task release` writes the entry of `CHANGELOG.md` from the commit messages. So a commit message follows [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.

A tag that starts with `v` starts the publish workflow. It waits for the tests of that commit, builds, and publishes `dist` to npm and to JSR.

## Docs

[README.md](README.md) is the guide, and [SPEC.md](SPEC.md) describes the formats. The API reference is built from the doc comments of what `src/index.ts` exports. So a doc comment there is the contract of the function: what it takes, what it returns and how it fails.

An example in the README has to run as it is written. A statement about a runtime is measured on that runtime before it is written down.
